import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  Globe2,
  Loader2,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { FieldGroup } from "@/components/ui/field";
import { Logo, TextField } from "@/components/shared";
import { ApiError, api } from "@/lib/api";
import { errorText } from "@/lib/server-messages";
import type { Session } from "@/lib/api";
import { panelVersion } from "@/lib/version";
import type { Preferences } from "@/lib/preferences";
import { shake } from "@/lib/motion";
import { rememberedServer } from "@/lib/server-name";
import { LoginBackdrop } from "./login/Backdrop";
import { PasswordField } from "./login/PasswordField";

export function Login({
  t,
  setSession,
  demo,
  preferences,
  setPreferences,
}: {
  t: (key: string) => string;
  setSession: (value: Session) => void;
  demo: boolean;
  preferences: Preferences;
  setPreferences: (value: Preferences) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // Two-factor sign-in: the password was accepted and a code is needed.
  const [needsCode, setNeedsCode] = useState(false);
  const [code, setCode] = useState("");
  const [server] = useState(rememberedServer);
  const card = useRef<HTMLDivElement>(null);
  const secure = location.protocol === "https:";
  // Move focus to the code field for the second step (and after a wrong
  // code), so typing continues without a click.
  useEffect(() => {
    if (needsCode && !busy) document.getElementById("code")?.focus();
  }, [needsCode, busy]);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      setSession(
        await api<Session>(
          "login",
          needsCode
            ? { username, password, code: code.trim() }
            : { username, password },
        ),
      );
    } catch (error) {
      if (error instanceof ApiError && error.codeRequired) {
        setNeedsCode(true);
        setCode("");
      } else {
        setError(errorText(error, t));
        if (needsCode) setCode("");
        shake(card.current);
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="login-shell">
      <LoginBackdrop busy={busy} />
      <div className="login-top">
        <Logo />
        <Button
          variant="ghost"
          onClick={() =>
            setPreferences({
              ...preferences,
              locale: preferences.locale === "fa" ? "en" : "fa",
            })
          }
        >
          <Globe2 data-icon="inline-start" />
          {preferences.locale === "fa" ? "English" : "فارسی"}
        </Button>
      </div>
      <main className="login-center">
        <div className="login-server">
          <span className="login-server-icon" aria-hidden>
            <Server />
          </span>
          <h1>
            <bdi>{server || location.hostname}</bdi>
          </h1>
          <p>{server ? <bdi>{location.host}</bdi> : t("loginTitle")}</p>
        </div>
        <div className="login-card surface" ref={card}>
          <form onSubmit={submit}>
            <FieldGroup>
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              {needsCode ? (
                <div className="login-step" key="code">
                  <TextField
                    id="code"
                    label={t("loginCode")}
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    dir="ltr"
                    className="text-center font-mono tracking-widest"
                    value={code}
                    onChange={(event) => setCode(event.target.value)}
                    required
                    maxLength={32}
                    description={t("loginCodeHelp")}
                  />
                </div>
              ) : (
                <div className="login-step" key="password">
                  <TextField
                    id="username"
                    label={t("username")}
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    dir="ltr"
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    required
                    maxLength={40}
                  />
                  <PasswordField
                    id="password"
                    label={t("password")}
                    autoComplete="current-password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                    maxLength={72}
                  />
                </div>
              )}
              <Button
                className="w-full"
                size="lg"
                type="submit"
                disabled={busy}
              >
                {t("signIn")}
                {busy ? (
                  <Loader2 data-icon="inline-end" className="animate-spin" />
                ) : (
                  <ArrowRight
                    data-icon="inline-end"
                    className="rtl:rotate-180"
                  />
                )}
              </Button>
              {needsCode && (
                <Button
                  type="button"
                  variant="link"
                  className="h-auto p-0"
                  onClick={() => {
                    setNeedsCode(false);
                    setPassword("");
                    setError("");
                  }}
                >
                  {t("loginCodeBack")}
                </Button>
              )}
              {demo && (
                <p className="text-center text-xs text-muted-foreground">
                  {t("demoLogin")}
                </p>
              )}
            </FieldGroup>
          </form>
        </div>
        <p
          className="login-transport"
          data-tone={demo || secure ? undefined : "warn"}
        >
          {secure ? <ShieldCheck aria-hidden /> : <ShieldAlert aria-hidden />}
          <span>{demo ? "LOCAL DEMO" : t(secure ? "secure" : "httpHelp")}</span>
        </p>
      </main>
      <footer className="login-bottom">
        TUNNEL MANAGER <span>v{panelVersion}</span>
      </footer>
    </div>
  );
}
