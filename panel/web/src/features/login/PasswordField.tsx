import { useState, type ComponentProps } from "react";
import { Eye, EyeOff } from "lucide-react";
import { TextField } from "@/components/shared";
import { useT } from "@/lib/i18n";

/** A password with a show button and a Caps Lock note, the two usual reasons for a wrong one. */
export function PasswordField(props: ComponentProps<typeof TextField>) {
  const t = useT();
  const [shown, setShown] = useState(false);
  const [caps, setCaps] = useState(false);
  const Icon = shown ? EyeOff : Eye;
  return (
    <div className="password-field">
      <TextField
        {...props}
        type={shown ? "text" : "password"}
        dir="ltr"
        onKeyUp={(event) => setCaps(event.getModifierState("CapsLock"))}
        onBlur={() => setCaps(false)}
        description={caps ? t("capsLock") : props.description}
      />
      <button
        type="button"
        className="password-toggle"
        aria-label={t(shown ? "hidePassword" : "showPassword")}
        aria-pressed={shown}
        onClick={() => setShown((v) => !v)}
      >
        <Icon aria-hidden />
      </button>
    </div>
  );
}
