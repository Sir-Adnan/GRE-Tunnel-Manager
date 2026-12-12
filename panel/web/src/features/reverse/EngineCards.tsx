import { useState } from "react";
import { Download } from "lucide-react";
import { OptionCards } from "@/components/OptionCards";
import { Button } from "@/components/ui/button";
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { REVERSE_ENGINE_ORDER, type ReverseEngine } from "./engines";
import { ENGINE_ICONS } from "./icons";

/**
 * The engine choice as cards, with what each one is good at. An engine that
 * is not installed stays selectable, so its settings can be prepared, and
 * offers a one-click install right under the cards.
 */
export function EngineCards({
  value,
  installed,
  onChange,
  run,
}: {
  value: string;
  installed: Set<string>;
  onChange: (engine: ReverseEngine) => void;
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const missing = !installed.has(value);
  async function install() {
    setBusy(true);
    setError("");
    try {
      await run({ action: "install", components: [value] });
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex flex-col gap-3">
      <OptionCards
        name="reverse-engine"
        label={t("reverseEngine")}
        value={value as ReverseEngine}
        columns={4}
        options={REVERSE_ENGINE_ORDER.map((engine) => ({
          id: engine,
          icon: ENGINE_ICONS[engine],
          title: engineName(engine),
          help: t(`reverseEngineHelp_${engine}`),
          tags: installed.has(engine)
            ? []
            : [{ text: t("notInstalled"), tone: "warning" as const }],
        }))}
        onChange={(engine) => {
          setError("");
          onChange(engine);
        }}
      />
      {missing && (
        <div className="install-prompt" role="status">
          <p>
            {t("reverseInstallHelp").replace("{engine}", engineName(value))}
          </p>
          <Button
            type="button"
            size="sm"
            disabled={busy}
            onClick={() => void install()}
          >
            <Download data-icon="inline-start" />
            {busy
              ? t("working")
              : t("reverseInstall").replace("{engine}", engineName(value))}
          </Button>
          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
