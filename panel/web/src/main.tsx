import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { loadLocale } from "@/lib/i18n";
import { loadPreferences } from "@/lib/preferences";
import { registry } from "@/experience/registry.generated";
import App from "./App.tsx";
import { TooltipProvider } from "@/components/ui/tooltip";
import { cleanCopiedText } from "@/lib/clipboard";

document.addEventListener("copy", cleanCopiedText);

const root = createRoot(document.getElementById("root")!);
const initial = loadPreferences(
  globalThis.localStorage,
  Object.keys(registry.styles),
);
loadLocale(initial.locale).then(
  () =>
    root.render(
      <StrictMode>
        <TooltipProvider delayDuration={250}>
          <App initial={initial} />
        </TooltipProvider>
      </StrictMode>,
    ),
  () =>
    root.render(
      <main className="grid min-h-dvh place-items-center">
        <button
          className="rounded-lg border p-4"
          onClick={() => window.location.reload()}
        >
          {initial.locale === "fa"
            ? "بارگیری زبان ناموفق بود. تلاش دوباره"
            : "Language unavailable. Reload to retry"}
        </button>
      </main>,
    ),
);
