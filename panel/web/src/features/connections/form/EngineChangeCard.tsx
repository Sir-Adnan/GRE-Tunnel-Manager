// Under the method cards of a saved connection: what its new engine keeps,
// does differently and cannot do, with one button back.
import { ArrowRight, Check, Info, TriangleAlert, Undo2 } from "lucide-react";
import { EngineGlyph } from "@/components/shared";
import { Button } from "@/components/ui/button";
import type { Connection } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { engineNotes } from "./engine-change";

const icons = { kept: Check, info: Info, warning: TriangleAlert };

function EngineChip({ engine }: { engine: string }) {
  return (
    <span className="engine-change-chip">
      <EngineGlyph engine={engine} />
      <bdi>{engineName(engine)}</bdi>
    </span>
  );
}

export function EngineChangeCard({
  from,
  to,
  onUndo,
}: {
  from: Connection;
  to: Connection;
  onUndo: () => void;
}) {
  const t = useT();
  const notes = engineNotes(from, to);
  if (!notes.length) return null;
  const fill = (key: string, values: Record<string, string | number> = {}) =>
    Object.entries(values).reduce(
      (text, [name, value]) =>
        // Methods are message keys ("leastconn"); numbers stay as they are.
        text.replace(
          `{${name}}`,
          typeof value === "number" ? String(value) : t(value),
        ),
      t(key),
    );
  return (
    <div className="engine-change" key={to.engine} role="status">
      <div className="engine-change-head">
        <EngineChip engine={from.engine} />
        <ArrowRight className="size-4 rtl:rotate-180" aria-hidden />
        <EngineChip engine={to.engine} />
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="ms-auto"
          onClick={onUndo}
        >
          <Undo2 data-icon="inline-start" />
          {t("engineUndo")}
        </Button>
      </div>
      <ul>
        {notes.map(({ id, tone, values }) => {
          const Icon = icons[tone];
          return (
            <li key={id} data-tone={tone}>
              <Icon aria-hidden />
              <span>{fill(`engNote_${id}`, values)}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
