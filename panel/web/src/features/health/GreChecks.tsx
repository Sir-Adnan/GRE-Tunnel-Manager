import { Choice, TextField } from "@/components/shared";
import type { Resource } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { HealthCheck } from "../operations/types";

type Checks = Record<string, HealthCheck>;
export function GreChecks({
  resources,
  checks = {},
  onChange,
}: {
  resources: Resource[];
  checks?: Checks;
  onChange: (next: Checks) => void;
}) {
  const t = useT();
  const peers = resources.filter((r) => r.engine === "gre" && r.peer);
  if (!peers.length) return null;
  return (
    <details className="rounded-xl border p-3">
      <summary className="cursor-pointer text-sm font-medium">
        {t("grePeerProbe")} · {peers.length}
      </summary>
      <p className="my-3 text-xs leading-6 text-muted-foreground">
        {t("grePeerProbeHint")}
      </p>
      {peers.map(({ id, name, peer }) => {
        const check = checks[id];
        function set(port?: number) {
          const next = { ...checks };
          if (port === undefined) delete next[id];
          else next[id] = { method: "tcp", port };
          onChange(next);
        }
        return (
          <div
            key={id}
            className="grid items-end gap-3 border-t py-3 sm:grid-cols-2"
          >
            <Choice
              id={"gre-check-" + id}
              label={`${name || id} · ${peer}`}
              value={check ? "tcp" : "icmp"}
              choices={[
                { value: "icmp", label: "ICMP" },
                { value: "tcp", label: "TCP" },
              ]}
              onChange={(method) => set(method === "tcp" ? 0 : undefined)}
            />
            {check && (
              <TextField
                id={"gre-port-" + id}
                type="number"
                dir="ltr"
                inputMode="numeric"
                required
                min={1}
                max={65535}
                label={t("greCheckPort")}
                value={String(check.port || "")}
                onChange={(e) => set(Number(e.target.value))}
              />
            )}
          </div>
        );
      })}
    </details>
  );
}
