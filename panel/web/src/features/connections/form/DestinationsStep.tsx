// Step 2: where traffic goes — known destinations in one tap, addresses or
// domains (checked as you type), ports when they are not mapped, weights,
// order (failover priority), balancing and the advanced engine options.
import { useState } from "react";
import { Plus, Server, SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { FormSection } from "@/components/FormSection";
import { SortableArea } from "@/components/sortable";
import { useT } from "@/lib/i18n";
import { isKernel } from "@/lib/kernel-engines";
import { isHostname, parseSpans } from "@/lib/ports";
import type { Inventory, Target } from "@/lib/api";
import { AffinityPreview } from "./AffinityPreview";
import { PoolRoles } from "./PoolRoles";
import { MaintenanceNote } from "./Maintenance";
import { mixedFamilies, singleRemotePorts } from "./checks";
import { ConnectionAdvanced } from "./ConnectionAdvanced";
import { DestinationPicks } from "./DestinationPicks";
import { SpreadSection } from "./SpreadSection";
import { TargetRow } from "./TargetRow";
import { toggleDestination, type Destination } from "./quick-destinations";
import type { ConnectionDraft } from "./useConnectionDraft";
import type { TestTarget } from "./preflight";
import type { TargetAnswer } from "./use-preflight";

/** every: minutes between lookups; 0 follows the answer's TTL. */
export type DNSPolicy = { every: number; mode: "all" | "first" };

/** A row the browser could not check while closed stays open. */
function incomplete(target: Target, portShown: boolean, several: boolean) {
  const inRange = (n: number, max: number) =>
    Number.isInteger(n) && n >= 1 && n <= max;
  return (
    !target.ip ||
    (portShown && !inRange(target.port, 65535)) ||
    (several && !inRange(target.weight, 256))
  );
}

export function DestinationsStep({
  draft,
  resolved,
  onResolve,
  policy,
  ttl,
  onPolicy,
  portText,
  inventory,
  onCheck,
  answersOf,
}: {
  draft: ConnectionDraft;
  resolved: Record<string, string[] | null | undefined>;
  onResolve: (host: string) => void;
  policy: DNSPolicy;
  /** The saved answer TTL of the first domain, when known. */
  ttl?: number;
  onPolicy: (next: DNSPolicy) => void;
  /** The remote port(s) when they follow the local ports (same or mapped). */
  portText: string;
  inventory: Inventory;
  /** An address or port was finished: try it from the server. */
  onCheck: () => void;
  answersOf: (
    target: Target,
  ) => { target: TestTarget; answer?: TargetAnswer }[];
}) {
  const t = useT();
  const { value, patch, capability } = draft;
  const ids = value.targets.map((_, i) => `target-${i}`);
  const several = value.targets.length > 1;
  // Open rows, by index. A row that is not complete opens and stays open
  // until the person closes it, so a required field is never hidden and a
  // row never closes while its address is typed.
  const [opened, setOpened] = useState<number[]>([]);
  const missing = value.targets.flatMap((target, index) =>
    !opened.includes(index) && incomplete(target, !value.port_mode, several)
      ? [index]
      : [],
  );
  if (missing.length) setOpened([...opened, ...missing]);
  const isOpen = (index: number) =>
    opened.includes(index) || missing.includes(index);
  const setOpen = (index: number, open: boolean) =>
    setOpened((current) =>
      open ? [...current, index] : current.filter((i) => i !== index),
    );
  function move(order: number[]) {
    setOpened((current) =>
      order.flatMap((from, to) => (current.includes(from) ? [to] : [])),
    );
    draft.moveTargets(order);
  }
  // A known destination fills or leaves a row, with the port others use there.
  function toggle(one: Destination) {
    const first = parseSpans(value.ports, isKernel(value.engine)).spans[0];
    const next = toggleDestination(value.targets, one, first?.first ?? 443);
    setOpened([]);
    draft.setTargets(next);
    if (!next.some((target) => target.ip === one.ip)) return;
    if (isHostname(one.ip)) onResolve(one.ip);
    onCheck();
  }
  function remove(index: number) {
    setOpened((current) =>
      current.filter((i) => i !== index).map((i) => (i > index ? i - 1 : i)),
    );
    patch(
      "targets",
      value.targets.filter((_, i) => i !== index),
    );
  }
  // A new row opens alone; finished rows fold so the list stays short.
  function add() {
    setOpened([value.targets.length]);
    draft.addTarget();
  }
  const hosts = value.targets.some((target) => isHostname(target.ip));
  const maintenance =
    value.engine === "nftables" &&
    capability.strategies.includes("stable") &&
    !hosts;
  const roles = Boolean(capability.nft_policy && several && !hosts);
  const active = value.targets.filter((target) => !target.maintenance).length;
  const balancing =
    value.targets.length > 1 || (hosts && policy.mode === "all");
  const portShown = !value.port_mode;
  const strategyShown = balancing && capability.strategies.length > 1;
  return (
    <div className="form-sections">
      <FormSection
        icon={<Server />}
        title={t("stepDestinations")}
        description={t("sectionTargetsHelp")}
      >
        {value.destination_group ? (
          <div className="grid gap-2 text-sm">
            <p>
              {t("dgLocked")} ·{" "}
              <bdi className="font-medium">{value.destination_group}</bdi>
            </p>
            {value.targets.map((target) => (
              <div
                key={target.ip + ":" + target.port}
                className="flex flex-wrap justify-between gap-2 border-t py-2"
              >
                <bdi dir="ltr" className="font-mono text-xs wrap-anywhere">
                  {target.ip.includes(":") ? "[" + target.ip + "]" : target.ip}:
                  {target.port}
                </bdi>
                <span className="text-xs text-muted-foreground">
                  {t("weight")} {target.weight}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <>
            {value.routing === undefined && (
              <DestinationPicks
                inventory={inventory}
                targets={value.targets}
                onToggle={toggle}
              />
            )}
            <SortableArea
              ids={ids}
              pressToDrag={false}
              onMove={(next) => move(next.map((id) => Number(id.slice(7))))}
            >
              <ol
                className="target-list"
                data-several={several || undefined}
                aria-label={t("destinations")}
              >
                {value.targets.map((target, index) => (
                  <TargetRow
                    key={ids[index]}
                    id={ids[index]}
                    index={index}
                    target={target}
                    count={value.targets.length}
                    canMaintain={
                      maintenance && (active > 1 || Boolean(target.maintenance))
                    }
                    roles={roles}
                    canPause={singleRemotePorts(value)}
                    failover={value.strategy === "failover"}
                    open={isOpen(index)}
                    onOpenChange={(open) => setOpen(index, open)}
                    portShown={portShown}
                    portText={portText}
                    resolved={
                      isHostname(target.ip) ? resolved[target.ip] : undefined
                    }
                    onResolve={onResolve}
                    onBlurIP={(v) => {
                      draft.parseCombinedIP(index, v);
                      onCheck();
                    }}
                    onBlurPort={onCheck}
                    answers={answersOf(target)}
                    onChange={(next) =>
                      patch(
                        "targets",
                        value.targets.map((item, i) =>
                          i === index ? next : item,
                        ),
                      )
                    }
                    onRemove={() => remove(index)}
                  />
                ))}
              </ol>
            </SortableArea>
            <PoolRoles
              value={value}
              clear={() =>
                draft.setTargets(
                  value.targets.map((target) => ({
                    ...target,
                    backup: undefined,
                  })),
                )
              }
            />
            <MaintenanceNote
              value={value}
              restore={() =>
                draft.setTargets(
                  value.targets.map((target) => ({
                    ...target,
                    maintenance: undefined,
                    return_at: undefined,
                  })),
                )
              }
            />
            {mixedFamilies(value) && (
              <p id="mixed-families" className="field-error" role="alert">
                {t("mixedFamilies")}
              </p>
            )}
            {value.targets.length > 1 && (
              <p className="field-hint">
                {t(
                  roles
                    ? "nftOrderHelp"
                    : value.strategy === "failover"
                      ? "targetOrderHelp"
                      : "nftEditHelp",
                )}
              </p>
            )}
            {value.targets.length < 32 && value.routing === undefined && (
              <Button
                type="button"
                variant="outline"
                className="self-start"
                onClick={add}
              >
                <Plus data-icon="inline-start" />
                {t("addTarget")}
              </Button>
            )}
          </>
        )}
      </FormSection>
      {(hosts || strategyShown) && (
        <SpreadSection
          draft={draft}
          strategyShown={strategyShown}
          hosts={hosts}
          policy={policy}
          ttl={ttl}
          onPolicy={onPolicy}
        />
      )}
      <AffinityPreview value={value} before={draft.original} />
      <details className="advanced-block">
        <summary>
          <span className="form-section-icon" aria-hidden>
            <SlidersHorizontal />
          </span>
          {t("advancedOptions")}
        </summary>
        <div className="pt-1">
          <ConnectionAdvanced key={value.engine} draft={draft} />
        </div>
      </details>
    </div>
  );
}
