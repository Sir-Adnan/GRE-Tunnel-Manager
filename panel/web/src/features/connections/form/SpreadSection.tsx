// How new connections are shared between the destinations, and how often a
// domain among them is looked up again.
import { TimedAffinity } from "./TimedAffinity";
import { LockKeyhole, Split, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { isKernel } from "@/lib/kernel-engines";
import { FormSection } from "@/components/FormSection";
import { Choice } from "@/components/shared";
import { FieldGroup } from "@/components/ui/field";
import { refreshMinutes } from "@/features/optimize/dns-plan";
import { useT } from "@/lib/i18n";
import { isStable } from "./affinity";
import type { DNSPolicy } from "./DestinationsStep";
import type { ConnectionDraft } from "./useConnectionDraft";

export function SpreadSection({
  draft,
  strategyShown,
  hosts,
  policy,
  ttl,
  onPolicy,
}: {
  draft: ConnectionDraft;
  strategyShown: boolean;
  /** A destination is a domain. */
  hosts: boolean;
  policy: DNSPolicy;
  /** The saved answer TTL of the first domain, when known. */
  ttl?: number;
  onPolicy: (next: DNSPolicy) => void;
}) {
  const t = useT();
  const { value, patch, capability } = draft;
  const selected =
    value.strategy === "single" ? capability.strategies[1] : value.strategy;
  const note = {
    stable: ["stableTitle", "stableBody"],
    stable64: ["stableTitle", "stablePrefixBody"],
    source: ["spreadSourceTitle", "spreadSourceBody"],
  }[selected] ?? ["spreadFlowTitle", "spreadFlowBody"];
  const stable = isStable(selected);
  const source = selected === "source" || stable;
  return (
    <FormSection
      icon={<Split />}
      title={t("sectionSpread")}
      description={t(
        hosts || !isKernel(value.engine)
          ? "sectionSpreadHelp"
          : "spreadWeightHelp",
      )}
    >
      {strategyShown && (
        <Choice
          id="strategy"
          label={t("strategy")}
          help={t("strategyHelp")}
          value={selected}
          choices={capability.strategies
            .filter(
              (s) =>
                s !== "single" &&
                (s !== "stable64" ||
                  value.bind.includes(":") ||
                  selected === "stable64"),
            )
            .map((s) => ({ value: s, label: t(s) }))}
          onChange={(next) => patch("strategy", next)}
        />
      )}
      {capability.nft_policy &&
        (value.sticky_seconds != null ||
          (strategyShown &&
            !hosts &&
            (selected === "random" || selected === "roundrobin"))) && (
          <TimedAffinity draft={draft} />
        )}
      {strategyShown &&
        isKernel(value.engine) &&
        value.sticky_seconds == null && (
          <div className="spread-note" data-affinity={source || undefined}>
            {source ? (
              <LockKeyhole aria-hidden />
            ) : (
              <TriangleAlert aria-hidden />
            )}
            <div className="min-w-0" role="status">
              <p className="text-sm font-semibold">{t(note[0])}</p>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                {t(note[1])}
              </p>
            </div>
            {!source && capability.strategies.includes("source") && (
              <Button
                variant="outline"
                type="button"
                size="sm"
                className="col-start-2 h-auto min-h-10 max-w-full justify-self-start whitespace-normal text-start"
                onClick={() => patch("strategy", "source")}
              >
                {t("spreadUseSource")}
              </Button>
            )}
          </div>
        )}
      {hosts && (
        <FieldGroup columns className="dns-policy">
          <Choice
            id="dns-every"
            label={t("dnsRefresh")}
            help={t("dnsRefreshHelp")}
            value={String(policy.every)}
            choices={[
              {
                value: "0",
                label: ttl
                  ? t("dnsEveryAutoNow").replace(
                      "{n}",
                      String(refreshMinutes(0, ttl)),
                    )
                  : t("dnsEveryAuto"),
              },
              ...[1, 2, 5, 10, 15, 30, 60].map((m) => ({
                value: String(m),
                label: t("dnsEvery").replace("{n}", String(m)),
              })),
            ]}
            onChange={(next) => onPolicy({ ...policy, every: Number(next) })}
          />
          <Choice
            id="dns-mode"
            label={t("dnsMode")}
            help={t("dnsModeHelp")}
            value={policy.mode}
            choices={[
              { value: "all", label: t("dnsModeAll") },
              { value: "first", label: t("dnsModeFirst") },
            ]}
            onChange={(next) =>
              onPolicy({ ...policy, mode: next as DNSPolicy["mode"] })
            }
          />
        </FieldGroup>
      )}
    </FormSection>
  );
}
