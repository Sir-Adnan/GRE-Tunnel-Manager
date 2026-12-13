// How new connections are shared between the destinations, and how often a
// domain among them is looked up again.
import { Split } from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { Choice } from "@/components/shared";
import { FieldGroup } from "@/components/ui/field";
import { refreshMinutes } from "@/features/optimize/dns-plan";
import { useT } from "@/lib/i18n";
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
  return (
    <FormSection
      icon={<Split />}
      title={t("sectionSpread")}
      description={t("sectionSpreadHelp")}
    >
      {strategyShown && (
        <Choice
          id="strategy"
          label={t("strategy")}
          help={t("strategyHelp")}
          value={
            value.strategy === "single"
              ? capability.strategies[1]
              : value.strategy
          }
          choices={capability.strategies
            .filter((s) => s !== "single")
            .map((s) => ({ value: s, label: t(s) }))}
          onChange={(next) => patch("strategy", next)}
        />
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
