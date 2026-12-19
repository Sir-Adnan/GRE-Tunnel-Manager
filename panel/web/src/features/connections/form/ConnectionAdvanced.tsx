import { useContext } from "react";
import { FieldGroup } from "@/components/ui/field";
import { TextField, Choice } from "@/components/shared";
import { LocaleContext, useT } from "@/lib/i18n";
import { isKernel } from "@/lib/kernel-engines";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { SourcePool } from "./SourcePool";
import { HealthCheckFields } from "./HealthCheckFields";
import { AffinityFields } from "./AffinityFields";
import { RoutingFields } from "./RoutingFields";
import { EngineOptionFields } from "./EngineOptionFields";
import type { ConnectionDraft } from "./useConnectionDraft";
export function ConnectionAdvanced({ draft }: { draft: ConnectionDraft }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const {
    value,
    patch,
    capability,
    bindSuggestions,
    advancedTab,
    setAdvancedTab,
  } = draft;
  return (
    <Tabs
      dir={locale === "fa" ? "rtl" : "ltr"}
      value={capability.options.length ? advancedTab : "network"}
      onValueChange={setAdvancedTab}
      className="gap-4"
    >
      <TabsList layout="fill" className="sm:w-full" aria-label={t("advanced")}>
        {capability.options.length > 0 && (
          <TabsTrigger data-advanced-tab="limits" value="limits">
            {t("limitsAndTimeouts")}
          </TabsTrigger>
        )}
        <TabsTrigger data-advanced-tab="network" value="network">
          {t("networkOptions")}
        </TabsTrigger>
        {value.engine === "haproxy" && (
          <TabsTrigger data-advanced-tab="routing" value="routing">
            {t("routingAndAffinity")}
          </TabsTrigger>
        )}
      </TabsList>
      {value.engine === "haproxy" && (
        <TabsContent
          forceMount
          className="data-[state=inactive]:hidden"
          data-advanced-section="routing"
          value="routing"
        >
          <FieldGroup>
            {value.engine === "haproxy" && (
              <RoutingFields
                value={value}
                onChange={(next) => patch("routing", next)}
              />
            )}

            {value.engine === "haproxy" && (
              <AffinityFields
                source={value.strategy === "source"}
                hashKey={draft.supportsHashKey}
                options={value.options}
                onChange={(next) => patch("options", next)}
              />
            )}

            <HealthCheckFields
              requireChecks={value.strategy === "failover"}
              options={value.options}
              onChange={(next) => patch("options", next)}
            />
          </FieldGroup>
        </TabsContent>
      )}
      <TabsContent
        forceMount
        className="data-[state=inactive]:hidden"
        data-advanced-section="network"
        value="network"
      >
        <FieldGroup columns>
          <TextField
            id="bind"
            label={t("bind")}
            help={t("bindHelp")}
            dir="ltr"
            value={value.bind}
            onChange={(event) => patch("bind", event.target.value)}
            list="bind-addresses"
            required
          />
          <datalist id="bind-addresses">
            {bindSuggestions.map((ip) => (
              <option key={ip} value={ip} />
            ))}
          </datalist>
          {isKernel(value.engine) && (
            <>
              <TextField
                id="interface"
                label={t("interface")}
                value={value.interface}
                onChange={(event) => patch("interface", event.target.value)}
                dir="ltr"
                required
                maxLength={15}
              />
              <Choice
                id="snat"
                label={t("sourcePolicy")}
                value={value.snat}
                choices={["masquerade", "preserve"].map((id) => ({
                  value: id,
                  label: t(id),
                }))}
                onChange={(next) => patch("snat", next)}
              />
              {value.snat === "preserve" && (
                <p className="text-xs text-muted-foreground">
                  {t("preserveHint")}
                </p>
              )}
            </>
          )}
          <EngineOptionFields
            capability={capability}
            options={value.options}
            section="network"
            onChange={(next) => patch("options", next)}
          />
        </FieldGroup>
        {capability.source_pool &&
          value.snat === "masquerade" &&
          (!value.bind.includes(":") || value.snat_pool) && (
            <SourcePool draft={draft} />
          )}
      </TabsContent>
      <TabsContent
        forceMount
        className="data-[state=inactive]:hidden"
        data-advanced-section="limits"
        value="limits"
      >
        <FieldGroup columns>
          <EngineOptionFields
            capability={capability}
            options={value.options}
            section="limits"
            onChange={(next) => patch("options", next)}
          />
        </FieldGroup>
      </TabsContent>
    </Tabs>
  );
}
