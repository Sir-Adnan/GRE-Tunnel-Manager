import { usePanelRoute } from "@/lib/use-panel-route";
import {
  ShieldCheck,
  Palette,
  Bell,
  Activity,
  ArrowUpCircle,
} from "lucide-react";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { PageTitle } from "@/components/shared";
import { useT } from "@/lib/i18n";
import type { Preferences } from "@/lib/preferences";
import { NotificationSettings } from "./notifications/NotificationSettings";
import { MetricsExport } from "./settings/MetricsExport";
import { AccessSecurity } from "./settings/AccessSecurity";
import { AppearanceSettings } from "./settings/AppearanceSettings";
import { settingsTab } from "./settings/navigation";
import { Updates } from "./settings/Updates";
import { SignInSecurity } from "./settings/SignInSecurity";

export function Settings({
  run,
  preferences,
  setPreferences,
  logout,
}: {
  run: (request: unknown) => Promise<void>;
  preferences: Preferences;
  setPreferences: (value: Preferences) => void;
  logout: () => void;
}) {
  const t = useT();
  const { params, updateParams } = usePanelRoute();
  const tab = settingsTab(params);
  const sections = [
    { id: "security", title: "settingsSecurity", icon: ShieldCheck },
    { id: "appearance", title: "appearance", icon: Palette },
    { id: "notifications", title: "settingsNotifications", icon: Bell },
    { id: "metrics", title: "settingsMetrics", icon: Activity },
    { id: "updates", title: "settingsUpdates", icon: ArrowUpCircle },
  ];
  return (
    <div className="page-stack">
      <PageTitle title={t("settings")} description={t("settingsIntro")} />
      <Tabs
        value={tab}
        onValueChange={(tab) => updateParams({ tab, section: "" }, true)}
        className="settings-workspace"
        dir={preferences.locale === "fa" ? "rtl" : "ltr"}
      >
        <TabsList
          className="settings-tabs grid h-auto w-full grid-cols-2 group-data-[orientation=horizontal]/tabs:h-auto sm:grid-cols-3 lg:flex lg:w-fit"
          aria-label={t("settings")}
        >
          {sections.map(({ id, title, icon: Icon }) => (
            <TabsTrigger
              key={id}
              value={id}
              className="h-auto min-h-11 whitespace-normal px-3 py-2 md:whitespace-nowrap"
            >
              <Icon />
              <span>{t(title)}</span>
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="security" forceMount className="settings-panel">
          <AccessSecurity />
          <SignInSecurity logout={logout} />
        </TabsContent>
        <TabsContent value="updates" forceMount className="settings-panel">
          <Updates />
        </TabsContent>
        <TabsContent value="appearance" forceMount className="settings-panel">
          <AppearanceSettings
            preferences={preferences}
            setPreferences={setPreferences}
          />
        </TabsContent>
        <TabsContent
          value="notifications"
          forceMount
          className="settings-panel"
        >
          <NotificationSettings run={run} />
        </TabsContent>
        <TabsContent value="metrics" forceMount className="settings-panel">
          <MetricsExport />
        </TabsContent>
      </Tabs>
    </div>
  );
}
