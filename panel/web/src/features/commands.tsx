import { connectionTerms } from "@/lib/command-search";
import { useMemo } from "react";
import {
  Activity,
  Bell,
  HeartPulse,
  Layers3,
  Server,
  ArrowUpCircle,
  Code2,
  Compass,
  CopyPlus,
  FlaskConical,
  Info,
  Languages,
  LayoutDashboard,
  Monitor,
  Moon,
  Palette,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Replace,
  Route,
  Rows2,
  Rows4,
  Sun,
  Trash2,
  Waypoints,
} from "lucide-react";
import type { Command } from "@/components/CommandPalette";
import { navItems } from "@/components/nav-items";
import { styleChoices } from "@/experience/style-choices";
import { engineName } from "@/lib/format";
import { engineFilters } from "@/lib/connection-filters";
import type { Connection, Inventory } from "@/lib/api";
import { densities, type Preferences } from "@/lib/preferences";

const createEngines = ["haproxy", "realm", "nftables", "iptables"];

/** Everything the command palette can do, in the viewer's language. */
export function usePanelCommands({
  enabled,
  t,
  inventory,
  preferences,
  setPreferences,
  navigate,
  add,
  edit,
  duplicate,
  run,
  refresh,
}: {
  enabled: boolean;
  t: (key: string) => string;
  inventory?: Inventory;
  preferences: Preferences;
  setPreferences: (value: Preferences) => void;
  navigate: (page: string, params?: Record<string, string>) => void;
  add: (engine: string) => void;
  edit: (connection: Connection) => void;
  duplicate: (connection: Connection) => void;
  run: (request: unknown) => Promise<void>;
  refresh: () => void;
}): Command[] {
  return useMemo(() => {
    if (!enabled) return [];
    const go = t("commandGo"),
      create = t("commandCreate"),
      look = t("appearance"),
      saved = t("connections");
    const commands: Command[] = [
      ...navItems.map(({ id, icon: Icon }) => ({
        id: `go-${id}`,
        group: go,
        label: t(id),
        keywords: id,
        icon: <Icon />,
        run: () => navigate(id),
      })),
      ...(
        [
          [
            "health",
            "insights",
            "pulseTab",
            HeartPulse,
            "pulse insights capacity snat conntrack نبض ظرفیت",
          ],
          [
            "health",
            "outages",
            "healthOutagesTab",
            Activity,
            "outages downtime قطعی",
          ],
          [
            "health",
            "server",
            "healthServerTab",
            Server,
            "server pressure cpu ram فشار سرور",
          ],
          [
            "settings",
            "notifications",
            "settingsNotifications",
            Bell,
            "notifications alerts telegram اعلان تلگرام",
          ],
          [
            "settings",
            "updates",
            "settingsUpdates",
            ArrowUpCircle,
            "updates upgrade نسخه بروزرسانی",
          ],
        ] as const
      ).map(([page, tab, title, Icon, keywords]) => ({
        id: "go-" + page + "-" + tab,
        group: go,
        label: t(title),
        hint: t(page),
        keywords: keywords + " " + page + " " + t(page),
        icon: <Icon />,
        run: () => navigate(page, { tab }),
      })),
      ...engineFilters
        .filter((id) => id !== "all")
        .map((id) => ({
          id: `filter-${id}`,
          group: go,
          label: `${t("connections")} · ${id === "kernel" ? t("forwarding") : engineName(id)}`,
          keywords:
            id === "kernel"
              ? "kernel filter nftables iptables"
              : id + " filter",
          icon: <Route />,
          run: () => navigate("connections", { engine: id }),
        })),
      ...createEngines.map((engine) => ({
        id: `create-${engine}`,
        group: create,
        label: `${t("newConnection")} · ${engineName(engine)}`,
        keywords: `new add ${engine}`,
        icon: <Plus />,
        run: () => add(engine),
      })),
      {
        id: "arrange-dashboard",
        group: look,
        label: t("dashArrange"),
        keywords: "dashboard layout sections order hide چیدمان بخش پنهان ترتیب",
        icon: <LayoutDashboard />,
        run: () => navigate("overview", { arrange: "1" }),
      },
      {
        id: "tunnel-lab",
        group: go,
        label: t("labTitle"),
        keywords:
          "lab test compare best tunnel method speed آزمایش تست بهترین روش",
        icon: <FlaskConical />,
        run: () => navigate("nodes", { tab: "lab" }),
      },
      {
        id: "tunnel-guide",
        group: create,
        label: t("guideTitle"),
        keywords:
          "new tunnel guide wizard reverse backhaul gost rathole frp gre تونل جدید راهنما معکوس",
        icon: <Compass />,
        run: () => navigate("reverse", { guide: "1" }),
      },
      {
        id: "two-servers",
        group: create,
        label: t("wizTitle"),
        keywords:
          "gre tunnel two servers wizard foreign iran kharej دو سرور تونل خارج",
        icon: <Waypoints />,
        run: () => navigate("connections", { wizard: "gre" }),
      },
      {
        id: "ip-changed",
        group: create,
        label: t("ipChangeTitle"),
        keywords: "ip address changed readdress move آی‌پی عوض تغییر",
        icon: <Replace />,
        run: () => navigate("addresses", { change: "1" }),
      },
      {
        id: "ip-extra",
        group: create,
        label: t("ipExtraAdd"),
        keywords: "additional extra secondary ip address آی‌پی اضافه",
        icon: <Plus />,
        run: () => navigate("addresses", { extra: "1" }),
      },
      ...styleChoices(preferences.locale, preferences.style).map((item) => ({
        id: `style-${item.id}`,
        group: look,
        label: `${t("style")}: ${item.name}`,
        keywords: `theme ${item.id}`,
        hint: item.id === preferences.style ? "✓" : undefined,
        icon: <Palette />,
        run: () => setPreferences({ ...preferences, style: item.id }),
      })),
      ...(
        [
          ["light", Sun],
          ["dark", Moon],
          ["system", Monitor],
        ] as const
      ).map(([mode, Icon]) => ({
        id: `mode-${mode}`,
        group: look,
        label: `${t("mode")}: ${t(mode)}`,
        keywords: `mode theme ${mode}`,
        hint: mode === preferences.mode ? "✓" : undefined,
        icon: <Icon />,
        run: () => setPreferences({ ...preferences, mode }),
      })),
      ...densities.map((density) => ({
        id: `density-${density}`,
        group: look,
        label: `${t("density")}: ${t(density)}`,
        keywords: `density spacing ${density} تراکم`,
        hint: density === preferences.density ? "✓" : undefined,
        icon: density === "compact" ? <Rows4 /> : <Rows2 />,
        run: () => setPreferences({ ...preferences, density }),
      })),
      {
        id: "language",
        group: look,
        label: preferences.locale === "fa" ? "English" : "فارسی",
        keywords: "language locale زبان",
        icon: <Languages />,
        run: () =>
          setPreferences({
            ...preferences,
            locale: preferences.locale === "fa" ? "en" : "fa",
          }),
      },
      {
        id: "refresh",
        group: look,
        label: t("refresh"),
        keywords: "reload",
        icon: <RefreshCw />,
        run: refresh,
      },
    ];
    if (inventory?.capabilities.some((c) => c.destination_groups))
      commands.push({
        id: "destination-groups",
        group: go,
        label: t("dgTitle"),
        hint: saved,
        icon: <Layers3 />,
        keywords:
          "destination groups shared nftables drain گروه مقصد مشترک تخلیه",
        run: () => navigate("connections", { groups: "1" }),
      });
    for (const c of inventory?.connections || [])
      commands.push({
        id: `connection-${c.id}`,
        group: saved,
        label: c.name || c.id,
        keywords: connectionTerms(c),
        connection: c,
        hint: [
          engineName(c.engine),
          c.protocol.toUpperCase(),
          c.ports,
          c.destination_group,
        ]
          .filter(Boolean)
          .join(" · "),
        icon: <Route />,
        children: () => connectionCommands(c),
      });
    return commands;

    /** The second step for one connection: what to do with it. */
    function connectionCommands(c: Connection): Command[] {
      const group = t("commandActions"),
        open = (params: Record<string, string>) =>
          navigate("connections", params);
      return [
        {
          id: "details",
          label: t("connectionDetails"),
          icon: <Info />,
          run: () => open({ connection: c.id }),
        },
        {
          id: "destinations",
          label: t("destinations"),
          icon: <Layers3 />,
          keywords: "destinations targets snat pool مقصد",
          run: () => open({ connection: c.id, detail: "destinations" }),
        },
        {
          id: "check",
          label: t("chkTab"),
          keywords: "check path test",
          icon: <Activity />,
          run: () => open({ connection: c.id, detail: "check" }),
        },
        {
          id: "edit",
          label: t("edit"),
          icon: <Pencil />,
          run: () => edit(c),
        },
        {
          id: "toggle",
          label: t(c.enabled ? "turnOff" : "turnOn"),
          keywords: "enable disable on off",
          icon: <Power />,
          run: () =>
            void run({
              action: c.enabled ? "disable" : "enable",
              selected: [{ id: c.id, revision: c.revision }],
            }).catch(() => {}),
        },
        {
          id: "duplicate",
          label: t("duplicate"),
          icon: <CopyPlus />,
          run: () => duplicate(c),
        },
        {
          id: "config",
          label: t("viewConfig"),
          icon: <Code2 />,
          run: () => open({ config: c.id }),
        },
        {
          id: "delete",
          label: t("delete"),
          keywords: "remove",
          icon: <Trash2 />,
          run: () => open({ remove: c.id }),
        },
      ].map((command) => ({ ...command, group }));
    }
  }, [
    enabled,
    t,
    inventory,
    preferences,
    setPreferences,
    navigate,
    add,
    edit,
    duplicate,
    run,
    refresh,
  ]);
}
