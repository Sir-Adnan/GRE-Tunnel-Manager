// Connection kinds as list sections (Health, Traffic): forwards, GRE tunnels,
// reverse tunnels and removed items kept for their usage.
import type { Messages } from "./types";

export const groups = {
  groupAll: ["All", "همه"],
  groupKindLabel: ["Kind", "نوع"],
  group_forward: ["Forwards", "فورواردها"],
  group_gre: ["GRE tunnels", "تونل‌های GRE"],
  group_reverse: ["Reverse tunnels", "تونل‌های معکوس"],
  group_archived: ["Removed", "حذف‌شده‌ها"],
  groupNote_forward: [
    "Ports this server forwards to destinations.",
    "پورت‌هایی که این سرور به مقصدها می‌فرستد.",
  ],
  groupNote_gre: [
    "Links between servers. Forwards ride on them, so their traffic is not added to the totals.",
    "لینک بین سرورها. فورواردها از روی این‌ها رد می‌شوند، برای همین ترافیکشان به جمع کل اضافه نمی‌شود.",
  ],
  groupNote_reverse: [
    "Ports published here from a server behind them.",
    "پورت‌هایی که از سرور پشتی روی این سرور منتشر شده‌اند.",
  ],
  groupNote_archived: [
    "Usage kept for connections that no longer exist.",
    "مصرف ثبت‌شده برای اتصال‌هایی که دیگر وجود ندارند.",
  ],
  groupSummaryUp: ["{up} of {n} up", "{up} از {n} وصل"],
  groupProblems: ["{n} need attention", "{n} نیاز به بررسی"],
  groupShowRemoved: ["Show removed ({n})", "نمایش حذف‌شده‌ها ({n})"],
  groupHideRemoved: ["Hide removed", "پنهان کردن حذف‌شده‌ها"],
  groupTotal: ["Total this cycle", "جمع این دوره"],
  groupUpByKind: ["{label} {up}/{n}", "{label} {up}/{n}"],
  showAllN: ["Show all {n}", "نمایش هر {n} مورد"],
  groupViewLabel: ["Group by", "دسته‌بندی بر اساس"],
  groupViewKind: ["Kind", "نوع"],
  groupViewRoute: ["Route", "مسیر"],
  routeDirect: ["Direct", "مستقیم"],
  routeDirectNote: [
    "Forwards and tunnels that do not ride on a GRE tunnel of this server.",
    "فوروارد و تونل‌هایی که از روی تونل GRE این سرور رد نمی‌شوند.",
  ],
  routeRiders: [
    "{n} forwards ride on this tunnel",
    "{n} فوروارد از روی این تونل رد می‌شود",
  ],
  routeNoRiders: [
    "No forward uses this tunnel yet",
    "هنوز فورواردی از این تونل استفاده نمی‌کند",
  ],
  showLess: ["Show fewer", "نمایش کمتر"],
} satisfies Messages;
