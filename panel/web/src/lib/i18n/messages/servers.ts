// The server list: what a row says, its filters and its dialogs.
import type { Messages } from "./types.ts";

export const servers = {
  serverSearch: ["Name or address", "نام یا آدرس"],
  serverCount: ["{n} servers", "{n} سرور"],
  serverLoad: ["Load", "بار سرور"],
  serverCarries: ["Carries", "روی سرور"],
  serverTunnels: ["tunnels", "تونل"],
  serverForwards: ["connections", "اتصال"],
  serverState_online: ["Connected", "متصل"],
  serverState_attention: ["Needs a look", "نیاز به بررسی"],
  serverState_offline: ["Not connected", "قطع"],
  serverState_revoked: ["Access revoked", "دسترسی لغو شده"],

  serverOld: ["Agent {v} is old", "ایجنت قدیمی {v}"],
  serverOldTitle: [
    "Its Agent is older than this panel. Update it to use every feature.",
    "ایجنت این سرور از پنل قدیمی‌تر است. برای استفاده از همهٔ امکانات به‌روزش کنید.",
  ],
  serverReportsOnly: ["Reports only", "فقط گزارش"],
  serverReportsOnlyTitle: [
    "Tunnels cannot be made there from here. Install its Agent with --operations.",
    "از اینجا نمی‌شود روی آن تونل ساخت. ایجنتش را با گزینهٔ --operations نصب کنید.",
  ],
  serverNoReport: ["Report failed", "گزارش ناقص"],
  serverNoReportTitle: [
    "The Agent is connected but could not read this server. The last report is shown.",
    "ایجنت وصل است اما نتوانست اطلاعات سرور را بخواند. آخرین گزارش نمایش داده می‌شود.",
  ],

  serverConnect: ["New tunnel", "تونل جدید"],
  serverLinks: ["Its tunnels", "تونل‌های این سرور"],
  serverLinksNone: [
    "No tunnel to another server of this panel yet.",
    "هنوز تونلی به سرور دیگری از این پنل ندارد.",
  ],
  serverConnectionsNone: [
    "No connections on this server.",
    "روی این سرور اتصالی نیست.",
  ],
  serverAddresses: ["Addresses", "آدرس‌ها"],
  serverRights: ["From this panel", "از این پنل"],
  serverRightsFull: ["Tunnels can be made", "می‌شود تونل ساخت"],
  serverRightsReport: ["Reports only", "فقط گزارش"],
  serverPrevious: ["Previous server", "سرور قبلی"],
  serverNext: ["Next server", "سرور بعدی"],

  serverRename: ["Rename", "تغییر نام"],
  serverRenameHelp: [
    "Only this panel uses the name. The server and its tunnels do not change.",
    "این نام فقط در همین پنل استفاده می‌شود. سرور و تونل‌هایش تغییری نمی‌کنند.",
  ],
  serverRenameSave: ["Save name", "ذخیرهٔ نام"],
  serverAgent: ["Update its Agent", "به‌روزرسانی ایجنت"],
  serverAgentHelp: [
    "Run this on that server as root. It installs the latest Agent, lets this panel make tunnels there and keeps the server's identity.",
    "این دستور را با root روی همان سرور اجرا کنید. آخرین ایجنت نصب می‌شود، اجازهٔ ساخت تونل از این پنل را می‌گیرد و هویت سرور حفظ می‌شود.",
  ],
  serverAgentTraffic: [
    "To send its usage summary too:",
    "برای اینکه خلاصهٔ مصرفش را هم بفرستد:",
  ],
  serverAddHelp: [
    "You get one line to run on the other server. Several servers can share it.",
    "یک خط دستور می‌گیرید تا روی سرور دیگر اجرا کنید. چند سرور هم می‌توانند از همان استفاده کنند.",
  ],
  serverAddCountHelp: [
    "One command works for up to 16.",
    "یک دستور برای حداکثر 16 سرور کافی است.",
  ],
} satisfies Messages;
