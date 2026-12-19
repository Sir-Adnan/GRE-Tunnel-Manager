// Auto-refresh: one control for live rates, usage counters and health checks.
import type { Messages } from "./types.ts";

export const refresh = {
  refreshMenu: ["Auto-refresh", "به‌روزرسانی خودکار"],
  refreshMenuHelp: [
    "How often this page fetches new data. Kept in this browser; the server keeps collecting either way.",
    "این صفحه هر چند وقت دادهٔ تازه بگیرد. در همین مرورگر ذخیره می‌شود و سرور در هر حال به جمع‌آوری ادامه می‌دهد.",
  ],
  refreshNow: ["Refresh now", "همین حالا به‌روز کن"],
  refreshAuto: ["Auto", "خودکار"],
  refreshOff: ["Off", "خاموش"],
  refreshPaused: ["Refresh off", "به‌روزرسانی خاموش"],
  refreshEvery: ["Every {t}", "هر {t}"],
  refreshScope_live: ["Live rates", "نرخ لحظه‌ای"],
  refreshScopeHelp_live: [
    "Server CPU, memory and network, and the speed of each connection. Off freezes what is shown.",
    "پردازنده، حافظه و شبکهٔ سرور و سرعت هر اتصال. خاموش، همین مقدارها را ثابت نگه می‌دارد.",
  ],
  refreshScope_usage: ["Traffic usage", "مصرف ترافیک"],
  refreshScopeHelp_usage: [
    "The server counts usage every {t}; Auto follows it. Off loads when the page opens or you refresh.",
    "سرور هر {t} مصرف را می‌شمارد و «خودکار» همراه آن به‌روز می‌شود. خاموش یعنی فقط موقع باز کردن صفحه یا با دکمهٔ به‌روزرسانی.",
  ],
  refreshScopeHelpIdle_usage: [
    "Usage collection is off on the server, so there is nothing new to fetch.",
    "جمع‌آوری مصرف روی سرور خاموش است، پس دادهٔ تازه‌ای نمی‌آید.",
  ],
  refreshScope_health: ["Health checks", "بررسی سلامت"],
  refreshScopeHelp_health: [
    "The monitor checks every {t}; Auto follows it. Off loads when the page opens or you refresh.",
    "پایش هر {t} بررسی می‌کند و «خودکار» همراه آن به‌روز می‌شود. خاموش یعنی فقط موقع باز کردن صفحه یا با دکمهٔ به‌روزرسانی.",
  ],
  refreshScopeHelpIdle_health: [
    "Health monitoring is off, so the page checks again every 10 minutes at most.",
    "پایش سلامت خاموش است، پس صفحه حداکثر هر 10 دقیقه دوباره نگاه می‌کند.",
  ],
} satisfies Messages;
