import type { Messages } from "./types.ts";
export const insights = {
  pulseFailed: ["Failed", "ناموفق"],
  pulseTab: ["Pulse", "نبض"],
  pulseCapacity: ["Server capacity", "ظرفیت سرور"],
  pulseCTWarning: [
    "High occupancy. Check the Server tab for drops.",
    "مصرف بالا است. دورریزها را در بخش سرور بررسی کنید.",
  ],
  pulseOff: ["Off", "خاموش"],
  pulseWait: ["Waiting", "در انتظار"],
  pulseWatch: ["Watch SNAT ports", "پایش پورت‌های SNAT"],
  pulseWatchHelp: [
    "Choose one active forward. At most once every 5 minutes, inspect shared translated ports if the table could reach 70% of 64,512. Scans can briefly raise CPU use on busy servers.",
    "یک اتصال فعال انتخاب کنید. اگر تعداد رکوردها به 70٪ از 64,512 برسد، پورت‌های ترجمه‌شدهٔ مشترک حداکثر هر 5 دقیقه یک بار بررسی می‌شوند. در سرور شلوغ ممکن است مصرف پردازنده لحظه‌ای بالا برود.",
  ],
  pulsePortNote: [
    "Optional check for one forward",
    "بررسی اختیاری برای یک اتصال",
  ],
  pulseIdle: ["No matching entries", "رکورد مرتبطی پیدا نشد"],
  pulseBelow: [
    "The entire table is below the threshold. Scan skipped.",
    "کل جدول زیر آستانه است. نیازی به اسکن نبود.",
  ],
  pulseIgnored: [
    "Monitoring paused for this connection",
    "پایش این اتصال متوقف است",
  ],
  pulseTraffic: ["Server traffic", "ترافیک سرور"],
  pulseWarmup: [
    "Baseline needs 15 valid samples",
    "برای مقایسه به 15 نمونهٔ معتبر نیاز است",
  ],
  pulseBase: ["Prior median", "میانهٔ قبلی"],
  pulseFlaps: ["Unstable paths", "مسیرهای ناپایدار"],
  pulseFlapsHelp: [
    "At least 3 outages per path in 30 minutes",
    "حداقل 3 قطعی برای هر مسیر در 30 دقیقه",
  ],
  pulseGroups: [
    "Shared groups · select to filter",
    "گروه‌های مشترک · برای فیلتر انتخاب کنید",
  ],
  pulseCoverage: [
    "Monitored connections · {n} of {m}",
    "اتصال‌های پایش‌شده · {n} از {m}",
  ],
  pulseChecks: ["Healthy paths · {n} of {m}", "مسیرهای سالم · {n} از {m}"],
  pulseTargets: ["Destination quality", "کیفیت مقصدها"],
  pulseHelp: [
    "Latest response, 24h uptime and loss. Select a path for history.",
    "آخرین پاسخ، آپتایم و افت در 24 ساعت اخیر. برای تاریخچه، مسیر را انتخاب کنید.",
  ],
  pulseHistory: [
    "Only this path. Gaps indicate missing checks.",
    "فقط همین مسیر. فاصله‌های خالی یعنی داده‌ای ثبت نشده است.",
  ],
  pulseSearch: ["Name, address or group", "نام، نشانی یا گروه"],
  pulseEmpty: [
    "No monitored paths match.",
    "مسیر پایش‌شده‌ای با این شرایط پیدا نشد.",
  ],
  pulseRecent: ["Recent response times", "زمان پاسخ‌های اخیر"],
  pulseHeld: ["Waiting for return", "در انتظار بازگشت"],
  pulseCount: ["{n} outages", "{n} قطعی"],
  pulseLatest: ["Last RTT", "آخرین تأخیر"],
  "ntf_conntrack-high": [
    "Conntrack occupancy is high",
    "جدول رهگیری اتصال‌ها رو به پر شدن است",
  ],
  "ntf_snat-high": [
    "SNAT port pressure on {name}",
    "فشار روی پورت‌های SNAT در {name}",
  ],
  "ntf_traffic-surge": ["Server traffic surged", "ترافیک سرور جهش داشت"],
  "ntf_traffic-dip": [
    "Server traffic fell sharply",
    "ترافیک سرور افت شدیدی داشت",
  ],
  "ntf_target-unstable": ["Repeated outages on {name}", "قطعی مکرر در {name}"],
  "ntfKind_conntrack-high": [
    "Conntrack reaches 75% twice",
    "رسیدن مصرف conntrack به 75٪ در دو نمونه",
  ],
  "ntfKind_snat-high": [
    "Watched SNAT ports reach 70%",
    "رسیدن مصرف پورت‌های SNAT به 70٪",
  ],
  "ntfKind_traffic-surge": ["Sustained traffic surge", "جهش مداوم ترافیک"],
  "ntfKind_traffic-dip": ["Sustained traffic drop", "افت مداوم ترافیک"],
  "ntfKind_target-unstable": ["Repeated path outages", "قطعی مکرر مسیر"],
} satisfies Messages;
