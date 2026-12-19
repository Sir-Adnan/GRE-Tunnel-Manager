import type { Messages } from "./types.ts";

export const scenario = {
  simTitle: ["Simulate destination failures", "شبیه‌سازی قطعی مقصدها"],
  simLocal: ["Preview only", "فقط پیش‌نمایش"],
  simHelp: [
    "Select one or more destinations to simulate an outage. Select again to bring them back. This uses the saved list and changes no rules.",
    "برای شبیه‌سازی قطعی، یک یا چند مقصد را انتخاب کنید. برای بازگشت، دوباره همان مقصد را بزنید. محاسبه با فهرست ذخیره‌شده انجام می‌شود و قوانین تغییری نمی‌کنند.",
  ],
  simReset: ["Restore all", "بازگردانی همه"],
  simPrimaries: ["Simulate loss of all primaries", "قطعی همهٔ اصلی‌ها"],
  simExcluded: [
    "Use reported exclusions",
    "اعمال قطعی‌های گزارش‌شده در سناریو",
  ],
  simAvailability: ["Eligible for new flows", "مقصدهای مجاز برای اتصال جدید"],
  simFallback: [
    "No usable destination remains. The engine can keep a fallback route, but it cannot guarantee a successful connection.",
    "هیچ مقصد قابل استفاده‌ای باقی نمانده است. ممکن است موتور مسیر جایگزین را نگه دارد، اما موفقیت اتصال تضمین نمی‌شود.",
  ],
  simOnBackup: ["Using backup destinations", "پشتیبان‌ها در مدارند"],
  simUnsupported: [
    "This preview needs distinct fixed IP destinations and valid port ranges.",
    "برای این پیش‌نمایش، مقصدهایی با آی‌پی ثابت، نشانی متفاوت و بازهٔ پورت معتبر لازم است.",
  ],
  simIPChange: [
    "Exit IP changes with stable affinity",
    "تغییر آی‌پی خروجی در روش پایدار",
  ],
  simMapping: [
    "Share of the hash space that changes destination",
    "سهم فضای هش که مقصد آن عوض می‌شود",
  ],
  simExplain: [
    "Each method is compared with its own saved baseline. These percentages describe mappings for new connections. User counts, bytes and existing sessions can differ.",
    "هر روش با حالت اولیهٔ خودش مقایسه می‌شود. درصدها تغییر نگاشت برای اتصال‌های جدید را نشان می‌دهند. تعداد کاربران، حجم ترافیک و وضعیت اتصال‌های باز می‌تواند متفاوت باشد.",
  ],
  simReturn: [
    "With the same pool, weights and order, full recovery restores both original hash mappings. Open connections do not migrate.",
    "با بازگشت همهٔ مقصدها و ثابت بودن وزن و ترتیب آن‌ها، هر دو روش هش به نگاشت اولیه برمی‌گردند. اتصال‌های باز جابه‌جا نمی‌شوند.",
  ],
  simCurrent: ["Configured", "تنظیم فعلی"],
  simBuckets: ["{n} of 4096 buckets", "{n} از 4096 بخش هش"],
  simOnly: [
    "Both hash methods are comparisons. Your current method selects new flows by weight and does not fix a destination per source.",
    "هر دو روش هش برای مقایسه‌اند. روش فعلی، اتصال‌های جدید را بر اساس وزن توزیع می‌کند و برای هر مبدأ مقصد ثابتی ندارد.",
  ],
  simMemory: [
    "Both hash methods are comparisons. Shares refer to fresh choices. Timed entries for eligible destinations survive failover.",
    "هر دو روش هش برای مقایسه‌اند. سهم‌ها مربوط به انتخاب‌های تازه‌اند. در جایگزینی خودکار، انتخاب‌های زمان‌دارِ مقصدهای مجاز باقی می‌مانند.",
  ],
  simAuto: [
    "This assumes failed targets are excluded. Automatic failover is off for this connection.",
    "این محاسبه فرض می‌کند مقصد خراب از توزیع کنار گذاشته شده است. جایگزینی خودکار برای این اتصال خاموش است.",
  ],
  simAssume: [
    "This assumes failed destinations are excluded after checks. Detection and recovery delays are outside the simulation.",
    "محاسبه با فرض کنار گذاشتن مقصدهای خراب پس از بررسی انجام می‌شود. زمان تشخیص و تأخیر بازگشت در شبیه‌سازی لحاظ نمی‌شود.",
  ],
  simView: ["View impact", "مشاهدهٔ اثر"],
  simShare: ["Share of new selections", "سهم انتخاب‌های جدید"],
  simBefore: ["Baseline", "حالت اولیه"],
  simAfter: ["Scenario", "سناریو"],
  simDown: ["Simulated outage", "قطعی فرضی"],
  simStandby: ["Standby", "آماده‌باش"],
} satisfies Messages;
