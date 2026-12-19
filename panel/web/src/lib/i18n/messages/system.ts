// Settings, appearance and engine components.
import type { Messages } from "./types.ts";

export const system = {
  engAll: ["All", "همه"],
  engRunning: ["In use", "در حال استفاده"],
  engAttention: ["Needs review", "نیاز به بررسی"],
  engFilter: ["Filter engines", "فیلتر موتورها"],
  engNothing: [
    "No engines need review based on the available results.",
    "طبق نتایج موجود موتوری نیاز به بررسی ندارد.",
  ],
  engHashKey: [
    "Server identity for source hashing",
    "شناسهٔ سرور در توزیع بر اساس مبدأ",
  ],
  engOrder: ["Default (server ID)", "پیش‌فرض (شمارهٔ سرور)"],
  engHashHelp: [
    "HAProxy 3.x can keep server keys independent of list order. Pick IP + Port when an IP has several ports. Changing the key may move new connections.",
    "در HAProxy 3.x می‌توان شناسهٔ مقصد را مستقل از ترتیب فهرست نگه داشت. برای چند پورت روی یک آی‌پی، IP + Port را انتخاب کنید. تغییر این گزینه می‌تواند مسیر اتصال‌های جدید را عوض کند.",
  ],
  engFeatures: ["Features", "قابلیت‌ها"],
  engLinks: ["Connections", "اتصال‌ها"],
  engVersions: ["Versions", "نسخه‌ها"],
  engDetails: ["Engine details", "جزئیات موتور"],
  engActive: ["{n} in use", "{n} اتصال فعال"],
  engTargets: ["{n} destinations", "{n} مقصد"],
  engIdle: ["No active connections", "بدون اتصال فعال"],
  engUnused: [
    "No managed connections use this engine.",
    "هیچ اتصالی با این موتور تعریف نشده است.",
  ],
  engInUse: ["In use", "فعال"],
  engInactive: ["Inactive or unknown", "غیرفعال یا نامشخص"],
  engChecked: ["Last check", "آخرین بررسی"],
  engUpdate: ["Update available", "آمادهٔ به‌روزرسانی"],
  engUnknown: ["Check incomplete", "بررسی ناقص"],
  engReview: ["Review compatibility", "بررسی سازگاری"],
  engPending: [
    "New release awaiting verification",
    "نسخهٔ جدید در انتظار تأیید",
  ],
  engRepo: [
    "Repository current · newer upstream",
    "مخزن به‌روز است · نسخهٔ رسمی جدیدتر",
  ],
  engCurrent: ["Up to date", "به‌روز"],
  engAvailable: ["View available version", "مشاهدهٔ نسخهٔ موجود"],
  engStale: [
    "Engine changed. Check again after the cache expires.",
    "نسخه تغییر کرده است. پس از پایان اعتبار نتیجه دوباره بررسی کنید.",
  ],
  engBefore: [
    "Check releases, capabilities and recovery points on demand.",
    "نسخه‌ها، قابلیت‌ها و امکان بازگشت را با یک بررسی ببینید.",
  ],
  engRepoError: [
    "Package information unavailable.",
    "اطلاعات مخزن در دسترس نیست.",
  ],
  engApt: [
    "Only the current system repository is used for updates. It can include backported fixes. Package rollback is managed by the operating system.",
    "به‌روزرسانی از مخزن فعلی سیستم انجام می‌شود. این نسخه ممکن است اصلاحات جدید را دریافت کرده باشد. بازگشت بسته با سیستم‌عامل است.",
  ],
  engFrpNotes: [
    "FRP 0.72.1 includes multiplexing fixes, more efficient binary UDP with V2 and optional local metrics.",
    "نسخهٔ 0.72.1 مشکلات اشتراک جریان‌ها را اصلاح کرده و برای UDP باینری در V2 سربار کمتری دارد. آمار محلی اختیاری است.",
  ],
  engChangelog: ["Official changes", "تغییرات رسمی"],
  engRecovery: ["Local recovery", "بازیابی روی این سرور"],
  engRollback: ["Restore previous version", "بازگشت به نسخهٔ قبلی"],
  engNoReceipt: [
    "No recorded version is available for one-click recovery.",
    "نسخه‌ای برای بازگشت از پنل ثبت نشده است.",
  ],
  engRestoreConfirm: [
    "Restore the previous local binaries after checking file integrity. Settings and running processes stay unchanged. Check compatibility before restarting.",
    "پس از بررسی صحت فایل‌ها، نسخهٔ قبلی روی همین سرور بازگردانده می‌شود. تنظیمات و پردازش‌های فعال تغییر نمی‌کنند. پیش از راه‌اندازی مجدد سازگاری را بررسی کنید.",
  ],
  engAffected: [
    "{n} linked connections, {a} in use.",
    "{n} اتصال مرتبط، {a} اتصال فعال.",
  ],
  engFrpVerify: [
    "The candidate checks all managed FRP configurations first. Coordinate the same version on the remote server separately.",
    "ابتدا نسخهٔ جایگزین همهٔ تنظیمات FRP تحت مدیریت پنل را بررسی می‌کند. نسخهٔ سمت مقابل را جداگانه هماهنگ کنید.",
  ],
  engProbe_haproxy: ["Address hash key", "کلید هش بر پایهٔ آدرس"],
  engProbe_nftables: ["Dynamic timeout map", "نگاشت پویای زمان‌دار"],
  engProbe_frp: ["V2 and metrics syntax", "تنظیمات V2 و آمار"],
  engVerified: ["Native check passed", "تأیید موتور"],
  engNotVerified: ["Not verified", "تأیید نشد"],
  engBuild: ["Build features", "امکانات فایل نصب‌شده"],
  engKernel: [
    "The kernel handles these rules. Configured forwards are counted as in use. See Traffic for counters.",
    "این قوانین در هسته اجرا می‌شوند. فورواردهای تنظیم‌شده در شمار موارد در استفاده هستند. شمارنده‌ها در مصرف و ترافیک دیده می‌شوند.",
  ],
  engUsage: [
    "Check versions to sample service memory, cumulative CPU time and automatic restarts where available.",
    "با بررسی نسخه‌ها، در صورت دسترسی، حافظه، زمان تجمعی CPU و تعداد راه‌اندازی مجدد خودکار سرویس نمایش داده می‌شود.",
  ],
  settingsSecurity: ["Security & access", "امنیت و دسترسی"],
  settingsNotifications: ["Notifications", "اعلان‌ها"],
  settingsMetrics: ["Metrics", "متریک‌ها"],
  settingsIntro: [
    "Manage access, appearance and integrations.",
    "مدیریت دسترسی، ظاهر و یکپارچه‌سازی‌ها.",
  ],
  engineMaintenance: ["Versions & updates", "نسخه‌ها و به‌روزرسانی"],
  engineMaintenanceHelp: [
    "Check only when needed; results are cached for 5 minutes. Binary engines use official GitHub releases and only verified, checksum-pinned versions can be installed. System packages use your distribution's existing package metadata. Newer upstream releases may need an adapter update first.",
    "بررسی با درخواست شما انجام می‌شود و نتیجه تا 5 دقیقه نگه داشته می‌شود. نسخهٔ رسمی موتورهای باینری از گیت‌هاب خوانده می‌شود، اما نصب فقط برای نسخهٔ بررسی‌شده با هش ثابت مجاز است. بسته‌های سیستم از اطلاعات مخزن فعلی توزیع استفاده می‌کنند. ممکن است نسخهٔ جدید بالادستی ابتدا به سازگاری در پنل نیاز داشته باشد.",
  ],
  checkEngineUpdates: ["Check versions", "بررسی نسخه‌ها"],
  updateEngine: ["Update engine", "به‌روزرسانی موتور"],
  officialRelease: ["Official releases", "نسخهٔ رسمی"],
  distributionCandidate: ["Repository candidate", "نسخهٔ مخزن"],
  latestRelease: ["Latest stable", "آخرین نسخهٔ پایدار"],
  verifiedVersion: ["Verified by this manager", "نسخهٔ سازگار با پنل"],
  officialSource: ["Official source", "منبع رسمی"],
  engineCheckFailed: [
    "The official source could not be checked. Try again later.",
    "بررسی منبع رسمی انجام نشد؛ کمی بعد دوباره تلاش کنید.",
  ],
  engineUpdateConfirm: [
    "Update this engine on the current server. Back up first. Package scripts may affect running services; existing binary processes may need an explicit restart later. Configurations are preserved, but peer compatibility and reconnecting clients must be checked.",
    "موتور همین سرور به‌روز می‌شود؛ ابتدا بکاپ بگیرید. نصب بسته ممکن است روی سرویس فعال اثر بگذارد؛ سرویس‌های باینری ممکن است بعداً به راه‌اندازی مجدد نیاز داشته باشند. تنظیمات حفظ می‌شوند، اما سازگاری دو سمت و اتصال دوبارهٔ کاربران را بررسی کنید.",
  ],
  installed: ["Installed", "نصب‌شده"],
  engineVersion: ["Detected version", "نسخهٔ شناسایی‌شده"],
  compatibility: ["Adapter compatibility", "سازگاری با مدیر تونل"],
  adapterDetails: ["Features and limits", "قابلیت‌ها و محدودیت‌ها"],
  configValidation: ["Configuration validation", "اعتبارسنجی تنظیمات"],
  signOut: ["Sign out", "خروج از حساب"],
  styleHelp: [
    "Choose a visual preset. Every preset supports light and dark mode and both languages.",
    "یک تم ظاهری انتخاب کنید. همهٔ تم‌ها حالت روشن و تیره و هر دو زبان را پشتیبانی می‌کنند.",
  ],
  appearanceDesc: [
    "A consistent experience, in your preferred language and style.",
    "زبان و ظاهر دلخواه، با تجربه‌ای یکپارچه.",
  ],
  autoRefresh: [
    "Auto-refresh while visible",
    "به‌روزرسانی خودکار در صفحهٔ باز",
  ],
  autoRefreshHelp: [
    "Refresh every 30 seconds; pauses when this tab is hidden.",
    "هر 30 ثانیه؛ با پنهان‌شدن تب متوقف می‌شود.",
  ],
  exactTheme: [
    "Nettinx uses the original palette. Some original color pairs have limited contrast.",
    "رنگ‌های Nettinx مطابق تم اصلی هستند؛ کنتراست بعضی ترکیب‌ها محدود است.",
  ],
  componentsDesc: [
    "Install engines ahead of time. Installation does not create a tunnel.",
    "موتورها را از قبل نصب کنید؛ نصب به‌تنهایی تونلی ایجاد نمی‌کند.",
  ],
  notInstalled: ["Not installed", "نصب‌نشده"],
  engineInstall: ["Install", "نصب"],
  engineInstallAll: ["Install all {n}", "نصب هر {n} مورد"],
  engineReady: ["Ready on this server", "آماده روی این سرور"],
  engineAvailable: ["Can be installed", "قابل نصب"],
} satisfies Messages;
