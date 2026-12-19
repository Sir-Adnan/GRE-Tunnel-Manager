// Backup, restore and migration.
import type { Messages } from "./types.ts";

export const backups = {
  backupDownloadScope: [
    "An encrypted recovery file you keep outside this server. Open it here to inspect and verify it before you need to restore.",
    "فایل بازیابی رمزنگاری‌شده‌ای که خارج از این سرور نگه می‌دارید. می‌توانید همین‌جا آن را باز و بررسی کنید تا پیش از نیاز به بازیابی از آن مطمئن شوید.",
  ],
  backupScheduleScope: [
    "Automatic snapshots stay on this server and contain private tunnel data. Download an encrypted copy for protection against disk loss or reinstall.",
    "نسخه‌های خودکار روی همین سرور می‌مانند و داده‌های خصوصی تونل را دارند. برای خرابی دیسک یا نصب مجدد، یک کپی رمزنگاری‌شده دانلود کنید.",
  ],
  backupDNSPolicies: [
    "Includes {n} domain DNS policies. The destination server keeps its own host resolver settings.",
    "شامل {n} سیاست DNS دامنه‌ها است. تنظیمات DNS خودِ سرور مقصد حفظ می‌شود.",
  ],
  backupsIntro: [
    "Keep a recovery copy. Move your setup when you need to.",
    "نسخهٔ پشتیبان بگیرید و تنظیمات را به سرور جدید منتقل کنید.",
  ],
  backupCreate: ["Create backup", "ساخت بکاپ"],
  backupRestore: ["Restore backup", "بازیابی بکاپ"],
  backupCreateHelp: [
    "Download an encrypted copy of this server’s managed setup.",
    "نسخهٔ رمزگذاری‌شدهٔ تنظیمات همین سرور را دانلود کنید.",
  ],
  backupPassword: ["Backup password", "رمز بکاپ"],
  backupConfirmPassword: ["Confirm password", "تکرار رمز"],
  backupPasswordMismatch: [
    "The passwords do not match.",
    "رمزها یکسان نیستند.",
  ],
  backupPasswordKeep: [
    "Use at least 8 characters. Keep the password separately; it cannot be recovered.",
    "حداقل 8 نویسه وارد کنید. رمز را جدا نگه دارید؛ امکان بازیابی آن وجود ندارد.",
  ],
  backupIncludeTraffic: ["Include traffic records", "همراه با سوابق مصرف"],
  backupDownload: ["Download backup", "دانلود بکاپ"],
  backupDownloaded: [
    "Encrypted backup downloaded",
    "بکاپ رمزگذاری‌شده دانلود شد",
  ],
  backupScope: ["What’s in your backup", "محتوای بکاپ شما"],
  backupScopeTraffic: [
    "Traffic totals and history, when selected.",
    "مجموع و تاریخچهٔ مصرف، در صورت انتخاب شما.",
  ],
  backupLocalOnly: [
    "This server only. Save the file off the server.",
    "فقط همین سرور؛ فایل را خارج از سرور نگه دارید.",
  ],
  backupLimits: ["Backup scope and limits", "محدودهٔ بکاپ"],
  backupFile: ["Recovery file · up to 28 MiB", "فایل بکاپ؛ تا 28 MiB"],
  backupFileLarge: [
    "Choose a recovery file no larger than 28 MiB.",
    "فایلی انتخاب کنید که حجم آن بیشتر از 28 MiB نباشد.",
  ],
  backupInvalidFile: [
    "This file could not be read. Choose a Tunnel Manager backup.",
    "فایل خوانده نشد. بکاپ Tunnel Manager را انتخاب کنید.",
  ],
  backupInspect: ["Open backup", "باز کردن بکاپ"],
  backupSource: ["Backup source", "سرور مبدأ بکاپ"],
  backupDestination: ["Restore to", "سرور مقصد بازیابی"],
  backupMigration: ["Address & interface changes", "تغییر آی‌پی و رابط شبکه"],
  backupKeepValue: ["Keep original", "حفظ مقدار قبلی"],
  backupContents: ["Resources", "اتصال‌های داخل بکاپ"],
  backupCertificates: [
    "Copy these external certificates to the new server before starting the affected tunnels:",
    "پیش از روشن کردن تونل‌های مربوط، این گواهی‌های خارجی را روی سرور جدید قرار دهید:",
  ],
  backupConfirmRestore: [
    "Restore on this server?",
    "بکاپ روی این سرور بازیابی شود؟",
  ],
  backupChooseAnother: ["Choose another backup", "انتخاب بکاپ دیگر"],
  backupRestoreScope: [
    "Opening a backup changes nothing. Restoring needs an empty panel: no connections and no tunnels yet.",
    "باز کردن بکاپ چیزی را تغییر نمی‌دهد. برای بازیابی، پنل باید خالی باشد: هنوز اتصال یا تونلی نداشته باشد.",
  ],
  backupTrafficHelp: [
    "Saved totals, cycles, names and limits. Live kernel counters are not copied.",
    "مجموع‌ها، دوره‌ها، نام‌ها و سقف‌های ذخیره‌شده. شمارندهٔ زندهٔ سیستم منتقل نمی‌شود.",
  ],
  backupScopeConnections: [
    "Every forward, HAProxy, Realm, GOST, GRE and reverse tunnel with its name, settings and on/off state.",
    "همهٔ فورواردها، HAProxy، Realm، GOST، GRE و تونل‌های معکوس، همراه با نام، تنظیمات و روشن یا خاموش بودنشان.",
  ],
  backupScopeSecrets: [
    "Tunnel tokens, keys and passwords, sealed by your backup password.",
    "توکن‌ها، کلیدها و رمزهای تونل‌ها، قفل‌شده با رمز بکاپ.",
  ],
  backupScopeSettings: [
    "Health monitoring, alerts, maintenance plans, the snapshot schedule, your list order and the dashboard layout.",
    "پایش سلامت، هشدارها، برنامه‌های نگهداری، زمان‌بندی نسخه‌ها، ترتیب فهرست‌ها و چیدمان داشبورد.",
  ],
  backupExcluded: [
    "This is a backup of the managed setup, not an OS image. It excludes the panel login, sessions, Node identities, external certificate files, engine binaries, firewall rules and system tuning. Back up each Node separately, and connect Nodes again after moving the panel. Use HTTPS or an SSH port forward when sending the backup password.",
    "این بکاپ از تنظیمات مدیریت‌شده است، نه تصویر کامل سیستم‌عامل. حساب پنل، نشست‌ها، هویت نودها، فایل گواهی‌های خارجی، فایل موتورها، قوانین فایروال و بهینه‌سازی سیستم منتقل نمی‌شوند. از هر نود جدا بکاپ بگیرید و پس از انتقال پنل، نودها را دوباره متصل کنید. برای ارسال رمز بکاپ از HTTPS یا تونل SSH استفاده کنید.",
  ],
  backupRestoreHelp: [
    "Open a backup, check what it holds, then bring this server up in one step.",
    "بکاپ را باز کنید، محتوایش را ببینید و سرور را در یک مرحله راه بیندازید.",
  ],
  backupMappingHelp: [
    "Blank keeps the original value. A replacement is used everywhere that address appears in the backup. IPv4 stays IPv4 and IPv6 stays IPv6. The server on the other side is not changed.",
    "کادر خالی یعنی حفظ مقدار قبلی. مقدار جدید هر جا آن آدرس در بکاپ باشد جایگزین می‌شود. IPv4 با IPv4 و IPv6 با IPv6 عوض می‌شود. سرور مقابل تغییر نمی‌کند.",
  ],
  backupRestoreAction: [
    "Restore, keep everything off",
    "بازیابی بدون روشن کردن",
  ],
  backupConfirmHelp: [
    "The settings are saved on this server. Nothing starts until you turn it on.",
    "تنظیمات روی همین سرور ذخیره می‌شوند. تا خودتان روشن نکنید چیزی شروع به کار نمی‌کند.",
  ],
  restoreConfirmOn: [
    "The settings are saved, then everything that was on starts in stages: GRE and reverse tunnels first, then forwards. Turn off the old server first if both use the same peers.",
    "تنظیمات ذخیره می‌شوند و هر چه روشن بود مرحله‌به‌مرحله روشن می‌شود: اول GRE و تونل‌های معکوس، بعد فورواردها. اگر سرور قدیمی با همین سرورهای مقابل کار می‌کند، اول آن را خاموش کنید.",
  ],
  restoreFrom: ["Restore from", "بازیابی از"],
  restoreFromFile: ["Backup file", "فایل بکاپ"],
  restoreFromServer: ["On this server", "نسخهٔ روی سرور"],
  restoreSnapshotHelp: [
    "{n} saved on this server. No password is needed.",
    "{n} نسخه روی همین سرور هست و رمز لازم ندارد.",
  ],
  restoreSnapshot: ["Restore", "بازیابی"],
  restoreOldAddress: ["Old server’s address", "آدرس سرور قبلی"],
  restoreMap_ok: ["This server has it", "روی این سرور هست"],
  restoreMap_suggested: ["Suggested for this server", "پیشنهاد برای این سرور"],
  restoreMap_changed: ["Replaced", "جایگزین شد"],
  restoreMap_missing: [
    "Not on this server; enter its replacement",
    "روی این سرور نیست؛ جایگزین را وارد کنید",
  ],
  restoreOtherAddresses: [
    "Peer and destination addresses",
    "آدرس سرورهای مقابل و مقصدها",
  ],
  restoreOtherHelp: [
    "Change these only if the other servers moved too.",
    "فقط اگر سرورهای دیگر هم جابه‌جا شده‌اند تغییر دهید.",
  ],
  restoreReplaces: ["Replaces", "جایگزینی"],
  restoreWasOff: ["Was off", "خاموش بود"],
  restoreOptions: ["Restore options", "گزینه‌های بازیابی"],
  restoreActivate: [
    "Turn everything on after restoring",
    "روشن کردن همه پس از بازیابی",
  ],
  restoreActivateHelp: [
    "{n} items were on in the backup; they start in stages and each is checked. Items that were off stay off.",
    "{n} مورد در بکاپ روشن بود؛ مرحله‌به‌مرحله روشن و تک‌تک بررسی می‌شوند. موارد خاموش، خاموش می‌مانند.",
  ],
  restoreSettings: ["Panel settings", "تنظیمات پنل"],
  restoreSettingsHelp: [
    "Monitoring, alerts, maintenance plans, snapshot schedule, list order and dashboard layout.",
    "پایش، هشدارها، برنامه‌های نگهداری، زمان‌بندی نسخه‌ها، ترتیب فهرست‌ها و چیدمان داشبورد.",
  ],
  restoreTrafficHelp: [
    "Totals, cycles and limits continue from the backup.",
    "مجموع‌ها، دوره‌ها و سقف‌ها از روی بکاپ ادامه پیدا می‌کنند.",
  ],
  restoreEnginesInstall: [
    "Missing here; installed automatically before anything starts:",
    "روی این سرور نیست و پیش از شروع، خودکار نصب می‌شود:",
  ],
  restoreEnginesLater: [
    "Missing here; install before turning items on:",
    "روی این سرور نیست؛ پیش از روشن کردن نصب کنید:",
  ],
  restoreMissing: [
    "No replacement yet, so items that use these will not start:",
    "هنوز جایگزین ندارند و موارد وابسته به آن‌ها روشن نمی‌شوند:",
  ],
  restoreStart: ["Restore and turn on", "بازیابی و روشن کردن"],
  restoreRefused: ["Nothing was changed.", "چیزی تغییر نکرد."],
  restoreTitle_running: ["Bringing this server up", "در حال راه‌اندازی سرور"],
  restoreTitle_ok: ["Everything is up", "همه چیز راه افتاد"],
  restoreTitle_failed: [
    "Restored, but some items need you",
    "بازیابی شد، ولی چند مورد به شما نیاز دارد",
  ],
  restoreTitle_paused: [
    "Restored and still off",
    "بازیابی شد و هنوز خاموش است",
  ],
  restoreCounts: ["{ok} of {total} done", "{ok} از {total} انجام شد"],
  restoreCountFailed: ["{n} failed", "{n} ناموفق"],
  restoreCountOff: ["{n} left off, as before", "{n} مورد مثل قبل خاموش"],
  restoreStage_save: ["Settings saved", "ذخیرهٔ تنظیمات"],
  restoreStage_engine: ["Engines", "موتورها"],
  restoreStage_gre: ["GRE tunnels", "تونل‌های GRE"],
  restoreStage_reverse: ["Reverse tunnels", "تونل‌های معکوس"],
  restoreStage_forward: ["Forwards", "فورواردها"],
  restoreStage_traffic: ["Traffic collection", "ثبت مصرف"],
  restoreStage_settings: ["Monitoring and plans", "پایش و برنامه‌ها"],
  restoreState_waiting: ["Waiting", "در انتظار"],
  restoreState_running: ["Working", "در حال انجام"],
  restoreState_ok: ["Done", "انجام شد"],
  restoreState_failed: ["Failed", "ناموفق"],
  restoreState_paused: ["Still off", "هنوز خاموش"],
  restoreState_off: ["Was off", "خاموش بود"],
  restoreKeepsRunning: [
    "This continues on the server even if you close the page.",
    "این کار روی سرور ادامه پیدا می‌کند، حتی اگر صفحه را ببندید.",
  ],
  restorePeers: [
    "If this server’s public address changed, update it on the servers at the other end too.",
    "اگر آدرس عمومی سرور عوض شده، آن را روی سرورهای مقابل هم تغییر دهید.",
  ],
  restoreRetry: ["Try failed items again", "تلاش دوباره برای موارد ناموفق"],
  restoreTurnOn: ["Turn everything on", "روشن کردن همه"],
  restoreOpenConnections: ["Open connections", "باز کردن اتصال‌ها"],
  restoreClose: ["Close report", "بستن گزارش"],
  restoreEngineFailed: ["The engine could not be installed.", "موتور نصب نشد."],
  restoreEngineMissing: ["Its engine is not installed.", "موتور آن نصب نیست."],
  restoreStartFailed: ["It did not start.", "روشن نشد."],
  restoreStopped: ["It started, then stopped.", "روشن شد و بعد متوقف شد."],
  restoreUnknown: ["Its state could not be read.", "وضعیتش خوانده نشد."],
  restoreTimeout: [
    "Time ran out before its turn.",
    "پیش از رسیدن نوبتش زمان تمام شد.",
  ],
} satisfies Messages;
