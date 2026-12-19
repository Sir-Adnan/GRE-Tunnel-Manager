import type { Messages } from "./types.ts";

/** The panel's own server answers; see lib/server-messages.ts. */
export const server = {
  srvGroupBad: [
    "Check group members, addresses and maintenance times.",
    "اعضای گروه، آدرس‌ها و زمان تعمیرات را بررسی کنید.",
  ],
  srvGroupStale: [
    "The group changed. Open it again before saving.",
    "گروه تغییر کرده است. پیش از ذخیره آن را دوباره باز کنید.",
  ],
  srvGroupSafe: [
    "Confirm or revert the pending change first.",
    "ابتدا تغییر در انتظار تأیید را تأیید کنید یا برگردانید.",
  ],
  sourceInvalid: [
    "Select 2–16 different IPv4 addresses in Advanced on an IPv4 nftables connection.",
    "در تنظیمات پیشرفتهٔ اتصال IPv4 با nftables، بین 2 تا 16 آدرس IPv4 متفاوت انتخاب کنید.",
  ],
  nftPolicyInvalid: [
    "Use at least two nftables destinations for backup or timed affinity.",
    "برای پشتیبان یا ماندگاری زمان‌دار، دست‌کم دو مقصد در nftables لازم است.",
  ],
  nftLiteral: [
    "Use IP addresses for all destinations or turn off backups and timed affinity.",
    "برای پشتیبان یا ماندگاری زمان‌دار، آدرس همهٔ مقصدها باید آی‌پی باشد.",
  ],
  nftPorts: [
    "Choose a single port per destination for timed affinity. On IPv6 all ports must match.",
    "برای ماندگاری زمان‌دار، هر مقصد باید یک پورت داشته باشد. در IPv6 همهٔ پورت‌های مقصد باید یکسان باشند.",
  ],
  srvTargetEngine: [
    "Reactivate destinations before switching away from nftables.",
    "پیش از تغییر موتور از nftables، مقصدها را دوباره فعال کنید.",
  ],
  srvTargetLiteral: [
    "Reactivate destinations before using domain names.",
    "پیش از استفاده از دامنه، مقصدها را دوباره فعال کنید.",
  ],
  srvTargetActive: [
    "Keep at least one destination active.",
    "حداقل یک مقصد باید فعال باشد.",
  ],
  srvTargetPorts: [
    "Pause requires single destination ports. Use drain for ranges.",
    "توقف فقط برای پورت مقصد تکی است. برای بازه از تخلیه استفاده کنید.",
  ],
  srvTargetState: ["Invalid destination state.", "وضعیت مقصد معتبر نیست."],
  srvStableIPv6: [
    "For IPv4, choose stable source IP affinity without /64.",
    "برای IPv4 گزینهٔ ثبات پایدار آی‌پی مبدأ را بدون /64 انتخاب کنید.",
  ],

  srvNotFound: ["Not found", "پیدا نشد"],
  srvNodeNotFound: [
    "That Node no longer exists; reload the list",
    "این Node دیگر وجود ندارد؛ فهرست را دوباره بارگذاری کنید",
  ],
  srvJobNotFound: [
    "That task is no longer tracked; reload the page",
    "این کار دیگر پیگیری نمی‌شود؛ صفحه را دوباره بارگذاری کنید",
  ],
  srvBusy: [
    "The panel is busy; try again in a moment",
    "پنل مشغول است؛ چند لحظه بعد دوباره امتحان کنید",
  ],
  srvInvalidRequest: [
    "The panel did not accept this request; reload the page and try again",
    "پنل این درخواست را نپذیرفت؛ صفحه را دوباره بارگذاری و امتحان کنید",
  ],
  srvBroker: [
    "The panel service gave an unexpected answer; check gtm logs broker",
    "سرویس پنل پاسخ غیرمنتظره داد؛ gtm logs broker را بررسی کنید",
  ],
  srvMetrics: [
    "Server metrics are not available right now",
    "آمار سرور فعلاً در دسترس نیست",
  ],
  srvSignIn: [
    "Your session ended; sign in again",
    "نشست شما تمام شد؛ دوباره وارد شوید",
  ],
  srvSecurityCheck: [
    "The request failed a security check; reload the page",
    "درخواست از بررسی امنیتی رد شد؛ صفحه را دوباره بارگذاری کنید",
  ],
  srvOperationRunning: [
    "Another task is running; wait for it to finish",
    "کار دیگری در حال اجراست؛ صبر کنید تمام شود",
  ],
  srvUnreachable: [
    "Could not reach the panel; check the connection and try again",
    "به پنل دسترسی نشد؛ اتصال را بررسی و دوباره امتحان کنید",
  ],
  srvCredentials: [
    "Incorrect username or password",
    "نام کاربری یا رمز عبور نادرست است",
  ],
  srvThrottled: [
    "Too many sign-in attempts; try again in 5 minutes",
    "تلاش‌های ورود زیاد بود؛ 5 دقیقه دیگر دوباره امتحان کنید",
  ],
  srvTooManySessions: [
    "Too many signed-in browsers; sign out of one under Settings → Security",
    "مرورگرهای واردشده زیادند؛ از تنظیمات ← امنیت یکی را خارج کنید",
  ],
  srvCodeRequired: [
    "Enter the code from your authenticator app",
    "کد برنامهٔ احراز هویت را وارد کنید",
  ],
  srvIncorrectCode: [
    "Incorrect code; enter the current code or a recovery code",
    "کد نادرست است؛ کد فعلی یا یک کد بازیابی را وارد کنید",
  ],
  srvIncorrectPassword: ["Incorrect password", "رمز عبور نادرست است"],
  srvIncorrectPasswordOrCode: [
    "Incorrect password or code",
    "رمز عبور یا کد نادرست است",
  ],
  srvTwoFactorOn: [
    "Two-factor sign-in is already on; turn it off first",
    "ورود دومرحله‌ای از قبل روشن است؛ اول آن را خاموش کنید",
  ],
  srvSetupExpired: [
    "The setup expired; start again",
    "زمان راه‌اندازی تمام شد؛ از اول شروع کنید",
  ],
  srvCodeMismatch: [
    "The code does not match; check the time on your phone and try the next code",
    "کد مطابقت ندارد؛ ساعت گوشی را بررسی و کد بعدی را امتحان کنید",
  ],
  srvSetupFailed: [
    "Could not prepare two-factor sign-in; try again",
    "آماده‌سازی ورود دومرحله‌ای انجام نشد؛ دوباره امتحان کنید",
  ],
  srvSessionEnded: [
    "That session has already ended",
    "این نشست از قبل تمام شده است",
  ],
  srvEmail: [
    "Enter a valid email address or leave it empty",
    "یک ایمیل معتبر وارد کنید یا خالی بگذارید",
  ],
  srvReloadHTTPS: [
    "Certificate reload works on the HTTPS panel only",
    "بارگذاری دوبارهٔ گواهی فقط روی پنل HTTPS کار می‌کند",
  ],
  srvReloadFailed: [
    "The certificate could not be reloaded; the previous one stays in use. Check the certificate files and public host.",
    "گواهی دوباره بارگذاری نشد و گواهی قبلی در حال استفاده است. فایل‌های گواهی و آدرس عمومی را بررسی کنید.",
  ],
  srvUpdateUnavailable: [
    "Update checks are not available on this panel",
    "بررسی به‌روزرسانی روی این پنل در دسترس نیست",
  ],
  srvUpdateRunning: [
    "An update is already running",
    "یک به‌روزرسانی در حال اجراست",
  ],
  srvUpdateNone: [
    "No newer release is known; check for updates first",
    "نسخهٔ جدیدتری شناخته نشده؛ اول بررسی کنید",
  ],
  srvReleaseServer: [
    "Could not reach the release server ({e})",
    "به سرور انتشار دسترسی نشد ({e})",
  ],
  srvUpdateStart: [
    "The update could not start: {e}",
    "به‌روزرسانی شروع نشد: {e}",
  ],
  srvPasswordSame: [
    "Choose a password different from the current one",
    "رمز جدید باید با رمز فعلی فرق داشته باشد",
  ],
  srvPasswordThrottled: [
    "Too many wrong passwords. Try again in 10 minutes.",
    "رمز نادرست زیاد وارد شد. 10 دقیقهٔ دیگر دوباره امتحان کنید.",
  ],
  srvPasswordRestart: [
    "The new password is saved, but the panel could not switch to it. Restart it with sudo systemctl restart gre-manager-panel and sign in with the new password.",
    "رمز جدید ذخیره شد اما پنل نتوانست به آن سوییچ کند. با دستور sudo systemctl restart gre-manager-panel آن را دوباره راه‌اندازی کنید و با رمز جدید وارد شوید.",
  ],
  srvRestoreNothing: [
    "Nothing is waiting to be turned on; use each item’s own page",
    "چیزی منتظر روشن شدن نیست؛ از صفحهٔ خود هر مورد استفاده کنید",
  ],
  srvRestoreChanged: [
    "This server changed after the review; open the backup again",
    "سرور پس از بررسی تغییر کرد؛ بکاپ را دوباره باز کنید",
  ],
  srvRestoreNotEmpty: [
    "Restoring needs an empty panel: no connections, tunnels or traffic records",
    "بازیابی به پنل خالی نیاز دارد: بدون اتصال، تونل یا سابقهٔ مصرف",
  ],
} satisfies Messages;
