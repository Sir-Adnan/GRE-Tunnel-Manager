import type { Messages } from "./types.ts";
export const poolActions = {
  paIndependent: [
    "Only this listener changes. Edit shared destinations in Destination groups.",
    "اثر این کار فقط روی همین ورودی است. برای تغییر مقصدهای مشترک، «گروه‌های مقصد» را باز کنید.",
  ],
  paInterface: [
    "Conntrack cannot separate identical translations by network interface.",
    "رکوردهای یکسان در conntrack بر اساس رابط شبکه قابل تفکیک نیستند.",
  ],
  paCleared: ["Tracked flows cleared · {n}", "رکوردهای پاک‌شده · {n}"],
  paScheduled: [
    "Resume a timed drain before linking that listener to a group.",
    "برای افزودن اتصال دارای تخلیهٔ زمان‌دار به گروه، ابتدا مقصد را به مدار بازگردانید.",
  ],
  paReset: ["Reset flows", "ریست اتصال‌ها"],
  paRehash: ["Redistribute clients", "تقسیم مجدد کاربران"],
  paStart: ["Start draining", "شروع تخلیه"],
  paStop: ["Block traffic", "توقف ترافیک"],
  paApplySwap: ["Apply rotation", "اعمال جابه‌جایی"],
  paEchoHint: [
    "An adjacent TCP check on port {port} answered on this IP while ping failed. Check the ICMP policy and the probe method. The responding port may serve a different application.",
    "نزدیک به زمان خطای پینگ، پورت TCP شمارهٔ {port} روی همین آی‌پی پاسخ داد. سیاست ICMP و روش پایش را بررسی کنید. این پورت ممکن است مربوط به سرویس دیگری باشد.",
  ],
  paSkew: [
    "New flows are near their target share. A few large transfers or a shared source IP could explain the extra bytes.",
    "سهم اتصال‌های تازه به مقدار هدف نزدیک است. چند انتقال حجیم یا یک آی‌پی مبدأ مشترک می‌تواند حجم بالاتر را توضیح دهد.",
  ],
  paSeed: ["Hash seed", "مقدار اولیهٔ هش"],
  paMethod: ["Redistribution method", "روش تقسیم مجدد"],
  paRandomize: ["New seed", "انتخاب تازه"],
  paSwap: ["Partial rotation", "جابه‌جایی جزئی"],
  paPair: [
    "Share of paired buckets swapped",
    "سهم بخش‌های جفت‌شده برای جابه‌جایی",
  ],
  paRotate: ["Rotate list", "چرخش فهرست"],
  paImmediate: ["Also reset existing flows", "اتصال‌های باز هم ریست شوند"],
  paApplyReset: ["Apply and reset", "اعمال و ریست"],
  paScope: ["Configured destinations", "تعداد مقصدها"],
  paChanged: [
    "New flows changing destination",
    "تغییر مقصد برای اتصال‌های جدید",
  ],
  paEstimate: ["Expected change in destination", "تغییر احتمالی مقصد"],
  paBasis: [
    "Share of hash space, assuming configured targets are healthy. Actual users and traffic vary.",
    "سهم فضای هش با فرض سلامت مقصدهای فعال است. تعداد کاربران و حجم ترافیک ممکن است متفاوت باشد.",
  ],
  paGradual: [
    "Open flows keep their mapping. During the transition, one client may use two exits.",
    "اتصال‌های باز مسیر قبلی را حفظ می‌کنند. تا پایان آن‌ها ممکن است یک کاربر هم‌زمان دو خروجی داشته باشد.",
  ],
  paHelp_rehash: [
    "Generate a new persistent hash seed for this listener. Some addresses may still land on their previous destination.",
    "برای این ورودی مقدار اولیهٔ هش تازه‌ای ذخیره می‌شود. بعضی آی‌پی‌ها ممکن است دوباره به همان مقصد قبلی برسند.",
  ],
  paHelp_rotate: [
    "Move the first destination to the end. With every destination healthy and eligible, all new mappings change. Clients in each group move together.",
    "مقصد اول به انتهای فهرست می‌رود. اگر همهٔ مقصدها سالم و در مدار باشند، تمام نگاشت‌های جدید تغییر می‌کنند. کاربران هر مقصد با هم جابه‌جا می‌شوند.",
  ],
  paHelp_swap: [
    "Swap pairs in the original 4096 buckets while keeping each server’s share. Zero restores the original order for this seed. Some pairs already share a destination.",
    "جفت‌هایی از 4096 بخش اولیه جابه‌جا می‌شوند. سهم هر سرور ثابت می‌ماند. صفر ترتیب اولیهٔ این هش را برمی‌گرداند. بعضی جفت‌ها از قبل مقصد یکسان دارند.",
  ],
  paHelp_reset: [
    "Remove matching NAT records for this listener and protocol. With the same source hash, clients can reconnect to the same destination.",
    "رکوردهای NAT منطبق با این ورودی و پروتکل پاک می‌شوند. با ثابت ماندن هش مبدأ، کاربر ممکن است دوباره به همان مقصد وصل شود.",
  ],
  paHelp_drain: [
    "New flows skip this destination. Keep it running while existing sessions finish.",
    "اتصال‌های جدید به این مقصد نمی‌روند. سرور را تا پایان نشست‌های قبلی روشن نگه دارید.",
  ],
  paHelp_off: [
    "Stop new flows and block both directions of existing traffic on this destination. Its conntrack records remain.",
    "اتصال‌های جدید به این مقصد نمی‌روند و ترافیک رفت‌وبرگشت اتصال‌های قبلی مسدود می‌شود. رکوردهای conntrack باقی می‌مانند.",
  ],
  paHelp_resume: [
    "Lift manual maintenance now and cancel any return timer. Verify the service first. Normal role and failover rules still apply.",
    "محدودیت دستی و زمان‌سنج بازگشت لغو می‌شوند. ابتدا سلامت سرویس را بررسی کنید. نقش مقصد و قوانین جایگزینی همچنان اعمال می‌شوند.",
  ],
  paReturn: ["Return to service", "بازگشت به مدار"],
  paManual: ["Manual", "دستی"],
  paReturnAt: ["TCP checks from", "شروع بررسی TCP از"],
  paGate: [
    "After the delay the broker needs three successful TCP checks 15 seconds apart. A failure keeps the destination drained and retries after a minute. TCP alone cannot verify UDP.",
    "پس از این مدت، بازگشت به 3 بررسی موفق TCP با فاصلهٔ 15 ثانیه نیاز دارد. در صورت خطا مقصد بیرون می‌ماند و یک دقیقه بعد دوباره بررسی می‌شود. این بررسی سلامت UDP را تأیید نمی‌کند.",
  ],
  paCount: ["Estimate affected records", "برآورد رکوردهای درگیر"],
  paMemory: [
    "Timed source memory survives a flow reset. Clear it separately in Destinations to forget previous choices.",
    "ریست اتصال‌ها حافظهٔ زمان‌دار را حفظ می‌کند. برای فراموش کردن انتخاب‌های قبلی، حافظه را جداگانه در زبانهٔ مقصدها پاک کنید.",
  ],
  paRisk: [
    "This cannot be undone. Reconnecting clients can briefly increase load. Counts are snapshots of records, not people.",
    "حذف رکوردها برگشت‌پذیر نیست. اتصال مجدد کاربران ممکن است بار سرور را موقتاً بالا ببرد. شمارش لحظه‌ای مربوط به رکوردهاست و تعداد کاربران را نشان نمی‌دهد.",
  ],
  paBlock: [
    "Clients may time out. This destination stays blocked until you manually resume it.",
    "ممکن است ارتباط کاربران قطع شود. مقصد تا بازگردانی دستی مسدود می‌ماند.",
  ],
  paPressure: [
    "High table usage coincides with new tracking errors. Check capacity and timeouts before resetting flows. These counters alone cannot identify port exhaustion.",
    "هم‌زمان با مصرف بالای جدول، خطاهای جدید ثبت شده‌اند. قبل از ریست، ظرفیت و زمان انقضا را بررسی کنید. این آمار به تنهایی کمبود پورت را ثابت نمی‌کند.",
  ],
  paDrained: ["Decrease since first count", "کاهش از اولین شمارش"],
  paWaiting: ["Waiting for TCP checks", "در انتظار تأیید TCP"],
} satisfies Messages;
