import type { Messages } from "./types.ts";

export const destinationGroups = {
  dgCounts: ["Connections · {n} · Destinations · {m}", "{n} اتصال و {m} مقصد"],
  dgHealth: ["Healthy {up} of {n} checked", "{up} سالم از {n} بررسی"],
  dgTargetCount: ["Destinations · {n}", "{n} مقصد"],
  dgTitle: ["Destination groups", "گروه‌های مقصد"],
  dgIntro: [
    "Manage shared nftables destinations on this server.",
    "مدیریت مقصدهای مشترک nftables روی این سرور",
  ],
  dgWhy: [
    "When should I use a destination group?",
    "گروه مقصد چه زمانی به کارم می‌آید؟",
  ],
  dgExample: [
    "If two ports use the same exits, link them to edit the list once. Keep different destination lists separate.",
    "اگر دو پورت مقصدهای یکسان دارند، با گروه‌بندی فهرست را یک‌جا ویرایش کنید. فهرست‌های متفاوت را جدا نگه دارید.",
  ],
  dgLinkedHint: [
    "Replace the lists and keep them linked. Later edits to addresses, ports, weights and maintenance apply to every member.",
    "فهرست‌ها جایگزین می‌شوند و مشترک می‌مانند. تغییرات بعدی آدرس، پورت مقصد، وزن و تعمیرات روی همهٔ اعضا اعمال می‌شود.",
  ],
  dgStrategyChange: [
    "Single-destination connections switching to stable source IP balancing · {n}. Detaching keeps the new list and method.",
    "روش توزیع در {n} اتصال تک‌مقصدی به ثبات پایدار آی‌پی مبدأ تغییر می‌کند. جداسازی، فهرست و روش جدید را حفظ می‌کند.",
  ],
  dgNeed: [
    "Create an nftables connection first",
    "ابتدا یک اتصال nftables بسازید",
  ],
  dgHint: [
    "Each listener keeps its port, protocol and source policy. Both options use stable source IP balancing for single-destination members. Sharing a list does not pin users across ports.",
    "پورت ورودی، پروتکل و سیاست مبدأ مستقل می‌مانند. در هر دو روش، اتصال تک‌مقصدی به ثبات پایدار تغییر می‌کند. فهرست مشترک به‌تنهایی یکسان بودن خروجی کاربر روی پورت‌های مختلف را تضمین نمی‌کند.",
  ],
  dgNew: ["New group", "گروه جدید"],
  dgOnce: ["Apply once", "اعمال یک‌باره"],
  dgOnceHint: [
    "Replace the selected lists once. Each connection stays independent.",
    "فهرست مقصدهای انتخاب‌شده فقط همین بار جایگزین می‌شود. اتصال‌ها مستقل می‌مانند.",
  ],
  dgMembers: ["Select connections", "انتخاب اتصال‌ها"],
  dgMembersHint: [
    "Select the nftables listeners to use this list, including disabled ones if needed. Deselecting a member detaches it and keeps its last destinations.",
    "ورودی‌های nftables را انتخاب کنید. ورودی خاموش هم قابل انتخاب است. با برداشتن تیک، عضو جدا می‌شود و آخرین مقصدهایش را نگه می‌دارد.",
  ],
  dgName: ["Group name", "نام گروه"],
  dgNameHint: [
    "Use a unique name starting with a Latin letter or number. Up to 32 characters including dots, dashes or underscores.",
    "نام یکتا را با حرف لاتین یا عدد شروع کنید. حداکثر 32 نویسه شامل نقطه، خط تیره و زیرخط مجاز است.",
  ],
  dgChoose: [
    "Choose 1–128 connections including detached members.",
    "بین 1 تا 128 اتصال انتخاب کنید. اعضای جداشده هم در سقف محاسبه می‌شوند.",
  ],
  dgAll: ["Select all eligible", "انتخاب همهٔ موارد مجاز"],
  dgClear: ["Clear selection", "لغو انتخاب‌ها"],
  dgNone: [
    "All connections belong to groups. Detach a member before using it elsewhere.",
    "همهٔ اتصال‌ها عضو گروه هستند. برای استفاده در گروهی دیگر، ابتدا اتصال را جدا کنید.",
  ],
  dgPresets: ["Templates and bulk editing", "قالب‌ها و ویرایش دسته‌جمعی"],
  dgCopy: [
    "Use a saved list as a template",
    "استفاده از فهرست ذخیره‌شده به‌عنوان قالب",
  ],
  dgChooseCopy: ["Choose a connection", "انتخاب اتصال"],
  dgEqual: ["Equal weights", "وزن‌های برابر"],
  dgBackup: ["Last as sole backup", "فقط آخرین مقصد پشتیبان باشد"],
  dgPortAll: ["Set all ports", "تغییر همهٔ پورت‌ها"],
  dgTargetsHint: [
    "Use fixed IPs and single ports. The list below replaces every selected destination list. Review each listener before saving.",
    "آی‌پی ثابت و تک‌پورت وارد کنید. این فهرست جایگزین مقصدهای همهٔ اتصال‌های انتخابی می‌شود. پیش از ذخیره هر ورودی را بازبینی کنید.",
  ],
  dgLimits: ["Use 2–32 destinations.", "بین 2 تا 32 مقصد وارد کنید."],
  dgEndpoint: [
    "Use unique IP and port pairs with weights from 1 to 256.",
    "ترکیب آی‌پی و پورت باید یکتا و وزن بین 1 تا 256 باشد.",
  ],
  dgSchedule: ["Schedule a drain", "زمان‌بندی تخلیه"],
  dgScheduleHint: [
    "Stop new flows to one destination for a limited time. Existing flows can finish. The broker restores it automatically at the end.",
    "برای مدتی به یک مقصد اتصال جدید نفرستید. اتصال‌های قبلی فرصت پایان دارند. در پایان، سرویس پنل مقصد را خودکار برمی‌گرداند.",
  ],
  dgTime: [
    "Times use this browser’s time zone",
    "زمان بر اساس منطقهٔ زمانی مرورگر است",
  ],
  dgStart: ["Start", "شروع تخلیه"],
  dgEnd: ["Return to service", "بازگشت به مدار"],
  dgBadTime: [
    "Choose an active destination with another active route. Start within a year, for 1 minute to 7 days.",
    "یک مقصد فعال با مسیر فعال جایگزین انتخاب کنید. شروع باید در یک سال آینده و مدت بین 1 دقیقه تا 7 روز باشد.",
  ],
  dgCancelWindow: ["Cancel schedule", "لغو زمان‌بندی"],
  dgResume: [
    "Cancel the window and release its drain if already started. Other maintenance stays in place.",
    "زمان‌بندی لغو می‌شود و اگر تخلیه شروع شده باشد، همین مقصد برمی‌گردد. سایر تعمیرات حفظ می‌شوند.",
  ],
  dgReview: ["Review changes", "بازبینی تغییرات"],
  dgAffected: ["Affected", "تحت تأثیر"],
  dgLive: ["Enabled", "روشن"],
  dgDetached: ["Detached", "جداشده"],
  dgImpact: ["Group changes", "تغییرات گروه"],
  dgDetach: ["Detach", "جداسازی"],
  dgJoin: ["Join group", "عضویت"],
  dgMember: ["Member", "عضو گروه"],
  dgDissolve: ["Ungroup", "انحلال گروه"],
  dgKeep: [
    "Members keep their current destinations independently. Any scheduled drain is cancelled.",
    "مقصدهای فعلی هر عضو مستقل حفظ می‌شوند. زمان‌بندی تخلیهٔ گروه هم لغو می‌شود.",
  ],
  dgReviewHint: [
    "Expand each listener to inspect changes. A single-destination listener switches to stable affinity. Draining preserves established flows. Stopping a destination can interrupt them.",
    "برای دیدن تغییرات، هر ورودی را باز کنید. ورودی تک‌مقصدی به ثبات پایدار تغییر می‌کند. تخلیه اتصال‌های قبلی را نگه می‌دارد. توقف مقصد ممکن است آن‌ها را قطع کند.",
  ],
  dgSafe: ["Revert unless confirmed", "بازگشت خودکار در صورت تأیید نکردن"],
  dgMinutes: ["{n} min", "{n} دقیقه"],
  dgGuard: [
    "One restore point covers all members. If application fails, the engine attempts to restore the previous configuration.",
    "یک نقطهٔ بازیابی برای همهٔ اعضا ساخته می‌شود. در صورت خطا، موتور برای بازگرداندن تنظیمات قبلی تلاش می‌کند.",
  ],
  dgApply: ["Apply changes", "اعمال تغییرات"],
  dgLocked: [
    "Manage these destinations in Destination groups",
    "این مقصدها را در بخش گروه‌های مقصد مدیریت کنید",
  ],
  dgFailed: [
    "Check the error details. Refresh the list before trying again if membership changed.",
    "جزئیات خطا را بررسی کنید. اگر اعضا تغییر کرده‌اند، پیش از تلاش دوباره فهرست را تازه کنید.",
  ],
  "safeAction_group-apply": ["Destination group", "گروه مقصد"],
} satisfies Messages;
