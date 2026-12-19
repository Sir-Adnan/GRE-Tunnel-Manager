// Notification center, external channels (webhook, Telegram) and event titles.
import type { Messages } from "./types.ts";

export const notifications = {
  ntfIntro: [
    "Outages, recoveries, automatic undo, failed maintenance and backups. The newest 300 are kept.",
    "قطعی‌ها، وصل شدن دوباره، برگشت خودکار، نگهداری و پشتیبان ناموفق. 300 مورد آخر نگه داشته می‌شود.",
  ],
  ntfOpenUnread: ["Notifications, {n} unread", "اعلان‌ها، {n} خوانده‌نشده"],
  ntfFilter: ["Show", "نمایش"],
  ntfAll: ["All", "همه"],
  ntfUnreadOnly: ["Unread", "خوانده‌نشده"],
  ntfUnread: ["Unread", "خوانده‌نشده"],
  ntfMarkAll: ["Mark all as read", "علامت‌گذاری همه به‌عنوان خوانده‌شده"],
  ntfClear: ["Clear the list", "پاک کردن فهرست"],
  ntfChannels: ["Notification channels", "کانال‌های اعلان"],
  ntfNone: [
    "Nothing yet. Events appear here when Health, Maintenance, Optimization or scheduled backups report something.",
    "هنوز چیزی نیست. وقتی پایش سلامت، نگهداری، بهینه‌سازی یا پشتیبان زمان‌بندی‌شده رویدادی گزارش کنند، اینجا نمایش داده می‌شود.",
  ],
  ntfNoneUnread: ["You are all caught up.", "همهٔ اعلان‌ها خوانده شده‌اند."],
  ntfToday: ["Today", "امروز"],
  ntfYesterday: ["Yesterday", "دیروز"],
  ntfDelivery_sent: ["Sent", "ارسال شد"],
  ntfDelivery_failed: ["Not delivered", "ارسال نشد"],
  ntfDelivery_limited: ["Rate limited", "محدودیت ارسال"],
  ntf_down: ["{name} is down", "{name} قطع است"],
  ntf_up: ["{name} is back up", "{name} دوباره وصل شد"],
  "ntf_node-offline": ["Node {name} is offline", "Node {name} در دسترس نیست"],
  "ntf_node-online": [
    "Node {name} is back online",
    "Node {name} دوباره در دسترس است",
  ],
  "ntf_server-busy": [
    "{name} use has stayed high",
    "مصرف {name} بالا مانده است",
  ],
  "ntf_server-calm": ["{name} use is back to normal", "مصرف {name} عادی شد"],
  "ntf_quota-near": [
    "{name} is close to its traffic quota",
    "مصرف {name} به سقف نزدیک است",
  ],
  "ntf_quota-reached": [
    "{name} reached its traffic quota",
    "مصرف {name} به سقف رسید",
  ],
  ntfDetail_quota: [
    "{p}% of the quota: {used} of {limit}",
    "{p}٪ سقف: {used} از {limit}",
  ],
  ntfDetail_quotaPaused: [
    "{used} of {limit}. New traffic is stopped until the next cycle.",
    "{used} از {limit}. ترافیک جدید تا دورهٔ بعد متوقف است.",
  ],
  ntf_failover: [
    "Failover changed destinations of {name}",
    "جابه‌جایی، مقصدهای {name} را تغییر داد",
  ],
  ntf_maintenance: ["Maintenance finished: {name}", "نگهداری انجام شد: {name}"],
  "ntf_maintenance-failed": [
    "Maintenance failed: {name}",
    "نگهداری ناموفق بود: {name}",
  ],
  "ntf_optimize-rollback": [
    "Optimization was undone automatically",
    "بهینه‌سازی خودکار برگردانده شد",
  ],
  "ntf_optimize-kept": [
    "Optimization kept: tunnels stayed healthy",
    "بهینه‌سازی ماند: تونل‌ها سالم ماندند",
  ],
  "ntf_change-reverted": [
    "Unconfirmed change was reverted",
    "تغییر تأییدنشده برگردانده شد",
  ],
  ntf_backup: ["Scheduled backup saved", "پشتیبان زمان‌بندی‌شده ذخیره شد"],
  "ntf_backup-failed": [
    "Scheduled backup failed",
    "پشتیبان زمان‌بندی‌شده ناموفق بود",
  ],
  ntf_test: ["Test notification", "اعلان آزمایشی"],
  ntfChannelsHelp: [
    "Every event is listed in the panel. Selected kinds are also sent to a webhook (JSON, for n8n, Discord, Slack or your own service) and to a Telegram bot. Messages go out from this server.",
    "همهٔ رویدادها در پنل فهرست می‌شوند. نوع‌های انتخاب‌شده به webhook (به‌صورت JSON برای n8n، Discord، Slack یا سرویس خودتان) و ربات تلگرام هم فرستاده می‌شوند. پیام‌ها از همین سرور ارسال می‌شوند.",
  ],
  ntfWebhook: ["Webhook", "Webhook"],
  ntfWebhookHelp: [
    "One POST per event with id, kind, severity, name, detail, host and a ready text (also as content for Discord).",
    "برای هر رویداد یک درخواست POST با شناسه، نوع، شدت، نام، جزئیات، نام سرور و متن آماده (برای Discord در فیلد content هم) فرستاده می‌شود.",
  ],
  ntfWebhookUrl: ["Webhook URL", "آدرس Webhook"],
  ntfWebhookSecret: ["Signing secret", "کلید امضا"],
  ntfWebhookSecretHelp: [
    "Optional. The body is signed with HMAC-SHA256 in the X-GTM-Signature header (sha256=…), so the receiver can verify it came from this panel.",
    "اختیاری. متن درخواست با HMAC-SHA256 امضا و در هدر X-GTM-Signature ‏(sha256=…) فرستاده می‌شود تا گیرنده مطمئن شود از همین پنل آمده است.",
  ],
  ntfSaved: [
    "Saved — leave empty to keep",
    "ذخیره شده؛ برای حفظ، خالی بگذارید",
  ],
  ntfSavedAt: [
    "Saved for {host} — leave empty to keep",
    "برای {host} ذخیره شده؛ برای حفظ، خالی بگذارید",
  ],
  ntfTelegram: ["Telegram bot", "ربات تلگرام"],
  ntfTelegramHelp: [
    "Create a bot with @BotFather, add it to your chat or channel, then enter the token and the chat ID. Telegram is reachable from most servers outside Iran.",
    "با ‎@BotFather یک ربات بسازید، آن را به گفتگو یا کانال خود اضافه کنید و توکن و شناسهٔ گفتگو را وارد کنید. تلگرام از بیشتر سرورهای خارج از ایران در دسترس است.",
  ],
  ntfBotToken: ["Bot token", "توکن ربات"],
  ntfChat: ["Chat ID", "شناسهٔ گفتگو"],
  ntfApi: ["Bot API address", "آدرس Bot API"],
  ntfApiHelp: [
    "Optional. A self-hosted Bot API server or relay (https) when api.telegram.org is not reachable from this server.",
    "اختیاری. وقتی api.telegram.org از این سرور در دسترس نیست، آدرس یک Bot API شخصی یا واسط (https) را وارد کنید.",
  ],
  ntfLanguage: ["Message language", "زبان پیام‌ها"],
  ntfKinds: ["Send these events", "این رویدادها فرستاده شوند"],
  ntfKindsHelp: [
    "At most 20 messages are sent per 10 minutes; the rest stay in the panel with one summary.",
    "در هر 10 دقیقه حداکثر 20 پیام فرستاده می‌شود؛ بقیه در پنل می‌مانند و یک پیام خلاصه ارسال می‌شود.",
  ],
  ntfKind_down: ["A connection goes down", "قطع شدن یک اتصال"],
  ntfKind_up: ["A connection comes back", "وصل شدن دوباره"],
  "ntfKind_node-offline": ["A Node stops reporting", "قطع شدن گزارش یک Node"],
  "ntfKind_node-online": ["A Node reports again", "برگشت گزارش یک Node"],
  "ntfKind_server-busy": [
    "CPU, memory or disk use stays high",
    "بالا ماندن مصرف پردازنده، حافظه یا دیسک",
  ],
  "ntfKind_server-calm": [
    "Server load is back to normal",
    "عادی شدن مصرف سرور",
  ],
  "ntfKind_quota-near": [
    "A connection uses 80% or 95% of its quota",
    "رسیدن مصرف یک اتصال به 80 یا 95 درصد سقف",
  ],
  "ntfKind_quota-reached": [
    "A connection reaches its quota",
    "رسیدن مصرف یک اتصال به سقف",
  ],
  ntfKind_failover: [
    "Failover changes destinations",
    "تغییر مقصد با جابه‌جایی خودکار",
  ],
  "ntfKind_optimize-rollback": [
    "Optimization is undone automatically",
    "برگشت خودکار بهینه‌سازی",
  ],
  "ntfKind_optimize-kept": [
    "Optimization passes its watch",
    "پایان موفق پایش بعد از بهینه‌سازی",
  ],
  "ntfKind_change-reverted": [
    "A safe-apply change is reverted",
    "برگشت تغییرِ اعمال امن",
  ],
  ntfDetail_revertTimeout: [
    "Not confirmed in time: the configuration from before the change is back.",
    "به‌موقع تأیید نشد: پیکربندی قبل از تغییر برگشت.",
  ],
  ntfDetail_revertManual: [
    "Reverted from the panel: the configuration from before the change is back.",
    "از پنل برگردانده شد: پیکربندی قبل از تغییر برگشت.",
  ],
  ntfDetail_revertSkipped: [
    "Not reverted: the configuration changed again in the meantime.",
    "برگردانده نشد: در این فاصله پیکربندی دوباره تغییر کرد.",
  ],
  "ntfKind_maintenance-failed": ["Maintenance fails", "خطای نگهداری"],
  ntfKind_maintenance: ["Maintenance finishes", "انجام نگهداری"],
  "ntfKind_backup-failed": [
    "A scheduled backup fails",
    "خطای پشتیبان زمان‌بندی‌شده",
  ],
  ntfKind_backup: [
    "A scheduled backup is saved",
    "ذخیرهٔ پشتیبان زمان‌بندی‌شده",
  ],
  ntfForgetWebhook: ["Forget webhook", "حذف Webhook"],
  ntfForgetTelegram: ["Forget bot", "حذف ربات"],
  ntfTest: ["Send test", "ارسال آزمایشی"],
  ntfTestNeedsChannel: [
    "Turn on and save a channel first.",
    "اول یک کانال را روشن و ذخیره کنید.",
  ],
  ntfSave: ["Save", "ذخیره"],
  ntfPrivacy: [
    "The webhook address, secret and bot token are stored root-only on this server and are never shown again.",
    "آدرس webhook، کلید امضا و توکن ربات فقط با دسترسی root روی همین سرور ذخیره می‌شوند و دوباره نمایش داده نمی‌شوند.",
  ],
  ntfDetail_up: ["Down for {d}", "مدت قطعی: {d}"],
  "ntfDetail_node-offline": ["No report for {d}", "آخرین گزارش {d} پیش"],
  "ntfDetail_node-online": ["Offline for {d}", "مدت قطع: {d}"],
  "ntfDetail_server-busy": [
    "Average {p}% over {n} minutes",
    "میانگین {p}٪ در {n} دقیقه",
  ],
  "ntfDetail_server-calm": ["High for {d}", "مدت بالا بودن: {d}"],
  ntfDetail_failoverOn: [
    "No new flows to destination {list}",
    "مقصد بدون اتصال جدید: {list}",
  ],
  ntfDetail_failoverOff: [
    "Every destination receives new flows again",
    "همهٔ مقصدها دوباره اتصال جدید می‌گیرند",
  ],
  ntfDetail_kept: ["Watched for {n} minutes", "{n} دقیقه پایش شد"],
  ntfDetail_rollback: [
    "Down after the apply: {names}",
    "قطع‌شده بعد از اعمال: {names}",
  ],
  ntfDetail_backup: ["{name} · {c} connections", "{name} · {c} اتصال"],
  ntfDetail_maintenance: ["{action} · {n} targets", "{action} · {n} مورد"],
} satisfies Messages;
