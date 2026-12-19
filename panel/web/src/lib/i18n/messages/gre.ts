// GRE tunnels: editing, bulk create, restore points and dependent forwards.
import type { Messages } from "./types.ts";

export const gre = {
  greEdit: ["Edit tunnel", "ویرایش تونل"],
  greEditHelp: [
    "The tunnel ID and the side of each server stay as they are.",
    "شناسهٔ تونل و سمت هر سرور عوض نمی‌شوند.",
  ],
  greLocalIP: ["This server's IP", "آی‌پی این سرور"],
  greOtherServer: ["Other server", "سرور دیگر"],
  greUseAddress: ["Use another address", "استفاده از آی‌پی دیگر"],
  greSectionEnds: ["The two servers", "دو سرور تونل"],
  greSectionEndsHelp: [
    "Say where this server is and enter the public IP of each.",
    "مشخص کنید این سرور کجاست و آی‌پی عمومی هر دو را بدهید.",
  ],
  greSectionInside: ["Inside the tunnel", "داخل تونل"],
  greSectionInsideHelp: [
    "The ID must be the same on both servers.",
    "شناسه باید روی هر دو سرور یکی باشد.",
  ],
  greSectionMtuHelp: [
    "The packet size. Use the same value on both servers.",
    "اندازهٔ بسته‌ها. روی هر دو سرور یک مقدار بگذارید.",
  ],
  greEditEndsHelp: [
    "New IPs restart the tunnel for a moment. Change the other server the same way.",
    "آی‌پی تازه تونل را برای لحظه‌ای دوباره راه می‌اندازد. سرور دیگر را هم به همین شکل تغییر دهید.",
  ],
  greEditMtuHelp: [
    "A new value applies at once, without a disconnect.",
    "مقدار تازه بدون قطعی فوراً اعمال می‌شود.",
  ],
  greRoleIranHelp: ["Users connect here.", "کاربران به اینجا وصل می‌شوند."],
  greRoleKharejHelp: ["The exit to the internet.", "خروجی به اینترنت."],
  greBulkHereHelp: [
    "Shared by all the new tunnels.",
    "برای همهٔ تونل‌های تازه یکسان است.",
  ],
  greInner: ["Inner network", "شبکهٔ داخلی"],
  greInnerHelp: [
    "The /30 network inside the tunnel. Empty uses 10.0.ID.0. Choose another private /30 (for example 172.16.5.0) when 10.0.x is already used here, and the same one on the other server.",
    "شبکهٔ /30 داخل تونل. خالی یعنی 10.0.ID.0. اگر 10.0.x روی این سرور استفاده شده، یک شبکهٔ خصوصی /30 دیگر (مثلاً 172.16.5.0) بدهید و روی سرور دیگر هم همان را بگذارید.",
  ],
  greInnerInvalid: [
    "Use a private /30 network address: 10.x, 172.16–31.x, 192.168.x or 100.64–127.x, ending in a multiple of 4.",
    "یک آدرس شبکهٔ خصوصی /30 بدهید: 10.x، 172.16 تا 31.x، 192.168.x یا 100.64 تا 127.x که عدد آخرش مضرب 4 باشد.",
  ],
  greAddressInvalid: [
    "Enter an IPv4 or IPv6 address.",
    "یک آدرس IPv4 یا IPv6 وارد کنید.",
  ],
  greMtuRange: ["MTU must be 1280–{max}.", "MTU باید بین 1280 و {max} باشد."],
  mtuHelp: [
    "The largest packet the tunnel carries. Keyed GRE adds 28 bytes, so a 1500-byte path allows at most 1472. On Iran–Europe paths 1400–1460 measured best; 1280 was about 15% slower. The two servers should use the same value.",
    "بزرگ‌ترین بسته‌ای که تونل جابه‌جا می‌کند. GRE با کلید 28 بایت اضافه می‌کند، پس روی مسیر 1500 بایتی حداکثر 1472 است. روی مسیرهای ایران به اروپا بازهٔ 1400 تا 1460 بهترین نتیجه را داد و 1280 حدود 15٪ کندتر بود. هر دو سرور بهتر است یک مقدار داشته باشند.",
  ],
  mtuPresets: ["MTU presets", "پیش‌تنظیم‌های MTU"],
  mtuPreset_recommended: ["Recommended", "پیشنهادی"],
  mtuPresetHelp_recommended: [
    "Best measured band, with room for one extra layer",
    "بهترین بازهٔ اندازه‌گیری‌شده، با جا برای یک لایهٔ اضافه",
  ],
  mtuPreset_safe: ["Safe", "امن"],
  mtuPresetHelp_safe: [
    "Unknown paths or extra encapsulation; steadiest jitter",
    "مسیر ناشناخته یا کپسوله‌سازی اضافه؛ پایدارترین جیتر",
  ],
  mtuPreset_maximum: ["Maximum", "حداکثر"],
  mtuPresetHelp_maximum: [
    "Only when the path test confirms full size",
    "فقط وقتی تست مسیر اندازهٔ کامل را تأیید کند",
  ],
  mtuPreset_compatible: ["Compatibility", "سازگاری"],
  mtuPresetHelp_compatible: [
    "Last resort for small paths; about 15% slower",
    "آخرین راه برای مسیرهای کوچک؛ حدود 15٪ کندتر",
  ],
  mtuCustom: ["Custom MTU", "MTU دلخواه"],
  mtuBytes: ["bytes", "بایت"],
  mtuBand: ["Best measured {from}–{to}", "بهترین اندازه‌گیری {from} تا {to}"],
  mtuZone_low: [
    "Below the best band: works on small paths, but measured slower.",
    "پایین‌تر از بهترین بازه: روی مسیرهای کوچک کار می‌کند، ولی در اندازه‌گیری کندتر بود.",
  ],
  mtuZone_band: [
    "In the best measured band.",
    "در بهترین بازهٔ اندازه‌گیری‌شده.",
  ],
  mtuZone_high: [
    "Above the best band: no measured gain, and it fails first if any hop is smaller than 1500. Run the path test before using it.",
    "بالاتر از بهترین بازه: سود اندازه‌گیری‌شده‌ای ندارد و اگر جایی از مسیر کمتر از 1500 باشد زودتر از بقیه مشکل می‌خورد. قبل از استفاده، تست مسیر را اجرا کنید.",
  ],
  mtuCurrent: ["Current", "فعلی"],
  mtuMeasured: ["Path test", "تست مسیر"],
  mtuUseMeasured: ["Use measured {mtu}", "استفاده از {mtu} اندازه‌گیری‌شده"],
  greNoChange: ["Nothing changed.", "چیزی تغییر نکرده است."],
  greTurnOff: ["Turn off", "خاموش کردن"],
  greTurnOn: ["Turn on", "روشن کردن"],
  greTurnOffTitle: ["Turn off {name}?", "{name} خاموش شود؟"],
  greTurnOffHelp: [
    "The tunnel stops now and does not start after a reboot. Its settings are kept; turn it on again from the same menu.",
    "تونل همین حالا متوقف می‌شود و بعد از ریبوت هم بالا نمی‌آید. تنظیماتش می‌ماند و از همین منو دوباره روشن می‌شود.",
  ],
  greDependentsWarn: [
    "These forwards lose their path while the tunnel is off or gone:",
    "تا وقتی تونل خاموش یا حذف باشد، این فورواردها مسیرشان را از دست می‌دهند:",
  ],
  greDeleteBlocked: [
    "Change or delete these forwards first; a tunnel that carries forwards is not deleted (turned-off forwards count too):",
    "اول این فورواردها را تغییر دهید یا حذف کنید؛ تونلی که فوروارد دارد حذف نمی‌شود (فورواردهای خاموش هم حساب می‌شوند):",
  ],
  greDeleteSaved: [
    "The tunnel is saved first; Restore points can bring it back.",
    "تونل اول ذخیره می‌شود و از «نقاط بازگردانی» می‌توان آن را برگرداند.",
  ],
  greAddMany: ["Add several", "ساخت چندتایی"],
  greBulkTitle: ["Add several tunnels", "ساخت چند تونل"],
  greBulkHelp: [
    "One tunnel per other server, all from this server's IP with the same role and MTU. IDs are the next free ones; use the same ID for each pair on the other server.",
    "برای هر سرور دیگر یک تونل، همه از آی‌پی این سرور با نقش و MTU یکسان. شناسه‌ها اولین شماره‌های آزادند؛ روی سرور مقابل هر تونل همان شناسه را بگذارید.",
  ],
  greBulkRemotes: ["Other servers' IPs", "آی‌پی سرورهای دیگر"],
  greBulkRemotesHelp: [
    "One IP per line, up to 32.",
    "هر خط یک آی‌پی، حداکثر 32.",
  ],
  greBulkStart: ["First ID", "اولین شناسه"],
  greBulkPreview: ["Tunnels to create", "تونل‌هایی که ساخته می‌شوند"],
  greBulkTooMany: [
    "Create at most 32 tunnels at once.",
    "در هر بار حداکثر 32 تونل بسازید.",
  ],
  greBulkNoIds: [
    "Not enough free tunnel IDs from this number.",
    "از این شماره به بعد شناسهٔ آزاد کافی نیست.",
  ],
  greBulkCreate: ["Create {n} tunnels", "ساخت {n} تونل"],
  greBulkDuplicate: ["{ip} is listed twice.", "{ip} دو بار آمده است."],
  greHistory: ["Restore points", "نقاط بازگردانی"],
  greHistoryHelp: [
    "Before a tunnel is edited, deleted, moved to a new IP or restored, its settings are saved here (the newest 60). Restoring puts that tunnel back as it was and saves the current one first.",
    "پیش از ویرایش، حذف، تغییر آی‌پی یا بازگردانی هر تونل، تنظیماتش اینجا ذخیره می‌شود (60 مورد آخر). بازگردانی همان تونل را مثل قبل برمی‌گرداند و نسخهٔ فعلی را اول ذخیره می‌کند.",
  ],
  greHistoryEmpty: [
    "No saved tunnels yet. They appear after the first edit or delete.",
    "هنوز تونلی ذخیره نشده است. بعد از اولین ویرایش یا حذف اینجا می‌آید.",
  ],
  greAction_update: ["Before edit", "پیش از ویرایش"],
  greAction_delete: ["Deleted", "حذف‌شده"],
  greAction_readdress: ["Before IP change", "پیش از تغییر آی‌پی"],
  greAction_restore: ["Before restore", "پیش از بازگردانی"],
  greCurrent_same: ["Matches now", "با وضعیت فعلی یکی است"],
  greCurrent_changed: ["Differs now", "با وضعیت فعلی فرق دارد"],
  greCurrent_absent: ["Tunnel is gone", "تونل وجود ندارد"],
  greRestore: ["Restore", "بازگردانی"],
  greApplyMtu: ["Use MTU {mtu} here", "MTU {mtu} را اینجا اعمال کن"],
  greApplyMtuDone: [
    "MTU {mtu} is set on this server. Set the same value on the other server.",
    "MTU {mtu} روی این سرور تنظیم شد. همین مقدار را روی سرور دیگر هم بگذارید.",
  ],
  greOptions: ["Options", "گزینه‌ها"],
  greOptionsHelp: [
    "Optional. A plain tunnel needs neither.",
    "اختیاری است؛ تونل معمولی به هیچ‌کدام نیاز ندارد.",
  ],
  greReturnRouteShort: [
    "For the server that runs the service, to keep the client's IP.",
    "برای سروری که سرویس روی آن است، تا آی‌پی کاربر حفظ شود.",
  ],
  greFouShort: [
    "For networks that block or slow protocol 47.",
    "برای شبکه‌هایی که پروتکل 47 را می‌بندند یا کند می‌کنند.",
  ],
  greReturnRoute: [
    "Return route for the client IP",
    "مسیر برگشت برای آی‌پی کاربر",
  ],
  greReturnRouteHelp: [
    "Turn on where the service runs (the far end of a forward). Replies to clients go back through this tunnel, so the other server can forward with “Preserve client IP”. Services in Docker with published ports are not covered; host networking works.",
    "روی سروری که سرویس روی آن است (انتهای فوروارد) روشن کنید. جواب کاربران از همین تونل برمی‌گردد تا سرور دیگر بتواند با «حفظ آی‌پی کاربر» فوروارد کند. سرویس‌های داکر با پورت منتشرشده پوشش داده نمی‌شوند؛ شبکهٔ host کار می‌کند.",
  ],
  greReturnRouteOn: ["Return route", "مسیر برگشت"],
  greFou: ["GRE over UDP", "GRE روی UDP"],
  greFouHelp: [
    "For paths that block or slow protocol 47. Set the same port on both servers and allow that UDP port in both firewalls. IPv4 only; MTU up to 1464. Off means plain GRE.",
    "برای مسیرهایی که پروتکل 47 را می‌بندند یا کند می‌کنند. روی هر دو سرور همین پورت را بگذارید و این پورت UDP را در فایروال هر دو باز کنید. فقط IPv4؛ MTU حداکثر 1464. خاموش یعنی GRE معمولی.",
  ],
  greFouPort: [
    "UDP port (same on both servers)",
    "پورت UDP (روی هر دو سرور یکسان)",
  ],
  greFouOn: ["UDP", "UDP"],
  greFouV4: [
    "GRE over UDP needs IPv4 addresses.",
    "GRE روی UDP آدرس IPv4 می‌خواهد.",
  ],
  greFouMtu: [
    "GRE over UDP needs an MTU of {max} or less.",
    "GRE روی UDP به MTU حداکثر {max} نیاز دارد.",
  ],
  greFouPortRange: [
    "The UDP port must be 1024–65535.",
    "پورت UDP باید بین 1024 و 65535 باشد.",
  ],
  greRoleKharej: ["Kharej / Side A", "خارج / سمت A"],
  greRoleIran: ["Iran / Side B", "ایران / سمت B"],
} satisfies Messages;
