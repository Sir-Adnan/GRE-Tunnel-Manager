// Optimization → DNS (suggestion, backup, encryption, answer check), the safe-apply banner and the Port Forward Manager import.
import type { Messages } from "./types.ts";

export const serverdns = {
  dnsConfiguredServers: ["Configured by this manager", "تنظیم‌شده توسط مدیر"],
  dnsActiveGlobal: ["Active global resolvers", "DNSهای عمومی فعال سیستم"],
  dnsStubHelp: [
    "The local stub address can stay 127.0.0.53. DHCP resolvers may still appear in the upstream file; the global routing policy selects the configured servers for ordinary domains.",
    "آدرس resolver محلی ممکن است همچنان 127.0.0.53 باشد. DNSهای DHCP نیز ممکن است در فایل upstream بمانند؛ سیاست مسیریابی عمومی، سرورهای انتخابی را برای دامنه‌های معمول به کار می‌گیرد.",
  ],
  optimizeTabs: ["Optimization sections", "بخش‌های بهینه‌سازی"],
  optimizeTabPerformance: ["Performance", "کارایی"],
  optimizeTabDNS: ["DNS", "DNS"],

  dnsCurrent: ["This server's DNS", "DNS این سرور"],
  dnsMode_resolved: [
    "systemd-resolved: global servers through a drop-in",
    "سرورهای سراسری در systemd-resolved، با یک فایل drop-in",
  ],
  dnsMode_file: [
    "/etc/resolv.conf, written again at boot",
    "فایل /etc/resolv.conf، که هنگام بوت دوباره نوشته می‌شود",
  ],
  dnsMode_resolvconf: ["Managed by resolvconf", "مدیریت‌شده با resolvconf"],
  dnsMode_networkmanager: [
    "Managed by NetworkManager",
    "مدیریت‌شده با NetworkManager",
  ],
  dnsMode_unknown: ["Unknown resolver setup", "پیکربندی resolver ناشناخته"],
  dnsManaged: ["Set from this panel", "تنظیم‌شده از همین پنل"],
  dnsNotManaged: [
    "These are the server's own settings; the panel has not changed them.",
    "این‌ها تنظیمات خود سرور است و پنل تغییرشان نداده.",
  ],
  dnsOriginal: ["Original", "مقدار اصلی"],
  dnsOriginalUnknown: ["the server's previous settings", "تنظیمات قبلی سرور"],
  dnsUnsupported_resolvconf: [
    "DNS here is managed by resolvconf. Change it in /etc/resolvconf so it is not overwritten.",
    "DNS این سرور با resolvconf مدیریت می‌شود. آن را در /etc/resolvconf تغییر دهید تا بازنویسی نشود.",
  ],
  dnsUnsupported_networkmanager: [
    "DNS here is managed by NetworkManager. Change it with nmcli so it is not overwritten.",
    "DNS این سرور با NetworkManager مدیریت می‌شود. با nmcli تغییرش دهید تا بازنویسی نشود.",
  ],
  dnsUnsupported_unknown: [
    "The resolver setup could not be recognized, so nothing will be changed.",
    "پیکربندی resolver شناخته نشد، پس چیزی تغییر نمی‌کند.",
  ],
  dnsPersistHelp: [
    "Survives reboots and DHCP renewals. Restore puts back exactly what the server had.",
    "بعد از ریبوت و تمدید DHCP هم می‌ماند. «بازگردانی» دقیقاً همان تنظیمات قبلی سرور را برمی‌گرداند.",
  ],
  dnsChoose: ["Choose servers", "انتخاب سرورها"],
  dnsChooseHelp: [
    "The test runs from this server: three lookups per server (median time), then an answer check. It asks for root-server addresses that never change and for a name that does not exist; a resolver that changes either is marked.",
    "تست از همین سرور اجرا می‌شود: سه پرس‌وجو برای هر سرور (زمان میانه) و بعد بررسی درستی جواب. آدرس روت‌سرورهایی که هیچ‌وقت عوض نمی‌شوند و یک دامنهٔ ناموجود پرسیده می‌شود؛ اگر DNSی هرکدام را تغییر دهد، علامت می‌خورد.",
  ],
  dnsSuggestTitle: ["Suggested for this server", "پیشنهاد برای این سرور"],
  dnsRoleLabel: ["Where is this server?", "این سرور کجاست؟"],
  dnsRoleIran: ["In Iran", "داخل ایران"],
  dnsRoleAbroad: ["Abroad", "خارج از ایران"],
  dnsRoleDetected: [
    "Detected from this server's GRE tunnels.",
    "از روی تونل‌های GRE این سرور تشخیص داده شد.",
  ],
  dnsRoleUnknown: [
    "Choose where this server is; the suggestion depends on it.",
    "مشخص کنید این سرور کجاست؛ پیشنهاد به آن بستگی دارد.",
  ],
  dnsSuggestIran: [
    "An international resolver for complete answers, with an Iranian one as backup so lookups keep working when international links are cut. Encryption stays off, since port 853 is often blocked.",
    "یک DNS بین‌المللی برای جواب کامل، و یک DNS ایرانی به‌عنوان پشتیبان تا اگر ارتباط بین‌الملل قطع شد DNS از کار نیفتد. رمزگذاری خاموش می‌ماند، چون پورت 853 اغلب مسدود است.",
  ],
  dnsSuggestAbroad: [
    "The two fastest international resolvers with correct answers, encrypted with DNS-over-TLS. Iranian resolvers often do not answer outside Iran.",
    "دو DNS بین‌المللیِ سریع‌تر با جواب درست، رمزگذاری‌شده با DNS-over-TLS. DNSهای ایرانی معمولاً بیرون از ایران جواب نمی‌دهند.",
  ],
  dnsSuggestRun: ["Test and suggest", "تست و پیشنهاد"],
  dnsSuggested: [
    "Selected below: {p}. Review it, then apply.",
    "در پایین انتخاب شد: {p}. بررسی کنید و اعمال کنید.",
  ],
  dnsSuggestedBackup: ["backup {p}", "پشتیبان {p}"],
  dnsSuggestNone: [
    "No resolver answered correctly from this server.",
    "هیچ DNSی از این سرور جواب درست نداد.",
  ],
  dnsCheckOk: ["Correct answers", "جواب درست"],
  dnsCheckWrong: ["Changes answers", "جواب را تغییر می‌دهد"],
  dnsCheckNx: [
    "Answers for missing names",
    "برای دامنهٔ ناموجود هم جواب می‌دهد",
  ],
  dnsOffersTLS: ["TLS", "TLS"],
  dnsBackup: ["Backup provider", "ارائه‌دهندهٔ پشتیبان"],
  dnsBackupHelp: [
    "Used when the first provider does not answer; two servers of each are applied.",
    "وقتی ارائه‌دهندهٔ اول جواب ندهد استفاده می‌شود؛ از هرکدام دو سرور اعمال می‌شود.",
  ],
  dnsBackupNone: ["None", "بدون پشتیبان"],
  dnsTLS: ["Encrypted DNS (DNS-over-TLS)", "DNS رمزگذاری‌شده (DNS-over-TLS)"],
  dnsTLSHelp: [
    "Lookups go over TLS on port 853, so they cannot be read or changed on the way. Required: only encrypted answers; if the servers do not answer over TLS, the previous DNS is restored. When available: encrypted when the server supports it, plain otherwise.",
    "پرس‌وجوها با TLS روی پورت 853 فرستاده می‌شوند تا در مسیر خوانده یا دستکاری نشوند. «اجباری»: فقط جواب رمزگذاری‌شده؛ اگر سرورها با TLS جواب ندهند، DNS قبلی برمی‌گردد. «در صورت امکان»: اگر سرور پشتیبانی کند رمزگذاری می‌شود، وگرنه عادی.",
  ],
  dnsTLS_off: ["Off", "خاموش"],
  dnsTLS_opportunistic: ["When available", "در صورت امکان"],
  dnsTLS_strict: ["Required", "اجباری"],
  dnsTLSNeedsNames: [
    "Required needs providers that offer TLS (Cloudflare, Google, Quad9, AdGuard) or manual servers written as ADDRESS#name.",
    "حالت اجباری به ارائه‌دهنده‌ای با TLS (Cloudflare، Google، Quad9، AdGuard) یا سرور دستی به شکل ADDRESS#name نیاز دارد.",
  ],
  dnsTLSUnsupported: [
    "Encryption needs systemd-resolved; this server's resolver cannot use it.",
    "رمزگذاری به systemd-resolved نیاز دارد و resolver این سرور از آن پشتیبانی نمی‌کند.",
  ],
  dnsEncrypted: ["Encrypted: {m}", "رمزگذاری: {m}"],
  dnsApplyTLS: [
    "Lookups are encrypted (DNS-over-TLS); if the servers do not answer that way, the previous DNS is restored.",
    "پرس‌وجوها رمزگذاری می‌شوند (DNS-over-TLS)؛ اگر سرورها این‌طور جواب ندهند، DNS قبلی برمی‌گردد.",
  ],
  dnsGroupGlobal: ["International", "بین‌المللی"],
  dnsGroupIran: ["Iran", "ایران"],
  dnsGroupManual: ["Manual", "دستی"],
  dnsIranHelp: [
    "Iranian resolvers help reach services that block Iranian addresses (anti-sanction DNS). Some only answer from inside Iran.",
    "DNSهای ایرانی برای دسترسی به سرویس‌هایی که آی‌پی ایران را مسدود می‌کنند (ضدتحریم) کمک می‌کنند. بعضی فقط از داخل ایران پاسخ می‌دهند.",
  ],
  dnsTestAll: ["Test all", "تست همه"],
  dnsTestThese: ["Test these", "تست این‌ها"],
  dnsTesting: ["Testing…", "در حال تست…"],
  dnsTestFailed: ["No answer", "بدون پاسخ"],
  dnsFastest: ["Fastest", "سریع‌ترین"],
  dnsInUse: ["In use", "در حال استفاده"],
  dnsAddIPv6: ["Also add the IPv6 servers", "سرورهای IPv6 هم اضافه شوند"],
  dnsManualLabel: ["DNS servers (one to four)", "سرورهای DNS (یک تا چهار)"],
  dnsManualHelp: [
    "IPv4 or IPv6, one per line or separated by spaces. For required encryption add the certificate name: 1.1.1.1#cloudflare-dns.com.",
    "IPv4 یا IPv6، هر خط یکی یا با فاصله جدا شده. برای رمزگذاری اجباری نام گواهی را هم بنویسید: 1.1.1.1#cloudflare-dns.com.",
  ],
  dnsManualBad: [
    "Not usable as a DNS server: {s}",
    "به‌عنوان DNS قابل استفاده نیست: {s}",
  ],
  dnsManualTooMany: ["Use at most four servers.", "حداکثر چهار سرور."],
  dnsWillUse: ["Will use", "استفاده خواهد شد:"],
  dnsPickOne: [
    "Pick a provider or enter servers.",
    "یک ارائه‌دهنده انتخاب کنید یا سرورها را وارد کنید.",
  ],
  dnsApply: ["Apply DNS", "اعمال DNS"],
  dnsApplyTitle: ["Change this server's DNS?", "DNS این سرور تغییر کند؟"],
  dnsApplyResolved: [
    "systemd-resolved will use {s} for every domain and restart (a second without DNS). Connections already open are not affected.",
    "systemd-resolved برای همهٔ دامنه‌ها از {s} استفاده می‌کند و دوباره راه‌اندازی می‌شود (حدود یک ثانیه بدون DNS). اتصال‌های باز تحت تأثیر قرار نمی‌گیرند.",
  ],
  dnsApplyFile: [
    "/etc/resolv.conf will list {s} (search and options lines are kept) and a small boot unit writes it again after DHCP.",
    "‏/etc/resolv.conf شامل {s} می‌شود (خط‌های search و options حفظ می‌شوند) و یک سرویس کوچک بوت، آن را بعد از DHCP دوباره می‌نویسد.",
  ],
  dnsRestore: ["Restore original", "بازگردانی تنظیمات اصلی"],
  dnsRestoreTitle: ["Restore the original DNS?", "DNS اصلی بازگردانده شود؟"],
  dnsRestoreBody: [
    "The server goes back to {s} and the panel's DNS files are removed.",
    "سرور به {s} برمی‌گردد و فایل‌های DNS پنل حذف می‌شوند.",
  ],
  msValue: ["{n} ms", "{n} میلی‌ثانیه"],
  loading: ["Loading…", "در حال بارگذاری…"],

  safeBannerTitle: [
    "Unconfirmed change — reverts in {t}:",
    "تغییر تأییدنشده — برگشت در {t}:",
  ],
  safeAction_create: ["New connection", "اتصال جدید"],
  safeAction_update: ["Edited connection", "ویرایش اتصال"],
  safeAction_delete: ["Deleted connections", "حذف اتصال"],
  safeAction_enable: ["Started connections", "روشن کردن اتصال"],
  safeAction_disable: ["Stopped connections", "خاموش کردن اتصال"],
  safeBannerKeep: ["Keep changes", "نگه داشتن تغییرات"],
  safeBannerRevert: ["Revert now", "برگرداندن الان"],

  importPortfw: [
    "Port Forward Manager (this server)",
    "Port Forward Manager (همین سرور)",
  ],
  importPortfwHelp: [
    "Reads the saved rules of Port Forward Manager (portfw / portfw-nft) on this server: ranges stay one rule, mapped ports and domains are kept. Nothing of portfw is changed; remove its rules after importing.",
    "قوانین ذخیره‌شدهٔ Port Forward Manager (portfw / portfw-nft) روی همین سرور خوانده می‌شود: بازه‌ها یک قانون می‌مانند و نگاشت پورت‌ها و دامنه‌ها حفظ می‌شوند. چیزی از portfw تغییر نمی‌کند؛ بعد از وارد کردن، قوانین آن را حذف کنید.",
  ],
  importPortfwIptables: [
    "Rules that map to other port numbers need nftables.",
    "قوانینی که به شماره‌پورت دیگری نگاشت می‌شوند به nftables نیاز دارند.",
  ],
} satisfies Messages;
