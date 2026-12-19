// Change history, guided diagnosis, scheduled backups and metrics export.
import type { Messages } from "./types.ts";

export const history = {
  history: ["Change history", "تاریخچهٔ تغییرات"],
  histIntro: [
    "Every forwarding change saves the state from before it. Restore any point to undo that change and everything after it.",
    "هر تغییر در فورواردها وضعیت قبل از خودش را ذخیره می‌کند. با برگرداندن هر نقطه، آن تغییر و همهٔ تغییرهای بعد از آن برمی‌گردند.",
  ],
  histHeroTitle: ["{n} restore points", "{n} نقطهٔ بازگردانی"],
  histHeroBody: [
    "Connections, destinations, ports and options. GRE tunnels, reverse tunnels and optimization have their own undo.",
    "اتصال‌ها، مقصدها، پورت‌ها و گزینه‌ها. تونل‌های GRE، تونل‌های معکوس و بهینه‌سازی، برگشت جداگانهٔ خودشان را دارند.",
  ],
  histSafety: [
    "A restore saves the current state first, so it can be undone here too.",
    "بازگردانی اول وضعیت فعلی را ذخیره می‌کند؛ پس خودش هم از همین‌جا قابل برگشت است.",
  ],
  histLatest: ["Latest", "آخرین"],
  histSummary: [
    "{n} connections changed · {c} before",
    "{n} اتصال تغییر کرد · {c} قبل از آن",
  ],
  histInvalid: [
    "This restore point cannot be read.",
    "این نقطهٔ بازگردانی خوانا نیست.",
  ],
  histRestore: ["Restore to before this", "برگرداندن به قبل از این تغییر"],
  histRestoreShort: ["Restore", "برگرداندن"],
  histShowAll: ["Show all {n}", "نمایش هر {n} مورد"],
  histShowLess: ["Show less", "نمایش کمتر"],
  histKind_added: ["Added", "اضافه شد"],
  histKind_removed: ["Removed", "حذف شد"],
  histKind_changed: ["Changed", "تغییر کرد"],
  histField_name: ["name", "نام"],
  histField_enabled: ["on/off", "روشن/خاموش"],
  histField_engine: ["engine", "موتور"],
  histField_listen: ["listen address", "آدرس شنود"],
  histField_protocol: ["protocol", "پروتکل"],
  histField_destinations: ["destinations", "مقصدها"],
  histField_strategy: ["balancing", "توزیع بار"],
  histField_routing: ["routing", "مسیریابی"],
  histField_options: ["options", "گزینه‌ها"],
  histEmptyTitle: ["No changes yet", "هنوز تغییری نیست"],
  histEmptyBody: [
    "Restore points appear after the first forwarding change.",
    "نقطه‌های بازگردانی بعد از اولین تغییر در فورواردها نمایش داده می‌شوند.",
  ],
  histRestoreTitle: ["Restore an earlier state", "بازگرداندن وضعیت قبلی"],
  histRestoreBody: [
    "Returns forwarding to how it was before the change at {t}.",
    "فورواردها به وضعیت قبل از تغییرِ {t} برمی‌گردند.",
  ],
  histRestoreChanges: [
    "Restoring changes these connections now:",
    "با بازگردانی، این اتصال‌ها الان تغییر می‌کنند:",
  ],
  histNothing: [
    "The current state already matches this point.",
    "وضعیت فعلی با این نقطه یکی است.",
  ],
  histRestoreWarn: [
    "Rules and relays are reapplied; connections through changed forwards may reconnect.",
    "قوانین و رله‌ها دوباره اعمال می‌شوند؛ اتصال‌هایی که از فورواردهای تغییرکرده عبور می‌کنند ممکن است دوباره وصل شوند.",
  ],
  histRestoreConfirm: ["Restore", "بازگردانی"],

  diagOpen: ["Diagnose", "عیب‌یابی"],
  diagTitle: ["Why isn't it working?", "چرا کار نمی‌کند؟"],
  diagIntro: [
    "A read-only check from this server: nothing is changed.",
    "بررسی فقط‌خواندنی از همین سرور؛ هیچ چیزی تغییر نمی‌کند.",
  ],
  diagRunning: [
    "Checking rules, services, routes and reachability…",
    "در حال بررسی قوانین، سرویس‌ها، مسیرها و دسترسی…",
  ],
  diagProblems: ["Needs attention: {n}", "نیاز به بررسی: {n}"],
  diagAllGood: [
    "Everything this server can check looks fine",
    "هر چیزی که از این سرور قابل بررسی است سالم است",
  ],
  diagAt: ["Checked {t}", "بررسی در {t}"],
  diagLastOutage: ["Last outage started {t}.", "آخرین قطعی از {t} شروع شد."],
  diagOpenOutage: ["Down since {t}.", "از {t} قطع است."],
  diagScope: [
    "The far side's firewall and routes can only be checked from that server; a paired Node reports them on the Nodes page.",
    "فایروال و مسیرهای سمت مقابل فقط از همان سرور قابل بررسی است؛ Node جفت‌شده آن‌ها را در صفحهٔ Nodeها گزارش می‌دهد.",
  ],
  diagAgain: ["Check again", "بررسی دوباره"],
  diagLostNow: ["Now: {a} of {b} packets lost", "الان: {a} از {b} بسته گم شد"],
  diagLostHour: ["Last hour: {p}%", "یک ساعت گذشته: {p}٪"],
  diagStatus_ok: ["OK", "سالم"],
  diagStatus_info: ["Information", "اطلاعات"],
  diagStatus_warn: ["Warning", "هشدار"],
  diagStatus_fail: ["Problem", "مشکل"],
  diag_enabled: ["Connection state", "وضعیت اتصال"],
  diag_forwarding: ["IP forwarding", "فوروارد IP"],
  diag_rules: ["Kernel rules", "قوانین هسته"],
  diag_component: ["Firewall tool", "ابزار فایروال"],
  diag_failover: ["Failover exclusions", "مقصدهای کنارگذاشته‌شده"],
  diag_service: ["Service", "سرویس"],
  diag_listener: ["Listening port", "پورت شنود"],
  diag_conntrack: ["Connection table", "جدول اتصال‌ها"],
  diag_route: ["Route to destination", "مسیر تا مقصد"],
  diag_destination: ["Destination reachability", "دسترسی به مقصد"],
  "diag_destination-ping": ["Destination ping", "ping مقصد"],
  diag_loss: ["Packet loss to the destinations", "افت بسته تا مقصدها"],
  diag_gateway: ["This server's own line", "خط خود این سرور"],
  diag_jitter: ["Steady ping", "ثابت بودن پینگ"],
  diag_interface: ["Tunnel interface", "رابط تونل"],
  "diag_local-address": ["Local address", "آدرس محلی"],
  "diag_inner-address": ["Inner tunnel address", "آدرس داخلی تونل"],
  "diag_rp-filter": ["Reverse-path filter", "فیلتر مسیر برگشت"],
  "diag_gre-input": ["GRE in the input firewall", "GRE در فایروال ورودی"],
  "diag_peer-public": ["Peer server reachability", "دسترسی به سرور مقابل"],
  "diag_peer-inner": ["Reachability through the tunnel", "دسترسی از داخل تونل"],
  diag_entrance: ["Entrance address", "آدرس ورودی"],
  "diag_forward-policy": ["Forward firewall policy", "سیاست فایروال فوروارد"],
  "diag_source-address": [
    "Source address seen by the destination",
    "آدرس مبدأ از دید مقصد",
  ],
  diagFix_entrance: [
    "The listen address is no longer on this server (an IP change?). Edit the connection and choose All local addresses, or the current IP.",
    "آدرس شنود دیگر روی این سرور نیست (آی‌پی عوض شده؟). اتصال را ویرایش کنید و «همهٔ آدرس‌های محلی» یا آی‌پی فعلی را انتخاب کنید.",
  ],
  "diagFix_forward-policy": [
    "Docker or UFW drops forwarded packets and this forward's owned accept is missing. Open Firewall and choose Fix.",
    "Docker یا UFW بسته‌های فورواردی را رد می‌کند و قانون پذیرش این فوروارد وجود ندارد. صفحهٔ فایروال را باز کنید و «رفع» را بزنید.",
  ],
  diagFix_enabled: [
    "Turn the connection on from Connections.",
    "اتصال را از صفحهٔ اتصال‌ها روشن کنید.",
  ],
  diagFix_forwarding: [
    "Kernel forwarding is off. Reapply from Maintenance (refresh) or set net.ipv4.ip_forward=1; IPv6 forwarding is the operator's choice.",
    "فوروارد هسته خاموش است. از نگهداری «تازه‌سازی» را اجرا کنید یا net.ipv4.ip_forward=1 را تنظیم کنید؛ فوروارد IPv6 انتخاب خود شماست.",
  ],
  diagFix_rules: [
    "The rules of this forward are missing; another tool may have flushed the firewall. Run Refresh kernel rules from Maintenance.",
    "قوانین این فوروارد وجود ندارد؛ ممکن است ابزار دیگری فایروال را پاک کرده باشد. از نگهداری «بازاعمال قوانین هسته» را اجرا کنید.",
  ],
  diagFix_component: [
    "Install the firewall tool from Components.",
    "ابزار فایروال را از صفحهٔ اجزا نصب کنید.",
  ],
  diagFix_failover: [
    "Health failover keeps unanswering destinations out of new flows; they return when they recover.",
    "جابه‌جایی خودکار، مقصدهای بی‌پاسخ را از اتصال‌های جدید کنار می‌گذارد و بعد از بهبود برمی‌گرداند.",
  ],
  diagFix_service: [
    "Start or restart it, then check its logs from the row menu.",
    "آن را اجرا یا دوباره راه‌اندازی کنید و لاگ را از منوی همان ردیف ببینید.",
  ],
  diagFix_listener: [
    "Nothing listens on the port: the relay failed to start or another program took the port. Check the logs.",
    "چیزی روی این پورت گوش نمی‌دهد: رله اجرا نشده یا برنامهٔ دیگری پورت را گرفته است. لاگ را بررسی کنید.",
  ],
  diagFix_conntrack: [
    "The connection table is nearly full; new flows are dropped. Apply Connection tracking on Optimization.",
    "جدول اتصال‌ها تقریباً پر است و اتصال‌های جدید رد می‌شوند. گروه «ردیابی اتصال» را در بهینه‌سازی اعمال کنید.",
  ],
  diagFix_route: [
    "There is no usable route to the destination, or it leaves through an interface that is down (a GRE tunnel, for example).",
    "مسیر قابل استفاده‌ای تا مقصد نیست یا از رابطی می‌گذرد که پایین است (مثلاً یک تونل GRE).",
  ],
  diagFix_destination: [
    "The destination does not accept connections from this server: it is down, the port is closed or its firewall blocks this IP.",
    "مقصد از این سرور اتصال نمی‌پذیرد: خاموش است، پورت بسته است یا فایروالش آی‌پی این سرور را مسدود کرده است.",
  ],
  "diagFix_destination-ping": [
    "UDP cannot be probed reliably; the destination does not answer ping, which some servers block on purpose.",
    "UDP قابل بررسی دقیق نیست؛ مقصد به ping پاسخ نمی‌دهد که بعضی سرورها عمداً مسدود می‌کنند.",
  ],
  diagFix_loss: [
    "The connection works but loses packets, which slows downloads and breaks up calls. When this server's own line below loses packets too, start there; otherwise try another method in the Tunnel Lab.",
    "اتصال کار می‌کند ولی بسته گم می‌کند؛ دانلود کند و تماس قطع‌ووصل می‌شود. اگر «خط خود این سرور» هم افت دارد، اول سراغ آن بروید؛ وگرنه روش دیگری را در آزمایشگاه تونل امتحان کنید.",
  ],
  diagFix_gateway: [
    "Packets are lost before they leave the datacenter. A full port, an overloaded host or a network card with one queue is the usual cause: ask the provider, or move some connections to a second server.",
    "بسته‌ها پیش از خروج از دیتاسنتر گم می‌شوند. معمولاً پورت پر، میزبان شلوغ یا کارت شبکهٔ تک‌صفی علت آن است: از دیتاسنتر پیگیری کنید یا بخشی از اتصال‌ها را به سرور دوم ببرید.",
  ],
  diagFix_jitter: [
    "The ping changes a lot from one check to the next. Calls and games suffer first; a congested line is the usual cause.",
    "پینگ از یک بررسی تا بررسی بعدی زیاد عوض می‌شود. تماس و بازی زودتر آسیب می‌بینند؛ معمولاً خط شلوغ علت آن است.",
  ],
  diagFix_interface: [
    "The tunnel interface is missing or down. Restart the GRE service from the row menu.",
    "رابط تونل وجود ندارد یا پایین است. سرویس GRE را از منوی همان ردیف دوباره راه‌اندازی کنید.",
  ],
  "diagFix_local-address": [
    "The tunnel's local address is no longer on this server (an IP change?). Recreate the tunnel with the current address.",
    "آدرس محلی تونل دیگر روی این سرور نیست (آی‌پی عوض شده؟). تونل را با آدرس فعلی دوباره بسازید.",
  ],
  "diagFix_inner-address": [
    "The inner address is missing. Restart the GRE service.",
    "آدرس داخلی تنظیم نشده است. سرویس GRE را دوباره راه‌اندازی کنید.",
  ],
  "diagFix_rp-filter": [
    "Strict reverse-path filtering can drop tunnel traffic. Apply Tunnels & routing on Optimization (loose mode).",
    "فیلتر سخت‌گیرانهٔ مسیر برگشت ممکن است ترافیک تونل را رد کند. گروه «تونل و مسیریابی» را در بهینه‌سازی اعمال کنید.",
  ],
  "diagFix_gre-input": [
    "The input policy drops packets and no rule accepts GRE (protocol 47). Allow protocol 47 from the peer, here and in the provider's firewall.",
    "سیاست ورودی بسته‌ها را رد می‌کند و هیچ قانونی GRE ‏(پروتکل 47) را نمی‌پذیرد. پروتکل 47 را از سرور مقابل، هم اینجا و هم در فایروال ارائه‌دهنده، مجاز کنید.",
  ],
  "diagFix_peer-public": [
    "The peer server does not answer ping. It may be down, or it blocks ICMP (then this check alone proves little).",
    "سرور مقابل به ping پاسخ نمی‌دهد. ممکن است خاموش باشد یا ICMP را مسدود کرده باشد (در این صورت این بررسی به‌تنهایی چیزی را ثابت نمی‌کند).",
  ],
  "diagFix_peer-inner": [
    "The peer answers on its public address but not through the tunnel: GRE (protocol 47) is blocked on the way or the far side's tunnel is down. Check it from that server.",
    "سمت مقابل روی آدرس عمومی پاسخ می‌دهد ولی از داخل تونل نه: GRE ‏(پروتکل 47) در مسیر مسدود است یا تونل سمت مقابل پایین است. آن را از همان سرور بررسی کنید.",
  ],

  snapTab: ["Schedule", "زمان‌بندی"],
  snapTitle: ["Scheduled backups", "پشتیبان‌گیری زمان‌بندی‌شده"],
  snapIntro: [
    "Saves a recovery snapshot on this server on a schedule. Download any snapshot as a password-protected backup to keep it off the server.",
    "طبق زمان‌بندی، یک نسخهٔ بازیابی روی همین سرور ذخیره می‌کند. هر نسخه را می‌توانید به‌صورت پشتیبان رمزدار دانلود کنید تا بیرون از سرور هم نگه دارید.",
  ],
  snapNext: ["Next", "نوبت بعد"],
  snapLast: ["Last", "آخرین"],
  snapStored: ["Stored", "ذخیره‌شده"],
  snapOff: ["Off", "خاموش"],
  snapLastError: [
    "The last snapshot failed: {e}",
    "آخرین نسخه ناموفق بود: {e}",
  ],
  snapEnable: ["Back up on a schedule", "پشتیبان‌گیری طبق زمان‌بندی"],
  snapEnableHelp: [
    "Times use the maintenance time zone ({zone}).",
    "زمان‌ها بر اساس منطقهٔ زمانی نگهداری ({zone}) هستند.",
  ],
  snapFrequency: ["Frequency", "تکرار"],
  snapDaily: ["Daily", "روزانه"],
  snapWeekly: ["Weekly", "هفتگی"],
  snapWeekday: ["Day", "روز"],
  snapTime: ["Time", "ساعت"],
  snapKeep: ["Keep newest", "تعداد نگه‌داری"],
  snapPrivacy: [
    "Snapshots hold reverse-tunnel secrets; they are stored root-only and never leave the server unless you download one.",
    "نسخه‌ها شامل رمزهای تونل معکوس هستند؛ فقط با دسترسی root ذخیره می‌شوند و تا خودتان دانلود نکنید از سرور خارج نمی‌شوند.",
  ],
  snapRunNow: ["Back up now", "همین حالا پشتیبان بگیر"],
  snapSave: ["Save schedule", "ذخیرهٔ زمان‌بندی"],
  snapList: ["Snapshots on this server", "نسخه‌های روی این سرور"],
  snapEmpty: ["No snapshots yet.", "هنوز نسخه‌ای نیست."],
  snapItem: [
    "{c} connections · {r} resources · {size}",
    "{c} اتصال · {r} منبع · {size}",
  ],
  snapDownload: ["Download", "دانلود"],
  snapDownloadTitle: ["Download snapshot", "دانلود نسخه"],
  snapDownloadBody: [
    "The snapshot is encrypted with this password into a .gtm-backup file; restore it on a fresh installation from Backups → Restore.",
    "نسخه با این رمز در قالب فایل ‎.gtm-backup رمزگذاری می‌شود؛ روی نصب تازه از پشتیبان‌گیری ← بازیابی برگردانده می‌شود.",
  ],
  snapDeleteTitle: ["Delete snapshot?", "نسخه حذف شود؟"],
  snapDeleteBody: [
    "The file is removed from this server.",
    "فایل از این سرور حذف می‌شود.",
  ],

  promTitle: ["Metrics export (Prometheus)", "خروجی متریک (Prometheus)"],
  promIntro: [
    "A read-only /metrics address for Prometheus or Grafana Agent: tunnel status, latency, uptime, traffic, CPU, memory and the connection table. Useful for long-term charts and alerts across many servers.",
    "یک آدرس فقط‌خواندنی ‎/metrics برای Prometheus یا Grafana Agent: وضعیت تونل‌ها، تأخیر، زمان کارکرد، ترافیک، CPU، حافظه و جدول اتصال. برای نمودار بلندمدت و هشدار روی چند سرور کاربرد دارد.",
  ],
  promEnable: ["Enable /metrics", "فعال کردن ‎/metrics"],
  promEnableHelp: [
    "Off by default. Scrapers need the bearer token; nothing else is exposed.",
    "به‌طور پیش‌فرض خاموش است. جمع‌کننده به توکن نیاز دارد و چیز دیگری در دسترس قرار نمی‌گیرد.",
  ],
  promBusy: ["Saving…", "در حال ذخیره…"],
  promTokenOnce: [
    "Copy the token now — it is shown only once",
    "توکن را همین حالا کپی کنید؛ فقط یک بار نمایش داده می‌شود",
  ],
  promEndpoint: ["Scrape address:", "آدرس جمع‌آوری:"],
  promRotate: ["New token", "توکن جدید"],
  promRotateHelp: [
    "A new token replaces the old one at once.",
    "توکن جدید فوراً جای قبلی را می‌گیرد.",
  ],
  promHttpWarn: [
    "This panel uses HTTP: the token travels unencrypted. Scrape over a private network or enable HTTPS.",
    "این پنل با HTTP کار می‌کند و توکن بدون رمزگذاری منتقل می‌شود. از شبکهٔ خصوصی استفاده کنید یا HTTPS را فعال کنید.",
  ],
} satisfies Messages;
