// Connection editor: steps, port ranges and mapping, domain destinations,
// health and protection, the route map and drag-and-drop ordering.
import type { Messages } from "./types.ts";

export const forwarding = {
  sourcePool: ["SNAT address pool", "استخر آدرس‌های SNAT"],
  sourcePoolHelp: [
    "Rotate this server’s source IPv4 for new flows to each destination. The VPN exit seen by sites is unchanged by this setting.",
    "برای اتصال‌های جدید به هر مقصد، آی‌پی مبدأ این سرور به‌نوبت انتخاب می‌شود. این تنظیم به‌خودی‌خود آی‌پی خروجی VPN را برای سایت‌ها عوض نمی‌کند.",
  ],
  sourcePick: [
    "Select outgoing IPv4 addresses",
    "آدرس‌های IPv4 خروجی را انتخاب کنید",
  ],
  sourceVerify: [
    "All addresses must belong to the outgoing interface for every destination. Check provider routing and allowlists first.",
    "همهٔ آدرس‌ها باید روی رابط خروجی تمام مقصدها باشند. ابتدا مسیریابی ارائه‌دهنده و فهرست مجاز مقصدها را بررسی کنید.",
  ],
  sourceMissing: ["Missing from inventory", "در فهرست سرور نیست"],
  engNote_sourceLost: [
    "Changing engine removes the SNAT pool.",
    "با تغییر موتور، استخر SNAT حذف می‌شود.",
  ],
  poolCapacity: ["Remembered IPs", "ظرفیت حافظهٔ آی‌پی"],
  poolCapacityHelp: [
    "A larger limit can use more kernel memory. Changing the limit resets this listener’s saved choices.",
    "سقف بالاتر می‌تواند حافظهٔ بیشتری از هسته بگیرد. تغییر ظرفیت، انتخاب‌های ذخیره‌شدهٔ این ورودی را پاک می‌کند.",
  ],
  poolBind: ["Bind address", "آدرس ورودی"],
  poolPorts: ["Listen ports", "پورت‌های ورودی"],
  poolInterface: ["Interface", "رابط شبکه"],
  poolImpact: ["Impact on this listener", "اثر تغییرات روی این ورودی"],
  poolTo: ["to", "به"],
  poolAdded: ["Added", "افزوده می‌شود"],
  poolRemoved: ["Removed", "حذف می‌شود"],
  poolReordered: [
    "The destination order has changed.",
    "ترتیب مقصدها تغییر کرده است.",
  ],
  poolRetain: [
    "Choices for eligible destinations are kept. Only choices for destinations leaving rotation are removed.",
    "انتخاب‌های مقصدهای مجاز حفظ می‌شوند. فقط انتخاب‌های مقصدهایی که از مدار خارج می‌شوند پاک خواهند شد.",
  ],
  poolReset: [
    "This change can reset remembered IPs. New connections may get a different exit.",
    "این تغییر می‌تواند حافظهٔ آی‌پی را پاک کند. اتصال‌های جدید ممکن است خروجی دیگری بگیرند.",
  ],
  poolUnchanged: [
    "No forwarding change detected. Saving an identical rule skips reapply and preserves counters. Health settings are separate.",
    "تغییری در هدایت ترافیک دیده نشد. ذخیرهٔ قانون یکسان، شمارنده‌ها را حفظ می‌کند و قوانین را دوباره اعمال نمی‌کند. تنظیمات سلامت جداگانه ذخیره می‌شوند.",
  ],
  poolDisruptive: [
    "Some open connections may lose their route. Drain a destination before removing or stopping it.",
    "ممکن است بعضی اتصال‌های باز قطع شوند. پیش از توقف یا حذف مقصد، آن را در حالت تخلیه بگذارید.",
  ],
  poolNewOnly: [
    "Existing NAT mappings normally continue. Reapplying rules resets their counters and affects the next selections.",
    "نگاشت‌های فعلی NAT معمولاً ادامه پیدا می‌کنند. اعمال دوباره، شمارنده‌های قوانین را صفر می‌کند و بر انتخاب‌های بعدی اثر می‌گذارد.",
  ],
  nftMemory: ["Remember each source IP", "ماندگاری زمان‌دار آی‌پی مبدأ"],
  nftMemoryHelp: [
    "The first connection chooses an exit. New connections from that IP share it on this listener.",
    "اولین اتصال مقصد را انتخاب می‌کند. اتصال‌های جدید از همان آی‌پی روی این ورودی، همان مقصد را می‌گیرند.",
  ],
  nftDuration: ["Remember for", "مدت ماندگاری"],
  nftCustom: ["Custom duration", "زمان دلخواه"],
  nftCapacity: [
    "Each rule remembers up to 131072 source IPs by default. When full, new sources can still connect but may use different exits.",
    "هر قانون به‌صورت پیش‌فرض تا 131072 آی‌پی مبدأ را نگه می‌دارد. اگر حافظه پر شود، مبدأهای جدید همچنان وصل می‌شوند ولی ممکن است خروجی متفاوت بگیرند.",
  ],
  nftRenew: [
    "Each new flow restarts the timer. Failover forgets only destinations leaving rotation. Expiry allows a fresh choice and keeps open flows on their route.",
    "هر اتصال جدید زمان را از نو شروع می‌کند. در جایگزینی خودکار فقط انتخاب‌های مقصدهای خارج‌شده از مدار پاک می‌شوند. انقضا انتخاب تازه را ممکن می‌کند و مسیر اتصال‌های باز را تغییر نمی‌دهد.",
  ],
  nftDays: ["{n} d", "{n} روز"],
  nftHours: ["{n} h", "{n} ساعت"],
  nftMinutes: ["{n} min", "{n} دقیقه"],
  nftSeconds: ["{n} s", "{n} ثانیه"],
  nftTTLRange: [
    "Duration in seconds (5–604800)",
    "زمان به ثانیه (5 تا 604800)",
  ],
  nftMakePrimary: ["Make primary", "تعیین به‌عنوان اصلی"],
  nftMakeBackup: ["Make backup", "تعیین به‌عنوان پشتیبان"],
  nftResetRoles: ["Make all primary", "همه را اصلی کن"],
  nftPrimaryRequired: [
    "Keep at least one primary destination.",
    "حداقل یک مقصد را اصلی نگه دارید.",
  ],
  nftOrderHelp: [
    "Use ⋯ to assign backups. Moving a destination keeps its role.",
    "از منوی ⋯ پشتیبان تعیین کنید. با جابه‌جایی مقصد، نقش آن حفظ می‌شود.",
  ],
  nftEditHelp: [
    "Select a destination to edit it. Use the handle or ⋯ to reorder.",
    "برای ویرایش، روی مقصد بزنید. با دستگیره یا منوی ⋯ ترتیب را عوض کنید.",
  ],
  nftBackupHelp: [
    "Backups take new flows only when no primary is available. Enable automatic failover to respond to outages.",
    "پشتیبان‌ها فقط وقتی اتصال جدید می‌گیرند که هیچ مقصد اصلی در مدار نباشد. برای واکنش به قطعی، جایگزینی خودکار را روشن کنید.",
  ],
  nftAutomatic: [
    "If all primaries leave rotation, available backups share new flows. The first primary to return takes new flows again.",
    "اگر همهٔ مقصدهای اصلی از مدار خارج شوند، اتصال‌های جدید بین پشتیبان‌های در دسترس تقسیم می‌شوند. با بازگشت اولین مقصد اصلی، اتصال‌های جدید به آن می‌روند.",
  ],
  nftBackupOnly: [
    "All primaries are under maintenance. New flows go to backups.",
    "همهٔ مقصدهای اصلی در حال تعمیرند. اتصال‌های جدید به پشتیبان‌ها می‌روند.",
  ],
  nftNoSpare: [
    "All backups are under maintenance. None can take over.",
    "همهٔ پشتیبان‌ها در حال تعمیرند و امکان جایگزینی ندارند.",
  ],
  nftManual: [
    "Automatic failover is off. An outage alone will not activate backups. You can still drain the primaries manually.",
    "جایگزینی خودکار خاموش است. با قطعی، پشتیبان فعال نمی‌شود. می‌توانید مقصدهای اصلی را دستی از مدار خارج کنید.",
  ],
  stable: ["Stable source IP affinity", "ثبات پایدار آی‌پی مبدأ"],
  stable64: ["Stable IPv6 affinity (/64)", "ثبات پایدار پیشوند IPv6 (/64)"],
  stableTitle: [
    "Keep unaffected sources on their exit",
    "ثبات مسیر هنگام تغییر مقصدها",
  ],
  stableBody: [
    "Reordering keeps every assignment. Removing an exit only redirects its share of new flows. IPv6 uses the full address.",
    "با تغییر ترتیب، مسیرها ثابت می‌مانند. با حذف یک مقصد، فقط اتصال‌های جدید مربوط به سهم همان مقصد جابه‌جا می‌شوند. در IPv6 آدرس کامل ملاک است.",
  ],
  stablePrefixBody: [
    "All sources in the same IPv6 /64 share an exit, even after an address change within that prefix. This can group several users.",
    "همهٔ آدرس‌های یک پیشوند /64 از یک مقصد استفاده می‌کنند، حتی اگر بخش پایانی آدرس تغییر کند. ممکن است چند کاربر یک خروجی داشته باشند.",
  ],
  affinityTitle: ["Planned distribution", "توزیع پیش‌بینی‌شده"],
  affinityChange: [
    "Hash space changing destination",
    "سهم مسیرهایی که تغییر می‌کنند",
  ],
  affinityIPChange: [
    "Of all buckets, those changing IP",
    "سهم کل بخش‌ها با تغییر آی‌پی مقصد",
  ],
  affinityPorts: [
    "The highest configured port weight in each role sets the IP share. Healthy ports split it by weight. Losing one port keeps the same IP while another eligible port remains.",
    "بیشترین وزن پورت‌های تعریف‌شده در هر نقش، سهم آی‌پی را تعیین می‌کند. پورت‌های سالم این سهم را به نسبت وزن تقسیم می‌کنند. تا وقتی پورت مجاز دیگری باقی بماند، قطع یک پورت آی‌پی را عوض نمی‌کند.",
  ],
  affinityScope: [
    "Based on 4096 buckets for new flows, assuming all active targets are healthy. This does not count users or traffic.",
    "بر اساس 4096 بخش هش برای اتصال‌های جدید، با فرض سلامت مقصدهای فعال. درصد کاربران یا حجم ترافیک را نشان نمی‌دهد.",
  ],
  affinitySwitch: [
    "Changing the method can send new flows to a different exit while existing ones keep their mapping.",
    "با تغییر روش، اتصال‌های جدید ممکن است از خروجی دیگری عبور کنند. نگاشت اتصال‌های قبلی حفظ می‌شود.",
  ],
  affinityUnavailable: [
    "The preview needs literal IPs and one valid port mapping per destination.",
    "برای پیش‌نمایش، آی‌پی مستقیم و یک نگاشت پورت معتبر برای هر مقصد لازم است.",
  ],
  affinityShares: ["View each destination’s share", "مشاهدهٔ سهم هر مقصد"],
  affinityZero: [
    "A target received no buckets. Increase its weight to give it traffic.",
    "سهم یک مقصد صفر است. برای دریافت ترافیک وزن آن را بیشتر کنید.",
  ],
  targetDrainAction: [
    "Drain · keep existing flows",
    "تخلیه و حفظ اتصال‌های باز",
  ],
  targetStopAction: ["Block destination traffic", "توقف فوری ترافیک مقصد"],
  targetResume: ["Return to service", "بازگرداندن به مدار"],
  targetRestoreAll: ["Activate all destinations", "فعال‌سازی همهٔ مقصدها"],
  targetDraining: ["Draining", "در حال تخلیه"],
  targetStopped: ["Paused", "متوقف"],
  targetDrainHelp: [
    "Draining keeps existing mappings. New flows skip this destination until you reactivate it.",
    "در تخلیه، نگاشت اتصال‌های قبلی حفظ می‌شود. تا زمان فعال‌سازی دوباره، اتصال جدید به این مقصد نمی‌رود.",
  ],
  targetStopHelp: [
    "Saving blocks existing traffic to paused destinations too. Clients may need to reconnect.",
    "با ذخیره، ترافیک اتصال‌های بازِ مقصدهای متوقف هم مسدود می‌شود. ممکن است کاربران مجبور به اتصال مجدد شوند.",
  ],
  safeRetryFailed: [
    "Automatic revert needs attention. Check the error and retry, or keep the change explicitly.",
    "بازگردانی خودکار نیاز به بررسی دارد. خطا را بررسی و دوباره تلاش کنید، یا تغییر را صریحاً نگه دارید.",
  ],
  savedDNSPolicyFailed: [
    "The connection was saved, but some DNS settings could not be applied. Reopen the connection to review them; do not create it again.",
    "اتصال ذخیره شد، اما بعضی تنظیمات DNS اعمال نشد. برای بررسی، همان اتصال را دوباره باز کنید و اتصال تکراری نسازید.",
  ],
  stepEntrance: ["Entrance", "ورودی"],
  stepDestinations: ["Destinations", "مقصدها"],
  stepProtection: ["Protection & review", "محافظت و بازبینی"],
  next: ["Next", "بعدی"],
  duplicateConnection: ["Duplicate connection", "تکثیر اتصال"],
  duplicate: ["Duplicate", "تکثیر"],
  advancedOptions: [
    "Advanced: listen address, limits and routing",
    "پیشرفته: آدرس شنود، محدودیت‌ها و مسیریابی",
  ],

  portsHelpKernel: [
    "Ports and ranges separated by commas. A range such as 2000-2999 (up to 4096 ports) is one kernel rule, so large ranges stay fast.",
    "پورت‌ها و بازه‌ها را با کاما جدا کنید. بازه‌ای مثل 2000-2999 (تا 4096 پورت) فقط یک قانون کرنل است و بازه‌های بزرگ هم سریع می‌مانند.",
  ],
  portsSummary: ["{n} ports · {r} connections", "{n} پورت · {r} اتصال"],
  portsSummaryKernel: [
    "{n} ports · {r} kernel rules",
    "{n} پورت · {r} قانون کرنل",
  ],
  portsError_empty: [
    "Enter a port, a list or a range.",
    "یک پورت، فهرست یا بازه وارد کنید.",
  ],
  portsError_invalid: [
    "Use ports 1–65535 and ascending ranges such as 2000-2999 (at most 4096 ports).",
    "از پورت‌های 1 تا 65535 و بازه‌های صعودی مثل 2000-2999 (حداکثر 4096 پورت) استفاده کنید.",
  ],
  portsError_overlap: ["These ranges overlap.", "این بازه‌ها هم‌پوشانی دارند."],
  portsError_tooMany: [
    "Use at most 32 ports or ranges at once.",
    "در هر بار حداکثر 32 پورت یا بازه.",
  ],
  portsError_relayRange: [
    "This engine opens one listener per port: use ranges of up to 32 ports, or nftables/iptables for larger ones.",
    "این موتور برای هر پورت یک شنونده باز می‌کند: بازه تا 32 پورت، یا برای بازه‌های بزرگ‌تر nftables/iptables.",
  ],
  portsError_mapCount: [
    "Enter as many remote ports or ranges as local ones, in the same order.",
    "به همان تعداد و ترتیب پورت‌ها و بازه‌های محلی، پورت یا بازهٔ مقصد وارد کنید.",
  ],
  portsError_mapSize: [
    "Each remote range must be the same size as its local range (or one port).",
    "هر بازهٔ مقصد باید هم‌اندازهٔ بازهٔ محلی‌اش باشد (یا یک پورت).",
  ],
  portMapping: ["Remote ports", "پورت‌های مقصد"],
  portMappingHelp: [
    "How the incoming ports reach the destination. Same port keeps each number; one port sends all of them to the destination port; mapped pairs them in order, such as 2000-2999 → 3000-3999.",
    "پورت‌های ورودی چطور به مقصد برسند. «همان پورت» هر شماره را حفظ می‌کند؛ «یک پورت» همه را به پورت مقصد می‌فرستد؛ «نگاشت» آن‌ها را به ترتیب جفت می‌کند، مثل 2000-2999 → 3000-3999.",
  ],
  portModeSame: ["Same port", "همان پورت"],
  portModeSameHelp: [
    "2000 → 2000, 2001 → 2001 …",
    "2000 → 2000، 2001 → 2001 …",
  ],
  portModeSameShort: ["same as incoming", "همان پورت ورودی"],
  portModeOne: ["One port", "یک پورت"],
  portModeOneHelp: ["All to the destination port", "همه به پورت مقصد"],
  portModeOneShort: ["destination port", "پورت مقصد"],
  portModeMap: ["Mapped", "نگاشت"],
  portModeMapHelp: ["2000-2999 → 3000-3999", "2000-2999 → 3000-3999"],
  portModeMapNft: [
    "Mapping to other port numbers needs nftables; iptables keeps the same ports or sends all to one.",
    "نگاشت به شماره‌های دیگر به nftables نیاز دارد؛ iptables همان پورت را نگه می‌دارد یا همه را به یک پورت می‌فرستد.",
  ],
  remotePorts: ["Remote ports (same order)", "پورت‌های مقصد (به همان ترتیب)"],
  remotePortsHelp: [
    "One entry per local port or range, each the same size. A single port receives the whole range.",
    "برای هر پورت یا بازهٔ محلی یک مورد، با همان اندازه. یک پورت تکی کل بازه را دریافت می‌کند.",
  ],
  portMappingPreview: ["Mapping preview", "پیش‌نمایش نگاشت"],

  remoteAddress: ["Address or domain", "آدرس یا دامنه"],
  targetPriority: [
    "Order: the first destination is the primary one",
    "ترتیب: مقصد اول، مقصد اصلی است",
  ],
  targetOrderHelp: [
    "Tap a destination to edit it. Drag the handle or use ⋯ to reorder; with primary + backup the first one is the primary and the order is the failover priority.",
    "برای ویرایش، روی مقصد بزنید. برای تغییر ترتیب، دستگیره را بکشید یا از ⋯ استفاده کنید؛ در حالت اصلی و پشتیبان، مقصد اول اصلی است و ترتیب، اولویت جایگزینی است.",
  ],
  dnsChecking: ["Checking the domain…", "در حال بررسی دامنه…"],
  dnsNoAddress: [
    "This domain has no usable address right now.",
    "این دامنه الان آدرس قابل‌استفاده‌ای ندارد.",
  ],
  dnsNoAddressBlock: [
    "A domain destination does not resolve. Fix it or wait until it does.",
    "یکی از دامنه‌های مقصد resolve نمی‌شود. آن را اصلاح کنید یا صبر کنید تا در دسترس شود.",
  ],
  dnsResolves: ["Resolves to {n}:", "به {n} آدرس می‌رسد:"],
  dnsRefresh: ["Check the domain", "بررسی دوبارهٔ دامنه"],
  dnsRefreshHelp: [
    "The server looks the domain up again on this schedule and updates the rules only when an address changes. Following the TTL checks when the domain's answer expires (1–15 minutes; 5 while the TTL is unknown). If a lookup fails, the last addresses keep working.",
    "سرور در این فاصله دامنه را دوباره بررسی می‌کند و فقط وقتی آدرس عوض شود قوانین را به‌روز می‌کند. با گزینهٔ TTL، بررسی وقتی انجام می‌شود که اعتبار جواب دامنه تمام شود (1 تا 15 دقیقه؛ تا وقتی TTL معلوم نیست، 5 دقیقه). اگر بررسی ناموفق باشد، آخرین آدرس‌ها کار می‌کنند.",
  ],
  dnsEvery: ["Every {n} min", "هر {n} دقیقه"],
  dnsEveryAuto: ["Follow the TTL", "بر اساس TTL"],
  dnsEveryAutoNow: [
    "Follow the TTL (now every {n} min)",
    "بر اساس TTL (الان هر {n} دقیقه)",
  ],
  dnsMode: ["With several addresses", "با چند آدرس"],
  dnsModeHelp: [
    "All: every address receives traffic (balancing and failover apply). First: one stable address.",
    "همه: هر آدرس ترافیک می‌گیرد (توزیع بار و جایگزینی خودکار اعمال می‌شود). اولی: یک آدرس ثابت.",
  ],
  dnsModeAll: ["All as destinations", "همه به‌عنوان مقصد"],
  dnsModeFirst: ["Only the first address", "فقط آدرس اول"],

  protectTitle: ["Health and protection", "سلامت و محافظت"],
  protectHelp: [
    "Choose how this server monitors the connection.",
    "روش پایش این اتصال را روی سرور تعیین کنید.",
  ],
  protectAdvanced: ["Health settings", "تنظیمات سلامت"],
  protectHealthOff: [
    "Health checks are off on this server",
    "بررسی سلامت روی این سرور خاموش است",
  ],
  protectHealthOffHelp: [
    "Enable server health checks to monitor this connection.",
    "برای پایش این اتصال، بررسی سلامت سرور را روشن کنید.",
  ],
  protectTurnOn: ["Turn on health checks", "روشن کردن بررسی سلامت"],
  protectMonitor: ["Monitor this connection", "پایش این اتصال"],
  protectMonitorHelp: [
    "Every {s} s; down after {n} failures in a row",
    "هر {s} ثانیه؛ بعد از {n} خطای پشت‌سرهم قطع اعلام می‌شود",
  ],
  protectMonitorHelpShort: [
    "Uptime, latency and outages on the Health page",
    "زمان دسترسی، تأخیر و قطعی‌ها در صفحهٔ سلامت",
  ],
  protectFailover: ["Automatic failover", "جایگزینی خودکار"],
  protectFailoverHelp: [
    "If a destination fails, new connections go to the remaining healthy destinations.",
    "اگر مقصدی قطع شود، اتصال‌های جدید به مقصدهای سالم می‌روند.",
  ],
  probeInterval: ["Check interval", "فاصلهٔ بررسی"],
  probeSeconds: ["{s} s", "{s} ثانیه"],
  probeFailures: ["Failures in a row to remove", "خطای پیاپی تا خروج"],
  probeSuccesses: ["Passes in a row to restore", "موفقیت پیاپی تا بازگشت"],
  protectNoConntrack: [
    "The conntrack tool is missing. New connections can switch, but old mappings must expire on their own.",
    "ابزار conntrack نصب نیست. اتصال‌های جدید به مقصد سالم می‌روند، اما نگاشت‌های قبلی تا پایان اعتبارشان باقی می‌مانند.",
  ],
  protectFailoverNeeds: [
    "Needs two or more destinations",
    "به دو مقصد یا بیشتر نیاز دارد",
  ],
  protectFailoverRelay: [
    "HAProxy fails over with its own checks (Primary / backup); Realm does not fail over",
    "HAProxy با بررسی‌های خودش جایگزین می‌کند (اصلی / پشتیبان)؛ Realm جایگزینی ندارد",
  ],
  protectNotify: ["Notify me", "به من خبر بده"],
  protectNotifyHelp: [
    "Outages go to your webhook and Telegram (always in the panel)",
    "قطعی‌ها به وب‌هوک و تلگرام شما می‌رود (همیشه در پنل)",
  ],
  safeApply: ["Safe apply", "اعمال امن"],
  safeApplyHelp: [
    "Useful when you change the connection you are using right now (for example SSH through this tunnel): if you do not confirm in time, the previous configuration comes back by itself.",
    "وقتی اتصالی را تغییر می‌دهید که همین الان از آن استفاده می‌کنید (مثلاً SSH از همین تونل) مفید است: اگر به‌موقع تأیید نکنید، پیکربندی قبلی خودکار برمی‌گردد.",
  ],
  safeApplyOff: ["Off", "خاموش"],
  safeApplyMinutes: [
    "Revert in {n} min unless confirmed",
    "برگشت بعد از {n} دقیقه، مگر تأیید شود",
  ],

  routeMap: ["Route map", "نقشهٔ مسیر"],
  routeClients: ["Clients reach", "کاربران وصل می‌شوند به"],
  routePorts: ["{n} ports · {r} rules", "{n} پورت · {r} قانون"],
  routeMapped: ["mapped", "نگاشت‌شده"],
  routeResolving: ["resolving…", "در حال resolve…"],
  routeMonitored: ["Monitored", "پایش می‌شود"],
  routeNotMonitored: ["Not monitored", "پایش نمی‌شود"],

  dragHandle: ["Move", "جابه‌جایی"],
  dragInstructions: [
    "Drag the handle with the mouse or a finger, or press and hold a row on a touch screen. With the keyboard, focus the handle and use the arrow keys to move one place.",
    "دستگیره را با ماوس یا انگشت بکشید، یا در صفحهٔ لمسی انگشت را روی ردیف نگه دارید. با صفحه‌کلید روی دستگیره فوکوس کنید و با کلیدهای جهت یک جایگاه جابه‌جا کنید.",
  ],
  dragPicked: ["Picked up item {n}.", "مورد {n} برداشته شد."],
  dragOver: ["Over position {n}.", "روی جایگاه {n}."],
  dragDropped: ["Dropped at position {n}.", "در جایگاه {n} رها شد."],
  dragCancelled: ["Move cancelled.", "جابه‌جایی لغو شد."],
  overviewBlockStatus: [
    "Live status and attention",
    "وضعیت زنده و موارد نیازمند توجه",
  ],
  id: ["Tunnel ID", "شناسهٔ تونل"],
  remote: ["Other server's IP", "آی‌پی سرور دیگر"],
  orderSaveFailed: [
    "The new order could not be saved: {e}",
    "ترتیب جدید ذخیره نشد: {e}",
  ],
  // Connection form sections, method cards and field errors.
  nextStep: ["Next: {step}", "بعدی: {step}"],
  sectionMethod: ["Method", "روش انتقال"],
  sectionMethodHelp: [
    "What carries the traffic on this server.",
    "چه چیزی ترافیک را روی این سرور جابه‌جا می‌کند.",
  ],
  engineBlurb_nftables: [
    "In the kernel; fastest path and large port ranges.",
    "در کرنل؛ سریع‌ترین مسیر و بازه‌های بزرگ پورت.",
  ],
  engineBlurb_iptables: [
    "In the kernel; for servers that use iptables.",
    "در کرنل؛ برای سرورهایی که iptables دارند.",
  ],
  engineBlurb_haproxy: [
    "TCP proxy with health checks and graceful reloads.",
    "پراکسی TCP با بررسی سلامت و بارگذاری بدون قطعی.",
  ],
  engineBlurb_realm: [
    "Light relay for TCP and UDP.",
    "رلهٔ سبک برای TCP و UDP.",
  ],
  sectionEntranceHelp: [
    "The ports clients connect to on this server.",
    "کاربران به کدام پورت‌های این سرور وصل می‌شوند.",
  ],
  protocolFixed: [
    "{engine} carries {p} only.",
    "{engine} فقط {p} را منتقل می‌کند.",
  ],
  sectionIdentity: ["Name and start", "نام و اجرا"],
  sectionIdentityHelp: [
    "All optional; the defaults suit most connections.",
    "همه اختیاری‌اند؛ پیش‌فرض‌ها برای بیشتر اتصال‌ها مناسب‌اند.",
  ],
  sectionTargetsHelp: [
    "The servers this connection sends traffic to.",
    "سرورهایی که این اتصال ترافیک را به آن‌ها می‌فرستد.",
  ],
  sectionSpread: ["Traffic spread", "تقسیم ترافیک"],
  sectionSpreadHelp: [
    "How new connections are shared and how often domains are looked up.",
    "اتصال‌های جدید چطور تقسیم شوند و دامنه‌ها هر چند وقت بررسی شوند.",
  ],
  spreadWeightHelp: [
    "Weights set relative shares. Actual bandwidth can vary.",
    "وزن‌ها سهم نسبی مقصدها را تعیین می‌کنند. مصرف پهنای باند می‌تواند متفاوت باشد.",
  ],
  spreadFlowTitle: ["Exit IPs may vary", "ممکن است آی‌پی خروجی متفاوت باشد"],
  spreadFlowBody: [
    "Each new connection gets its own destination. If the exits have different IPs, two apps on the same VPN can show different addresses.",
    "مقصد هر اتصال جدید جداگانه انتخاب می‌شود. اگر آی‌پی خروجی سرورها متفاوت باشد، دو برنامه روی یک VPN ممکن است آی‌پی‌های متفاوتی ببینند.",
  ],
  spreadSourceTitle: [
    "Same source IP, same destination",
    "یک مقصد برای هر آی‌پی مبدأ",
  ],
  spreadSourceBody: [
    "Reconnecting with the same source IP keeps the destination. Changing the active list, its order or weights can redirect new connections.",
    "با همان آی‌پی مبدأ، پس از اتصال دوباره هم به همان مقصد می‌روید. تغییر فهرست مقصدهای فعال، ترتیب یا وزن آن‌ها می‌تواند مسیر اتصال‌های جدید را عوض کند.",
  ],
  spreadUseSource: ["Use source IP affinity", "انتخاب ثبات بر اساس آی‌پی مبدأ"],
  sectionReview: ["Review", "بازبینی"],
  sectionReviewHelp: [
    "One look before saving.",
    "پیش از ذخیره یک بار نگاه کنید.",
  ],
  routeNoPorts: ["No port yet", "هنوز پورتی وارد نشده"],
  destinationsCount: ["Destinations: {n}", "{n} مقصد"],
  fieldRequired: ["Fill in this field.", "این فیلد را پر کنید."],
  fieldInvalid: ["This value is not valid.", "این مقدار معتبر نیست."],
  fieldRange: [
    "Enter a number from {min} to {max}.",
    "عددی از {min} تا {max} وارد کنید.",
  ],
  fieldTooLong: ["Use at most {n} characters.", "حداکثر {n} نویسه وارد کنید."],
  fieldsToFix: ["{n} fields need a fix:", "{n} فیلد نیاز به اصلاح دارد:"],
} satisfies Messages;
