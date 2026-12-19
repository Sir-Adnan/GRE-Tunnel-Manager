// Health monitoring: status, uptime, outages, weekly report and server pressure.
import type { Messages } from "./types.ts";

export const health = {
  grePeerProbe: ["GRE peer checks", "بررسی سمت مقابل GRE"],
  grePeerProbeHint: [
    "The local service and the inner peer are checked separately. If Echo is blocked, choose a TCP port that listens on the peer’s inner address. A closed port will count as a failure.",
    "سرویس محلی و سمت مقابل جداگانه بررسی می‌شوند. اگر پینگ بسته است، پورت TCP سرویسی را انتخاب کنید که روی آی‌پی داخلی سمت مقابل پاسخ می‌دهد. پورت بسته خطا محسوب می‌شود.",
  ],
  greCheckPort: ["Inner TCP port", "پورت TCP داخلی"],
  greEchoMissing: [
    "The local service is running. The inner peer did not answer ping. If Echo is blocked, select a TCP service in Health settings.",
    "سرویس محلی فعال است. سمت مقابل به پینگ داخلی پاسخ نداده است. اگر پینگ بسته است، در تنظیمات سلامت یک سرویس TCP انتخاب کنید.",
  ],
  probeManual: [
    "Test before saving and Diagnostics still use the standard check for the protocol.",
    "«آزمایش پیش از ذخیره» و عیب‌یابی همچنان از بررسی استاندارد پروتکل استفاده می‌کنند.",
  ],
  probeMethod: ["Health check method", "روش بررسی سلامت"],
  probeAuto: ["Automatic", "خودکار"],
  probePassive: ["Traffic only", "فقط مشاهدهٔ ترافیک"],
  probeHybrid: ["Automatic + traffic", "خودکار و مشاهدهٔ ترافیک"],
  probeTLS: ["TLS handshake", "بررسی TLS"],
  probeHTTP: ["HTTP", "HTTP"],
  probeHTTPS: ["HTTPS", "HTTPS"],
  probePort: ["Check port", "پورت بررسی"],
  probePortDefault: ["Destination port", "پورت مقصد"],
  probeHost: ["Server name", "نام سرور"],
  probeAutoHint: [
    "Use the usual {method} check. This setting only affects scheduled monitoring.",
    "پایش دوره‌ای با روش معمول {method} انجام می‌شود. این انتخاب فقط روی پایش دوره‌ای اثر دارد.",
  ],
  probeTCPHint: [
    "Connect and close without sending data. Leave the port empty to check each destination port.",
    "اتصال بدون ارسال داده بسته می‌شود. برای بررسی پورت هر مقصد، پورت بررسی را خالی بگذارید.",
  ],
  probeICMPHint: [
    "Ping each IP. Firewalls can block replies even when the service works.",
    "از هر آی‌پی پینگ می‌گیرد. ممکن است فایروال پاسخ را ببندد و سرویس همچنان سالم باشد.",
  ],
  probeTLSHint: [
    "Verify the certificate using the name or destination IP. Use TCP for services without standard TLS.",
    "گواهی با نام سرور یا آی‌پی مقصد بررسی می‌شود. برای سرویس‌های فاقد TLS استاندارد از TCP استفاده کنید.",
  ],
  probeHTTPHint: [
    "Send HEAD / to the destination IP. Accept 200–399 without following redirects. The name sets Host only.",
    "درخواست HEAD / به آی‌پی مقصد می‌رود. کدهای 200 تا 399 پذیرفته می‌شوند. نام فقط برای Host است و تغییر مسیر دنبال نمی‌شود.",
  ],
  probeHTTPSHint: [
    "Verify TLS, then send HEAD / and accept 200–399. The name sets Host and certificate identity. No redirects are followed.",
    "پس از تأیید TLS، درخواست HEAD / ارسال می‌شود. کدهای 200 تا 399 مجازند. نام برای Host و گواهی است و تغییر مسیر دنبال نمی‌شود.",
  ],
  probePassiveHint: [
    "Read traffic counters on full rounds without probing the destination. Silence is unknown. Automatic failover is unavailable.",
    "در هر دور کامل، شمارنده‌های ترافیک بدون ارسال درخواست به مقصد خوانده می‌شوند. سکوت یعنی وضعیت نامشخص. جایگزینی خودکار در این روش غیرفعال است.",
  ],
  probeHybridHint: [
    "Keep {method} for health and failover. Show traffic direction alongside it on full rounds. Traffic never changes routing.",
    "سلامت و جایگزینی با {method} بررسی می‌شود. جهت ترافیک هم در هر دور کامل نمایش داده می‌شود و روی مسیریابی اثر ندارد.",
  ],
  probeShared: [
    "Ports on one IP share this result. A failed check can exclude them together.",
    "پورت‌های یک آی‌پی نتیجهٔ مشترک می‌گیرند و ممکن است با هم از مدار خارج شوند.",
  ],
  probeBoth: ["Two-way traffic", "ترافیک دوطرفه"],
  probeOne: ["One-way traffic", "ترافیک یک‌طرفه"],
  probeIdle: ["No traffic", "بدون ترافیک"],
  probeUnknown: ["No sample yet", "هنوز نمونه‌ای نیست"],
  capacityTitle: ["Plan SNAT capacity", "برآورد ظرفیت SNAT"],
  capacityFlows: [
    "Concurrent flows for one protocol",
    "اتصال‌های هم‌زمان برای یک پروتکل",
  ],
  capacityNow: ["Busiest port group", "پرترافیک‌ترین گروه پورت"],
  capacityFailure: [
    "Worst case after one destination fails",
    "بدترین حالت با قطع یک مقصد",
  ],
  capacityNone: ["No alternate destination", "مقصد جایگزین ندارد"],
  capacityIPs: [
    "Configured source IPs · {n}. Estimated total for at most 80% use · {need}.",
    "تعداد آی‌پی مبدأ فعلی {n} است. برای مصرف حداکثر 80٪، در مجموع حدود {need} آی‌پی لازم است.",
  ],
  capacityOver: [
    "Above the 16-address limit. Consider more destination ports or servers.",
    "بیش از سقف 16 آدرس است. افزایش تعداد پورت‌ها یا سرورهای مقصد را بررسی کنید.",
  ],
  capacityInvalid: [
    "Enter a whole number from 1 to 1000000000.",
    "عددی صحیح بین 1 و 1000000000 وارد کنید.",
  ],
  capacityScope: [
    "Estimate for the configured weights and standby roles, assuming even source use and 64,512 high ports per source and destination endpoint. Excludes other traffic, current outages, uneven client loads and conntrack limits. No traffic is generated.",
    "برآورد بر اساس وزن‌ها و نقش پشتیبان، با توزیع یکسان بین مبدأها و 64,512 پورت برای هر مبدأ و آدرس و پورت مقصد است. ترافیک دیگر، قطعی فعلی، تفاوت بار کاربران و سقف conntrack لحاظ نمی‌شوند. ترافیکی تولید نمی‌شود.",
  ],
  capacityEarly: [
    "At least 70% of this group is in use. Review headroom before adding traffic.",
    "حداقل 70٪ از این گروه مصرف شده است. پیش از افزایش ترافیک، ظرفیت باقی‌مانده را بررسی کنید.",
  ],
  capacityEarlyCT: [
    "Conntrack is at least 70% full",
    "حداقل 70٪ جدول اتصال‌ها پر است",
  ],
  capacityCritical: [
    "Conntrack is at least 90% full",
    "حداقل 90٪ جدول اتصال‌ها پر است",
  ],
  capacityFree: ["Free entries", "جای خالی"],
  capacityQueue: [
    "Receive queues since last sample",
    "صف‌های دریافت از نمونهٔ قبل",
  ],
  capacityCore: ["Peak softirq · CPU", "اوج وقفهٔ نرم · هسته"],
  capacityDrop: ["Backlog drops", "حذف از صف"],
  capacityBudget: ["Budget hits", "اتمام سهم پردازش"],
  capacityQueueHelp: [
    "Highest softirq share on one CPU, packets dropped in the host receive backlog, and times processing ran out of time or work budget. Budget hits alone do not show packet loss.",
    "بیشترین سهم وقفهٔ نرم در یک هسته، بسته‌های حذف‌شده از صف دریافت سرور و دفعات اتمام زمان یا سهم پردازش. اتمام سهم به‌تنهایی نشانهٔ از دست رفتن بسته نیست.",
  ],
  hint_coreSoftIRQ: [
    "One CPU spent at least 60% on softirqs. Check receive queue distribution across cores.",
    "حداقل 60٪ زمان یک هسته صرف وقفه‌های نرم شد. توزیع صف‌های دریافت بین هسته‌ها را بررسی کنید.",
  ],
  hint_backlogDrops: [
    "The host dropped packets from the receive backlog. Compare CPU and interface counters before tuning.",
    "سرور بسته‌هایی را از صف دریافت حذف کرد. پیش از تنظیم، وضعیت پردازنده و شمارنده‌های رابط را مقایسه کنید.",
  ],
  health: ["Health", "سلامت"],
  healthIntro: [
    "Live state, the likely cause of every problem, and the uptime and latency history of each path.",
    "وضعیت زنده، علت احتمالی هر مشکل و تاریخچهٔ آپتایم و تأخیر هر مسیر.",
  ],
  healthMonitoring: ["Health monitoring", "پایش سلامت"],
  healthOffTitle: ["Health monitoring is off", "پایش سلامت خاموش است"],
  healthOffBody: [
    "Turn it on to see live status, uptime and outages. Each check opens one TCP connection (closed before any data) or sends one ping per destination; CPU and memory use stay negligible.",
    "برای دیدن وضعیت زنده، آپتایم و قطعی‌ها آن را روشن کنید. هر بررسی برای هر مقصد فقط یک اتصال TCP باز می‌کند (پیش از ارسال هر داده بسته می‌شود) یا یک پینگ می‌فرستد؛ مصرف CPU و RAM ناچیز است.",
  ],
  healthTurnOn: ["Turn on monitoring", "روشن کردن پایش"],
  healthWaiting: [
    "Waiting for the first checks…",
    "در انتظار نخستین بررسی‌ها…",
  ],
  healthSettings: ["Monitoring settings", "تنظیمات پایش"],
  healthSettingsHelp: [
    "Applies to every probe. Reports and schedules use the time zone set on the Maintenance page.",
    "برای همهٔ بررسی‌ها اعمال می‌شود. گزارش‌ها و زمان‌بندی‌ها از منطقهٔ زمانی صفحهٔ نگهداری استفاده می‌کنند.",
  ],
  healthInterval: ["Check every (seconds)", "فاصلهٔ بررسی (ثانیه)"],
  healthIntervalHelp: [
    "10–300 seconds. 30 s detects an outage in about 1.5 minutes with three failures.",
    "10 تا 300 ثانیه. با 30 ثانیه و سه خطای پیاپی، قطعی در حدود یک‌ونیم دقیقه تشخیص داده می‌شود.",
  ],
  healthFail: ["Failures before down", "خطاهای پیاپی تا «قطع»"],
  healthRecover: ["Successes before up", "موفقیت‌های پیاپی تا «وصل»"],
  healthLatencyWarn: ["Slow above (ms)", "کند بالاتر از (میلی‌ثانیه)"],
  healthLatencyWarnHelp: [
    "Answers slower than this mark a destination as degraded. 0 turns it off.",
    "پاسخ‌های کندتر از این مقدار مقصد را «کند» نشان می‌دهند. 0 یعنی خاموش.",
  ],
  healthRetention: ["Keep history (days)", "نگهداری تاریخچه (روز)"],
  healthRetentionHelp: [
    "1–90 days of hourly rollups and outages, in one bounded file.",
    "1 تا 90 روز خلاصهٔ ساعتی و قطعی‌ها، در یک فایل با حجم محدود.",
  ],
  loadSection: ["Server load warning", "هشدار فشار سرور"],
  loadHelp: [
    "Warns when the average of a resource stays at or above its limit for this long, and again when it is back to normal. 0 turns one off.",
    "وقتی میانگین مصرف در این مدت به حد تعیین‌شده برسد هشدار می‌دهد و بعد از عادی شدن هم خبر می‌دهد. 0 یعنی خاموش.",
  ],
  loadMinutes: ["For (minutes)", "مدت (دقیقه)"],
  healthUp: ["Up", "وصل"],
  healthDegraded: ["Degraded", "کند یا ناقص"],
  healthDown: ["Down", "قطع"],
  healthUnknown: ["Not checked yet", "هنوز بررسی نشده"],
  healthLatency: ["Average latency", "میانگین تأخیر"],
  healthStatusTab: ["Status", "وضعیت"],
  healthOutagesTab: ["Outages", "قطعی‌ها"],
  healthReportTab: ["Weekly report", "گزارش هفتگی"],
  healthServerTab: ["Server", "سرور"],
  healthNoTargets: [
    "Nothing to check yet. Enabled connections, GRE links and reverse tunnels appear here automatically.",
    "هنوز چیزی برای بررسی نیست. اتصال‌های فعال، لینک‌های GRE و تونل‌های معکوس خودکار اینجا نمایش داده می‌شوند.",
  ],
  healthLast24h: ["Last 24 hours", "24 ساعت اخیر"],
  healthLast30d: ["Last {n} days", "{n} روز اخیر"],
  healthRecentChecks: ["Recent checks", "بررسی‌های اخیر"],
  healthDestinations: ["Checks", "بررسی‌ها"],
  healthShowChecks: ["Show checks", "نمایش بررسی‌ها"],
  healthHideChecks: ["Hide checks", "پنهان کردن بررسی‌ها"],
  healthKindTcp: ["TCP", "TCP"],
  healthKindIcmp: ["Ping", "پینگ"],
  healthKindService: ["Service", "سرویس"],
  healthKindLink: ["Tunnel link", "اتصال تونل"],
  healthSince: ["Since {t}", "از {t}"],
  healthNoData: ["No data", "بدون داده"],
  healthHourCell: ["{t}: {v} uptime", "{t}: آپتایم {v}"],
  healthUptime: ["Uptime", "آپتایم"],
  healthWindow24h: ["24 h", "24 ساعت"],
  healthWindow7d: ["7 d", "7 روز"],
  healthWindow30d: ["30 d", "30 روز"],
  healthOngoing: ["Ongoing", "ادامه دارد"],
  healthResolved: ["Resolved", "برطرف شد"],
  healthOutageFor: ["for {d}", "به مدت {d}"],
  healthNoOutages: [
    "No outages recorded in the retention period.",
    "در بازهٔ نگهداری هیچ قطعی ثبت نشده است.",
  ],
  healthOnlyOngoing: ["Ongoing only", "فقط جاری"],
  healthAllOutages: ["All outages", "همهٔ قطعی‌ها"],
  reason_timeout: ["No answer (timeout)", "بدون پاسخ (پایان زمان)"],
  reason_refused: ["Port refused the connection", "پورت اتصال را رد کرد"],
  reason_unreachable: ["Network unreachable", "مسیر شبکه در دسترس نیست"],
  reason_blocked: [
    "Blocked by a local firewall",
    "مسدود شده توسط فایروال محلی",
  ],
  "reason_icmp unavailable": [
    "Ping is not available here",
    "پینگ در اینجا در دسترس نیست",
  ],
  reason_failed: ["Service failed", "سرویس با خطا متوقف شد"],
  reason_error: ["Connection error", "خطای اتصال"],
  "reason_removed from configuration": [
    "Removed from configuration",
    "از پیکربندی حذف شد",
  ],
  "reason_not connected": [
    "The other side is not connected",
    "طرف مقابل وصل نیست",
  ],
  "reason_monitoring turned off": ["Monitoring turned off", "پایش خاموش شد"],
  healthReportWeek: ["Week", "هفته"],
  healthThisWeek: ["This week", "این هفته"],
  healthLastWeek: ["Last week", "هفتهٔ گذشته"],
  healthWeeksAgo: ["{n} weeks ago", "{n} هفته پیش"],
  healthReportPartial: [
    "This week is in progress; figures cover the time so far.",
    "این هفته هنوز تمام نشده است؛ اعداد تا همین لحظه را نشان می‌دهند.",
  ],
  healthReportRange: ["{a} – {b}", "{a} تا {b}"],
  healthDowntime: ["Downtime", "مدت قطعی"],
  healthLongest: ["Longest outage", "طولانی‌ترین قطعی"],
  healthAvgLatency: ["Avg latency", "میانگین تأخیر"],
  healthMaxLatency: ["Peak", "بیشینه"],
  healthJitter: ["Jitter", "جیتر"],
  healthTraffic: ["Traffic in / out", "ترافیک ورودی / خروجی"],
  healthRemoved: ["removed", "حذف‌شده"],
  healthReportEmpty: [
    "No checks were recorded in this week.",
    "در این هفته هیچ بررسی‌ای ثبت نشده است.",
  ],
  healthMaintenanceRuns: ["Maintenance runs", "اجراهای نگهداری"],
  healthServerLoad: ["Server load", "بار سرور"],
  healthCpuAvg: ["CPU (avg)", "CPU (میانگین)"],
  healthSteal: ["CPU steal", "CPU دزدیده‌شده"],
  healthSoftirq: ["Softirq", "Softirq"],
  healthIowait: ["I/O wait", "انتظار I/O"],
  healthConntrackPeak: ["Conntrack peak", "اوج conntrack"],
  healthDrops: ["Conntrack events", "رویدادهای ردیابی اتصال"],
  healthPrint: ["Print", "چاپ"],
  healthCsvHeaders: [
    "Name,ID,Engine,Uptime %,Outages,Downtime s,Avg ms,Peak ms,Jitter ms,Received bytes,Sent bytes",
    "نام,شناسه,روش,آپتایم %,قطعی‌ها,قطعی (ثانیه),میانگین ms,بیشینه ms,جیتر ms,دریافت (بایت),ارسال (بایت)",
  ],
  healthConntrack: ["Connection tracking", "ردیابی اتصال (conntrack)"],
  healthConntrackHelp: [
    "These counters cover the whole server. The kernel can drop packets, remove entries early or fail to add an entry. Check table usage before diagnosing the cause.",
    "این آمار مربوط به کل سرور است. هسته ممکن است بسته‌ای را رد کند، رکوردی را زودتر حذف کند یا نتواند رکورد تازه‌ای ثبت کند. برای بررسی علت، میزان پر بودن جدول را هم ببینید.",
  ],
  healthBuckets: ["Hash buckets", "سطل‌های هش"],
  healthEstablished: ["Idle TCP kept for", "نگهداری TCP بی‌ترافیک"],
  healthCpu: ["Server load", "فشار سرور"],
  healthCpuHelp: [
    "Steal is CPU time the provider gave to other guests; softirq is packet processing. Processor values are since the previous check; memory and disk are in use now.",
    "Steal زمانی از CPU است که میزبان به ماشین‌های دیگر داده؛ softirq پردازش بسته‌هاست. مقدارهای پردازنده از بررسی قبلی تا حالا است؛ حافظه و دیسک مقدار فعلی را نشان می‌دهند.",
  ],
  healthSinceLast: ["Since the previous check", "از آخرین بررسی"],
  healthPacketDrops: ["Packet drops", "بستهٔ ردشده"],
  healthEarlyDrops: ["Early evictions", "حذف زودهنگام"],
  healthInsertFailed: ["Failed inserts", "ثبت ناموفق"],
  healthDeltasUnavailable: [
    "Two consecutive readings are needed. A dash means the count is unavailable.",
    "برای محاسبه به دو نمونهٔ پیاپی نیاز است. خط تیره یعنی داده در دسترس نیست.",
  ],
  healthAllGood: [
    "No pressure signs on this server.",
    "نشانه‌ای از فشار روی این سرور دیده نمی‌شود.",
  ],
  healthRecommendations: ["Recommendations", "پیشنهادها"],
  hint_conntrackDefaultTimeout: [
    "Idle TCP entries are kept for days (kernel default 5 days). Abandoned VPN connections fill the table over time. The Connection tracking group on the Optimization page keeps them 1 hour.",
    "رکوردهای TCP بی‌ترافیک چند روز نگه داشته می‌شوند (پیش‌فرض هسته 5 روز). اتصال‌های رهاشدهٔ VPN به‌مرور جدول را پر می‌کنند. گروه «ردیابی اتصال» در صفحهٔ بهینه‌سازی آن‌ها را 1 ساعت نگه می‌دارد.",
  ],
  hint_conntrackHigh: [
    "The table is above 80 %. New connections are dropped when it is full.",
    "جدول بیش از 80 درصد پر است. وقتی پر شود اتصال‌های جدید دور ریخته می‌شوند.",
  ],
  hint_conntrackDrops: [
    "The kernel dropped or failed to insert tracked connections since the last check.",
    "هسته از بررسی قبلی تا حالا اتصال‌هایی را دور ریخته یا نتوانسته ثبت کند.",
  ],
  hint_conntrackBuckets: [
    "The limit is much larger than the hash table, so lookups slow down as it fills. The Connection tracking group sizes both together.",
    "سقف جدول خیلی بزرگ‌تر از جدول هش است و با پر شدن، جست‌وجو کند می‌شود. گروه «ردیابی اتصال» هر دو را متناسب تنظیم می‌کند.",
  ],
  hint_cpuSteal: [
    "High CPU steal: the provider's host is busy. This raises latency for every tunnel and is outside this server's control.",
    "CPU دزدیده‌شده بالاست: میزبان دیتاسنتر شلوغ است. این تأخیر همهٔ تونل‌ها را بالا می‌برد و خارج از کنترل این سرور است.",
  ],
  hint_cpuSoftIRQ: [
    "Packet processing uses a large share of CPU. The Packet queues group lets each core handle more packets per pass; a larger server or more cores helps most.",
    "پردازش بسته‌ها سهم زیادی از CPU گرفته است. گروه «صف بسته‌ها» به هر هسته اجازه می‌دهد در هر نوبت بسته‌های بیشتری پردازش کند؛ بیشترین اثر را سرور قوی‌تر یا هستهٔ بیشتر دارد.",
  ],
  healthConntrackCliMissing: [
    "New connections can fail over. Install conntrack to let the panel clear stale mappings for failed destinations.",
    "جایگزینی برای اتصال‌های جدید کار می‌کند. برای پاک‌سازی نگاشت‌های قدیمی مقصد خراب، ابزار conntrack را نصب کنید.",
  ],
  healthInstallConntrack: ["Install conntrack", "نصب conntrack"],
  healthResetMissing: [
    "The last failover left old mappings in place because conntrack was unavailable.",
    "در آخرین جایگزینی، ابزار conntrack در دسترس نبود و نگاشت‌های قبلی باقی ماندند.",
  ],
  healthResetPartial: [
    "The rules changed, but cleanup was incomplete. Some old mappings may remain.",
    "قوانین اعمال شدند، اما پاک‌سازی کامل نشد و ممکن است بعضی نگاشت‌های قبلی باقی بمانند.",
  ],
  healthResetCount: [
    "The last failover cleared {n} tracked flows.",
    "در آخرین جایگزینی، {n} رکورد از جدول ردیابی اتصال پاک شد.",
  ],
  healthDelay: ["Delay return to service", "تأخیر در بازگشت مقصد"],
  healthDelayHelp: [
    "After recovery, wait for stable checks before sending new connections.",
    "بعد از بازیابی، تا تأیید پایداری مقصد اتصال جدیدی به آن نفرستید.",
  ],
  healthDelaySeconds: [
    "Extra wait after recovery (seconds)",
    "انتظار بعد از بازیابی (ثانیه)",
  ],
  healthDelayRange: [
    "Enter 1 to 900 seconds.",
    "عددی از 1 تا 900 ثانیه وارد کنید.",
  ],
  healthFlapGuard: [
    "Extend the wait for repeated outages",
    "افزایش انتظار در قطعی‌های مکرر",
  ],
  healthFlapHelp: [
    "Each confirmed outage within 10 minutes of the previous one doubles the wait, up to 15 minutes.",
    "اگر از قطعی قبلی 10 دقیقه یا کمتر گذشته باشد، زمان انتظار دو برابر می‌شود. سقف انتظار 15 دقیقه است.",
  ],
  healthFirstOutage: ["First outage", "قطعی اول"],
  healthSecondOutage: ["Second", "قطعی دوم"],
  healthThirdOutage: ["Third", "قطعی سوم"],
  healthLastResort: [
    "A failed check restarts the wait. If no other destination is healthy, a recovered one can return immediately.",
    "با هر خطا انتظار از نو شروع می‌شود. اگر مقصد سالم دیگری نماند، مقصد بازیابی‌شده بلافاصله به مدار برمی‌گردد.",
  ],
  healthReturnAfter: [
    "Eligible after {t} if checks pass",
    "در صورت پایداری، بازگشت از {t}",
  ],
  healthWaitProbe: ["Waiting for a successful check", "در انتظار بررسی موفق"],
  healthDelayFixed: [
    "Allow {s} extra seconds of stable checks after recovery.",
    "پس از بازیابی، مقصد باید {s} ثانیه پایدار بماند.",
  ],
  healthDelayAdaptive: [
    "Stable checks for {s} seconds after recovery. Repeated outages extend the wait.",
    "پس از بازیابی، پایداری مقصد برای {s} ثانیه بررسی می‌شود. قطعی‌های مکرر این زمان را بیشتر می‌کنند.",
  ],
  healthOpenOptimize: ["Open Optimization", "باز کردن بهینه‌سازی"],
  reason_down: ["Marked down by HAProxy", "HAProxy آن را قطع اعلام کرد"],
  reason_maintenance: ["In HAProxy maintenance", "در حالت نگهداری HAProxy"],
  healthViaHaproxy: ["Checked by HAProxy", "بررسی‌شده توسط HAProxy"],
  healthViaHaproxyHelp: [
    "HAProxy checks its destinations every few seconds itself; the panel shows that result instead of probing again.",
    "HAProxy خودش هر چند ثانیه مقصدهایش را بررسی می‌کند؛ پنل به‌جای بررسی دوباره همان نتیجه را نشان می‌دهد.",
  ],
  healthSessions: ["{n} sessions", "{n} نشست"],
  healthBackup: ["Backup", "پشتیبان"],
  healthLoss: ["Loss {v}", "افت بسته {v}"],
  healthFailover: ["Failover", "جایگزینی خودکار"],
  healthFailoverExcluded: [
    "Destination {list} gets no new connections until it recovers.",
    "مقصد {list} تا زمان برگشت، اتصال جدید نمی‌گیرد.",
  ],
  healthFailoverError: [
    "Failover could not change the rules: {e}",
    "جایگزینی خودکار نتوانست قوانین را تغییر دهد: {e}",
  ],
  flowRefreshPanel: [
    "Reload after updating the panel to see directional counters.",
    "برای نمایش شمارنده‌های رفت‌وبرگشت، پس از به‌روزرسانی پنل صفحه را دوباره باز کنید.",
  ],
  poolKept: [
    "Forwarding unchanged. Counters preserved.",
    "قانون تغییری نکرد. شمارنده‌ها حفظ شدند.",
  ],
  poolScope: [
    "Since rule apply. The marker shows the expected share of new flows by eligible weight. Bytes depend on usage. A shared IP or timed memory can skew flow shares.",
    "آمار از آخرین اعمال قوانین است. خط روی نوار سهم مورد انتظار اتصال‌های جدید بر اساس وزن مقصدهای فعال است. حجم به مصرف بستگی دارد. آی‌پی مشترک یا ماندگاری می‌تواند سهم اتصال‌ها را تغییر دهد.",
  ],
  poolDetails: ["Details", "جزئیات"],
  poolLive: ["Start live rates", "نمایش سرعت زنده"],
  poolPause: ["Pause rates", "توقف پایش سرعت"],
  poolStale: [
    "Refresh the inventory to match the current rule.",
    "برای تطبیق با قانون فعلی، فهرست را به‌روز کنید.",
  ],
  poolCadence: [
    "Live rates sample every {n}s while visible. Charts keep up to one hour in this view only.",
    "سرعت زنده هر {n} ثانیه تا وقتی این نما دیده می‌شود به‌روز می‌شود. نمودار تا یک ساعت در همین نما می‌ماند.",
  ],
  poolDisabled: [
    "Live refresh is off. Enable it in the refresh menu to record rates.",
    "به‌روزرسانی زنده خاموش است. برای ثبت سرعت آن را از منوی به‌روزرسانی روشن کنید.",
  ],
  poolWait: [
    "Rates need two consecutive readings.",
    "برای محاسبهٔ سرعت دو نمونهٔ پیاپی لازم است.",
  ],
  poolWindow: ["Chart time range", "بازهٔ زمانی نمودار"],
  poolSample: ["Inspect rate sample", "بررسی نمونهٔ سرعت"],
  poolShare: ["Measured share", "سهم واقعی"],
  poolExpected: ["Target flow share", "سهم هدف اتصال"],
  poolExcluded: ["Out of rotation", "خارج از چرخه"],
  poolActive: ["Tracked", "اتصال فعال"],
  poolScan: ["Count active connections", "شمارش اتصال‌های فعال"],
  poolMissing: [
    "Install conntrack from Health to count connections.",
    "برای شمارش اتصال‌ها، conntrack را از بخش سلامت نصب کنید.",
  ],
  poolScanHelp: [
    "Counts established TCP and tracked UDP for matching DNAT tuples, including idle UDP. Interfaces cannot be distinguished. Shares a 30s cooldown with port checks.",
    "اتصال‌های برقرار TCP و رکوردهای UDP حتی در زمان بیکاری، بر اساس ورودی و مقصد DNAT شمرده می‌شوند. رابط شبکه قابل تفکیک نیست. بین این بررسی و بررسی پورت‌ها 30 ثانیه فاصله لازم است.",
  ],
  poolEvents: ["Recent outages and recoveries", "آخرین قطعی‌ها و بازگشت‌ها"],
  poolOngoing: ["Ongoing", "ادامه دارد"],
  poolNoEvents: [
    "No incidents recorded in the available health history.",
    "در سوابق سلامت موجود، رخدادی ثبت نشده است.",
  ],
  poolAdvice: ["Review sustained load", "بررسی بار مداوم"],
  poolLower: [
    "If the imbalance persists at equal capacity, consider weight {n}. Check shared source IPs first. No automatic changes.",
    "اگر ظرفیت‌ها برابرند و اختلاف ادامه داشت، وزن {n} را بررسی کنید. ابتدا آی‌پی‌های مبدأ مشترک را بررسی کنید. تغییری خودکار انجام نمی‌شود.",
  ],
  poolRaise: [
    "Already at minimum weight. If load stays high, review capacity and consider increasing a lighter peer’s weight. No automatic changes.",
    "وزن در کمترین مقدار است. اگر بار بالا ماند، ظرفیت و امکان افزایش وزن یک مقصد کم‌بار را بررسی کنید. تغییری خودکار انجام نمی‌شود.",
  ],
  poolCount: ["Count IPs", "شمارش آی‌پی‌ها"],
  poolClear: ["Clear memory", "پاک‌کردن حافظه"],
  poolClearNow: ["Clear this listener", "پاک‌کردن این ورودی"],
  poolCritical: [
    "At least 90% used. Review capacity before new IPs lose affinity.",
    "حداقل 90٪ ظرفیت مصرف شده است. پیش از اینکه ثبات مبدأهای تازه از دست برود، ظرفیت را بررسی کنید.",
  ],
  poolFull: [
    "Near capacity. Once full, new IPs may use different exits.",
    "نزدیک سقف ظرفیت است. پس از پر شدن، مبدأهای جدید ممکن است خروجی متفاوت بگیرند.",
  ],
  poolMemoryUnavailable: [
    "Unable to count this map. Check the active rule and try again.",
    "شمارش این حافظه ممکن نشد. قانون فعال را بررسی و دوباره تلاش کنید.",
  ],
  poolConfirm: [
    "Forget all source IPs for this listener? Open connections stay in place. New ones can use another exit. This cannot be undone.",
    "همهٔ آی‌پی‌های ذخیره‌شدهٔ این ورودی پاک شوند؟ اتصال‌های باز حفظ می‌شوند. اتصال‌های جدید ممکن است خروجی دیگری بگیرند. این کار برگشت‌پذیر نیست.",
  ],
  poolCleared: [
    "Listener memory cleared. New choices can be recorded immediately.",
    "حافظهٔ ورودی پاک شد. انتخاب‌های جدید از همین لحظه ثبت می‌شوند.",
  ],
  healthFlows: ["Traffic by destination", "ترافیک هر مقصد"],
  healthFlowsHelp: [
    "Switch between new flows and total bytes in both directions. Weights, shared source IPs and maintenance can affect shares.",
    "سهم اتصال‌های جدید یا مجموع حجم رفت‌وبرگشت را ببینید. وزن، آی‌پی مشترک و وضعیت تعمیر مقصد بر سهم‌ها اثر دارند.",
  ],
  healthFlowsLoad: ["Show distribution", "نمایش توزیع"],
  flowShare: ["Show shares by", "مبنای نمایش سهم"],
  flowVolume: ["Traffic", "حجم ترافیک"],
  flowNew: ["New flows", "اتصال جدید"],
  flowOut: ["To destination", "به مقصد"],
  flowBack: ["From destination", "از مقصد"],
  flowScope: [
    "Kernel counters since the last rule apply. Refresh for a new snapshot.",
    "شمارنده‌های هسته از آخرین اعمال قوانین. برای مشاهدهٔ وضعیت تازه، به‌روزرسانی کنید.",
  ],
  portPressure: ["SNAT port pressure", "فشار پورت‌های SNAT"],
  portScan: ["Check ports", "بررسی پورت‌ها"],
  portScope: [
    "Manual scan, once per server every 30 seconds. Includes other listeners sharing the translated IP, destination address, port and protocol.",
    "بررسی دستی، هر 30 ثانیه یک بار برای کل سرور. ورودی‌های دیگری که همین آی‌پی ترجمه‌شده، آدرس و پورت مقصد و پروتکل را دارند هم محاسبه می‌شوند.",
  ],
  portScan_missing: [
    "Install conntrack from Health to check port usage.",
    "برای بررسی مصرف پورت، conntrack را از صفحهٔ سلامت نصب کنید.",
  ],
  portScan_busy: [
    "A scan ran recently. Try again after 30 seconds.",
    "به‌تازگی بررسی انجام شده است. پس از 30 ثانیه دوباره تلاش کنید.",
  ],
  portScan_unavailable: [
    "Scan incomplete. Check conntrack and the connection settings. Busy servers may exceed the time limit.",
    "بررسی کامل نشد. وضعیت اتصال و دسترسی به conntrack را بررسی کنید. در بار زیاد ممکن است زمان بررسی کافی نباشد.",
  ],
  portCritical: ["High pressure (90% or more).", "فشار زیاد (90٪ یا بیشتر)."],
  portWarning: [
    "Approaching the port limit (80% or more).",
    "مصرف پورت به سقف نزدیک است (80٪ یا بیشتر).",
  ],
  portAdvice: [
    "Check the busiest exit. If sustained, spread new connections across more destination ports or servers.",
    "پرترافیک‌ترین مقصد را بررسی کنید. اگر فشار ادامه داشت، اتصال‌های جدید را میان پورت‌ها یا سرورهای مقصد بیشتری پخش کنید.",
  ],
  portEstimate: [
    "Approximate share of high ports (1024–65535) from tracked SNAT flows. Actual usable capacity may be lower.",
    "سهم تقریبی پورت‌های 1024 تا 65535 بر اساس نگاشت‌های SNAT. ظرفیت قابل استفاده ممکن است کمتر باشد.",
  ],
  portGroups: [
    "Up to 12 busiest of {n} groups",
    "حداکثر 12 گروه پرترافیک از {n} گروه",
  ],
  portNone: [
    "No matching high-port translations were observed.",
    "نگاشت منطبق در این بازهٔ پورت مشاهده نشد.",
  ],
  ctReadTotals: ["Read conntrack totals", "مشاهدهٔ مجموع رویدادهای conntrack"],
  ctLifetime: [
    "Cumulative kernel counters. A single reading cannot identify the cause of drops.",
    "مجموع رویدادهای ثبت‌شده در هسته. یک نمونه برای تشخیص علت افت بسته کافی نیست.",
  ],
  ctNoTotals: [
    "Kernel event totals are unavailable.",
    "مجموع رویدادهای هسته در دسترس نیست.",
  ],
  healthMtu: ["Path MTU", "MTU مسیر"],
  healthMtuTest: ["Test MTU", "آزمون MTU"],
  healthMtuHelp: [
    "Sends up to 24 pings with Don't Fragment set to the peer's inner address and finds the largest packet that passes. Takes a few seconds; runs only when you ask.",
    "حداکثر 24 پینگ با بیت «تکه نکن» به نشانی داخلی طرف مقابل می‌فرستد و بزرگ‌ترین بسته‌ای را که عبور می‌کند پیدا می‌کند. چند ثانیه طول می‌کشد و فقط با درخواست شما اجرا می‌شود.",
  ],
  healthMtuResult: [
    "Largest unfragmented packet: {path} bytes. Interface MTU: {mtu}.",
    "بزرگ‌ترین بستهٔ بدون تکه: {path} بایت. MTU رابط: {mtu}.",
  ],
  healthMtuLower: [
    "Packets larger than {path} bytes are dropped on the way. Set this tunnel's MTU to {path} on both servers to avoid stalled connections.",
    "بسته‌های بزرگ‌تر از {path} بایت در مسیر دور ریخته می‌شوند. برای جلوگیری از گیر کردن اتصال‌ها، MTU این تونل را روی هر دو سرور {path} بگذارید.",
  ],
  healthMtuOk: [
    "The interface MTU passes unfragmented.",
    "MTU رابط بدون تکه شدن عبور می‌کند.",
  ],
  healthMtuNone: [
    "The peer did not answer even at 1200 bytes. Check that the tunnel is up and ping is allowed.",
    "طرف مقابل حتی با 1200 بایت پاسخ نداد. بالا بودن تونل و مجاز بودن پینگ را بررسی کنید.",
  ],
  healthFailoverSection: [
    "Failover for kernel forwards",
    "جایگزینی خودکار برای فورواردهای هسته",
  ],
  healthFailoverHelp: [
    "Choose which nftables and iptables forwards skip failed destinations. Timing applies to all selected forwards. At least one destination stays in rotation.",
    "فورواردهای nftables و iptables را برای کنار گذاشتن مقصد خراب انتخاب کنید. زمان‌بندی بین موارد انتخابی مشترک است. دست‌کم یک مقصد در مدار می‌ماند.",
  ],
  healthFailoverInterval: [
    "Check these forwards every (seconds)",
    "فاصلهٔ بررسی این فورواردها (ثانیه)",
  ],
  healthFailoverIntervalHelp: [
    "2–30 seconds. At 5 s with three failures a dead destination is out in about 15 s.",
    "2 تا 30 ثانیه. با 5 ثانیه و سه خطای پیاپی، مقصد قطع در حدود 15 ثانیه کنار گذاشته می‌شود.",
  ],
  healthFailoverNone: [
    "No eligible forward. Failover needs an enabled nftables or iptables forward with two or more destinations; HAProxy checks its destinations itself.",
    "فوروارد مناسبی نیست. این گزینه به فوروارد فعال nftables یا iptables با دو مقصد یا بیشتر نیاز دارد؛ HAProxy خودش مقصدهایش را بررسی می‌کند.",
  ],
  healthFailoverDestinations: ["{n} destinations", "{n} مقصد"],
  latTitle: ["Latency history", "تاریخچهٔ تأخیر"],
  latHelp: [
    "Average round trip of the health checks, its peak band and failed checks.",
    "میانگین زمان رفت‌وبرگشت بررسی‌های سلامت، بازهٔ بیشینه و بررسی‌های ناموفق.",
  ],
  latRange: ["Range", "بازه"],
  latRange_1h: ["1 hour", "1 ساعت"],
  latRange_24h: ["24 hours", "24 ساعت"],
  latRange_7d: ["7 days", "7 روز"],
  latRange_30d: ["30 days", "30 روز"],
  latMean: ["Average", "میانگین"],
  latPeak: ["Peak", "بیشینه"],
  latJitter: ["Jitter", "جیتر"],
  latLoss: ["Loss", "افت بسته"],
  latEmpty: [
    "No checks in this range yet. History grows with every health check.",
    "هنوز بررسی‌ای در این بازه نیست. تاریخچه با هر بررسی سلامت کامل‌تر می‌شود.",
  ],
  healthFilterLabel: ["Show", "نمایش"],
  healthFilterAll: ["All", "همه"],
  healthFilterProblems: ["Problems", "مشکل‌دار"],
  healthFilterUp: ["Healthy", "سالم"],
  healthFilterEmpty: [
    "Nothing matches this filter. Choose All to see every connection.",
    "موردی با این فیلتر نیست. برای دیدن همه، «همه» را انتخاب کنید.",
  ],

  heroAllUp: ["All {n} paths are healthy", "هر {n} مسیر سالم است"],
  hero_line_gateway: [
    "This server's own line loses packets",
    "خط خود این سرور بسته گم می‌کند",
  ],
  hero_line_network: [
    "Every path from this server loses packets",
    "همهٔ مسیرهای این سرور بسته گم می‌کنند",
  ],
  heroWaiting: ["Waiting for the first checks", "در انتظار نخستین بررسی‌ها"],
  heroOneDown: [
    "{up} of {n} healthy; {name} is down",
    "{up} از {n} سالم؛ {name} قطع است",
  ],
  heroOneDegraded: [
    "{up} of {n} healthy; {name} is slow or partly down",
    "{up} از {n} سالم؛ {name} کند یا ناقص است",
  ],
  heroOneBlocked: [
    "{up} of {n} healthy; the firewall blocks {name}",
    "{up} از {n} سالم؛ فایروال جلوی {name} را گرفته",
  ],
  heroProblems: [
    "{up} of {n} healthy; {k} need attention",
    "{up} از {n} سالم؛ {k} مورد نیاز به بررسی دارد",
  ],
  heroChecked: [
    "Checked {t} ago · every {n} s",
    "آخرین بررسی {t} پیش · هر {n} ثانیه",
  ],
  heroQuality: ["Average quality", "میانگین کیفیت"],
  healthSpan: ["Timeline", "بازهٔ خط زمان"],
  axisNow: ["now", "الان"],

  problemsTitle: ["Fix these first", "اول این‌ها را درست کنید"],
  lineTitle: ["This server's line", "خط این سرور"],
  lineGateway: [
    "It loses packets before they leave the datacenter",
    "بسته‌ها پیش از خروج از دیتاسنتر گم می‌شوند",
  ],
  lineGatewayHelp: [
    "The first step, to the provider's gateway, already loses packets. The far servers are not the cause, so changing a tunnel or a destination does not help.",
    "بسته‌ها در همان قدم اول، تا دروازهٔ دیتاسنتر، گم می‌شوند. مقصدها مقصر نیستند؛ پس عوض کردن تونل یا مقصد کمکی نمی‌کند.",
  ],
  lineNetwork: [
    "Every path loses packets at the same time",
    "همهٔ مسیرها هم‌زمان بسته گم می‌کنند",
  ],
  lineNetworkHelp: [
    "Servers in different places lose packets together. What they share is this server and its provider's network, so look there first.",
    "سرورهایی در جاهای مختلف با هم افت دارند. نقطهٔ مشترکشان همین سرور و شبکهٔ دیتاسنتر آن است؛ پس اول آنجا را ببینید.",
  ],
  lineHint_gateway: [
    "This server's line loses packets before they leave the datacenter. The Status tab lists what you can do.",
    "خط این سرور پیش از خروج از دیتاسنتر بسته گم می‌کند. کارهایی که می‌شود کرد در تب وضعیت آمده است.",
  ],
  lineHint_network: [
    "Every path from this server loses packets. The Status tab lists what you can do.",
    "همهٔ مسیرهای این سرور بسته گم می‌کنند. کارهایی که می‌شود کرد در تب وضعیت آمده است.",
  ],
  lineWhat: ["What can I do?", "چه کار کنم؟"],
  lineAffected: ["Affected:", "روی این‌ها اثر دارد:"],
  linePathLoss: ["Loss on the paths", "افت بسته در مسیرها"],
  lineGatewayLoss: ["Loss to the gateway", "افت بسته تا دروازه"],
  lineGatewayPing: ["Ping to the gateway", "پینگ تا دروازه"],
  lineGatewayAddress: ["Gateway", "دروازه"],
  linePeak: ["Highest speed in one direction", "بیشترین سرعت در یک جهت"],
  lineAverage: ["Average speed", "میانگین سرعت"],
  lineSilent: ["It does not answer pings", "به پینگ پاسخ نمی‌دهد"],
  lineHelp: [
    "The last hour between this server and its provider's gateway, the first step of every path. Loss here shows on all connections.",
    "یک ساعت گذشتهٔ مسیر این سرور تا دروازهٔ دیتاسنتر؛ قدم اول همهٔ مسیرها. افت در اینجا روی همهٔ اتصال‌ها دیده می‌شود.",
  ],
  lineAdvice_port: [
    "The busiest moments reach about {port}, so the server's port is probably full. Ask the provider for a faster port.",
    "اوج سرعت به حدود {port} می‌رسد، پس پورت سرور احتمالاً پر شده است. از دیتاسنتر پورت سریع‌تر بخواهید.",
  ],
  lineAdvice_steal: [
    "The provider's host takes processor time from this server (CPU steal). Ask to move the server to a quieter host.",
    "میزبان دیتاسنتر بخشی از زمان پردازندهٔ این سرور را می‌گیرد (CPU steal). بخواهید سرور را به میزبان خلوت‌تری ببرند.",
  ],
  lineAdvice_queue: [
    "The virtual network card has one queue, so one processor takes every packet. Ask the provider to turn on multiqueue.",
    "کارت شبکهٔ مجازی فقط یک صف دارد و همهٔ بسته‌ها از یک هستهٔ پردازنده می‌گذرند. از دیتاسنتر بخواهید multiqueue را روشن کند.",
  ],
  lineAdvice_split: [
    "Move some of the connections to a second server. Less traffic here means less loss for everyone.",
    "بخشی از اتصال‌ها را به سرور دوم ببرید. ترافیک کمتر در اینجا یعنی افت کمتر برای همه.",
  ],
  lineAdvice_provider: [
    "Send these figures to the provider: they come from inside its own network.",
    "این عددها را برای دیتاسنتر بفرستید؛ مشکل در شبکهٔ خودشان دیده می‌شود.",
  ],
  cause_engineMissing: ["Its engine is not installed", "موتور آن نصب نیست"],
  cause_engineMissingHelp: [
    "The service cannot start without it. Install the engine, then it starts by itself.",
    "سرویس بدون موتور اجرا نمی‌شود. موتور را نصب کنید تا خودش راه بیفتد.",
  ],
  cause_serviceStopped: [
    "Its service on this server stopped",
    "سرویس آن روی همین سرور متوقف شده",
  ],
  cause_serviceStoppedHelp: [
    "Open it to read the log and start {unit} again.",
    "آن را باز کنید، گزارش را ببینید و {unit} را دوباره اجرا کنید.",
  ],
  cause_firewallBlocked: [
    "This server's firewall blocks it",
    "فایروال همین سرور جلوی آن را گرفته",
  ],
  cause_firewallBlockedHelp: [
    "One button on the Firewall page opens the way, for panel connections only.",
    "یک دکمه در صفحهٔ فایروال راه را باز می‌کند، فقط برای اتصال‌های پنل.",
  ],
  cause_thisServer: [
    "Nothing answers: look at this server first",
    "هیچ مسیری پاسخ نمی‌دهد: اول همین سرور را ببینید",
  ],
  cause_thisServerHelp: [
    "Every path failed at once, so this server's own network or its provider is the likely cause, not the far servers.",
    "همهٔ مسیرها با هم قطع شده‌اند؛ پس احتمالاً مشکل از شبکهٔ همین سرور یا دیتاسنتر آن است، نه سرورهای دور.",
  ],
  cause_tunnelDown: [
    "The tunnel it uses is down",
    "تونلی که از آن می‌گذرد قطع است",
  ],
  cause_tunnelDownHelp: [
    "It goes through {name}. Once that tunnel is back, this recovers too.",
    "این اتصال از {name} می‌گذرد. با وصل شدن آن تونل، این هم برمی‌گردد.",
  ],
  cause_waiting: ["Waiting for the other server", "در انتظار سرور مقابل"],
  cause_waitingHelp: [
    "This side is ready. Set up the other side with the same key and it connects.",
    "این طرف آماده است. طرف مقابل را با همان کلید راه بیندازید تا وصل شود.",
  ],
  cause_linkLost: [
    "The other server disconnected",
    "ارتباط سرور مقابل قطع شده",
  ],
  cause_linkLostHelp: [
    "{address} no longer holds its connection. Check that server and its tunnel service first.",
    "{address} دیگر وصل نیست. اول آن سرور و سرویس تونلش را بررسی کنید.",
  ],
  cause_ipBlocked: [
    "The path is probably blocked, not the server",
    "احتمالاً مسیر مسدود شده، نه سرور",
  ],
  cause_ipBlockedHelp: [
    "{node} is online and talks to this panel, but does not answer on {address} from here. Its IP or port may be filtered: try another port, another IP or another tunnel method.",
    "{node} آنلاین است و با پنل حرف می‌زند، اما از اینجا روی {address} پاسخ نمی‌دهد. شاید آی‌پی یا پورت آن فیلتر شده باشد: پورت، آی‌پی یا روش تونل دیگری را امتحان کنید.",
  ],
  cause_greBlocked: [
    "GRE does not pass, but the server is up",
    "GRE رد نمی‌شود، ولی سرور روشن است",
  ],
  cause_greBlockedHelp: [
    "{address} answers another way. Either the tunnel is off on that server or a provider drops GRE; GRE inside UDP or a reverse tunnel gets around that.",
    "{address} از راه دیگری پاسخ می‌دهد. یا تونل روی آن سرور خاموش است یا دیتاسنتر جلوی GRE را گرفته؛ GRE داخل UDP یا تونل معکوس این مشکل را دور می‌زند.",
  ],
  cause_farServerDown: [
    "The far server does not answer",
    "سرور دور پاسخ نمی‌دهد",
  ],
  cause_farServerDownHelp: [
    "No path to {address} works. Check that it is on, that its firewall allows this server, and that its IP is not filtered.",
    "هیچ مسیری به {address} کار نمی‌کند. ببینید روشن است، فایروالش این سرور را راه می‌دهد و آی‌پی آن فیلتر نشده باشد.",
  ],
  cause_refused: [
    "The server is up, but the port is closed",
    "سرور روشن است، ولی پورت بسته است",
  ],
  cause_refusedHelp: [
    "{address} refuses port {port}: the program behind it is stopped or listens on another port.",
    "{address} پورت {port} را رد می‌کند: برنامهٔ پشت آن متوقف است یا روی پورت دیگری گوش می‌دهد.",
  ],
  cause_maintenance: ["In HAProxy maintenance", "در حالت نگهداری HAProxy"],
  cause_maintenanceHelp: [
    "Someone put this destination in maintenance; it gets no connections until that ends.",
    "این مقصد دستی در حالت نگهداری گذاشته شده و تا پایان آن اتصالی نمی‌گیرد.",
  ],
  cause_noAnswer: [
    "This port does not answer, the server does",
    "این پورت پاسخ نمی‌دهد، ولی سرور پاسخ می‌دهد",
  ],
  cause_noAnswerHelp: [
    "Other paths to {address} work. A firewall there or on the way drops this port.",
    "مسیرهای دیگر به {address} کار می‌کنند. فایروال آن سرور یا مسیر این پورت را دور می‌ریزد.",
  ],
  cause_someDown: ["Some destinations are down", "بعضی مقصدها قطع‌اند"],
  cause_someDownHelp: [
    "{n} of {total} destinations do not answer. The others still carry its traffic.",
    "{n} از {total} مقصد پاسخ نمی‌دهد. بقیه همچنان ترافیک را می‌برند.",
  ],
  cause_slow: ["Answers slowly", "دیر پاسخ می‌دهد"],
  cause_slowHelp: [
    "The round trip is long right now. If it keeps up outside busy hours, try another path or method.",
    "زمان رفت و برگشت الان زیاد است. اگر بیرون از ساعت‌های شلوغ هم ادامه داشت، مسیر یا روش دیگری را امتحان کنید.",
  ],
  cause_jitter: ["Its ping jumps around", "پینگ آن بالا و پایین می‌پرد"],
  cause_jitterHelp: [
    "Calls and games suffer first. A congested line or a busy server is the usual cause.",
    "تماس و بازی زودتر از بقیه آسیب می‌بینند. معمولاً خط شلوغ یا سرور پرکار علت آن است.",
  ],
  cause_loss: ["It loses packets", "بسته‌ها در راه گم می‌شوند"],
  cause_lossHelp: [
    "Downloads slow down and calls break up. The Tunnel Lab shows which method loses the least on this line.",
    "دانلود کند و تماس قطع‌ووصل می‌شود. آزمایشگاه تونل نشان می‌دهد کدام روش روی این خط کمترین افت را دارد.",
  ],
  cause_unknown: ["Needs a closer look", "نیاز به بررسی دقیق‌تر دارد"],
  cause_unknownHelp: [
    "Run the guided check to find where it stops.",
    "بررسی گام‌به‌گام را اجرا کنید تا معلوم شود کجا متوقف می‌شود.",
  ],
  causeOpenEngines: ["Install the engine", "نصب موتور"],
  causeOpenConnection: ["Open the connection", "باز کردن اتصال"],
  causeOpenTunnel: ["Open the tunnel", "باز کردن تونل"],
  causeOpenFirewall: ["Fix in Firewall", "رفع در فایروال"],
  causeOpenServer: ["Check this server", "بررسی همین سرور"],
  causeTryLab: ["Find a better method", "پیدا کردن روش بهتر"],

  dailyTitle: ["Busy hours", "ساعت‌های شلوغ"],
  dailyHelp: [
    "Average ping in each hour of the day over the last week.",
    "میانگین پینگ هر ساعت از شبانه‌روز در یک هفتهٔ گذشته.",
  ],
  dailyWaiting: [
    "Shown after about a day of checks.",
    "پس از حدود یک روز پایش نمایش داده می‌شود.",
  ],
  dailyCalm: [
    "Ping is about the same all day.",
    "پینگ در تمام ساعت‌های روز تقریباً یکسان است.",
  ],
  dailyBusy: [
    "Slower from {a} to {b}, by about {ms} ms.",
    "از {a} تا {b} کندتر است؛ حدود {ms} میلی‌ثانیه بیشتر.",
  ],
  dailyBusyLoss: [
    "Slower from {a} to {b}, by about {ms} ms, with {loss} packet loss.",
    "از {a} تا {b} کندتر است؛ حدود {ms} میلی‌ثانیه بیشتر و {loss} افت بسته.",
  ],
} satisfies Messages;
