// Server optimization: opt-in sysctl groups, previews, undo and reset.
import type { Messages } from "./types";

export const optimize = {
  optimize: ["Optimization", "بهینه‌سازی"],
  optimizeIntro: [
    "Server-wide kernel settings for tunnel and forwarding servers: choose a profile, then review and apply four opt-in groups. Nothing changes until you apply a group. Every change can be undone step by step, and Reset returns each setting to its original value and removes the panel's files.",
    "تنظیمات سراسری هسته برای سرورهای تونل و فوروارد: یک حالت انتخاب کنید، بعد چهار گروه اختیاری را بررسی و اعمال کنید. تا گروهی را اعمال نکنید هیچ چیزی تغییر نمی‌کند. هر تغییر مرحله‌به‌مرحله قابل برگشت است و «بازنشانی کامل» همهٔ مقدارها را به حالت اول برمی‌گرداند و فایل‌های پنل را پاک می‌کند.",
  ],
  optMemory: ["Memory", "حافظه"],
  optFlows: ["Tracked connections", "اتصال‌های ردیابی‌شده"],
  optCongestion: ["Congestion control", "کنترل ازدحام"],
  optUndo: ["Undo last step", "برگشت آخرین مرحله"],
  optUndoTitle: ["Undo the last step?", "آخرین مرحله برگردد؟"],
  optUndoBody: [
    "Settings return to the values they had before the last apply or restore. Values someone changed outside the panel since then are left alone.",
    "تنظیمات به مقدارهای پیش از آخرین اعمال یا بازگردانی برمی‌گردند. مقدارهایی که از آن زمان بیرون از پنل تغییر کرده‌اند دست نمی‌خورند.",
  ],
  optReset: ["Reset everything", "بازنشانی کامل"],
  optResetTitle: [
    "Return every setting to its original value?",
    "همهٔ تنظیمات به مقدار اول برگردند؟",
  ],
  optResetBody: [
    "{n} settings return to the values they had before the panel first changed them, and the panel's sysctl and module files are deleted. Undo history is cleared.",
    "{n} تنظیم به مقدار پیش از نخستین تغییر پنل برمی‌گردد و فایل‌های sysctl و ماژول پنل پاک می‌شوند. تاریخچهٔ برگشت هم پاک می‌شود.",
  ],
  optResetButton: ["Reset and remove files", "بازنشانی و حذف فایل‌ها"],
  optServerToolsTitle: ["ServerTools is installed", "ServerTools نصب است"],
  optServerToolsBody: [
    "Its settings stay as they are until you apply a group here. The panel's file loads after ServerTools, so for keys both set, the panel's value wins at boot. Rolling ServerTools back later may change them again; check this page afterwards.",
    "تنظیمات آن تا وقتی اینجا گروهی را اعمال نکنید دست نمی‌خورند. فایل پنل بعد از ServerTools بارگذاری می‌شود، پس برای کلیدهای مشترک مقدار پنل هنگام بوت اعمال می‌شود. برگرداندن ServerTools در آینده ممکن است آن‌ها را دوباره تغییر دهد؛ بعد از آن این صفحه را بررسی کنید.",
  ],
  optImportTitle: ["Settings from an earlier version", "تنظیمات نسخهٔ قبلی"],
  optImportBody: [
    "Tuning made with an earlier version was found. It is taken over on your first change here, and Reset returns its keys to their original values as well.",
    "تنظیماتی که با نسخهٔ قبلی انجام شده پیدا شد. با نخستین تغییر در این صفحه تحویل گرفته می‌شود و «بازنشانی کامل» کلیدهای آن را هم به مقدار اول برمی‌گرداند.",
  ],
  optOther: [
    "Also set to {value} by {file}; the panel's value wins at boot.",
    "در {file} هم با مقدار {value} تنظیم شده؛ هنگام بوت مقدار پنل اعمال می‌شود.",
  ],
  optDrifted: [
    "{n} changed outside the panel",
    "{n} مورد بیرون از پنل تغییر کرده",
  ],
  optReview: ["Review and apply", "بررسی و اعمال"],
  optRestoreGroup: ["Restore originals", "برگرداندن مقدار اول"],
  optRestoreGroupTitle: [
    "Restore the original values of {group}?",
    "مقدارهای اول «{group}» برگردند؟",
  ],
  optRestoreGroupBody: [
    "Settings of this group return to the values they had before the panel changed them. Other groups stay as they are. You can undo this step.",
    "تنظیمات این گروه به مقدار پیش از تغییر پنل برمی‌گردند و گروه‌های دیگر دست نمی‌خورند. این مرحله قابل برگشت است.",
  ],
  optSame: ["Already recommended", "از قبل همان مقدار پیشنهادی"],
  optMissing: ["Not on this kernel", "در این هسته نیست"],
  optApplyTitle: ["{group}: review changes", "«{group}»: بررسی تغییرات"],
  optApplyBody: [
    "These settings affect the whole server, apply at once and persist after reboot. Each value is compared with the server's own first: limits only grow, timeouts only shrink, and a value that is already better (including the provider's default) stays.",
    "این تنظیمات روی کل سرور اثر دارند، بلافاصله اعمال می‌شوند و بعد از ریبوت هم باقی می‌مانند. هر مقدار اول با مقدار خود سرور مقایسه می‌شود: سقف‌ها فقط بزرگ‌تر و زمان‌ها فقط کوتاه‌تر می‌شوند و مقداری که از قبل بهتر است (از جمله پیش‌فرض دیتاسنتر) حفظ می‌شود.",
  ],
  optApplyButton: ["Apply {n} changes", "اعمال {n} تغییر"],
  optNothing: [
    "This server already meets these values; nothing to change.",
    "این سرور از قبل این مقدارها را دارد؛ چیزی برای تغییر نیست.",
  ],
  optMemoryEstimate: [
    "A completely full connection table would use about {v} of memory; entries cost memory only while connections exist.",
    "جدول اتصال در حالت کاملاً پر حدود {v} حافظه می‌گیرد؛ هر رکورد فقط تا وقتی اتصال وجود دارد حافظه مصرف می‌کند.",
  ],
  optLoadingPlan: ["Reading current values…", "در حال خواندن مقدارهای فعلی…"],
  optGroup_conntrack: ["Connection tracking", "ردیابی اتصال"],
  optGroupWhy_conntrack: [
    "Fixes ping and jitter that rise over hours and clear after a reboot. Abandoned connections expire in an hour instead of five days, and the table and its index grow with the server's memory.",
    "بالا رفتن پینگ و جیتر بعد از چند ساعت را که با ریبوت درست می‌شود رفع می‌کند. اتصال‌های رهاشده به‌جای پنج روز بعد از یک ساعت پاک می‌شوند و جدول و فهرست آن متناسب با حافظهٔ سرور بزرگ می‌شوند.",
  ],
  optGroupFor_conntrack: [
    "Every server with nftables or iptables forwards.",
    "همهٔ سرورهایی که فوروارد nftables یا iptables دارند.",
  ],
  optGroup_queues: ["Packet queues", "صف بسته‌ها"],
  optGroupWhy_queues: [
    "Lets the network card hand more packets to the kernel per pass and keeps short bursts from being dropped.",
    "به کارت شبکه اجازه می‌دهد در هر نوبت بسته‌های بیشتری به هسته تحویل دهد و از دور ریختن بسته‌ها در ترافیک لحظه‌ای جلوگیری می‌کند.",
  ],
  optGroupFor_queues: [
    "Busy servers with many users or high packet rates.",
    "سرورهای شلوغ با کاربران زیاد یا نرخ بستهٔ بالا.",
  ],
  optGroup_relay: ["Relay TCP", "TCP رله‌ها"],
  optGroupWhy_relay: [
    "For HAProxy, Realm and FRP connections this server makes itself: BBR and pacing for lossy international links, larger buffers for long distances, MTU probing for tunnels, and keepalives that hold idle connections open within the connection-tracking timeout.",
    "برای اتصال‌هایی که خود این سرور در HAProxy، Realm و FRP برقرار می‌کند: BBR و ارسال یکنواخت برای مسیرهای بین‌المللی پراتلاف، بافر بزرگ‌تر برای فاصلهٔ زیاد، کاوش MTU برای تونل‌ها و keepalive که اتصال‌های بی‌کار را در محدودهٔ زمان ردیابی اتصال باز نگه می‌دارد.",
  ],
  optGroupFor_relay: [
    "Servers that run HAProxy, Realm, FRP or rathole. Kernel forwards do not use these.",
    "سرورهایی که HAProxy، Realm، FRP یا rathole دارند. فورواردهای هسته از این‌ها استفاده نمی‌کنند.",
  ],
  "optWhy_flow-limit": [
    "Room for every user's connections; sized from memory by the profile.",
    "جا برای اتصال‌های همهٔ کاربران؛ اندازه‌اش را حالت انتخاب‌شده از روی حافظه تعیین می‌کند.",
  ],
  "optWhy_flow-buckets": [
    "Index size; half the limit keeps lookups short when the table is full.",
    "اندازهٔ فهرست؛ نصف سقف، جست‌وجو را در جدول پر هم کوتاه نگه می‌دارد.",
  ],
  "optWhy_idle-tcp": [
    "Forget idle connections within hours instead of the kernel's 5 days.",
    "فراموش کردن اتصال‌های بی‌کار در چند ساعت به‌جای 5 روز پیش‌فرض هسته.",
  ],
  "optWhy_closing-tcp": [
    "Free closing connections within seconds.",
    "آزاد کردن اتصال‌های در حال بسته شدن در چند ثانیه.",
  ],
  optWhy_udp: [
    "Keep one-way UDP mappings a little longer.",
    "نگه داشتن نگاشت‌های UDP یک‌طرفه کمی طولانی‌تر.",
  ],
  "optWhy_udp-stream": [
    "Keep WireGuard and QUIC sessions mapped between packets.",
    "نگه داشتن نشست‌های WireGuard و QUIC بین بسته‌ها.",
  ],
  "optWhy_liberal-tcp": [
    "Keep long VPN connections alive when a lossy link reorders packets, instead of marking them invalid.",
    "زنده نگه داشتن اتصال‌های طولانی VPN وقتی لینک پرافت بسته‌ها را جابه‌جا می‌رساند، به‌جای نامعتبر شمردن آن‌ها.",
  ],
  optWhy_backlog: [
    "Queue more received packets per core before dropping.",
    "صف کردن بستهٔ بیشتر برای هر هسته پیش از دور ریختن.",
  ],
  optWhy_budget: [
    "Process more packets per pass.",
    "پردازش بستهٔ بیشتر در هر نوبت.",
  ],
  "optWhy_accept-queue": [
    "Longer accept queue for relay listeners.",
    "صف پذیرش بلندتر برای شنونده‌های رله.",
  ],
  "optWhy_syn-queue": [
    "Absorb bursts of new connections.",
    "تحمل هجوم ناگهانی اتصال‌های جدید.",
  ],
  optWhy_pacing: [
    "Fair-queue pacing that BBR works best with (new interfaces or after reboot).",
    "صف منصفانه که BBR با آن بهترین کارایی را دارد (رابط‌های جدید یا بعد از ریبوت).",
  ],
  optWhy_bbr: [
    "Keeps throughput high on links with loss.",
    "حفظ سرعت در مسیرهای دارای اتلاف بسته.",
  ],
  optWhy_buffers: [
    "Larger windows for distant servers.",
    "پنجرهٔ بزرگ‌تر برای سرورهای دور.",
  ],
  "optWhy_mtu-probing": [
    "Recover when a tunnel silently drops large packets.",
    "بازیابی وقتی تونل بسته‌های بزرگ را بی‌صدا دور می‌ریزد.",
  ],
  "optWhy_idle-restart": [
    "Do not slow down again after a pause.",
    "کند نشدن دوباره بعد از مکث.",
  ],
  optWhy_keepalive: [
    "Probe idle relay connections well before connection tracking forgets them.",
    "بررسی اتصال‌های بی‌کار رله، خیلی پیش از آن‌که ردیابی اتصال آن‌ها را فراموش کند.",
  ],
  "optWhy_fin-timeout": [
    "Release half-closed relay sockets sooner.",
    "آزاد کردن زودتر سوکت‌های نیمه‌بستهٔ رله.",
  ],
  "optWhy_tw-reuse": [
    "Reuse ports of closed outgoing connections safely.",
    "استفادهٔ امن دوباره از پورت اتصال‌های خروجی بسته‌شده.",
  ],
  optKeyFlowLimit: ["Connection limit", "سقف اتصال‌ها"],
  optKeyBuckets: ["Index buckets", "خانه‌های فهرست"],
  optKeyIdleTcp: ["Idle TCP kept", "نگهداری TCP بی‌کار"],
  optKeyTimeWait: ["TCP \u2066TIME-WAIT\u2069", "TCP در \u2066TIME-WAIT\u2069"],
  optKeyFinWait: ["TCP FIN-WAIT", "TCP در FIN-WAIT"],
  optKeyCloseWait: ["TCP CLOSE-WAIT", "TCP در CLOSE-WAIT"],
  optKeyUdp: ["UDP one-way", "UDP یک‌طرفه"],
  optKeyUdpStream: ["UDP streams", "جریان‌های UDP"],
  optKeyLiberalTcp: ["Accept reordered TCP", "پذیرش بستهٔ نامرتب TCP"],
  optKeyBacklog: ["Receive backlog", "صف دریافت"],
  optKeyBudget: ["Packets per pass", "بسته در هر نوبت"],
  optKeyBudgetTime: ["Time per pass (µs)", "زمان هر نوبت (µs)"],
  optKeyAcceptQueue: ["Accept queue", "صف پذیرش"],
  optKeySynQueue: ["SYN queue", "صف SYN"],
  optKeyQdisc: ["Default queue discipline", "نظم صف پیش‌فرض"],
  optKeyCongestion: ["Congestion control", "کنترل ازدحام"],
  optKeyRmemMax: ["Max receive buffer", "حداکثر بافر دریافت"],
  optKeyWmemMax: ["Max send buffer", "حداکثر بافر ارسال"],
  optKeyTcpRmem: ["TCP receive window", "پنجرهٔ دریافت TCP"],
  optKeyTcpWmem: ["TCP send window", "پنجرهٔ ارسال TCP"],
  optKeyMtuProbing: ["MTU probing", "کاوش MTU"],
  optKeySlowStart: ["Slow start after idle", "شروع آهسته بعد از مکث"],
  optKeyKeepalive: ["Keepalive after", "keepalive پس از"],
  optKeyKeepaliveInterval: ["Keepalive interval", "فاصلهٔ keepalive"],
  optKeyKeepaliveProbes: ["Keepalive probes", "تعداد keepalive"],
  optKeyFinTimeout: ["FIN timeout", "زمان FIN"],
  optKeyTwReuse: [
    "Reuse \u2066TIME-WAIT\u2069 ports",
    "استفادهٔ دوباره از پورت \u2066TIME-WAIT\u2069",
  ],
  optMore: ["More actions", "کارهای بیشتر"],
  optHeroTitle: [
    "{n} improvements available for this server",
    "{n} بهبود برای این سرور آماده است",
  ],
  optHeroNone: ["This server is up to date", "این سرور به‌روز است"],
  optReviewRecommended: ["Review recommendations", "بررسی پیشنهادها"],
  optApplyAll: ["Apply all ({n})", "اعمال همه ({n})"],
  optRecommendedTitle: [
    "Recommendations for this server",
    "پیشنهادهای این سرور",
  ],
  optFitBadge: ["Fits this server", "مناسب این سرور"],
  optImprovements: ["{n} improvements", "{n} بهبود"],
  optPartly: ["Applied · {n} more", "اعمال شده · {n} مورد دیگر"],
  optAllApplied: ["Applied", "اعمال شده"],
  optUpToDate: ["Already optimal", "از قبل بهینه"],
  optKept: ["Server value is better; kept", "مقدار سرور بهتر است؛ حفظ می‌شود"],
  optManagedKey: ["Managed", "مدیریت‌شده"],
  optOriginalValue: ["Original {v}", "مقدار اول {v}"],
  optPlanChanges: ["{n} changes", "{n} تغییر"],
  optPlanKept: [
    "{n} server values are already better and stay as they are.",
    "{n} مقدار سرور از قبل بهتر است و دست نمی‌خورد.",
  ],
  optUnchanged: ["No change needed ({n})", "بدون نیاز به تغییر ({n})"],
  optSafetyTitle: ["How changes stay safe", "تغییرات چطور امن می‌مانند"],
  optSafety1: [
    "Never worse: each value is compared with what the server has now, including the provider's defaults, and kept when it is already as good.",
    "هرگز بدتر نمی‌شود: هر مقدار با مقدار فعلی سرور، از جمله پیش‌فرض دیتاسنتر، مقایسه می‌شود و اگر به همان خوبی باشد حفظ می‌شود.",
  ],
  optSafety2: [
    "Every apply is one undo step; a group can return to its original values on its own.",
    "هر اعمال یک مرحلهٔ قابل برگشت است و هر گروه جداگانه به مقدارهای اول برمی‌گردد.",
  ],
  optSafety3: [
    "Reset everything restores every original value and deletes the panel's files.",
    "بازنشانی کامل همهٔ مقدارهای اول را برمی‌گرداند و فایل‌های پنل را پاک می‌کند.",
  ],
  optHistoryTitle: ["History", "تاریخچه"],
  optHistoryBody: [
    "{n} settings managed · {s} undo steps",
    "{n} تنظیم مدیریت‌شده · {s} مرحلهٔ قابل برگشت",
  ],
  optFilesTitle: ["Files", "فایل‌ها"],
  optGroup_routing: ["Tunnels & routing", "تونل و مسیریابی"],
  optGroupWhy_routing: [
    "Strict reverse-path filtering drops replies that come back on a different interface, which breaks GRE and additional IPs with their own gateway; loose mode still drops spoofed sources the host cannot route at all. A forwarder should also neither send nor accept ICMP redirects.",
    "فیلتر سخت‌گیرانهٔ مسیر برگشت، پاسخ‌هایی را که از رابط دیگری برمی‌گردند دور می‌ریزد و GRE و آی‌پی‌های اضافه با گیت‌وی جدا را خراب می‌کند؛ حالت آزاد همچنان مبداهای جعلی‌ای را که سرور اصلاً مسیری به آن‌ها ندارد دور می‌ریزد. سرور فوروارد همچنین نباید ICMP redirect بفرستد یا بپذیرد.",
  ],
  optGroupFor_routing: [
    "Servers with GRE or more than one IP address.",
    "سرورهای دارای GRE یا بیش از یک آی‌پی.",
  ],
  optWhy_notsent: [
    "Keep less unsent data per socket, which lowers relay latency under BBR.",
    "نگه داشتن دادهٔ ارسال‌نشدهٔ کمتر در هر سوکت؛ تأخیر رله را با BBR کم می‌کند.",
  ],
  "optWhy_rp-filter": [
    "Strict becomes loose; an existing off or loose setting stays.",
    "حالت سخت‌گیرانه آزاد می‌شود؛ حالت خاموش یا آزاد موجود حفظ می‌شود.",
  ],
  optWhy_redirects: [
    "Do not tell clients to bypass this server.",
    "به کلاینت‌ها نگفتن که این سرور را دور بزنند.",
  ],
  "optWhy_accept-redirects": [
    "Ignore route changes sent by other hosts.",
    "نادیده گرفتن تغییر مسیری که میزبان‌های دیگر می‌فرستند.",
  ],
  optKeyNotsent: ["Unsent data per socket", "دادهٔ ارسال‌نشده در هر سوکت"],
  optKeyRpFilterAll: ["Reverse-path filter (all)", "فیلتر مسیر برگشت (همه)"],
  optKeyRpFilterDefault: [
    "Reverse-path filter (new interfaces)",
    "فیلتر مسیر برگشت (رابط‌های جدید)",
  ],
  optKeySendRedirectsAll: ["Send redirects (all)", "ارسال redirect (همه)"],
  optKeySendRedirectsDefault: [
    "Send redirects (new interfaces)",
    "ارسال redirect (رابط‌های جدید)",
  ],
  optKeyAcceptRedirectsAll: ["Accept redirects (all)", "پذیرش redirect (همه)"],
  optKeyAcceptRedirectsDefault: [
    "Accept redirects (new interfaces)",
    "پذیرش redirect (رابط‌های جدید)",
  ],
  // Profiles: intensity level and goal.
  optProfileApplied: ["Applied: {p}", "اعمال‌شده: {p}"],
  optProfileNone: ["Nothing applied yet", "هنوز چیزی اعمال نشده"],
  optProfilePreview: [
    "Preview of another profile. Applying it moves already-applied settings to its values too, never below their original values.",
    "پیش‌نمایش حالت دیگری است. با اعمال آن، تنظیمات اعمال‌شده هم به مقدارهای همین حالت می‌روند، ولی هرگز پایین‌تر از مقدار اول سرور نمی‌آیند.",
  ],
  optProfileCapped: [
    "This server has less than 2 GB of memory, so Aggressive keeps the Balanced connection table and buffer sizes. Its shorter timeouts and larger queues still apply.",
    "حافظهٔ این سرور کمتر از 2 گیگابایت است، پس حالت تهاجمی اندازهٔ جدول اتصال و بافرها را در حد متعادل نگه می‌دارد. زمان‌های کوتاه‌تر و صف‌های بزرگ‌ترش همچنان اعمال می‌شوند.",
  ],
  optLevelLegend: ["Intensity", "شدت"],
  optLevel_conservative: ["Conservative", "محافظه‌کار"],
  optLevel_balanced: ["Balanced", "متعادل"],
  optLevel_aggressive: ["Aggressive", "تهاجمی"],
  optLevelWhy_conservative: [
    "Fixes the common problems with the smallest changes: 4% of memory for connections, 2-hour idle TCP, 16 MiB buffers.",
    "مشکلات رایج را با کمترین تغییر رفع می‌کند: 4٪ حافظه برای اتصال‌ها، TCP بی‌کار 2 ساعت، بافر 16 مگابایت.",
  ],
  optLevelWhy_balanced: [
    "Recommended for most tunnel servers: 8% of memory, 1-hour idle TCP, 32 MiB buffers, BBR.",
    "پیشنهادی برای بیشتر سرورهای تونل: 8٪ حافظه، TCP بی‌کار 1 ساعت، بافر 32 مگابایت، BBR.",
  ],
  optLevelWhy_aggressive: [
    "For busy servers with spare memory: 16% of memory, 30-minute idle TCP, 64 MiB buffers, long queues.",
    "برای سرورهای شلوغ با حافظهٔ کافی: 16٪ حافظه، TCP بی‌کار 30 دقیقه، بافر 64 مگابایت، صف‌های بلند.",
  ],
  optDefault: ["Default", "پیش‌فرض"],
  optGoalLegend: ["Goal", "هدف"],
  optGoalHint_general: ["Mixed use", "کاربرد ترکیبی"],
  optGoalHint_users: ["Many connections", "اتصال‌های زیاد"],
  optGoalHint_latency: ["Games and calls", "بازی و تماس"],
  optGoalHint_relay: ["Iran → abroad", "ایران به خارج"],
  optProgress: [
    "{n}% of this profile is in place",
    "{n}٪ این حالت اعمال شده است",
  ],
  optProfilePreviewing: ["Previewing another profile", "پیش‌نمایش حالت دیگر"],
  optGoal_general: ["General", "عمومی"],
  optGoal_users: ["Many users", "کاربر زیاد"],
  optGoal_latency: ["Low latency", "تأخیر کم"],
  optGoal_relay: ["Relay abroad", "رله به خارج"],
  optGoalWhy_general: [
    "No special workload: the level's values as they are.",
    "بدون کار خاص: همان مقدارهای سطح انتخاب‌شده.",
  ],
  optGoalWhy_users: [
    "Many VPN users through relays: a wider local port range (it never takes a port a service listens on), more TIME-WAIT slots and longer connection queues.",
    "کاربران VPN زیاد از طریق رله‌ها: بازهٔ پورت محلی بزرگ‌تر (هیچ‌وقت پورتی را که سرویسی روی آن گوش می‌دهد نمی‌گیرد)، جای \u2066TIME-WAIT\u2069 بیشتر و صف اتصال بلندتر.",
  ],
  optGoalWhy_latency: [
    "Games and calls: 16 KiB of unsent data per relay socket for less queueing delay, and UDP mappings that last 2 and 5 minutes.",
    "بازی و تماس: 16 کیلوبایت دادهٔ ارسال‌نشده در هر سوکت رله برای صف کوتاه‌تر، و نگه‌داشتن نگاشت‌های UDP تا 2 و 5 دقیقه.",
  ],
  optGoalWhy_relay: [
    "An entrance in Iran that relays many users to a server abroad: the Many users queues and port range, plus the Low latency extras for the long path (less unsent data per socket, UDP mappings that last 2 and 5 minutes). Use it on the Iran server; the foreign server usually fits General or Many users.",
    "ورودی در ایران که کاربران زیادی را به سروری در خارج رله می‌کند: صف‌ها و بازهٔ پورت «کاربر زیاد»، به‌علاوهٔ تنظیم‌های «تأخیر کم» برای مسیر دور (دادهٔ ارسال‌نشدهٔ کمتر در هر سوکت، نگاشت‌های UDP تا 2 و 5 دقیقه). روی سرور ایران استفاده کنید؛ برای سرور خارج معمولاً «عمومی» یا «کاربر زیاد» مناسب است.",
  ],
  optHeroProfile: ["Profile: {level} · {goal}.", "حالت: {level} · {goal}."],
  optApplyProfile: ["Profile {level} · {goal}.", "حالت {level} · {goal}."],
  optPlanEditHint: [
    "Edit any value to set your own within safe limits.",
    "هر مقدار را می‌توانید در محدودهٔ امن به دلخواه تغییر دهید.",
  ],
  optEdit: ["Edit", "ویرایش"],
  optUseRecommended: ["Use recommended", "مقدار پیشنهادی"],
  optFieldValue: ["Value", "مقدار"],
  optFieldMin: ["Min", "کمینه"],
  optFieldDefault: ["Default", "پیش‌فرض"],
  optFieldMax: ["Max", "بیشینه"],
  optFieldLow: ["From", "از"],
  optFieldHigh: ["To", "تا"],
  optAllowed: ["Allowed: {min} to {max}", "مجاز: {min} تا {max}"],
  optAllowed_triple: [
    "Each field {min} to {max}, in ascending order",
    "هر بخش {min} تا {max}، به ترتیب صعودی",
  ],
  optAllowed_range: [
    "Ports {min} to {max}; From below To",
    "پورت {min} تا {max}؛ «از» کوچک‌تر از «تا»",
  ],
  optCustom: ["Custom", "سفارشی"],
  optWorse: ["Worse than original", "بدتر از مقدار اول"],
  optOff: ["Not used by this profile", "در این حالت استفاده نمی‌شود"],
  optWorseTitle: [
    "{n} custom values are worse than the server's original",
    "{n} مقدار سفارشی از مقدار اول سرور بدتر است",
  ],
  optWorseBody: [
    "Those values are below what the server or its provider had before the panel changed anything. They are applied only if you confirm, and Undo or Reset still restores the originals.",
    "این مقدارها از چیزی که سرور یا دیتاسنتر پیش از تغییر پنل داشت پایین‌ترند. فقط با تأیید شما اعمال می‌شوند و «برگشت» یا «بازنشانی» همچنان مقدار اول را برمی‌گرداند.",
  ],
  optWorseAccept: [
    "I understand and want to apply them",
    "متوجهم و می‌خواهم اعمال شوند",
  ],
  optRegressionTitle: [
    "{n} outages since the last optimization step",
    "{n} قطعی از آخرین مرحلهٔ بهینه‌سازی",
  ],
  optRegressionBody: [
    "Health recorded outages that began after the last apply: {names}. If these tunnels were fine before, undo the step.",
    "پایش سلامت بعد از آخرین اعمال قطعی ثبت کرده است: {names}. اگر این تونل‌ها پیش از آن سالم بودند، مرحله را برگردانید.",
  ],
  optKeyPortRange: ["Local port range", "بازهٔ پورت محلی"],
  optKeyTwBuckets: ["\u2066TIME-WAIT\u2069 slots", "جای \u2066TIME-WAIT\u2069"],
  optWhy_ports: [
    "More source ports for relay connections to the same destination.",
    "پورت مبدأ بیشتر برای اتصال‌های رله به یک مقصد.",
  ],
  "optWhy_tw-buckets": [
    "Room for closed connections, so busy relays do not drop them early.",
    "جا برای اتصال‌های بسته‌شده، تا رله‌های شلوغ آن‌ها را زودتر از موعد دور نریزند.",
  ],
  optGroup_nic: ["Network card", "کارت شبکه"],
  optGroupWhy_nic: [
    "A virtual card with one receive queue hands every packet to one CPU, which then shows high softirq while the others idle. Packet steering (RPS) spreads that work across all CPUs; a longer transmit queue absorbs bursts on fast uplinks. These are not sysctls: a small boot unit (gre-manager-optimize.service) applies them again after a reboot.",
    "کارت مجازی با یک صف دریافت، همهٔ بسته‌ها را به یک CPU می‌دهد؛ آن CPU درگیر softirq می‌شود و بقیه بیکار می‌مانند. پخش پردازش بسته (RPS) این کار را بین همهٔ CPUها تقسیم می‌کند و صف ارسال بلندتر، جهش ترافیک را روی خط‌های سریع جذب می‌کند. این‌ها تنظیم sysctl نیستند: یک سرویس کوچک بوت (gre-manager-optimize.service) بعد از ریبوت دوباره اعمالشان می‌کند.",
  ],
  optGroupFor_nic: [
    "Servers with two or more CPUs and a single-queue card, or high packet rates.",
    "سرورهای دارای دو CPU یا بیشتر با کارت تک‌صفی، یا نرخ بستهٔ بالا.",
  ],
  optKeyTxqueuelen: ["Transmit queue", "صف ارسال"],
  optKeyRps: ["Packet steering (RPS)", "پخش پردازش بسته (RPS)"],
  optWhy_txqueuelen: [
    "Packets the card can hold before it drops; longer absorbs bursts. Low latency keeps the server's own queue.",
    "تعداد بسته‌ای که کارت پیش از دور ریختن نگه می‌دارد؛ صف بلندتر جهش‌ها را جذب می‌کند. حالت «تأخیر کم» صف خود سرور را نگه می‌دارد.",
  ],
  optWhy_rps: [
    "Spreads receive work of a single-queue card over every CPU; a mask the server already set is kept.",
    "کار دریافت کارت تک‌صفی را بین همهٔ CPUها پخش می‌کند؛ اگر سرور خودش ماسکی تنظیم کرده باشد همان می‌ماند.",
  ],
  optUplink: ["Uplink", "رابط خروجی"],
  optWatch: [
    "Undo automatically if tunnels go down",
    "برگشت خودکار در صورت قطع تونل‌ها",
  ],
  optWatchHelp: [
    "Health keeps watching: if a connection that is healthy now goes down in this window, this step is undone and you are notified.",
    "پایش سلامت ادامه می‌دهد: اگر اتصالی که الان سالم است در این مدت قطع شود، این مرحله برگردانده می‌شود و اعلان دریافت می‌کنید.",
  ],
  optWatchNeedsHealth: [
    "Turn on Health monitoring to use automatic undo.",
    "برای برگشت خودکار، پایش سلامت را روشن کنید.",
  ],
  optWatchOff: ["Off", "خاموش"],
  optWatchMinutes: ["{n} minutes", "{n} دقیقه"],
  optWatchActive: ["Watching tunnel health", "در حال پایش سلامت تونل‌ها"],
  optWatchActiveBody: [
    "{n} healthy connections are watched; an outage undoes the last step automatically. {left} left.",
    "{n} اتصال سالم زیر نظر است؛ هر قطعی، آخرین مرحله را خودکار برمی‌گرداند. {left} باقی مانده.",
  ],
  optWatchKept: [
    "The last step passed its watch",
    "آخرین مرحله از پایش سربلند بیرون آمد",
  ],
  optWatchKeptBody: [
    "No connection went down; the settings stay (finished {t}).",
    "هیچ اتصالی قطع نشد و تنظیمات می‌ماند (پایان در {t}).",
  ],
  optWatchUndone: [
    "The last step was undone automatically",
    "آخرین مرحله خودکار برگردانده شد",
  ],
  optWatchUndoneBody: [
    "{names} went down after the apply; the previous values are back ({t}).",
    "{names} بعد از اعمال قطع شد و مقدارهای قبلی برگشتند ({t}).",
  ],
  optWatchFailed: ["Automatic undo failed", "برگشت خودکار ناموفق بود"],
  optWatchFailedBody: [
    "{names} went down, but undo failed: {e}. Undo the last step by hand.",
    "{names} قطع شد ولی برگشت ناموفق بود: {e}. آخرین مرحله را دستی برگردانید.",
  ],
} satisfies Messages;
