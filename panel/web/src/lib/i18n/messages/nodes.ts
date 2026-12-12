// Nodes (Agents), pairing and node traffic.
import { panelVersion } from "../../version";
import type { Messages } from "./types";

export const nodes = {
  nodeCapabilitiesHelp: [
    "An Agent only reports by default. To create GRE and FRP from this panel, turn on Let this panel create tunnels there (--operations) when you install it. Traffic reports need --traffic and collection turned on on that server.",
    "ایجنت در حالت عادی فقط وضعیت سرور را گزارش می‌دهد. برای ساختن GRE و FRP از این پنل، آن را با گزینهٔ «اجازهٔ ساخت تونل از این پنل» (--operations) نصب کنید. گزارش مصرف به --traffic و روشن کردن ثبت مصرف روی همان سرور نیاز دارد.",
  ],
  nodeStepAgentHelp: [
    "Paste it into the other server's terminal as root. It installs the Agent and connects it; the other server needs no open port.",
    "دستور را در ترمینال سرور دیگر با دسترسی root بچسبانید. ایجنت نصب و وصل می‌شود و لازم نیست پورتی روی آن سرور باز کنید.",
  ],
  nodeStepInviteHelp: [
    "Choose Add server and give it a name. You get one ready command with the code inside.",
    "«افزودن سرور» را بزنید و یک نام بدهید. یک دستور آماده می‌گیرید که کد اتصال داخلش است.",
  ],
  nodeStepAgent: [
    "Run the command on the other server",
    "اجرای دستور روی سرور دیگر",
  ],
  nodeStepInvite: ["Create the command", "ساختن دستور اتصال"],
  nodeStepController: ["Prepare this panel server", "آماده کردن سرور پنل"],
  controllerHTTPNote: [
    "The panel may stay on HTTP. Agents use their own TLS connection on port 9443 with pinned certificates; no HTTPS certificate is needed.",
    "پنل می‌تواند با HTTP باز شود. ایجنت‌ها از اتصال TLS جداگانه روی پورت 9443 و با گواهی مخصوص خودشان وصل می‌شوند؛ گواهی HTTPS لازم نیست.",
  ],
  controllerAddress: ["Panel server IP or domain", "آی‌پی یا دامنهٔ سرور پنل"],
  controllerSetupStep: [
    "Run this once on this panel server and open TCP port 9443 in its firewall, then check again.",
    "این دستور را یک بار روی همین سرور پنل اجرا کنید و پورت TCP 9443 را در فایروالش باز کنید؛ بعد «دوباره بررسی کن» را بزنید.",
  ],
  controllerRequiredHelp: [
    "First turn on the Agent listener on this panel server. The panel can stay on HTTP.",
    "اول سرویس اتصال ایجنت‌ها را روی همین سرور روشن کنید. پنل می‌تواند همچنان با HTTP باز شود.",
  ],
  nodeTraffic: ["Traffic", "مصرف ترافیک"],
  nodeTrafficObserved: ["Report received", "زمان دریافت گزارش"],
  nodeTrafficNoSamples: ["No samples yet", "هنوز نمونه‌ای ثبت نشده"],
  nodeTrafficUnknown: [
    "Resource absent from inventory",
    "اتصال در موجودی فعلی نیست",
  ],
  nodeTrafficCurrent: ["Current cycle", "دورهٔ فعلی"],
  readOnly: ["Read only", "فقط مشاهده"],
  nodeTrafficHelp: [
    "Optional snapshots from this server, refreshed every 60 seconds while this tab is open. Refresh reads the latest report; it does not trigger a new sample. Received/sent follow the server interface or entrance direction. Overlapping GRE and forwarding bytes are never summed. Configure collection locally; remote reset, quotas and history are not available here.",
    "گزارش اختیاری همین سرور است و تا وقتی این تب باز باشد، هر 60 ثانیه به‌روز می‌شود. دکمهٔ به‌روزرسانی آخرین گزارش دریافتی را می‌خواند و نمونهٔ جدید نمی‌گیرد. جهت دریافت و ارسال نسبت به رابط یا ورودی سرور است. مصرف GRE و فوروارد ممکن است هم‌پوشانی داشته باشد و جمع نمی‌شود. تنظیم ثبت مصرف روی خود نود انجام می‌شود؛ ریست، سقف و تاریخچهٔ راه دور هنوز در این بخش نیست.",
  ],
  nodeTrafficWaiting: ["No traffic report yet", "هنوز گزارش مصرفی نرسیده"],
  nodeTrafficSetup: [
    "Install or update this Agent with --traffic, then turn collection on on that server. Its identity is kept. Older Agents keep reporting without traffic.",
    "ایجنت این سرور را با --traffic نصب یا به‌روز کنید و بعد ثبت مصرف را روی همان سرور روشن کنید. هویت فعلی حفظ می‌شود. ایجنت قدیمی بدون گزارش مصرف به کارش ادامه می‌دهد.",
  ],
  nodeTrafficStale: [
    "These are the last reported values. The report is old or collection encountered a problem; check the Agent and its last sample time.",
    "این اعداد آخرین مقادیر گزارش‌شده‌اند. گزارش قدیمی است یا ثبت مصرف با مشکل روبه‌رو شده؛ وضعیت ایجنت و زمان آخرین نمونه را بررسی کنید.",
  ],
  nodeTrafficEmpty: [
    "Collection may be paused, or nothing countable has been sampled yet. Turn it on on that server with sudo gtm-panel nodes traffic --enable.",
    "ممکن است ثبت مصرف خاموش باشد یا هنوز نمونه‌ای ثبت نشده باشد. برای روشن کردنش، روی همان سرور دستور sudo gtm-panel nodes traffic --enable را اجرا کنید.",
  ],
  nodeTrafficSample: ["Last sample", "آخرین نمونه"],
  nodeTrafficCycle: ["Cycle started", "شروع دوره"],

  connectionTopology: ["Entrance to destination", "مسیر ورودی به مقصد"],
  swapNodes: ["Swap entrance and destination", "جابه‌جایی ورودی و خروجی"],
  server: ["Server", "سرور"],
  tunnelId: ["GRE ID", "شناسهٔ GRE"],
  pairedConnections: ["Connect two servers", "اتصال دو سرور"],
  pairedConnectionsHelp: [
    "Create GRE or a reverse tunnel (Backhaul, GOST, rathole, FRP) on both servers from one setup.",
    "تونل GRE یا معکوس (Backhaul، GOST، rathole و FRP) را با یک فرم روی هر دو سرور بسازید.",
  ],
  noPairJobs: [
    "Your coordinated connections will appear here.",
    "اتصال‌های ساخته‌شده بین دو سرور اینجا نمایش داده می‌شوند.",
  ],
  pairCreate: ["New connection", "اتصال جدید"],
  pairEntrance: ["Entrance server", "سرور ورودی"],
  pairDestination: ["Destination server", "سرور مقصد"],
  pairEntranceIP: ["Entrance IP", "آی‌پی ورودی"],
  pairDestinationIP: ["Destination IP", "آی‌پی مقصد"],
  pairAddressHelp: [
    "Use a concrete IP assigned to the server and reachable from its peer. Automatic NAT mapping is not supported.",
    "آی‌پی باید روی سرور تنظیم شده و از سمت مقابل در دسترس باشد. نگاشت خودکار NAT پشتیبانی نمی‌شود.",
  ],
  pairNameHelp: [
    "Optional display name. Leave blank for an automatic name.",
    "نام نمایشی اختیاری است؛ خالی بگذارید تا خودکار انتخاب شود.",
  ],
  pairPublicPort: ["Public port", "پورت ورودی کاربران"],
  pairControlPort: ["Tunnel control port", "پورت ارتباط دو سرور"],
  pairServiceIP: ["Service IP on destination", "آی‌پی سرویس روی مقصد"],
  pairServicePort: ["Service port on destination", "پورت سرویس روی مقصد"],
  pairReview: ["Review connection", "بررسی اتصال"],
  pairReviewHelp: [
    "Review both servers before starting. Existing resources are never overwritten.",
    "پیش از شروع، اطلاعات هر دو سرور را بررسی کنید. منابع موجود بازنویسی نمی‌شوند.",
  ],
  pairFormHelp: [
    "Choose the method and two servers; the hub sets up both ends, makes every key and installs a missing engine.",
    "روش و دو سرور را انتخاب کنید؛ هاب هر دو سمت را می‌سازد، کلیدها را خودش تولید می‌کند و موتور نصب‌نشده را نصب می‌کند.",
  ],
  pairAutoName: ["Automatic name", "نام خودکار"],
  pairStart: ["Check and create", "بررسی و ساخت"],
  pairConfirm: ["Connection works — keep it", "اتصال درست است؛ نگه‌دار"],
  pairRollback: ["Cancel and remove new resources", "لغو و حذف منابع جدید"],
  pairRetryRecovery: ["Retry safe recovery", "تلاش دوباره برای بازیابی امن"],
  pairLeaseUntil: ["Confirm before", "مهلت تأیید تا"],
  pairEnableHelp: [
    "Needs two online servers whose Agent may create tunnels (--operations).",
    "دو سرور آنلاین لازم است که ایجنتشان اجازهٔ ساخت تونل (--operations) داشته باشد.",
  ],
  pairSafetyHelp: [
    "Check connectivity yourself, then confirm within five minutes of the first apply. Without confirmation, each broker attempts to remove its unchanged new resource. Interrupted or changed resources need inspection; this is not an atomic two-server transaction.",
    "ارتباط را خودتان بررسی و حداکثر تا پنج دقیقه پس از اولین اجرا تأیید کنید. بدون تأیید، بروکر هر سمت برای حذف منبع جدید و تغییرنکردهٔ خود اقدام می‌کند. توقف ناگهانی یا تغییر دستی نیاز به بررسی دارد؛ عملیات دو سرور اتمیک نیست.",
  ],
  pairGREHelp: [
    "Allow GRE protocol 47 between both servers. Entrance uses the existing Iran role; destination uses Kharej. No default routes or firewall policies are changed.",
    "پروتکل GRE با شمارهٔ 47 باید بین دو سرور مجاز باشد. ورودی از نقش فعلی ایران و مقصد از نقش خارج استفاده می‌کند. مسیر پیش‌فرض و سیاست فایروال تغییر نمی‌کند.",
  ],
  pairReverseHelp: [
    "Allow the control and public ports between the servers. The shared token, rathole keys and the rathole TLS certificate are generated here and sent only to these two servers.",
    "پورت ارتباط و پورت کاربران باید بین دو سرور باز باشد. توکن مشترک، کلیدهای rathole و گواهی TLS آن همین‌جا ساخته و فقط به این دو سرور فرستاده می‌شوند.",
  ],
  pairMethod: ["Method", "روش اتصال"],
  pairMethodDesc: [
    "GRE runs in the kernel; reverse tunnels pass where GRE is blocked or upload is cut.",
    "تونل GRE در کرنل اجرا می‌شود؛ تونل معکوس جایی کار می‌کند که GRE بسته است یا آپلود قطع می‌شود.",
  ],
  pairGRECard: [
    "Kernel tunnel, fastest and lightest. Needs protocol 47 open between the servers.",
    "تونل کرنلی، سریع‌ترین و سبک‌ترین. پروتکل 47 باید بین دو سرور باز باشد.",
  ],
  pairAutoInstall: ["Installs automatically", "خودکار نصب می‌شود"],
  pairInstallNote: [
    "{engine} is installed on {servers} first (the pinned, checksum-checked release).",
    "اول {engine} روی {servers} نصب می‌شود (نسخهٔ تأییدشده با بررسی checksum).",
  ],
  pairAgentOutdated: [
    "Update the Agent on {servers} to {version} or later for this method.",
    "برای این روش، ایجنت {servers} را به نسخهٔ {version} یا بالاتر به‌روز کنید.",
  ],
  pairServers: ["Servers", "سرورها"],
  pairServersGREDesc: [
    "Each end uses the address its peer reaches.",
    "هر سمت از آدرسی استفاده می‌کند که سمت مقابل به آن دسترسی دارد.",
  ],
  pairServersReverseDesc: [
    "Users connect to the entrance; the destination dials out to it, so it needs no open port.",
    "کاربران به ورودی وصل می‌شوند؛ مقصد خودش به ورودی وصل می‌شود و به پورت باز نیاز ندارد.",
  ],
  pairTunnel: ["Tunnel", "تونل"],
  pairTunnelDesc: [
    "An ID free on both servers and the MTU, measured on these routes.",
    "شناسه‌ای که روی هر دو سرور آزاد باشد و MTU اندازه‌گیری‌شده روی همین مسیرها.",
  ],
  pairPortsService: ["Ports and service", "پورت‌ها و سرویس"],
  pairServiceDesc: [
    "The service the destination reaches for each user, seen from the destination.",
    "سرویسی که مقصد برای هر کاربر به آن وصل می‌شود، از دید خود مقصد.",
  ],
  pairServiceOnEntrance: [
    "Backhaul keeps the service address on the entrance; the destination reaches it as seen from the destination.",
    "در Backhaul آدرس سرویس روی ورودی نگه داشته می‌شود؛ مقصد از دید خودش به آن وصل می‌شود.",
  ],
  pairedOnly: ["Two servers", "دو سرور"],
  os: ["Operating system", "سیستم‌عامل"],
  localInventoryError: [
    "This server's inventory could not be read. Check the panel broker and its saved state.",
    "اطلاعات این سرور خوانده نشد. سرویس بروکر پنل و تنظیمات ذخیره‌شده را بررسی کنید.",
  ],
  nodesSubtitle: [
    "Your panel host and connected servers, in one place.",
    "سرور پنل و سرورهای متصل را یک‌جا ببینید.",
  ],
  addNode: ["Add server", "افزودن سرور"],
  setupGuide: ["Setup guide", "راهنمای راه‌اندازی"],
  controllerEndpoint: ["Agent connection address", "آدرس اتصال ایجنت"],
  node_revoked: ["Access revoked", "دسترسی لغو شده"],
  localNode: [
    "Local server · no Agent needed",
    "سرور محلی · بدون نیاز به ایجنت",
  ],
  remoteNode: [
    "Remote server · outbound Agent",
    "سرور دیگر · اتصال از طریق ایجنت",
  ],
  lastSeen: ["Last contact", "آخرین ارتباط"],
  inventoryObserved: ["Inventory collected", "زمان دریافت اطلاعات"],
  notReported: ["Not reported yet", "هنوز دریافت نشده"],
  nodeWaitingHelp: [
    "Waiting for a valid inventory report. Install or start the Agent on this server.",
    "هنوز اطلاعاتی دریافت نشده است. ایجنت را روی این سرور نصب یا اجرا کنید.",
  ],
  nodeOfflineHelp: [
    "No contact for over three minutes. The inventory below is an older snapshot; tunnels may still be running.",
    "بیش از سه دقیقه ارتباطی نبوده است. اطلاعات نمایش‌داده‌شده قدیمی است؛ تونل‌ها ممکن است همچنان فعال باشند.",
  ],
  nodeInventoryError: [
    "Agent connected, but its local inventory could not be read. Previous inventory, when present, stays visible with its original time.",
    "ایجنت وصل شده، اما اطلاعات محلی خوانده نشده است. اطلاعات قبلی با زمان اصلی خودش نمایش داده می‌شود.",
  ],
  nodeDetails: ["View details", "جزئیات سرور"],
  revokeNode: ["Revoke access", "لغو دسترسی"],
  revokeNodeHelp: [
    "Blocks this Agent's reports and certificate renewal at once. No tunnel is stopped or deleted. Reconnecting needs a new code and identity.",
    "گزارش‌ها و تمدید گواهی این ایجنت فوراً قطع می‌شود. هیچ تونلی متوقف یا حذف نمی‌شود. برای اتصال دوباره، کد و هویت تازه لازم است.",
  ],
  nodeNameHelp: [
    "Choose a recognizable name, such as Tehran entrance or Frankfurt exit.",
    "نامی مشخص انتخاب کنید؛ مثلاً ورودی تهران یا خروجی فرانکفورت.",
  ],
  createInvitation: ["Create enrollment code", "ساخت کد اتصال"],
  inviteSecretHelp: [
    "Keep this command private: the code inside lets a server join. Closing this window clears it.",
    "این دستور را جایی منتشر نکنید؛ کد داخلش اجازهٔ ورود یک سرور را می‌دهد. با بستن پنجره پاک می‌شود.",
  ],
  enrollmentCode: ["Enrollment code", "کد اتصال"],
  invitationHttpHelp: [
    "This page is on HTTP. Take enrollment codes only over a safe path (HTTPS or a private network); the Agent connection itself is always encrypted.",
    "این صفحه با HTTP باز شده است. کد اتصال را فقط از مسیر امن (HTTPS یا شبکهٔ خصوصی) بردارید؛ ارتباط خود ایجنت همیشه رمزگذاری‌شده است.",
  ],
  agentPackageNotice: [
    `Use a matching v${panelVersion} Agent package. For offline packages, add --package-dir; see the guide.`,
    `برای ایجنت از بستهٔ هماهنگ نسخهٔ ${panelVersion} استفاده کنید. برای نصب آفلاین، گزینهٔ ‎--package-dir را اضافه کنید؛ راهنما را ببینید.`,
  ],
  manualCopyHelp: [
    "If the command still asks for the code (an older release), or you prefer to type it: run this command and paste the code at the hidden prompt. If copying fails, select the code and copy it by hand.",
    "اگر دستور باز هم کد را خواست (نسخهٔ قدیمی‌تر) یا ترجیح می‌دهید خودتان وارد کنید: این دستور را اجرا کنید و کد را در ورودی مخفی بچسبانید. اگر کپی کار نکرد، کد را انتخاب و دستی کپی کنید.",
  ],
  nodeDetailHelp: [
    "Latest inventory and optional traffic snapshots. Service status belongs to the reported time.",
    "آخرین گزارش اتصال‌ها و مصرف اختیاری؛ وضعیت سرویس به زمان ثبت گزارش مربوط است.",
  ],
  nodeIdentity: ["Stable node ID", "شناسهٔ ثابت سرور"],
  nodeGuide: ["Connecting servers", "راهنمای اتصال سرورها"],
  nodeGuideIntro: [
    "Four steps, once per server. This panel's own server is already listed.",
    "برای هر سرور یک بار، چهار مرحله. سرور خود پنل از قبل در فهرست است.",
  ],
  localGuide: [
    "The panel host is automatically listed. It may be your entrance, exit or a separate management server. Local tunnels work without enrollment or a third server.",
    "سرور پنل خودکار در فهرست است. می‌تواند ورودی، خروجی یا سرور جداگانهٔ مدیریت باشد. کار محلی به ثبت ایجنت یا سرور سوم نیاز ندارد.",
  ],
  nodeRecoveryGuide: [
    "Reports arrive about once a minute. Connection loss uses bounded retry delays; tunnels remain independent. Check the Agent and its read-only broker services, DNS, clock and control-port access. Certificates renew automatically while connected; after a 30-day expiry or revocation, use a fresh identity and invitation. Controller restarts clear cached inventory until the next report.",
    "گزارش‌ها حدود هر دقیقه می‌رسند. پس از قطع ارتباط تلاش مجدد انجام می‌شود و تونل‌ها مستقل می‌مانند. سرویس ایجنت و بروکر فقط‌خواندنی، DNS، ساعت و دسترسی پورت کنترل را بررسی کنید. گواهی در زمان اتصال خودکار تمدید می‌شود؛ پس از انقضای سی‌روزه یا لغو دسترسی، هویت و کد جدید لازم است. با راه‌اندازی مجدد پنل، اطلاعات موقت تا گزارش بعدی خالی می‌شود.",
  ],
  nodeRefreshHelp: [
    "Refresh to fetch the latest received inventory.",
    "برای دیدن آخرین اطلاعات دریافتی، تازه‌سازی کنید.",
  ],
  nodeBoundsHelp: [
    "Up to 64 identities and 256 KiB per report. Inventory remains a manually refreshed snapshot. Only active pair jobs poll every two seconds in this page. Opted-in Agents pull work every five to six seconds; inventory still reports about once a minute.",
    "حداکثر 64 هویت و 256 کیلوبایت برای هر گزارش. اطلاعات سرورها دستی تازه‌سازی می‌شود. فقط عملیات فعال این صفحه هر دو ثانیه بررسی می‌شود. ایجنت مجاز هر پنج تا شش ثانیه کار جدید می‌گیرد؛ اطلاعات سرور همچنان حدود هر دقیقه گزارش می‌شود.",
  ],
  nodeStepControllerDone: [
    "Done: other servers can connect to this panel.",
    "انجام شده؛ سرورهای دیگر می‌توانند به این پنل وصل شوند.",
  ],
  nodeStepControllerCheck: ["Check again", "دوباره بررسی کن"],
  nodeStepUse: ["Connect the servers", "وصل کردن سرورها به هم"],
  nodeStepUseHelp: [
    "The server shows up here within a minute. Then use Hub for one entrance with several exits, or Connect two servers for a single GRE or FRP link.",
    "سرور تا یک دقیقه در همین فهرست دیده می‌شود. بعد برای یک ورودی با چند خروجی از «هاب» و برای یک لینک GRE یا FRP بین دو سرور از «اتصال دو سرور» استفاده کنید.",
  ],
  nodeStartTitle: ["Connect another server", "اتصال سرور دیگر"],
  nodeStartHelp: [
    "Manage your other servers from this panel: four short steps, once per server.",
    "سرورهای دیگرتان را از همین پنل مدیریت کنید؛ چهار مرحلهٔ کوتاه، برای هر سرور یک بار.",
  ],
  enrollValidOnce: [
    "Works for one server until {time}",
    "برای یک سرور، تا ساعت {time} معتبر است",
  ],
  enrollValidMany: [
    "Works for {n} servers until {time}",
    "برای {n} سرور، تا ساعت {time} معتبر است",
  ],
  enrollOptions: ["Agent options", "گزینه‌های ایجنت"],
  enrollOperations: [
    "Let this panel create tunnels there",
    "اجازهٔ ساخت تونل از این پنل",
  ],
  enrollOperationsHelp: [
    "Needed for Hub and Connect two servers. Off: the server only reports what it runs.",
    "برای «هاب» و «اتصال دو سرور» لازم است. اگر خاموش باشد، سرور فقط وضعیتش را گزارش می‌دهد.",
  ],
  enrollOperationsHub: [
    "Always on for exits, so the hub can connect them.",
    "برای خروجی‌ها همیشه روشن است تا هاب بتواند وصلشان کند.",
  ],
  enrollTraffic: ["Send traffic summaries", "ارسال خلاصهٔ مصرف"],
  enrollTrafficHelp: [
    "Optional and read-only. Turn collection on on that server afterwards.",
    "اختیاری و فقط خواندنی. بعد از نصب، ثبت مصرف را روی همان سرور روشن کنید.",
  ],
  enrollCommandHelp: [
    "Run it once on the other server as root. It starts with a space so the code stays out of the shell history.",
    "این دستور را یک بار روی سرور دیگر با root اجرا کنید. با یک فاصله شروع می‌شود تا کد در تاریخچهٔ ترمینال نماند.",
  ],
  enrollCommandHelpMany: [
    "Run the same line on each exit server as root; each one uses the code once. It starts with a space so the code stays out of the shell history.",
    "همین یک خط را روی هر سرور خروجی با root اجرا کنید؛ هر سرور یک بار از کد استفاده می‌کند. با یک فاصله شروع می‌شود تا کد در تاریخچهٔ ترمینال نماند.",
  ],
  enrollManual: ["Enter the code by hand instead", "وارد کردن دستی کد"],
} satisfies Messages;
