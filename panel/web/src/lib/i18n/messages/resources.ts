// GRE and reverse tunnel resources.
import type { Messages } from "./types";

export const resources = {
  transportHelp: [
    "TCP is a simple starting point. WS carries the connection over WebSocket; WSS adds a certificate-backed TLS gateway. QUIC and KCP need a working UDP path; KCP may use more bandwidth and is not always faster. KCP is available for local FRP setup; paired Nodes keep their existing TCP/WS/QUIC contract.",
    "حالت TCP شروع ساده‌ای است. حالت WS اتصال را روی WebSocket منتقل می‌کند و WSS یک ورودی TLS با گواهی اضافه می‌کند. برای QUIC و KCP مسیر UDP لازم است؛ KCP ممکن است پهنای باند بیشتری مصرف کند و همیشه سریع‌تر نیست. فعلاً KCP در ساخت محلی FRP در دسترس است؛ اتصال هماهنگ نودها همچنان TCP، WS و QUIC را پشتیبانی می‌کند.",
  ],
  startAtBoot: [
    "Start & enable at boot",
    "روشن کردن و اجرای خودکار پس از راه‌اندازی",
  ],
  renameDisplay: ["Display name", "نام نمایشی"],
  add: ["Add tunnel", "ساخت تونل"],
  stop: ["Stop", "توقف"],
  restart: ["Restart", "راه‌اندازی مجدد"],
  both: ["TCP + UDP", "TCP + UDP"],
  tunnelID: ["Tunnel ID", "شناسهٔ تونل"],
  role: ["Server role", "نقش سرور"],
  peerIP: ["Other server IP", "آی‌پی سرور دیگر"],
  mtu: ["MTU", "اندازهٔ MTU"],
  greHelp: [
    "Use the same ID on both servers and opposite roles. GRE needs IP protocol 47 and does not encrypt traffic. No watchdog is added by this form.",
    "روی دو سرور شناسهٔ یکسان و نقش مخالف انتخاب کنید. GRE به پروتکل 47 نیاز دارد و ترافیک را رمزگذاری نمی‌کند. این فرم سرویس نگهبان اضافه نمی‌کند.",
  ],
  destinationRole: ["Destination (service server)", "مقصد؛ سرور سرویس"],
  publicPort: ["Public service port", "پورت عمومی سرویس"],
  controlPort: ["Tunnel control port", "پورت کنترل تونل"],
  host: ["Entrance server IP", "آی‌پی سرور ورودی"],
  localIP: ["Service IP", "آی‌پی سرویس"],
  localPort: ["Service port", "پورت سرویس"],
  token: ["Shared token", "توکن مشترک"],
  generate: ["Generate", "ساخت خودکار"],
  mux: ["Stream multiplexing", "چندگانه‌سازی جریان"],
  noiseKey: ["Entrance Noise public key", "کلید عمومی Noise سرور ورودی"],
  ratholeNoise: ["Noise NK · encrypted", "Noise NK · رمزنگاری‌شده"],
  ratholePlain: ["Plain TCP · faster", "TCP ساده · سریع‌تر"],
  ratholeWebsocket: ["WebSocket · looks like web", "WebSocket · شبیه وب"],
  ratholeTransportHelp: [
    "Both servers must use the same transport. Plain TCP needs no key and uses about half the CPU, but the tunnel itself is not encrypted: choose it only when the carried traffic is already encrypted (for example VLESS, Trojan or HTTPS). WebSocket is also unencrypted and needs the x86_64 rathole build on both servers; ARM servers have Noise and plain TCP only.",
    "هر دو سرور باید یک ترنسپورت داشته باشند. TCP ساده کلید نمی‌خواهد و حدود نصف پردازنده مصرف می‌کند، ولی خود تونل رمزنگاری ندارد؛ فقط وقتی انتخاب کنید که ترافیک عبوری خودش رمزنگاری‌شده است (مثل VLESS، Trojan یا HTTPS). WebSocket هم رمزنگاری ندارد و روی هر دو سرور نسخهٔ x86_64 از rathole لازم دارد؛ سرورهای ARM فقط Noise و TCP ساده دارند.",
  ],
  gostTransportHelp: [
    "Both servers must use the same transport; every one carries TCP and UDP. TCP is the lightest. TLS, WSS, gRPC, HTTP/2 and QUIC are encrypted and look like web or API traffic; GOST serves its own certificate and the shared token authenticates. The mux variants share one connection for many streams. KCP and QUIC need a path that passes UDP: in a Germany–Iran test QUIC was blocked and KCP was very slow, so try a TCP-based transport first.",
    "هر دو سرور باید یک ترنسپورت داشته باشند؛ همه TCP و UDP را می‌برند. TCP سبک‌ترین است. TLS، WSS، gRPC، HTTP/2 و QUIC رمزنگاری دارند و شبیه ترافیک وب یا API هستند؛ GOST گواهی خودش را ارائه می‌کند و احراز هویت با توکن مشترک است. نسخه‌های mux جریان‌های زیاد را روی یک اتصال می‌برند. KCP و QUIC مسیری می‌خواهند که UDP را عبور دهد: در تست آلمان–ایران QUIC مسدود بود و KCP خیلی کند بود، پس اول یک ترنسپورت مبتنی بر TCP را امتحان کنید.",
  ],
  backhaulTransportHelp: [
    "Both servers must use the same transport. TCP carries the most per CPU and can add UDP; TCP mux suits many short connections; WebSocket and WSS look like web traffic (the entrance makes its own WSS certificate); UDP needs a path that passes UDP. Backhaul does not encrypt TCP, TCP mux or WebSocket.",
    "هر دو سرور باید یک ترنسپورت داشته باشند. TCP بیشترین سرعت به ازای CPU را دارد و می‌تواند UDP را هم ببرد؛ TCP mux برای اتصال‌های کوتاه و زیاد مناسب است؛ WebSocket و WSS شبیه ترافیک وب‌اند (گواهی WSS را خود ورودی می‌سازد)؛ UDP مسیری می‌خواهد که UDP را عبور دهد. Backhaul ترافیک TCP، TCP mux و WebSocket را رمزنگاری نمی‌کند.",
  ],
  backhaulTargetHelp: [
    "The service the destination server connects to, as that server sees it (often 127.0.0.1). IPv4 only.",
    "سرویسی که سرور مقصد به آن وصل می‌شود، از دید همان سرور (معمولاً 127.0.0.1). فقط IPv4.",
  ],
  certificate: ["Local certificate / CA path", "مسیر محلی گواهی یا CA"],
  internalPort: ["Internal WSS port", "پورت داخلی WSS"],
  renameHelp: [
    "Optional, up to 40 ASCII characters. Does not change the service ID, peer settings or tunnel addresses. Leave empty to restore the technical name.",
    "نام دلخواه تا 40 نویسهٔ انگلیسی. شناسهٔ سرویس، تنظیمات طرف مقابل و آدرس تونل تغییر نمی‌کنند. برای بازگشت به نام فنی خالی بگذارید.",
  ],

  greDesc: [
    "Connect two servers, then forward traffic over the link if needed.",
    "دو سرور را متصل کنید و در صورت نیاز ترافیک را از لینک عبور دهید.",
  ],
  reverseDesc: [
    "Set up both ends with matching names, ports and shared credentials.",
    "هر دو سمت را با نام، پورت‌ها و اطلاعات مشترک هماهنگ تنظیم کنید.",
  ],
  on: ["On", "روشن"],
  greNewTitle: ["New GRE tunnel", "تونل GRE جدید"],
  reverseNewTitle: ["New reverse tunnel", "تونل معکوس جدید"],
  reverseFormHelp: [
    "Set up this server here, then the other server with the same engine, ports, transport and token. The review lists what the other server needs.",
    "این سرور را اینجا تنظیم کنید و بعد سرور دیگر را با همان موتور، پورت‌ها، ترنسپورت و توکن. صفحهٔ بازبینی هر چه سرور دیگر لازم دارد را فهرست می‌کند.",
  ],
  reverseEngine: ["Engine", "موتور"],
  reverseEngineDesc: [
    "Both servers need the same engine.",
    "هر دو سرور باید یک موتور داشته باشند.",
  ],
  reverseEngineHelp_backhaul: [
    "Fastest in our tests. TCP, mux, WebSocket, WSS or UDP; the target is set on the entrance.",
    "سریع‌ترین در تست‌های ما. TCP، mux، WebSocket، WSS یا UDP؛ سرویس مقصد روی ورودی تعیین می‌شود.",
  ],
  reverseEngineHelp_gost: [
    "A relay with eleven transports: TLS, WSS, gRPC, HTTP/2, QUIC and more. Each carries TCP and UDP.",
    "رله‌ای با یازده ترنسپورت: TLS، WSS، gRPC، HTTP/2، QUIC و بیشتر. هر کدام TCP و UDP را می‌برد.",
  ],
  reverseEngineHelp_rathole: [
    "Light, encrypted with Noise. Plain TCP or WebSocket for traffic that is already encrypted.",
    "سبک و رمزنگاری‌شده با Noise. TCP ساده یا WebSocket برای ترافیکی که خودش رمزشده است.",
  ],
  reverseEngineHelp_frp: [
    "Mature, with destination groups and checks. TCP, WebSocket, a WSS gateway, QUIC or KCP.",
    "باتجربه، با گروه مقصد و بررسی سلامت. TCP، WebSocket، درگاه WSS، QUIC یا KCP.",
  ],
  reverseInstall: ["Install {engine}", "نصب {engine}"],
  reverseInstallHelp: [
    "{engine} is not installed on this server. Install it here; the other server needs it too.",
    "موتور {engine} روی این سرور نصب نیست. همین‌جا نصبش کنید؛ سرور دیگر هم به آن نیاز دارد.",
  ],
  reverseMode: ["How the servers talk", "ارتباط دو سرور"],
  reverseModeDesc: [
    "Measured presets first. Every transport of the engine is under All transports.",
    "اول پریست‌های اندازه‌گیری‌شده. همهٔ ترنسپورت‌های موتور در بخش «همهٔ ترنسپورت‌ها» هستند.",
  ],
  reverseAllTransports: ["All transports", "همهٔ ترنسپورت‌ها"],
  trait_plain: ["Fastest, not encrypted", "سریع‌ترین، بدون رمزنگاری"],
  trait_noise: ["Encrypted (Noise)", "رمزنگاری‌شده با Noise"],
  trait_mux: ["Shared streams", "جریان‌های مشترک"],
  trait_web: ["Looks like web", "شبیه وب"],
  trait_https: ["Looks like HTTPS", "شبیه HTTPS"],
  trait_tls: ["Encrypted (TLS)", "رمزنگاری‌شده با TLS"],
  trait_api: ["Looks like an API", "شبیه API"],
  trait_udp: ["Over UDP", "روی UDP"],
  trait_gateway: ["Your certificate", "با گواهی خودتان"],
  reverseServer: ["This server", "این سرور"],
  reverseServerDesc: [
    "Its role, the entrance address, the ports and the shared token.",
    "نقش این سرور، آدرس ورودی، پورت‌ها و توکن مشترک.",
  ],
  reverseRoleEntranceHelp: [
    "Users connect here, often the server in Iran. It listens; the other server dials it.",
    "کاربران به این سرور وصل می‌شوند؛ معمولاً سرور ایران. این سرور گوش می‌دهد و سرور دیگر به آن وصل می‌شود.",
  ],
  reverseRoleDestinationHelp: [
    "Your service runs here. It dials the entrance and hands traffic to the service.",
    "سرویس شما روی این سرور است. به ورودی وصل می‌شود و ترافیک را به سرویس می‌دهد.",
  ],
  reverseRoleDestinationBackhaul: [
    "Your service runs here. With Backhaul it only dials the entrance; the target is set there.",
    "سرویس شما روی این سرور است. در Backhaul فقط به ورودی وصل می‌شود و مقصد روی ورودی تعیین می‌شود.",
  ],
  reverseHostHere: [
    "This server's public address, which the other server dials.",
    "آدرس عمومی همین سرور که سرور دیگر به آن وصل می‌شود.",
  ],
  reverseHostThere: [
    "The public address of the entrance server.",
    "آدرس عمومی سرور ورودی.",
  ],
  reverseTokenHelp: [
    "A new random token is ready. Use the same one on both servers; on the second server paste the first one's token.",
    "یک توکن تصادفی تازه آماده است. روی هر دو سرور همان را بگذارید؛ روی سرور دوم توکن سرور اول را جای‌گذاری کنید.",
  ],
  reverseService: ["Service", "سرویس"],
  reverseServiceDesc: [
    "Where the tunnel delivers traffic, as this server sees it (often 127.0.0.1).",
    "جایی که تونل ترافیک را تحویل می‌دهد، آن‌طور که این سرور می‌بیند (معمولاً 127.0.0.1).",
  ],
  reverseFrpExtras: [
    "FRP's group, and the certificate for its WSS gateway.",
    "گروه FRP و گواهی درگاه WSS آن.",
  ],
  reversePeerTitle: ["On the other server", "روی سرور دیگر"],
  reversePeerHelp: [
    "Open Reverse tunnels there and enter these values.",
    "آنجا بخش تونل معکوس را باز کنید و این مقادیر را وارد کنید.",
  ],
  reversePeerCopy: ["Copy settings", "کپی تنظیمات"],
  reverseCopyToken: ["Copy token", "کپی توکن"],
  reversePeerTarget: [
    "Set the service IP and port on that server.",
    "آی‌پی و پورت سرویس را روی همان سرور تعیین کنید.",
  ],
  reversePeerNoise: [
    "After saving, copy this entrance's Noise public key from View configuration to the destination.",
    "بعد از ذخیره، کلید عمومی Noise این ورودی را از «مشاهدهٔ پیکربندی» به مقصد منتقل کنید.",
  ],
} satisfies Messages;
