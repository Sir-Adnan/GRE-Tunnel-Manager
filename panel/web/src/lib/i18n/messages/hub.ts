// Hub: this server and its exit servers (Nodes) and the tunnels between them.
import type { Messages } from "./types";

export const hub = {
  hub: ["Hub", "هاب"],
  hubIntro: [
    "This server in the middle and the exit servers around it. Add exits with one shared command, connect them all with GRE or a reverse tunnel, set the MTU on both ends and forward ports through the exits.",
    "این سرور در مرکز و سرورهای خروجی دور آن. سرورهای خروجی را با یک دستور مشترک اضافه کنید، همه را با GRE یا تونل معکوس وصل کنید، MTU را روی هر دو سر تنظیم کنید و پورت‌ها را از راه خروجی‌ها فوروارد کنید.",
  ],
  hubThisServer: ["This server", "این سرور"],
  hubExits: ["Exit servers", "سرورهای خروجی"],
  hubConnectedCount: ["{n} of {m} connected", "{n} از {m} وصل"],
  hubAddExits: ["Add servers", "افزودن سرورها"],
  hubConnect: ["Connect selected", "وصل کردن انتخاب‌شده‌ها"],
  hubConnectAll: ["Connect {n} servers", "وصل کردن {n} سرور"],
  hubForward: ["Forward through exits", "فوروارد از راه خروجی‌ها"],
  hubSetMtu: ["Set MTU on both ends", "تنظیم MTU روی هر دو سر"],
  hubSelect: ["Select {name}", "انتخاب {name}"],
  hubState_connected: ["Connected", "وصل"],
  hubState_one_side: ["One end only", "فقط یک سر"],
  hubState_none: ["Not connected", "وصل نشده"],
  hubState_reverse: ["Reverse tunnel", "تونل معکوس"],
  hubOneSideHelp: [
    "Only one server lists this tunnel. Delete the leftover end, or wait for the exit's next report (every minute).",
    "فقط یکی از دو سرور این تونل را دارد. سر باقی‌مانده را حذف کنید یا تا گزارش بعدی سرور خروجی (هر دقیقه) صبر کنید.",
  ],
  hubMtuMismatch: [
    "MTU differs: {a} here, {b} there",
    "MTU متفاوت: اینجا {a}، آنجا {b}",
  ],
  hubNotOperable: [
    "Its Agent was installed without --operations. Run the install command again with it to connect from here.",
    "ایجنت این سرور بدون --operations نصب شده است. برای وصل کردن از اینجا، دستور نصب را با این گزینه دوباره اجرا کنید.",
  ],
  hubOffline: ["Offline", "آفلاین"],
  hubTunnel: ["Tunnel", "تونل"],
  hubLatency: ["Latency", "تأخیر"],
  hubVersion: ["Version", "نسخه"],
  hubControllerOff: [
    "Exit servers connect through this panel's Agent listener. Turn it on once with the command in the setup guide.",
    "سرورهای خروجی از راه سرویس اتصال ایجنت‌ها به این پنل وصل می‌شوند. یک بار با دستور راهنما روشنش کنید.",
  ],
  // Shared invitation
  hubInviteTitle: ["Add exit servers", "افزودن سرورهای خروجی"],
  hubInviteHelp: [
    "One code for several servers. Run the same command on each exit; each one appears under its hostname, ready for the hub to connect.",
    "یک کد برای چند سرور. همین دستور را روی هر سرور خروجی اجرا کنید؛ هر سرور با نام میزبان خودش اضافه می‌شود و هاب می‌تواند وصلش کند.",
  ],
  hubInviteCount: ["Number of servers", "تعداد سرورها"],
  hubInvitePrefix: ["Name until they report", "نام موقت"],
  hubInvitePrefixHelp: [
    "Servers carry this name with a number (Exit 1, Exit 2…) until their first report brings the hostname.",
    "سرورها تا اولین گزارششان با این نام و یک شماره نمایش داده می‌شوند (Exit 1، Exit 2…)؛ بعد نام میزبان خودشان را می‌گیرند.",
  ],
  hubInviteCreate: ["Create the command", "ساختن دستور"],
  // Batch connect
  hubConnectTitle: ["Connect exit servers", "وصل کردن سرورهای خروجی"],
  hubConnectHelp: [
    "One tunnel from this server to each exit, GRE or a reverse engine, created on both servers. The tunnels are made one after another and confirmed automatically once both ends exist; a failed one is undone without touching the others.",
    "از این سرور به هر خروجی یک تونل ساخته می‌شود، GRE یا یک موتور معکوس، روی هر دو سرور. تونل‌ها یکی پس از دیگری ساخته و وقتی هر دو سر آماده شد خودکار تأیید می‌شوند؛ اگر یکی شکست بخورد فقط همان برگردانده می‌شود.",
  ],
  hubPortsDesc: [
    "Each exit gets its own ports on this server, counting up from the first ones (7000, 7001… and 443, 444…). Users connect to the public ports; the exits dial the control ports.",
    "هر خروجی پورت‌های جدای خودش را روی این سرور می‌گیرد، به ترتیب از اولین پورت (7000، 7001… و 443، 444…). کاربران به پورت‌های ورودی وصل می‌شوند و خروجی‌ها به پورت‌های ارتباط.",
  ],
  hubFirstPublicPort: ["First public port", "اولین پورت ورودی کاربران"],
  hubFirstControlPort: ["First control port", "اولین پورت ارتباط دو سرور"],
  hubPortsOverlap: [
    "The public and control ports of the exits overlap or leave the range 1–65535.",
    "پورت‌های ورودی و ارتباط خروجی‌ها روی هم می‌افتند یا از بازهٔ 1 تا 65535 بیرون می‌زنند.",
  ],
  hubConnectList: ["Tunnels to create", "تونل‌هایی که ساخته می‌شوند"],
  hubNoFreeIds: [
    "Not enough free tunnel IDs on these servers.",
    "شناسهٔ آزاد کافی روی این سرورها نیست.",
  ],
  hubBatchStarted: [
    "Creating {n} tunnels one after another. Progress shows on each server.",
    "{n} تونل یکی پس از دیگری ساخته می‌شوند. پیشرفت روی هر سرور نمایش داده می‌شود.",
  ],
  // MTU on both ends
  hubMtuTitle: ["MTU on both ends · {name}", "MTU روی هر دو سر · {name}"],
  hubMtuHelp: [
    "Sets the same MTU on this server and on the exit without a disconnect. If either end does not take it, both go back to what they had.",
    "همان MTU را بدون قطعی روی این سرور و سرور خروجی تنظیم می‌کند. اگر یکی از دو سر نپذیرد، هر دو به مقدار قبلی برمی‌گردند.",
  ],
  hubMtuNow: [
    "Now: {a} here, {b} on the exit",
    "اکنون: اینجا {a}، روی خروجی {b}",
  ],
  hubMtuOutdated: [
    "Update the exit's Agent to {version} or later to change its MTU from here.",
    "برای تغییر MTU از اینجا، ایجنت سرور خروجی را به نسخهٔ {version} یا بالاتر به‌روز کنید.",
  ],
  hubMtuStarted: [
    "Changing the MTU on both ends.",
    "در حال تغییر MTU روی هر دو سر.",
  ],
  // Forward through exits
  hubForwardTitle: [
    "Forward through exit servers",
    "فوروارد از راه سرورهای خروجی",
  ],
  hubForwardHelp: [
    "A kernel forward from ports on this server to the same ports on the chosen exits, through their tunnels. Health failover takes an exit that stops answering out of the set and brings it back when it recovers.",
    "یک فوروارد کرنل از پورت‌های این سرور به همان پورت‌ها روی خروجی‌های انتخاب‌شده، از راه تونل‌هایشان. پایش سلامت خروجی‌ای را که جواب ندهد کنار می‌گذارد و بعد از بهبود برمی‌گرداند.",
  ],
  hubForwardPorts: ["Ports", "پورت‌ها"],
  hubForwardPortsHelp: [
    "One port, a range or a list, for example 443 or 2000-2100. The exit receives the same port numbers.",
    "یک پورت، یک بازه یا فهرست، مثلاً 443 یا 2000-2100. خروجی همان شماره‌پورت‌ها را می‌گیرد.",
  ],
  hubForwardSpread: ["Distribution", "روش تقسیم"],
  hubForwardSource: [
    "Keep each client on one exit",
    "هر کاربر روی یک خروجی بماند",
  ],
  hubForwardRoundrobin: ["Spread connections evenly", "پخش یکنواخت اتصال‌ها"],
  hubForwardExits: ["Exits", "خروجی‌ها"],
  hubForwardNone: [
    "Connect at least one exit first.",
    "اول دست‌کم یک خروجی را وصل کنید.",
  ],
  hubForwardCreate: ["Create forward", "ساختن فوروارد"],
  hubForwardDone: [
    "Forward created with health failover.",
    "فوروارد با پایش سلامت ساخته شد.",
  ],
  // Paired job states added for the hub
  pair_queued: ["Waiting its turn", "در صف"],
  pairCode_queue_expired: [
    "Its turn did not come within two hours; nothing was changed.",
    "نوبتش تا دو ساعت نرسید؛ چیزی تغییر نکرد.",
  ],
  pairCode_node_unavailable: [
    "A server was offline when its turn came; nothing was changed.",
    "وقتی نوبتش رسید یکی از سرورها آفلاین بود؛ چیزی تغییر نکرد.",
  ],
  pairKind_gre_mtu: ["GRE MTU", "MTU تونل GRE"],
  hubStartTitle: ["Set up the hub", "راه‌اندازی هاب"],
  hubStartHelp: [
    "This server is the entrance; the exits carry the traffic out. Each step checks off once it is done.",
    "این سرور ورودی است و خروجی‌ها ترافیک را به بیرون می‌برند. هر مرحله بعد از انجام، تیک می‌خورد.",
  ],
  hubStepController: [
    "Turn on the Agent listener",
    "روشن کردن سرویس اتصال ایجنت‌ها",
  ],
  hubStepInvite: [
    "Create one command for the exits",
    "ساختن یک دستور برای خروجی‌ها",
  ],
  hubStepInviteHelp: [
    "Choose how many exit servers you have; one code covers them all.",
    "تعداد سرورهای خروجی را انتخاب کنید؛ یک کد برای همه کافی است.",
  ],
  hubStepRun: ["Run it on each exit", "اجرای دستور روی هر خروجی"],
  hubStepRunHelp: [
    "Paste the same line on every exit as root. Each one appears here within a minute.",
    "همان یک خط را روی هر خروجی با root اجرا کنید. هر سرور تا یک دقیقه اینجا دیده می‌شود.",
  ],
  hubStepConnect: ["Connect them", "وصل کردن خروجی‌ها"],
  hubStepConnectHelp: [
    "One click creates a tunnel to each selected exit, on both ends: GRE or a reverse engine. Not sure which? The Lab tries them for you.",
    "با یک کلیک، تونل به هر خروجی انتخاب‌شده روی هر دو سر ساخته می‌شود: GRE یا یک موتور معکوس. نمی‌دانید کدام؟ آزمایشگاه آن‌ها را برایتان امتحان می‌کند.",
  ],
  hubStepForward: [
    "Forward ports through the exits",
    "فوروارد پورت‌ها از راه خروجی‌ها",
  ],
  hubStepForwardHelp: [
    "Pick the ports; health checks take an exit that stops answering out of the set and bring it back when it recovers.",
    "پورت‌ها را انتخاب کنید؛ پایش سلامت خروجیِ بی‌جواب را کنار می‌گذارد و بعد از بهبود برمی‌گرداند.",
  ],
} satisfies Messages;
