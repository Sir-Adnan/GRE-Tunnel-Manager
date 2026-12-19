// New tunnels between servers: choosing the servers, the method and the ports,
// and one forward through several exits.
import type { Messages } from "./types.ts";

export const hub = {
  hubThisServer: ["This server", "این سرور"],
  hubConnectAll: ["Connect {n} servers", "وصل کردن {n} سرور"],
  hubForward: ["Forward through exits", "فوروارد از راه خروجی‌ها"],
  hubState_one_side: ["One end only", "فقط یک سر"],
  hubOffline: ["Offline", "آفلاین"],
  hubVersion: ["Version", "نسخه"],
  // Shared invitation
  hubInviteCount: ["Number of servers", "تعداد سرورها"],
  hubInvitePrefix: ["Name until they report", "نام موقت"],
  hubInvitePrefixHelp: [
    "Servers carry this name with a number (Exit 1, Exit 2…) until their first report brings the hostname.",
    "سرورها تا اولین گزارششان با این نام و یک شماره نمایش داده می‌شوند (Exit 1، Exit 2…)؛ بعد نام میزبان خودشان را می‌گیرند.",
  ],
  // One form for every tunnel between servers
  connectTitle: ["Connect servers", "وصل کردن سرورها"],
  connectHelp: [
    "One tunnel from the entrance to each exit, made on both servers. If one fails, only that one is undone.",
    "از سرور ورودی به هر سرور خروجی یک تونل ساخته می‌شود، روی هر دو سرور. اگر یکی ناموفق شود فقط همان برگردانده می‌شود.",
  ],
  connectEntrance: ["Entrance server", "سرور ورودی"],
  connectExits: ["Exit servers", "سرورهای خروجی"],
  serverHere: ["this panel", "همین پنل"],
  serverReadOnly: [
    "Installed without --operations",
    "بدون --operations نصب شده",
  ],
  connectServersReverse: [
    "Users reach the public port on the entrance. Each exit connects to its control port. Both servers can be in the same country.",
    "کاربران به پورت عمومی ورودی وصل می‌شوند. هر خروجی به پورت ارتباطی خودش روی ورودی وصل می‌شود. هر دو سرور می‌توانند در یک کشور باشند.",
  ],
  connectServersGRE: [
    "GRE needs IP protocol 47 in both directions between the public addresses. TCP or UDP port 47 will not enable GRE.",
    "بین آدرس‌های عمومی دو سرور باید پروتکل IP شمارهٔ 47 در هر دو جهت مجاز باشد. باز کردن پورت 47 روی TCP یا UDP برای GRE کافی نیست.",
  ],
  connectAddress: ["Entrance IP", "آی‌پی سرور ورودی"],
  connectUsers: ["users", "کاربران"],
  connectLink: ["link", "ارتباط"],
  connectOne: ["Connect", "وصل کن"],
  connectSafe: [
    "Nothing you already have is changed.",
    "به تونل‌های فعلی شما دست نمی‌زند.",
  ],
  connectPortTaken: [
    "Something on the entrance already uses this port.",
    "این پورت روی سرور ورودی در حال استفاده است.",
  ],
  connectMany: [
    "At most {n} exits at a time.",
    "هر بار حداکثر {n} سرور خروجی.",
  ],
  connectProblem_entrance: [
    "Choose the entrance.",
    "سرور ورودی را انتخاب کنید.",
  ],
  connectProblem_exits: [
    "Choose at least one exit.",
    "دست‌کم یک سرور خروجی انتخاب کنید.",
  ],
  connectProblem_address: [
    "Enter the entrance's IP.",
    "آی‌پی سرور ورودی را وارد کنید.",
  ],
  connectProblem_ids: [
    "No GRE ID is free on all of these servers.",
    "هیچ شناسهٔ GRE روی همهٔ این سرورها آزاد نیست.",
  ],
  connectProblem_ports: [
    "The public and link ports overlap or leave the range 1–65535.",
    "پورت کاربران و پورت ارتباط روی هم می‌افتند یا از بازهٔ 1 تا 65535 بیرون می‌زنند.",
  ],
  connectStarted: [
    "Making {n} tunnels. Progress shows on this page.",
    "ساخت {n} تونل شروع شد. پیشرفتش در همین صفحه دیده می‌شود.",
  ],
  jobsTitle: ["Tunnels being made", "تونل‌های در حال ساخت"],
  hubPortsDesc: [
    "Each exit gets its own ports on the entrance, counting up from the first ones. Users connect to the public ports; the exits dial the link ports.",
    "هر خروجی پورت‌های جداگانه‌ای روی ورودی می‌گیرد. شماره‌ها از اولین پورت به‌ترتیب افزایش می‌یابند. کاربران به پورت عمومی وصل می‌شوند و سرورهای خروجی به پورت ارتباطی.",
  ],
  hubFirstPublicPort: ["First public port", "اولین پورت ورودی کاربران"],
  hubFirstControlPort: ["First control port", "اولین پورت ارتباط دو سرور"],
  hubConnectList: ["Tunnels to create", "تونل‌هایی که ساخته می‌شوند"],
  hubBatchStarted: [
    "Creating {n} tunnels one after another. Progress shows on each server.",
    "{n} تونل یکی پس از دیگری ساخته می‌شوند. پیشرفت روی هر سرور نمایش داده می‌شود.",
  ],
  // MTU on both ends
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
  hubStepRunHelp: [
    "Paste the same line on every exit as root. Each one appears here within a minute.",
    "همان یک خط را روی هر خروجی با root اجرا کنید. هر سرور تا یک دقیقه اینجا دیده می‌شود.",
  ],
} satisfies Messages;
