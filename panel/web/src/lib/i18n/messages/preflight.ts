// The connection form: live checks, "Test before saving", another engine for
// a saved connection and the known destinations.
import type { Messages } from "./types.ts";

export const preflight = {
  prePortsChecking: ["Checking the ports…", "در حال بررسی پورت‌ها…"],
  prePortsFree: ["The ports are free.", "پورت‌ها آزاد هستند."],
  prePortFree: ["This port is free.", "این پورت آزاد است."],
  prePortChecking: ["Checking the port…", "در حال بررسی پورت…"],
  prePortsFailed: [
    "The ports could not be checked now. Saving checks them again.",
    "الان بررسی پورت‌ها ممکن نشد؛ هنگام ذخیره دوباره بررسی می‌شوند.",
  ],
  preOwned: [
    "Port {port} is used by the connection “{name}”.",
    "پورت {port} را اتصال «{name}» استفاده می‌کند.",
  ],
  preProcess: [
    "Port {port} is used by the program {name}.",
    "پورت {port} را برنامهٔ {name} استفاده می‌کند.",
  ],
  preTaken: [
    "Port {port} is already in use.",
    "پورت {port} از قبل در حال استفاده است.",
  ],
  preSSH: [
    "Port {port} is this server's SSH. Forwarding it can lock you out of the server. Choose another port.",
    "پورت {port} برای SSH همین سرور است. با فوروارد آن ممکن است دسترسی شما به سرور قطع شود؛ پورت دیگری انتخاب کنید.",
  ],
  preTargetChecking: ["Trying the destination…", "در حال آزمایش مقصد…"],
  preTargetOK: [
    "The destination answers in {ms} ms.",
    "مقصد در {ms} میلی‌ثانیه پاسخ داد.",
  ],
  preTargetPing: [
    "The server answers ping in {ms} ms. UDP ports cannot be tested.",
    "سرور در {ms} میلی‌ثانیه به پینگ پاسخ داد. پورت UDP قابل آزمایش نیست.",
  ],
  preTargetNoPing: [
    "No ping answer. Some servers block ping, and UDP ports cannot be tested.",
    "پینگ پاسخ نداد. بعضی سرورها پینگ را می‌بندند و پورت UDP قابل آزمایش نیست.",
  ],
  preTargetRefused: [
    "The server is reachable, but nothing listens on this port.",
    "سرور در دسترس است، اما سرویسی روی این پورت نیست.",
  ],
  preTargetSilent: [
    "No answer from the destination. Check the address, the port and its firewall.",
    "مقصد پاسخ نداد. آدرس، پورت و فایروال مقصد را بررسی کنید.",
  ],
  preTitle: ["Test result", "نتیجهٔ آزمایش"],
  preTest: ["Test before saving", "آزمایش پیش از ذخیره"],
  preTestShort: ["Test", "آزمایش"],
  // Another engine (features/connections/form/engine-change.ts)
  sectionMethodEditHelp: [
    "What carries the traffic. You can change it: ports and destinations stay.",
    "چه چیزی ترافیک را جابه‌جا می‌کند. قابل تغییر است؛ پورت‌ها و مقصدها می‌مانند.",
  ],
  engineCurrent: ["Now", "فعلی"],
  engineUndo: ["Undo", "برگشت"],
  engNote_keptMany: [
    "All {n} destinations stay, with their ports and shares.",
    "هر {n} مقصد با پورت و سهم خودشان باقی می‌مانند.",
  ],
  engNote_keptOne: [
    "The ports and the destination stay.",
    "پورت‌ها و مقصد می‌مانند.",
  ],
  engNote_udpLost: [
    "This engine carries TCP only: UDP on these ports stops.",
    "این موتور فقط TCP را عبور می‌دهد؛ UDP روی این پورت‌ها قطع می‌شود.",
  ],
  engNote_routingLost: [
    "Routing by domain or path works only in HAProxy and is dropped.",
    "مسیریابی بر اساس دامنه یا مسیر فقط در HAProxy هست و کنار می‌رود.",
  ],
  engNote_proxyLost: [
    "The PROXY header is no longer sent or read. A destination that expects it refuses connections until you turn it off there.",
    "هدر PROXY دیگر فرستاده یا خوانده نمی‌شود. مقصدی که منتظر آن است، تا خاموش کردنش در همان مقصد، اتصال‌ها را رد می‌کند.",
  ],
  engNote_bindV6: [
    "The destinations are IPv6, so clients must connect over IPv6 too.",
    "مقصدها IPv6 هستند؛ پس کاربران هم باید با IPv6 وصل شوند.",
  ],
  engNote_failoverKernel: [
    "Primary + backup is HAProxy's own: here every destination gets traffic. Automatic failover takes out one that stops answering.",
    "حالت اصلی و پشتیبان مخصوص HAProxy است؛ اینجا همهٔ مقصدها ترافیک می‌گیرند. جایگزینی خودکار، مقصد بی‌پاسخ را کنار می‌گذارد.",
  ],
  engNote_failoverRealm: [
    "Primary + backup is HAProxy's own: here every destination gets traffic, also one that does not answer.",
    "حالت اصلی و پشتیبان مخصوص HAProxy است؛ اینجا همهٔ مقصدها ترافیک می‌گیرند، حتی مقصدی که پاسخ نمی‌دهد.",
  ],
  engNote_strategy: [
    "Balancing changes from “{from}” to “{to}”.",
    "روش توزیع از «{from}» به «{to}» عوض می‌شود.",
  ],
  engNote_checksHAProxy: [
    "HAProxy checks the destinations itself and skips one that does not answer.",
    "خود HAProxy مقصدها را بررسی می‌کند و مقصد بی‌پاسخ را کنار می‌گذارد.",
  ],
  engNote_checksKernel: [
    "Automatic failover (last step) takes out a destination that stops answering.",
    "جایگزینی خودکار (مرحلهٔ آخر) مقصدی را که پاسخ ندهد کنار می‌گذارد.",
  ],
  engNote_checksRealm: [
    "Realm does not check destinations: one that stops answering still gets connections.",
    "موتور Realm مقصدها را بررسی نمی‌کند؛ مقصد بی‌پاسخ هم اتصال می‌گیرد.",
  ],
  engNote_reconnect: [
    "Open connections drop once when you save; clients reconnect.",
    "هنگام ذخیره، اتصال‌های باز یک بار قطع می‌شوند و کاربران دوباره وصل می‌شوند.",
  ],
  splitNote: [
    "Saving makes {n} separate connections of these ports. This connection keeps its history and quota for the first one; settings and access rules are copied to the rest.",
    "با ذخیره، این پورت‌ها {n} اتصال جدا می‌شوند. سابقه و سهمیهٔ این اتصال برای اولی می‌ماند و تنظیمات و قانون دسترسی به بقیه هم کپی می‌شود.",
  ],
  portsError_mapShift: [
    "iptables cannot move a range to other port numbers. Use the same numbers, or the nftables engine.",
    "iptables نمی‌تواند بازه را به شماره‌های دیگری ببرد. همان شماره‌ها را بگذارید یا موتور nftables را انتخاب کنید.",
  ],
  mixedFamilies: [
    "nftables and iptables need destinations of one family: all IPv4 or all IPv6, the same as the listen address.",
    "در nftables و iptables همهٔ مقصدها باید از یک نوع باشند: همه IPv4 یا همه IPv6، هم‌نوع آدرس شنود.",
  ],
  // Known destinations (features/connections/form/DestinationPicks.tsx)
  picksTitle: ["Quick pick", "انتخاب سریع"],
  picksHelp: [
    "Tap to add a server; tap again to take it out.",
    "برای افزودن بزنید؛ با زدن دوباره برداشته می‌شود.",
  ],
  picksMore: ["{n} more", "{n} مورد دیگر"],
  picksLess: ["Show fewer", "نمایش کمتر"],
  pick_gre: ["Through a GRE tunnel", "از راه تونل GRE"],
  pick_server: ["Joined server", "سرور متصل به پنل"],
  pick_recent: ["Used before", "قبلاً استفاده شده"],
  pickUsed: ["{n} connections", "{n} اتصال"],
  pickUsedOnce: ["1 connection", "1 اتصال"],
  pickDown: ["Down", "قطع"],
} satisfies Messages;
