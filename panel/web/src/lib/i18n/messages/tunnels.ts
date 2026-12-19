// Tunnel tests: GRE quality, far-side checks from Nodes and speed tests.
import type { Messages } from "./types.ts";

export const tunnels = {
  healthQuality: ["Quality test", "تست کیفیت"],
  healthQualityHelp: [
    "Twenty pings through the tunnel, 200 ms apart: average latency, jitter (how much it varies) and loss. About four seconds; the far side needs nothing installed.",
    "بیست ping از داخل تونل با فاصلهٔ 200 میلی‌ثانیه: میانگین تأخیر، نوسان (جیتر) و افت بسته. حدود چهار ثانیه طول می‌کشد و سمت مقابل به نصب چیزی نیاز ندارد.",
  ],
  healthQualityRun: ["Run test", "اجرای تست"],
  healthQualityRunning: ["Testing…", "در حال تست…"],
  healthQualityAvg: ["Latency", "تأخیر"],
  healthQualityJitter: ["Jitter", "جیتر"],
  healthQualityLoss: ["Loss", "افت بسته"],
  healthQualityRange: ["Min – max", "کمینه – بیشینه"],
  healthQualitySamples: [
    "Round-trip time of each ping",
    "زمان رفت‌وبرگشت هر ping",
  ],
  healthQualityLost: ["Lost", "گم شد"],
  farSideChipOk: ["Far side ✓ {ms}", "سمت مقابل ✓ {ms}"],
  farSideChipBad: ["Far side ✗", "سمت مقابل ✗"],
  farSideChipTitle: [
    "Checked by {node} at {t}",
    "بررسی‌شده توسط {node} در {t}",
  ],
  farSideTab: ["Checks from there", "بررسی از آن سمت"],
  farSideIntro: [
    "This node pings the far end of each of its GRE tunnels and reports the result with its host load, so a one-way problem (usually a firewall) is visible from here.",
    "این Node انتهای هر تونل GRE خود را ping می‌کند و نتیجه را همراه با بار سرور گزارش می‌دهد؛ این‌طور مشکل یک‌طرفه (معمولاً فایروال) از همین‌جا دیده می‌شود.",
  ],
  farSideAt: ["Reported {t}.", "گزارش در {t}."],
  farSideNone: [
    "This node has not sent tunnel checks yet. Agents from v1.4.1 send them with every report.",
    "این Node هنوز بررسی تونل نفرستاده است. Agentهای نسخهٔ 1.4.1 به بعد آن را همراه هر گزارش می‌فرستند.",
  ],
  farSideNoTunnels: [
    "No GRE tunnels on this node.",
    "روی این Node تونل GRE وجود ندارد.",
  ],
  farSideAnswers: ["Answers", "پاسخ می‌دهد"],
  farSideSilent: ["No answer", "بدون پاسخ"],
  farSideIfaceDown: ["interface down", "رابط پایین است"],
  nodeCpu: ["CPU", "CPU"],
  nodeMemory: ["Memory", "حافظه"],
  nodeFlows: ["Connection table", "جدول اتصال"],
  speedRun: ["Speed test", "تست سرعت"],
  speed_waiting: ["Waiting for the node…", "در انتظار Node…"],
  speed_connecting: ["Starting on the node…", "آماده‌سازی روی Node…"],
  speed_running: ["Measuring…", "در حال اندازه‌گیری…"],
  speed_done: ["Done", "انجام شد"],
  speed_failed: ["Failed", "ناموفق"],
  speedUpload: ["To node", "به Node"],
  speedDownload: ["From node", "از Node"],
  speedHelp: [
    "The speed test sends TCP data through the tunnel for 5 seconds each way. The node opens a one-time port on its tunnel address only after it checks in (up to a minute), accepts one connection and closes it.",
    "تست سرعت در هر جهت 5 ثانیه دادهٔ TCP از داخل تونل می‌فرستد. Node فقط بعد از گزارش بعدی خود (تا یک دقیقه) یک پورت یک‌بارمصرف روی آدرس تونل باز می‌کند، یک اتصال می‌پذیرد و می‌بندد.",
  ],

  // GRE and Reverse pages: both ends in one go.
  quickConnect: ["Quick connect", "اتصال سریع"],
  quickChoice: ["Quick or manual setup?", "اتصال سریع یا ساخت دستی؟"],
  quickGreChoice: [
    "Quick connect creates both GRE ends. Manual setup creates this end only. Match the peer settings on the other server, then add a connection if you need to forward ports.",
    "اتصال سریع هر دو سمت GRE را می‌سازد. در ساخت دستی فقط این سمت را می‌سازید. سمت دیگر را با تنظیمات همتا هماهنگ کنید و برای هدایت پورت، اتصال جداگانه بسازید.",
  ],
  quickReverseChoice: [
    "Quick connect configures both ends and shows any missing engines before you confirm. For manual setup, use the peer code on the other panel and keep it private.",
    "اتصال سریع هر دو سمت را تنظیم می‌کند و پیش از تأیید نشان می‌دهد کدام موتور باید نصب شود. در ساخت دستی کد همتا را در پنل دیگر وارد کنید و آن را محرمانه نگه دارید.",
  ],
  quickGreHelp: [
    "Select servers to configure both ends of GRE.",
    "برای تنظیم دو سمت GRE، سرورها را انتخاب کنید.",
  ],
  quickController: [
    "In Nodes, enable the Controller and join a peer. Manual setup stays available.",
    "در «سرورها» کنترلر را فعال و همتا را اضافه کنید. ساخت دستی هم در دسترس است.",
  ],
  quickOffline: [
    "Two online servers are required. Check the Agent and its latest report in Nodes before creating another invitation.",
    "دو سرور آنلاین لازم است. قبل از ساخت دعوت‌نامهٔ تازه، در «سرورها» وضعیت ایجنت و آخرین گزارش را بررسی کنید.",
  ],
  quickPermission: [
    "Two servers must allow tunnel operations. In Nodes, open the reporting Agent’s settings and enable --operations on that server.",
    "دو سرور باید اجازهٔ ساخت تونل بدهند. در «سرورها» راهنمای ایجنتِ «فقط گزارش» را باز کنید و روی همان سرور --operations را فعال کنید.",
  ],
  quickUnavailable: [
    "Could not read the server list. Check Nodes or use manual setup.",
    "فهرست سرورها دریافت نشد. بخش «سرورها» را بررسی کنید یا ساخت دستی را انتخاب کنید.",
  ],
  quickConnectHelp: [
    "Select servers to connect each exit back to the entrance.",
    "سرورها را انتخاب کنید تا هر مقصد به ورودی وصل شود.",
  ],
  quickConnectNoServer: [
    "In Nodes, invite the other server and install its Agent with tunnel operations enabled. You can then create both ends here.",
    "در «سرورها» برای سرور دیگر دعوت‌نامه بسازید و ایجنت را با اجازهٔ ساخت تونل نصب کنید. سپس هر دو سمت را از اینجا بسازید.",
  ],
  quickConnectStart: ["Connect servers", "وصل کردن سرورها"],
  quickConnectManual: ["Set up by hand", "ساخت دستی"],

  // The GRE and Reverse lists and a tunnel's details (features/tunnels).
  tunnelHere: ["This server", "این سرور"],
  tunnelThere: ["Other server", "سرور مقابل"],
  tunnelPeerUnknown: ["not connected yet", "هنوز وصل نشده"],
  tunnelTargetThere: [
    "service set at the entrance",
    "سرویس روی ورودی تعیین شده",
  ],
  tunnelNumber: ["No.", "شمارهٔ"],
  tunnelSearch: ["Name, address or port", "نام، آدرس یا پورت"],
  tunnelCount: ["{n} tunnels", "{n} تونل"],
  tunnelState_ok: ["Working", "سالم"],
  tunnelState_problem: ["Needs attention", "نیاز به بررسی"],
  tunnelState_off: ["Off", "خاموش"],
  tunnelDetails: ["Tunnel details", "جزئیات تونل"],
  tunnelPrevious: ["Previous tunnel", "تونل قبلی فهرست"],
  tunnelNext: ["Next tunnel", "تونل بعدی فهرست"],
  tunnelPeerOpen: ["Other server's settings", "تنظیمات سرور مقابل"],
  tunnelTests: ["Tests", "آزمایش‌ها"],
  tunnelEntrance: ["Entrance", "ورودی"],
  tunnelDestination: ["Destination", "مقصد"],
  tunnelTarget: ["Service address", "آدرس سرویس"],
  tunnelBoot: ["Start at boot", "روشن شدن خودکار"],
  tunnelInnerHere: ["Inner IP, this server", "آی‌پی داخلی این سرور"],
  tunnelInnerThere: ["Inner IP, other server", "آی‌پی داخلی سرور مقابل"],
  tunnelRidersTitle: ["Connections through it", "اتصال‌های عبوری"],
  tunnelRidersNone: [
    "No connection uses this tunnel yet.",
    "هنوز هیچ اتصالی از این تونل رد نمی‌شود.",
  ],
  tunnelRiders: ["{n} connections", "{n} اتصال"],
  tunnelAddressGone: ["Address missing here", "آدرس روی این سرور نیست"],
  tunnelAddressGoneTitle: [
    "The tunnel's own address is not on this server any more. Edit the tunnel or use IP changed.",
    "آدرس این سمت تونل دیگر روی این سرور نیست. تونل را ویرایش کنید یا از «آی‌پی عوض شده» استفاده کنید.",
  ],
  tunnelNoBoot: ["Not started at boot", "بعد از ریبوت روشن نمی‌شود"],
  tunnelNoBootTitle: [
    "It runs now, but a restart of the server leaves it off. Turn it off and on again to change that.",
    "الان روشن است ولی بعد از راه‌اندازی دوبارهٔ سرور خاموش می‌ماند. برای تغییر، یک بار خاموش و روشنش کنید.",
  ],
  greFouOnTitle: [
    "This tunnel travels inside UDP on this port",
    "این تونل داخل UDP روی این پورت می‌رود",
  ],
  greReturnRouteOnTitle: [
    "Replies go back through this tunnel",
    "جواب‌ها از همین تونل برمی‌گردند",
  ],
  tunnelDeleteTitle: ["Delete {name}?", "{name} حذف شود؟"],
  tunnelRestoreConfirm: [
    "Put {name} back as saved at {time}? The tunnel restarts for a moment; its current settings are saved first.",
    "تونل {name} به وضعیت ذخیره‌شده در {time} برگردد؟ تونل لحظه‌ای دوباره راه می‌افتد و تنظیمات فعلی‌اش اول ذخیره می‌شود.",
  ],
  tunnelEmpty: ["No tunnels yet", "هنوز تونلی ندارید"],
  greEmptyHelp: [
    "A GRE tunnel links this server with another one. Connections then leave through it.",
    "تونل GRE این سرور را به یک سرور دیگر وصل می‌کند و اتصال‌ها از آن عبور می‌کنند.",
  ],
  reverseEmptyHelp: [
    "Each destination dials the entrance. Use Quick connect above, or set up this end by hand.",
    "در تونل معکوس هر مقصد به ورودی وصل می‌شود. از «اتصال سریع» بالا استفاده کنید یا این سمت را دستی بسازید.",
  ],
  grePeerHelp: [
    "Create the same tunnel on the other server with these values.",
    "همین تونل را روی سرور مقابل با این مقدارها بسازید.",
  ],

  // Editing and copying a reverse tunnel.
  reverseCopyTitle: ["New tunnel from a copy", "تونل تازه از روی این تونل"],
  reverseEditHelp: [
    "Change anything here. The tunnel's technical name and this server's role stay.",
    "هر چیزی را اینجا عوض کنید. نام فنی تونل و نقش این سرور ثابت می‌ماند.",
  ],
  reverseEditServerDesc: [
    "The entrance address, the ports and the shared token.",
    "آدرس ورودی، پورت‌ها و توکن مشترک.",
  ],
  reverseNameHelp: [
    "Part of the tunnel's identity on both servers; it does not change later. The display name can.",
    "بخشی از شناسهٔ تونل روی هر دو سرور است و بعداً عوض نمی‌شود؛ نام نمایشی را می‌توان عوض کرد.",
  ],
  reverseTokenKept: [
    "Empty keeps the saved token. A new one must be set on the other server too.",
    "خالی یعنی توکن ذخیره‌شده می‌ماند. توکن تازه باید روی سرور مقابل هم گذاشته شود.",
  ],
  tokenUnchanged: ["Unchanged", "بدون تغییر"],
  tokenNew: ["new", "تازه"],
  noiseKeyHelp: [
    "The entrance's settings code fills it. It is under Other server in that tunnel's details.",
    "با چسباندن کد تنظیمات ورودی خودش پر می‌شود. کد در جزئیات همان تونل، بخش «سرور مقابل» است.",
  ],
  reversePortsSame: [
    "Must differ from the public port.",
    "باید با پورت عمومی فرق داشته باشد.",
  ],
  reverseProtocolThere: [
    "Set on the other server; this end passes both.",
    "روی سرور مقابل تعیین می‌شود؛ این سمت هر دو را عبور می‌دهد.",
  ],
  reverseReadFailed: [
    "The saved settings could not be read.",
    "تنظیمات ذخیره‌شده خوانده نشد.",
  ],
  reverseReviewPeer: [
    "After saving, the other server's settings and code open here.",
    "بعد از ذخیره، تنظیمات و کد سرور مقابل همین‌جا باز می‌شود.",
  ],
  reverseChangePeer: [
    "The other server must get the same change; until then the tunnel is down. Its new settings open after saving.",
    "سرور مقابل هم باید همین تغییر را بگیرد و تا آن موقع تونل قطع است. بعد از ذخیره، تنظیمات تازهٔ آن باز می‌شود.",
  ],
  reverseChangeRestart: [
    "The tunnel stops for a few seconds. If the new settings do not start, the previous ones come back by themselves.",
    "تونل چند ثانیه قطع می‌شود. اگر تنظیمات تازه بالا نیاید، تنظیمات قبلی خودکار برمی‌گردد.",
  ],
  reverseChangeEngine: [
    "Another engine is a new service: its health and usage history start again.",
    "موتور تازه یک سرویس تازه است؛ سابقهٔ سلامت و مصرف آن از نو شروع می‌شود.",
  ],
  reverseChangeCustom: [
    "This tunnel's file has settings made by hand or by an older release. Saving writes the standard ones.",
    "فایل این تونل تنظیمات دستی یا قدیمی دارد. با ذخیره، تنظیمات استاندارد جای آن‌ها می‌نشیند.",
  ],
  reverseDeleteSaved: [
    "This end is removed from this server. A copy is kept; Restore points can bring it back.",
    "این سمت تونل از این سرور حذف می‌شود. نسخه‌ای از آن می‌ماند و از «نقاط بازگردانی» می‌توان آن را برگرداند.",
  ],
  reversePeerPublic: [
    "Set the public port on the entrance; this server does not know it.",
    "پورت عمومی را روی سرور ورودی تعیین کنید؛ این سرور آن را نمی‌داند.",
  ],
} satisfies Messages;
