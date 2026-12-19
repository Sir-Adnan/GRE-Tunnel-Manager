// Tunnels between this panel's servers: the list, the changes that reach both
// servers and the jobs that make them.
import type { Messages } from "./types.ts";

export const links = {
  links: ["Tunnels between servers", "تونل‌های بین سرورها"],
  linksTab: ["Tunnels", "تونل‌های بین سرورها"],
  linkNew: ["New tunnel", "تونل جدید"],
  linkTools: ["Tools", "ابزارها"],
  linkRoute: ["Servers", "سرورها"],
  linkSearch: ["Name, server, address or port", "نام، سرور، آدرس یا پورت"],
  linkAllServers: ["All servers", "همهٔ سرورها"],
  linkSort_server: ["By server", "بر اساس سرور"],
  linkSort_name: ["Name", "نام"],
  linkSort_status: ["Needs attention first", "اول نیازمند بررسی"],
  linkTone_warn: ["Needs a look", "نیاز به بررسی"],
  linkTone_problem: ["Down", "قطع"],
  linkTone_pending: ["Unknown", "نامشخص"],
  linkTone_off: ["Off", "خاموش"],

  linkFree: ["Servers without a tunnel: {n}", "{n} سرور هنوز تونل ندارد"],
  linkFreeConnect: ["Connect them", "وصل کردن"],

  linkMissing: ["Missing on {v}", "روی {v} نیست"],
  linkMissingTitle: [
    "Only one of the two servers has this tunnel. Complete it to make the other end again, or delete it.",
    "فقط یکی از دو سرور این تونل را دارد. با «تکمیل» سمت جامانده دوباره ساخته می‌شود؛ یا تونل را حذف کنید.",
  ],
  linkOneOff: ["Off on {v}", "روی {v} خاموش است"],
  linkOneOffTitle: [
    "One end runs and the other is turned off.",
    "یک سمت روشن و سمت دیگر خاموش است.",
  ],
  linkMtuDiffers: ["MTU {v}", "MTU متفاوت {v}"],
  linkMtuDiffersTitle: [
    "The two ends use different MTU values. Edit the tunnel to set one for both.",
    "دو سمت MTU متفاوتی دارند. تونل را ویرایش کنید تا یکی شوند.",
  ],
  linkAddressGone: ["IP not on the server", "آی‌پی روی سرور نیست"],
  linkAddressGoneTitle: [
    "The tunnel stands on {v}, which its server no longer has.",
    "تونل روی {v} ساخته شده که دیگر روی سرورش نیست.",
  ],
  linkServerOffline: ["{v} is offline", "{v} آفلاین است"],
  linkServerOfflineTitle: [
    "Its last report is shown. The tunnel itself may still work.",
    "آخرین گزارش آن نمایش داده می‌شود. خود تونل ممکن است هنوز کار کند.",
  ],

  linkEdit: ["Edit both ends", "ویرایش هر دو سمت"],
  linkComplete: ["Complete", "تکمیل"],
  linkTurnOn: ["Turn on on both servers", "روشن کردن روی هر دو سرور"],
  linkTurnOff: ["Turn off on both servers", "خاموش کردن روی هر دو سرور"],
  linkDelete: ["Delete on both servers", "حذف از هر دو سرور"],
  linkAnother: ["Another tunnel between them", "تونل دیگر بین همین دو سرور"],
  linkOpenHere: [
    "Open on this server's tunnel page",
    "باز کردن در صفحهٔ تونل این سرور",
  ],

  linkEnds: ["Both servers", "دو سمت"],
  linkExit: ["Exit", "خروجی"],
  linkNoEnd: ["Not on this server", "روی این سرور نیست"],
  linkUnit: ["System service", "سرویس سیستم"],
  linkAddress: ["Address", "آدرس"],
  linkInnerEntrance: ["Inner IP, entrance", "آی‌پی داخلی ورودی"],
  linkInnerExit: ["Inner IP, exit", "آی‌پی داخلی خروجی"],
  linkFarPing: ["Ping from the exit", "پینگ از سمت خروجی"],
  linkDials: ["Connects to", "وصل می‌شود به"],
  linkSpeed: ["Speed between the two servers", "سرعت بین دو سرور"],
  linkElsewhere: [
    "Neither end is on this panel's server, so its live speed and usage are measured on those servers.",
    "هیچ‌کدام از دو سمت روی سرور این پنل نیست؛ سرعت و مصرف لحظه‌ای آن روی همان دو سرور اندازه گرفته می‌شود.",
  ],
  pairService: ["Service", "سرویس"],

  linkEditTitle: ["Edit the tunnel", "ویرایش تونل"],
  linkCompleteTitle: ["Complete the tunnel", "تکمیل تونل"],
  linkEditHelp: [
    "Changes both ends together: {a} and {b}.",
    "هر دو سمت با هم تغییر می‌کنند: {a} و {b}.",
  ],
  linkReviewHelp: [
    "These settings change on {a} and {b}.",
    "این تنظیمات روی {a} و {b} تغییر می‌کند.",
  ],
  linkMethodDesc: [
    "Both servers move to the engine you choose. Connections keep their ports.",
    "هر دو سرور به موتوری که انتخاب می‌کنید می‌روند و پورت کاربران همان می‌ماند.",
  ],
  linkGreDesc: [
    "The public address of each server and one MTU for both.",
    "آی‌پی عمومی هر سرور و یک MTU برای هر دو سمت.",
  ],
  linkNameHelp: [
    "Shown on both servers. Latin letters, digits, dot, dash and space.",
    "روی هر دو سرور نمایش داده می‌شود. حروف لاتین، عدد، نقطه، خط تیره و فاصله.",
  ],
  linkExitAddress: ["Exit server's IP", "آی‌پی سرور خروجی"],
  linkReview: ["Review changes", "بازبینی تغییرات"],
  linkSaveBoth: ["Save on both servers", "ذخیره روی هر دو سرور"],
  linkNothing: ["Nothing has changed yet.", "هنوز چیزی تغییر نکرده است."],
  linkEditSafe: [
    "If one server refuses, both go back to the current settings.",
    "اگر یکی از دو سرور نپذیرد، هر دو به تنظیمات فعلی برمی‌گردند.",
  ],
  linkCompleteHelp: [
    "The missing end is made again with these settings.",
    "سمت جامانده با همین تنظیمات دوباره ساخته می‌شود.",
  ],
  linkCannotComplete: [
    "This end has its own inner network or GRE over UDP. Set up the other server with the code on the tunnel's page.",
    "این سمت شبکهٔ داخلی اختصاصی یا GRE روی UDP دارد. سرور مقابل را با کدِ صفحهٔ همین تونل راه‌اندازی کنید.",
  ],
  linkProblem_name: [
    "Use 1–40 Latin letters, digits, dots, dashes or spaces.",
    "نام باید 1 تا 40 حرف لاتین، عدد، نقطه، خط تیره یا فاصله باشد.",
  ],
  linkProblem_address: [
    "Enter each server's own public address.",
    "آی‌پی عمومی هر سرور را وارد کنید؛ دو آدرس نباید یکی باشند.",
  ],
  linkProblem_family: [
    "A tunnel keeps its address family: IPv4 or IPv6 on both sides.",
    "نوع آدرس تونل عوض نمی‌شود: هر دو سمت IPv4 یا هر دو IPv6.",
  ],
  linkProblem_mtu: [
    "Choose an MTU in the allowed range.",
    "MTU را در بازهٔ مجاز انتخاب کنید.",
  ],
  linkProblem_ports: [
    "Enter both ports: 1 to 65535.",
    "هر دو پورت را وارد کنید: 1 تا 65535.",
  ],
  linkProblem_portsEqual: [
    "The users' port and the link port must differ.",
    "پورت کاربران و پورت ارتباط دو سرور نباید یکی باشند.",
  ],
  linkProblem_service: [
    "Enter the service's IP and port.",
    "آی‌پی و پورت سرویس را وارد کنید.",
  ],

  linkBlock_offline: [
    "{v} is offline. Both servers must be online for this.",
    "{v} آفلاین است. برای این کار هر دو سرور باید آنلاین باشند.",
  ],
  linkBlock_readOnly: [
    "{v} only reports. Install its Agent again with --operations.",
    "{v} فقط گزارش می‌دهد. ایجنت آن را با گزینهٔ --operations دوباره نصب کنید.",
  ],
  linkBlock_outdated: [
    "Update the Agent on {v} to 1.8.1 or later; until then only the MTU can be changed from here.",
    "ایجنت {v} را به نسخهٔ 1.8.1 یا بالاتر به‌روز کنید؛ تا آن موقع از اینجا فقط MTU عوض می‌شود.",
  ],

  linkOffTitle: ["Turn off {name}?", "{name} خاموش شود؟"],
  linkOffHelp: [
    "It stops on both servers and stays off after a restart. Its settings are kept.",
    "روی هر دو سرور متوقف می‌شود و بعد از ریبوت هم خاموش می‌ماند. تنظیماتش حفظ می‌شود.",
  ],
  linkDeleteTitle: ["Delete {name}?", "{name} حذف شود؟"],
  linkDeleteHelp: [
    "Both ends are removed. Each server keeps a copy under Restore points on its own tunnel page.",
    "هر دو سمت حذف می‌شوند. هر سرور یک کپی در «نقاط بازگردانی» صفحهٔ تونل خودش نگه می‌دارد.",
  ],
  linkStarted_on: [
    "Turning on on both servers.",
    "در حال روشن کردن روی هر دو سرور.",
  ],
  linkStarted_off: [
    "Turning off on both servers.",
    "در حال خاموش کردن روی هر دو سرور.",
  ],
  linkStarted_delete: [
    "Deleting on both servers.",
    "در حال حذف از هر دو سرور.",
  ],
  linkStarted_update: [
    "Changing both servers. The progress shows above the list.",
    "در حال تغییر هر دو سرور. پیشرفتش بالای فهرست دیده می‌شود.",
  ],

  linkStartTitle: [
    "Your first tunnel between servers",
    "اولین تونل بین سرورها",
  ],
  linkStartHelp: [
    "One form sets up both servers: GRE or a reverse engine, one exit or several at once.",
    "یک فرم هر دو سرور را تنظیم می‌کند: GRE یا تونل معکوس، با یک خروجی یا چند خروجی هم‌زمان.",
  ],
  linkStepInvite: ["Add the other servers", "افزودن سرورهای دیگر"],
  linkStepInviteHelp: [
    "One command for one server or for several.",
    "یک دستور، برای یک سرور یا چند سرور.",
  ],
  linkStepReady: ["Run the command on each server", "اجرای دستور روی هر سرور"],
  linkStepReadyOperations: [
    "A server has joined but only reports. Run this command on it, so tunnels can be made from here.",
    "سروری وصل شده اما فقط گزارش می‌دهد. این دستور را روی آن اجرا کنید تا از اینجا تونل ساخته شود.",
  ],
  linkStepConnect: ["Make the tunnel", "ساختن تونل"],
  linkStepConnectHelp: [
    "Choose the entrance, the exits and the method. Not sure which? The Tunnel Lab measures them.",
    "ورودی، خروجی‌ها و روش را انتخاب کنید. مطمئن نیستید کدام روش؟ آزمایشگاه آن‌ها را اندازه می‌گیرد.",
  ],

  jobHistory: ["Changes on both servers", "تغییرات دو سرور"],
  jobHistoryHelp: [
    "The latest tunnels made, edited or deleted from here, and how each ended.",
    "آخرین تونل‌هایی که از اینجا ساخته، ویرایش یا حذف شده‌اند و نتیجهٔ هر کدام.",
  ],
  jobHistoryEmpty: ["Nothing yet.", "هنوز چیزی نیست."],
  job_create: ["New tunnel", "تونل جدید"],
  job_update: ["Edit", "ویرایش"],
  job_delete: ["Delete", "حذف"],
  job_on: ["Turn on", "روشن کردن"],
  job_off: ["Turn off", "خاموش کردن"],
  job_mtu: ["MTU change", "تغییر MTU"],
  job_readdress: ["IP change", "تغییر آی‌پی"],
  job_applying: ["Applying", "در حال اعمال"],
  job_confirming: ["Finishing", "در حال نهایی کردن"],
  job_succeeded: ["Done on both servers", "روی هر دو سرور انجام شد"],
  job_rolled_back: [
    "Not done; both servers are as before",
    "انجام نشد؛ هر دو سرور مثل قبل هستند",
  ],
  pairCode_previous_kept: [
    "The new settings did not start, so the previous ones run again. Check the ports and the engine's log on that server.",
    "تنظیمات تازه بالا نیامد و تنظیمات قبلی دوباره کار می‌کند. پورت‌ها و لاگ موتور را روی همان سرور بررسی کنید.",
  ],
} satisfies Messages;
