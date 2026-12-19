// Live per-connection throughput and the Traffic overview.
import type { Messages } from "./types.ts";

export const live = {
  liveRate: ["Live rate", "سرعت لحظه‌ای"],
  liveRateHelp: [
    "Current speed from usage collection, read at the pace of Live readings while this page is open.",
    "سرعت فعلی از روی ثبت مصرف؛ تا وقتی این صفحه باز است با فاصلهٔ «نمایش لحظه‌ای» به‌روز می‌شود.",
  ],
  copyAll: ["Copy all", "کپی همه"],
  liveThroughput: ["Live throughput", "ترافیک لحظه‌ای"],
  liveThroughputHelp: [
    "The combined speed of every connection usage collection tracks, read from its kernel counters at the chosen pace while you watch. GRE tunnels are listed but not added to it: forwards over them already count the same bytes. Nothing runs when no page is open.",
    "سرعت مجموع همهٔ اتصال‌هایی که مصرفشان ثبت می‌شود؛ تا وقتی صفحه باز است با فاصله‌ای که انتخاب کرده‌اید از شمارنده‌های کرنل خوانده می‌شود. تونل‌های GRE در فهرست هستند ولی به مجموع اضافه نمی‌شوند، چون فورواردهای روی آن‌ها همان بایت‌ها را می‌شمارند. وقتی صفحه‌ای باز نیست، چیزی اجرا نمی‌شود.",
  ],
  speedOpen: ["Show the last minute", "نمودار یک دقیقهٔ اخیر"],
  speedMinute: ["Speed of the last minute", "سرعت یک دقیقهٔ اخیر"],
  speedUsage: ["Usage of this connection", "مصرف این اتصال"],
  liveActive: ["{n} active now", "{n} اتصال فعال"],
  livePace: ["Live readings", "نمایش لحظه‌ای"],
  liveEverySecond: ["Every second", "هر ثانیه"],
  liveEvery: ["Every {n} seconds", "هر {n} ثانیه"],
  liveMeasuring: ["Measuring…", "در حال اندازه‌گیری…"],
  liveOffTitle: [
    "See every connection's speed and usage",
    "سرعت و مصرف هر اتصال را ببینید",
  ],
  liveOffBody: [
    "Turn on usage collection for live speed per connection, usage charts up to a month, quotas and forecasts. It adds owned nftables counters; traffic never passes through the panel.",
    "با روشن کردن ثبت مصرف، سرعت لحظه‌ای هر اتصال، نمودار مصرف تا یک ماه، سقف مصرف و پیش‌بینی آن را می‌بینید. فقط شمارنده‌های اختصاصی nftables اضافه می‌شود و ترافیک از پنل عبور نمی‌کند.",
  ],
  turnOnCollection: ["Turn on usage collection", "روشن کردن ثبت مصرف"],
  busiestNow: ["Busiest now", "پرترافیک‌ترین‌ها"],
  busiestShare: ["{p} of all", "{p} از کل"],
  busiestRest: ["{n} more connections", "{n} اتصال دیگر"],
  liveNow: ["now", "الان"],
  liveAgo: ["{n} s ago", "{n} ثانیه قبل"],
  livePeak: ["Peak", "بیشترین سرعت"],
  livePeakHelp: ["Both directions, last minute", "مجموع، در یک دقیقهٔ اخیر"],
  busiestEmpty: [
    "No traffic is passing right now.",
    "الان ترافیکی عبور نمی‌کند.",
  ],
  cycleTotals: ["This cycle", "مصرف این دوره"],
} satisfies Messages;
