// The connection form: short form, live checks and "Test before saving".
import type { Messages } from "./types";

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
  quickDefaults: ["Recommended settings", "تنظیمات پیشنهادی"],
  quickDefaultsHelp: [
    "The rest uses safe defaults. Open all settings to change the method, name, limits or monitoring.",
    "بقیهٔ موارد با مقدار پیشنهادی ذخیره می‌شوند. برای تغییر روش، نام، محدودیت‌ها یا پایش، همهٔ تنظیمات را باز کنید.",
  ],
  quickAll: ["All settings", "همهٔ تنظیمات"],
  quickShort: ["Short form", "فرم کوتاه"],
} satisfies Messages;
