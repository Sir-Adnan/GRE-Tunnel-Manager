import type { Messages } from "./types.ts";

/** The "New tunnel" guide: a situation, then the method that fits it. */
export const guide = {
  guideTitle: ["New tunnel guide", "راهنمای تونل جدید"],
  guideOpenBoth: ["Set up both servers", "ساخت روی هر دو سرور"],
  guideOpenShort: ["Guide me", "راهنمایی"],
  guideOpenHelp: [
    "Describe your situation and get the method that fits it",
    "وضعیت خود را بگویید و روش مناسب را ببینید",
  ],
  guideIntro: [
    "Which describes your situation best? Nothing changes until you review and save.",
    "کدام گزینه وضعیت شما را بهتر توصیف می‌کند؟ تا وقتی بازبینی و ذخیره نکنید چیزی تغییر نمی‌کند.",
  ],
  guideMethodIntro: [
    "The first method fits best; the others are good alternatives. The setup opens already filled in.",
    "روش اول بهترین گزینه است و بقیه جایگزین‌های خوبی هستند. فرم راه‌اندازی از پیش پر شده باز می‌شود.",
  ],
  guideStep: ["Step {step} of {total}", "مرحلهٔ {step} از {total}"],
  guideSituation: ["Your situation", "وضعیت شما"],
  guideMethod: ["Method", "روش"],
  guideRecommended: ["Recommended", "پیشنهادی"],
  guideOpen: ["Open setup", "باز کردن فرم"],
  guideOpenGre: ["Open the two-server setup", "باز کردن راه‌اندازی دو سرور"],
  guide_standard: ["Link two servers", "اتصال دو سرور"],
  guideHelp_standard: [
    "A normal path between this server and a foreign server.",
    "مسیر معمولی بین این سرور و یک سرور خارج.",
  ],
  guide_gre_blocked: ["GRE is blocked", "GRE مسدود است"],
  guideHelp_gre_blocked: [
    "A GRE tunnel will not come up between the two servers.",
    "تونل GRE بین دو سرور بالا نمی‌آید.",
  ],
  guide_upload_cut: ["Upload from Iran stalls", "آپلود از ایران قطع می‌شود"],
  guideHelp_upload_cut: [
    "Direct tunnels from Iran stop after a few kilobytes of upload.",
    "تونل‌های مستقیم از ایران بعد از چند کیلوبایت آپلود متوقف می‌شوند.",
  ],
  guide_filtered: ["Plain TCP is filtered", "TCP ساده فیلتر می‌شود"],
  guideHelp_filtered: [
    "Unknown TCP is blocked or slowed; traffic must look like HTTPS.",
    "TCP ناشناخته مسدود یا کند می‌شود و ترافیک باید شبیه HTTPS باشد.",
  ],
  guide_many: ["Many short connections", "اتصال‌های کوتاه و زیاد"],
  guideHelp_many: [
    "Web pages, panels and apps that open many connections.",
    "صفحه‌های وب، پنل‌ها و برنامه‌هایی که اتصال زیادی باز می‌کنند.",
  ],
  guide_udp: ["UDP traffic", "ترافیک UDP"],
  guideHelp_udp: [
    "Games, voice, WireGuard or other UDP services.",
    "بازی، تماس صوتی، WireGuard یا سرویس‌های UDP دیگر.",
  ],
  guide_client_ip: ["Real client IP needed", "آی‌پی واقعی کاربر لازم است"],
  guideHelp_client_ip: [
    "The service must see each user's own address.",
    "سرویس باید آدرس خود هر کاربر را ببیند.",
  ],
  guideWhy_standard: [
    "A GRE tunnel runs in the kernel: no relay process, the most throughput per CPU and UDP included. If it does not come up, a reverse tunnel is next.",
    "تونل GRE در کرنل اجرا می‌شود: بدون پروسس رله، بیشترین سرعت به ازای CPU و همراه با UDP. اگر بالا نیامد، تونل معکوس گزینهٔ بعدی است.",
  ],
  guideWhy_gre_blocked: [
    "A reverse tunnel travels over ordinary TCP, so it works where GRE packets are dropped. Backhaul TCP was the fastest in our Iran–Europe tests.",
    "تونل معکوس روی TCP معمولی حرکت می‌کند، پس جایی که بسته‌های GRE حذف می‌شوند هم کار می‌کند. در تست‌های ایران–اروپا Backhaul با TCP سریع‌ترین بود.",
  ],
  guideWhy_upload_cut: [
    "In a reverse tunnel the foreign server dials Iran, so no connection is opened from Iran. On the tested routes these tunnels kept working while direct relays stalled.",
    "در تونل معکوس سرور خارج به ایران وصل می‌شود و هیچ اتصالی از ایران باز نمی‌شود. در مسیرهای تست‌شده این تونل‌ها کار کردند در حالی که رله‌های مستقیم متوقف شدند.",
  ],
  guideWhy_filtered: [
    "WSS and gRPC look like ordinary HTTPS and API traffic. GOST WSS mux reached about 320 Mbit/s between Germany and Iran.",
    "WSS و gRPC شبیه ترافیک معمولی HTTPS و API هستند. GOST با WSS mux بین آلمان و ایران به حدود 320 مگابیت رسید.",
  ],
  guideWhy_many: [
    "Shared streams reuse open links, so a new connection starts in one round trip instead of two.",
    "جریان‌های مشترک از اتصال‌های باز دوباره استفاده می‌کنند، پس هر اتصال جدید با یک رفت‌وبرگشت شروع می‌شود، نه دو.",
  ],
  guideWhy_udp: [
    "GRE carries UDP as it is. Reverse engines wrap UDP in their TCP link, which adds delay on lossy paths; choose TCP + UDP there.",
    "GRE خود UDP را منتقل می‌کند. موتورهای معکوس UDP را داخل اتصال TCP خود می‌برند که روی مسیرهای پرخطا تأخیر اضافه می‌کند؛ آنجا TCP + UDP را انتخاب کنید.",
  ],
  guideWhy_client_ip: [
    "Only a kernel forward over GRE can pass the user's address on. Reverse engines connect to the service from their own address.",
    "فقط فوروارد کرنل روی GRE می‌تواند آدرس کاربر را منتقل کند. موتورهای معکوس با آدرس خودشان به سرویس وصل می‌شوند.",
  ],
  guideGreTitle: ["GRE tunnel and a forward", "تونل GRE و یک فوروارد"],
  guideGreHelp: [
    "Kernel tunnel to the foreign server and ports forwarded through it, set up on both servers in one guide.",
    "تونل کرنلی به سرور خارج و پورت‌هایی که از آن عبور می‌کنند؛ هر دو سرور در یک راهنما تنظیم می‌شوند.",
  ],
  guideGreClientIP: [
    "After setup, edit the forward: Advanced → Source address → Preserve client IP, and turn on the return route for that tunnel on the foreign server.",
    "بعد از راه‌اندازی فوروارد را ویرایش کنید: پیشرفته ← آدرس مبدأ ← حفظ آی‌پی کاربر، و روی سرور خارج مسیر برگشت را برای همان تونل روشن کنید.",
  ],
} satisfies Messages;
