// Traffic page: the usage chart, quota outlook, customers and price.
import type { Messages } from "./types";

export const usage = {
  usageTab: ["Usage", "مصرف"],
  customersTab: ["Customers", "مشتری‌ها"],
  usageChartTitle: ["Traffic over time", "مصرف در طول زمان"],
  usageRange: ["Period", "بازهٔ زمانی"],
  usageRange_hour: ["1 hour", "1 ساعت"],
  usageRange_day: ["24 hours", "24 ساعت"],
  usageRange_week: ["7 days", "7 روز"],
  usageRange_month: ["30 days", "30 روز"],
  usagePrev_hour: ["the hour before", "ساعت قبل"],
  usagePrev_day: ["the 24 hours before", "24 ساعت قبل"],
  usagePrev_week: ["the 7 days before", "7 روز قبل"],
  usagePrev_month: ["the 30 days before", "30 روز قبل"],
  usageMore: ["{p}% more than {period}", "{p}% بیشتر از {period}"],
  usageLess: ["{p}% less than {period}", "{p}% کمتر از {period}"],
  usageSame: ["Same as {period}", "برابر با {period}"],
  usageNotComparable: [
    "The record is too new to compare with {period}.",
    "برای مقایسه با {period} هنوز سابقهٔ کافی ثبت نشده است.",
  ],
  usageOther: ["Other connections", "بقیهٔ اتصال‌ها"],
  usageLegend: [
    "Choose a connection to see only its traffic",
    "برای دیدن مصرف یک اتصال، آن را انتخاب کنید",
  ],
  usageClearFocus: ["Show all", "نمایش همه"],
  usageOnly: ["Only {name}", "فقط {name}"],
  usageEmpty: [
    "No traffic was recorded in this period yet.",
    "در این بازه هنوز مصرفی ثبت نشده است.",
  ],
  usageShowTable: ["Show as a table", "نمایش به شکل جدول"],
  usageShowChart: ["Show as a chart", "نمایش به شکل نمودار"],
  usageTime: ["Time", "زمان"],
  usageNoRecord: [
    "Usage history is off, so there is no chart.",
    "نگهداری تاریخچه خاموش است و نموداری وجود ندارد.",
  ],
  usageKeepRecord: ["Keep 30 days", "نگهداری 30 روز"],
  usageSpike: [
    "Unusual jump: {name} moved {bytes} in one hour ({time}). Its usual hour is about {usual}.",
    "جهش غیرعادی: {name} در یک ساعت {bytes} مصرف کرد ({time}). مصرف معمول آن در ساعت حدود {usual} است.",
  ],
  usageCost: ["Cost", "هزینه"],

  outlookTitle: ["Quota outlook", "وضعیت سقف‌ها"],
  outlookHelp: [
    "The date comes from the average of up to the last 7 days and changes with actual use. There is no forecast while the record is too new or when more than a year is left.",
    "زمان پر شدن از میانگین حداکثر 7 روز گذشته به دست می‌آید و با تغییر مصرف عوض می‌شود. اگر سابقهٔ ثبت کم باشد یا بیش از یک سال مانده باشد، پیش‌بینی نمایش داده نمی‌شود.",
  ],
  outlookDays: ["Full in about {n} days", "حدود {n} روز دیگر پر می‌شود"],
  outlookHours: ["Full in about {n} hours", "حدود {n} ساعت دیگر پر می‌شود"],
  outlookUnknown: ["No forecast yet", "فعلاً بدون پیش‌بینی"],
  outlookFull: ["The quota is full", "سقف پر شده است"],
  outlookPaused: ["Full, traffic is paused", "پر شده و ترافیک متوقف است"],
  outlookPerDay: ["{bytes} a day", "روزانه {bytes}"],
  outlookUsed: ["{used} of {limit}", "{used} از {limit}"],

  customersTitle: ["Usage by customer", "مصرف هر مشتری"],
  customersHelp: [
    "Connections with the same customer label are added up. Set the label in an item's quota menu. GRE tunnels are left out, because the forwards over them already count the same bytes.",
    "مصرف اتصال‌هایی که برچسب مشتری یکسان دارند با هم جمع می‌شود. برچسب را از منوی سقف هر اتصال تعیین کنید. تونل‌های GRE حساب نمی‌شوند، چون فورواردهای روی آن‌ها همین بایت‌ها را می‌شمارند.",
  ],
  customersEmpty: [
    "No connection has recorded usage yet.",
    "هنوز مصرف هیچ اتصالی ثبت نشده است.",
  ],
  customersNoLabels: [
    "No customer label yet. Open an item's quota menu on the Usage tab and write the customer's name.",
    "هنوز برچسب مشتری ندارید. در زبانهٔ مصرف، منوی سقف یک اتصال را باز کنید و نام مشتری را بنویسید.",
  ],
  customerConnections: ["{n} connections", "{n} اتصال"],
  customerConnection: ["1 connection", "1 اتصال"],
  customerCopy: ["Copy report", "کپی گزارش"],
  customerReport: ["Traffic report", "گزارش مصرف"],
  customerPeriod: ["Period", "بازه"],
  customerFullest: ["Fullest quota", "پرترین سقف"],

  pricePerGiB: ["Price per GiB", "قیمت هر GiB"],
  priceHelp: [
    "Optional. Shows the cost beside totals and in customer reports. It is an estimate from network bytes, not an invoice.",
    "اختیاری است. هزینه را کنار جمع مصرف و در گزارش مشتری نشان می‌دهد. این عدد برآوردی از بایت‌های شبکه است، نه صورتحساب.",
  ],
  currency: ["Currency", "واحد پول"],
  currencyPlaceholder: ["USD", "تومان"],
} satisfies Messages;
