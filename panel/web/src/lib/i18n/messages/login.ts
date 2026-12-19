// Sign-in page.
import type { Messages } from "./types.ts";

export const login = {
  loginTitle: ["Sign in to the panel", "ورود به پنل مدیریت"],
  capsLock: ["Caps Lock is on.", "کلید Caps Lock روشن است."],
  showPassword: ["Show password", "نمایش رمز"],
  hidePassword: ["Hide password", "پنهان کردن رمز"],
  username: ["Username", "نام کاربری"],
  signIn: ["Sign in", "ورود"],
  demoLogin: [
    "Demo login: demo / demo-panel-12345",
    "ورود نمایشی: demo / demo-panel-12345",
  ],
} satisfies Messages;
