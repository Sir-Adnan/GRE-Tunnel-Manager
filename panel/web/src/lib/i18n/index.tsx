import { createContext, useContext } from "react";
import type { Locale } from "@/lib/preferences";
import { errorText } from "@/lib/server-messages";
import { messages } from "./messages";
import { isolateRuns } from "./bidi";

export type { Locale };
export const LocaleContext = createContext<Locale>("en");
export type Key = keyof typeof messages;

const persian = new Map<string, string>();

/** Unknown keys are returned unchanged, so dynamic values (engine ids, states) still render.
 *  Persian messages come with their Latin runs isolated (see bidi.ts). */
export function translate(locale: Locale, key: string): string {
  if (!Object.hasOwn(messages, key)) return key;
  const pair = messages[key as Key];
  if (locale !== "fa") return pair[0];
  let text = persian.get(key);
  if (text === undefined) {
    text = isolateRuns(pair[1]);
    persian.set(key, text);
  }
  return text;
}
export function useT() {
  const locale = useContext(LocaleContext);
  return (key: string) => translate(locale, key);
}
/**
 * The text of a thrown value in the interface language (see
 * lib/server-messages.ts). It reads the language from the document root, which
 * App keeps in step with the preference, so hooks and helpers outside a
 * component can use it too.
 */
export function errorMessage(error: unknown): string {
  const locale: Locale =
    globalThis.document?.documentElement.lang === "en" ? "en" : "fa";
  return errorText(error, (key) => translate(locale, key));
}
