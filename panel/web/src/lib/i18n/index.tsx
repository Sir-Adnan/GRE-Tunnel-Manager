import { createContext, useContext } from "react";
import type { Locale } from "@/lib/preferences";
import { errorText } from "@/lib/server-messages";
import type { messages } from "./messages";
import { isolateRuns } from "./bidi";

export type { Locale };
export const LocaleContext = createContext<Locale>("en");
export type Key = keyof typeof messages;

type Catalog = Readonly<Record<string, string>>;
const catalogs: Partial<Record<Locale, Catalog>> = {};
export async function loadLocale(locale: Locale) {
  if (catalogs[locale]) return;
  const module = await (locale === "en"
    ? import("virtual:gtm-en")
    : import("virtual:gtm-fa"));
  catalogs[locale] = module.default;
}

const persian = new Map<string, string>();

/** Unknown keys are returned unchanged, so dynamic values (engine ids, states) still render.
 *  Persian messages come with their Latin runs isolated (see bidi.ts). */
export function translate(locale: Locale, key: string): string {
  const catalog = catalogs[locale];
  if (!catalog || !Object.hasOwn(catalog, key)) return key;
  if (locale !== "fa") return catalog[key];
  let text = persian.get(key);
  if (text === undefined) {
    text = isolateRuns(catalog[key]);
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
