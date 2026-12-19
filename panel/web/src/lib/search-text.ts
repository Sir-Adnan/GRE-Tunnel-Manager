import { stripIsolates } from "./i18n/bidi.ts";

// Normalize the search copy only. Never change an address, name or saved value.
export function searchText(value: string) {
  return stripIsolates(value)
    .toLowerCase()
    .replace(/[۰-۹٠-٩]/g, (digit) => String(digit.charCodeAt(0) & 15))
    .replace(/[يى]/g, "ی")
    .replace(/ك/g, "ک")
    .replace(/[\u0640\u064b-\u065f\u200c\u200d]/g, "")
    .trim();
}

/** Compile once per search, then apply to the public fields of each row. */
export function textFilter(value: string) {
  const words = searchText(value).split(/\s+/).filter(Boolean);
  return (text: string) => {
    if (!words.length) return true;
    const normalized = searchText(text);
    return words.every((word) => normalized.includes(word));
  };
}
