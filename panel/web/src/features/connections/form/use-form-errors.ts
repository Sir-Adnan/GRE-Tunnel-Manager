// The checks of one step's fields: each problem under its field, several also
// as a summary at the top, and the first one gets the focus.
import { useRef, useState } from "react";
import { fieldName, validityMessage } from "@/lib/field-errors";
import { revealInvalidField } from "@/lib/form-validation";
import { useT } from "@/lib/i18n";

export type FieldProblem = { id: string; name: string };

export function useFormErrors(openTab: (section: string) => void) {
  const t = useT();
  const formRef = useRef<HTMLFormElement>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [summary, setSummary] = useState<FieldProblem[]>([]);

  function clear() {
    setErrors({});
    setSummary([]);
  }
  /** False when a field of the open step needs a fix. */
  function valid() {
    const invalid = [
      ...(formRef.current?.querySelectorAll<HTMLInputElement>(
        "input:invalid,select:invalid,textarea:invalid",
      ) ?? []),
    ].filter((field) => field.id);
    if (!invalid.length) {
      clear();
      return true;
    }
    setErrors(
      Object.fromEntries(
        invalid.map((field) => [field.id, validityMessage(field, t)]),
      ),
    );
    const inline = Boolean(invalid[0].closest("[data-inline-error]"));
    setSummary(
      invalid.length > 1 || !inline
        ? invalid.map((field) => ({ id: field.id, name: fieldName(field) }))
        : [],
    );
    revealInvalidField(invalid[0], openTab);
    return false;
  }
  /** Typing in a field takes its message away. */
  function edited(input: HTMLInputElement) {
    input.removeAttribute("aria-invalid");
    input.closest("[data-slot=field]")?.removeAttribute("data-invalid");
    const { id } = input;
    if (!errors[id] && !summary.some((item) => item.id === id)) return;
    setErrors((all) =>
      Object.fromEntries(Object.entries(all).filter(([key]) => key !== id)),
    );
    setSummary((items) => items.filter((item) => item.id !== id));
  }
  function focus(id: string) {
    const field = formRef.current?.querySelector<HTMLInputElement>(
      `#${CSS.escape(id)}`,
    );
    if (field) revealInvalidField(field, openTab);
  }
  return { formRef, errors, summary, valid, edited, focus, clear };
}
