// Opening a form must not open the phone's keyboard: on touch-first devices
// nothing is focused automatically; a mouse or keyboard still starts in the
// first field. Screen readers keep their place: the dialog itself gets focus.

/** A device whose main pointer is a finger (phones, most tablets). */
export function touchFirst() {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return (
    window.matchMedia("(pointer: coarse)").matches &&
    !window.matchMedia("(pointer: fine)").matches
  );
}

/** For `autoFocus` on a field: only where it does not raise a keyboard. */
export const autoFocusField = () => !touchFirst();

/**
 * Radix `onOpenAutoFocus`: on touch-first devices focus the dialog container
 * (focusable, tabIndex -1) instead of its first field.
 */
export function quietOpenFocus(event: Event) {
  if (event.defaultPrevented) return;
  if (touchFirst() || startsWithRadio(event.currentTarget))
    focusContainer(event);
}

// A ring on the first card of a radio group would read as the chosen one.
function startsWithRadio(container: EventTarget | null) {
  if (!(container instanceof HTMLElement)) return false;
  const first = container.querySelector(
    "a[href], button:not([hidden], :disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)",
  );
  return first instanceof HTMLInputElement && first.type === "radio";
}

/**
 * Radix `onOpenAutoFocus`: focus the container itself where the first control
 * has a tooltip, which would otherwise open too and take the first Escape.
 */
export function focusContainer(event: Event) {
  event.preventDefault();
  const container = event.currentTarget;
  if (container instanceof HTMLElement)
    container.focus({ preventScroll: true });
}
