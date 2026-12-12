import { useLayoutEffect, type RefObject } from "react";

/**
 * Places a sliding background under the chosen button of a row: it measures
 * the element `active` matches and writes --ind-x, --ind-y, --ind-w and
 * --ind-h on the row (motion.css draws and moves it). data-indicator appears
 * once measured, so the first paint does not slide in from a corner.
 * Positions are physical, so RTL needs nothing special.
 */
export function useIndicator(
  root: RefObject<HTMLElement | null>,
  active: string,
) {
  useLayoutEffect(() => {
    const row = root.current;
    if (!row) return;
    const place = () => {
      const on = row.querySelector<HTMLElement>(active);
      // Hidden rows (another tab) measure zero; the observer returns later.
      if (!on || !on.offsetWidth) return row.removeAttribute("data-indicator");
      row.style.setProperty("--ind-x", `${on.offsetLeft}px`);
      row.style.setProperty("--ind-y", `${on.offsetTop}px`);
      row.style.setProperty("--ind-w", `${on.offsetWidth}px`);
      row.style.setProperty("--ind-h", `${on.offsetHeight}px`);
      row.setAttribute("data-indicator", "");
    };
    place();
    const size = new ResizeObserver(place);
    size.observe(row);
    for (const child of row.children) size.observe(child);
    const state = new MutationObserver(place);
    state.observe(row, {
      subtree: true,
      childList: true,
      attributeFilter: ["data-state"],
    });
    return () => {
      size.disconnect();
      state.disconnect();
    };
  }, [root, active]);
}
