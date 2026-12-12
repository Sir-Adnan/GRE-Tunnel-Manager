import { useLayoutEffect, useRef, type RefObject } from "react";

/**
 * Children that change place glide to it (FLIP), so a list that re-ranks
 * itself stays readable. Children need a data-flip key; `order` is the list
 * of keys as text, and only a change of it animates: a row that opens does
 * not set the others in motion. A new `scope` (another grouping of the same
 * rows) starts over without a glide. Nothing moves under reduced motion.
 */
export function useFlip(
  root: RefObject<HTMLElement | null>,
  order: string,
  scope = "",
) {
  const last = useRef({ order, scope, tops: new Map<string, number>() });
  useLayoutEffect(() => {
    if (!root.current) return;
    const tops = new Map<string, number>();
    const animate =
      order !== last.current.order &&
      scope === last.current.scope &&
      !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const first = root.current.firstElementChild;
    const start = first instanceof HTMLElement ? first.offsetTop : 0;
    for (const child of root.current.children) {
      if (!(child instanceof HTMLElement) || !child.dataset.flip) continue;
      // offsetTop ignores a transform still in flight; counting from the first
      // child, a change above the list does not look like a move in it.
      const top = child.offsetTop - start;
      const before = last.current.tops.get(child.dataset.flip);
      tops.set(child.dataset.flip, top);
      if (animate && before !== undefined && before !== top)
        child.animate(
          [
            { transform: `translateY(${before - top}px)` },
            { transform: "none" },
          ],
          { duration: 320, easing: "cubic-bezier(0.22, 1, 0.36, 1)" },
        );
    }
    last.current = { order, scope, tops };
  });
}
