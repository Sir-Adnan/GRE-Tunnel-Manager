// Scripted motion, on the browser's own Web Animations and frame clock. CSS
// does the rest (styles/motion.css); both follow the same lengths and curve.
// Nothing here runs under prefers-reduced-motion.
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { RefObject } from "react";
import { flushSync } from "react-dom";

export const easeOut = "cubic-bezier(0.22, 1, 0.36, 1)";

export const reducedMotion = () =>
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** A number that runs to its new value. Under reduced motion, or for the first value, it is already there. */
export function useCountUp(value: number, duration = 480) {
  const [shown, setShown] = useState(value);
  const current = useRef(value);
  useEffect(() => {
    const from = current.current;
    if (from === value) return;
    if (reducedMotion() || document.hidden || !Number.isFinite(from)) {
      current.current = value;
      setShown(value);
      return;
    }
    const start = performance.now();
    let frame = requestAnimationFrame(function step(now) {
      const t = Math.min(1, Math.max(0, now - start) / duration);
      const next = t === 1 ? value : from + (value - from) * (1 - (1 - t) ** 3);
      current.current = next;
      setShown(next);
      if (t < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [value, duration]);
  return shown;
}

/** A short sideways shake, for an answer that was refused. The message beside it still says why. */
export function shake(element: HTMLElement | null) {
  if (!element || reducedMotion()) return;
  element.animate(
    [0, -9, 8, -6, 4, -2, 0].map((x) => ({ transform: `translateX(${x}px)` })),
    { duration: 380, easing: "ease-in-out" },
  );
}

/**
 * A live chart that flows: each new sample arrives just outside the right
 * edge and drifts in until the next one is due. `key` changes with every
 * sample; `by` is one sample's width in the element's own units.
 */
export function useDrift(
  ref: RefObject<SVGElement | null>,
  key: unknown,
  by: number,
  seconds: number,
) {
  useLayoutEffect(() => {
    if (!ref.current || reducedMotion() || !(seconds > 0) || seconds > 10)
      return;
    const run = ref.current.animate(
      [{ transform: `translateX(${by}px)` }, { transform: "translateX(0)" }],
      { duration: seconds * 1000, easing: "linear" },
    );
    return () => run.cancel();
  }, [ref, key, by, seconds]);
}

/** Runs a change of the whole page (theme, language) as one soft cross-fade where the browser can. */
export function crossFade(change: () => void) {
  if (!document.startViewTransition || reducedMotion()) return change();
  document.startViewTransition(() => flushSync(change));
}
