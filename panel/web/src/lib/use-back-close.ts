// The browser side of lib/back-layers. Dialog and Sheet use it, so every
// window of the panel closes with Back; features do not need to call it.
import { useEffect, useRef } from "react";
import { backLayers } from "./back-layers";

const layers = backLayers(
  {
    state: () => window.history.state,
    address: () => window.location.href,
    push: (state) => window.history.pushState(state, ""),
    replace: (address) => {
      window.history.replaceState(null, "", address);
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    },
    open: (address) => {
      window.location.hash = address.slice(1);
    },
    go: (delta) => window.history.go(delta),
    later: (run) => void window.setTimeout(run),
  },
  Date.now(),
);
if (typeof window !== "undefined")
  window.addEventListener("popstate", () => layers.moved());

/** Opens a panel page (`#/…`). */
export const openPage = layers.open;

/** While `open`, Back calls `onBack`, which may also keep the window open. */
export function useBackClose(open: boolean, onBack: () => void) {
  const back = useRef(onBack);
  useEffect(() => {
    back.current = onBack;
  });
  useEffect(() => {
    if (open) return layers.add(() => back.current());
  }, [open]);
}
