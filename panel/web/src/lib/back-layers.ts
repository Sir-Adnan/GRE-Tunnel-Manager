// The browser's Back button closes the window on top (dialog, sheet, menu)
// instead of leaving the page under it; on a phone Back is how people close
// things. Each open window owns one history entry with the same address. The
// entry is removed when the window closes any other way, and a page opened
// from a window takes its entry over, so no empty step is left behind.
// Framework-free: the browser is passed in, so the rules are tested in Node.

export type LayerBrowser = {
  state: () => unknown;
  address: () => string;
  /** Adds an entry with the same address. */
  push: (state: unknown) => void;
  /** Puts another page in the current entry's place. */
  replace: (address: string) => void;
  open: (address: string) => void;
  go: (delta: number) => void;
  /** Runs once the current work (a render) has finished. */
  later: (run: () => void) => void;
};

type Layer = { id: number; open: boolean; back: () => void };

const idOf = (state: unknown) =>
  (state as { gtmLayer?: number } | null)?.gtmLayer;

/** `firstId` must differ between page loads: entries outlive a reload. */
export function backLayers(browser: LayerBrowser, firstId: number) {
  let serial = firstId;
  let layers: Layer[] = [];
  let address = "";
  /** A page to open once our own step back has landed. */
  let waiting: (() => void) | undefined;
  let stepping = false;

  function push(layer: Layer) {
    layers.push(layer);
    browser.push({ gtmLayer: layer.id });
  }
  const onTop = () =>
    layers.length > 0 && idOf(browser.state()) === layers.at(-1)!.id;

  /** Removes the entries of closed windows from the top. */
  function settle() {
    if (stepping) return;
    // Another page was opened meanwhile: those entries are not ours to walk.
    if (!onTop()) {
      layers = [];
      return;
    }
    let closed = 0;
    while (layers.length && !layers.at(-1)!.open) {
      layers.pop();
      closed++;
    }
    if (!closed) return;
    stepping = true;
    browser.go(-closed);
  }

  return {
    /** A window opened; `back` asks it to close. Returns its end. */
    add(back: () => void): () => void {
      const layer: Layer = { id: ++serial, open: true, back };
      if (!onTop()) layers = [];
      address = browser.address();
      push(layer);
      return () => {
        layer.open = false;
        browser.later(settle);
      };
    },

    /** The history moved (popstate). */
    moved() {
      if (stepping) {
        stepping = false;
        const open = waiting;
        waiting = undefined;
        if (open) open();
        else browser.later(settle);
        return;
      }
      if (!layers.length) return;
      if (browser.address() !== address) {
        layers = [];
        return;
      }
      const at = layers.findIndex((l) => l.id === idOf(browser.state()));
      const left = layers.splice(at + 1);
      const top = left.findLast((l) => l.open);
      // Put the entries back first: a window may refuse to close (a save is
      // running) or ask about unsaved changes. If it closes, its end removes
      // the entry again.
      for (const layer of left) if (layer.open) push(layer);
      if (top) top.back();
      else browser.later(settle);
    },

    /** Opens a page; from inside a window it takes the window's entry. */
    open(next: string) {
      if (stepping) {
        waiting = () => browser.open(next);
        return;
      }
      if (!onTop()) {
        browser.open(next);
        return;
      }
      layers = [];
      browser.replace(next);
    },
  };
}
