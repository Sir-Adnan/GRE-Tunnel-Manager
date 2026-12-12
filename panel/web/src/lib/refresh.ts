// How often each kind of page data refreshes, chosen by the user and kept in
// this browser. Three scopes, because their sources change at different speeds:
//
//   live    live rates (server CPU/memory/network, per-connection speed),
//           sampled on request, so the choice is the sample interval;
//   usage   traffic counters, which only change when the server collects
//           (every usage interval, at least 30 s);
//   health  checks, which only change when the monitor runs.
//
// "auto" follows the server's own cadence; a slower choice waits longer. A
// choice faster than the server would only fetch the same data again, so it
// is never offered. "off" keeps what is on screen: live data freezes, the
// others load when the page opens and when Refresh is pressed.

import { useSyncExternalStore } from "react";

export type RefreshScope = "live" | "usage" | "health";
export type RefreshChoice = number | "auto" | "off";

export const refreshChoices: Readonly<
  Record<RefreshScope, readonly RefreshChoice[]>
> = {
  live: [1, 2, 5, 15, "off"],
  usage: ["auto", 300, 900, "off"],
  health: ["auto", 300, 900, "off"],
};

const defaults: Record<RefreshScope, RefreshChoice> = {
  live: 1,
  usage: "auto",
  health: "auto",
};

const storageKey = "gtm.refresh.v1";
/** The dashboard's earlier live-interval choice, read once so it is kept. */
const legacyLiveKey = "gtm.live-interval.v1";

type State = {
  choice: Record<RefreshScope, RefreshChoice>;
  /** Bumped by "refresh now", so pollers restart and load at once. */
  nonce: Record<RefreshScope, number>;
};

function valid(scope: RefreshScope, value: unknown): value is RefreshChoice {
  return refreshChoices[scope].includes(value as RefreshChoice);
}

/** Parses stored choices; anything unknown falls back to the default. */
export function parseRefresh(
  stored: string | null,
  legacyLive: string | null = null,
): Record<RefreshScope, RefreshChoice> {
  let saved: Partial<Record<RefreshScope, unknown>> = {};
  try {
    const value: unknown = stored ? JSON.parse(stored) : {};
    if (value && typeof value === "object") saved = value;
  } catch {
    /* a damaged value means defaults */
  }
  const choice = { ...defaults };
  for (const scope of Object.keys(defaults) as RefreshScope[])
    if (valid(scope, saved[scope])) choice[scope] = saved[scope];
  if (saved.live === undefined && valid("live", Number(legacyLive)))
    choice.live = Number(legacyLive);
  return choice;
}

/**
 * Seconds between refreshes: 0 when off; "auto" is the server's cadence; a
 * chosen interval never runs faster than the server (`auto`) produces data.
 */
export function refreshSeconds(choice: RefreshChoice, auto = 0): number {
  if (choice === "off") return 0;
  if (choice === "auto") return auto;
  return Math.max(choice, auto);
}

/** Choices worth offering: none faster than the server's own cadence. */
export function offeredChoices(
  scope: RefreshScope,
  auto = 0,
): readonly RefreshChoice[] {
  return refreshChoices[scope].filter(
    (choice) => typeof choice !== "number" || choice > auto,
  );
}

function storage(): Storage | undefined {
  try {
    return globalThis.localStorage ?? undefined;
  } catch {
    return undefined;
  }
}

let state: State = {
  choice: parseRefresh(
    storage()?.getItem(storageKey) ?? null,
    storage()?.getItem(legacyLiveKey) ?? null,
  ),
  nonce: { live: 0, usage: 0, health: 0 },
};
const listeners = new Set<() => void>();

function publish(next: State) {
  state = next;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  // Another tab changed the choice: follow it.
  const sync = (event: StorageEvent) => {
    if (event.key === storageKey)
      publish({ ...state, choice: parseRefresh(event.newValue) });
  };
  globalThis.addEventListener?.("storage", sync);
  return () => {
    listeners.delete(listener);
    globalThis.removeEventListener?.("storage", sync);
  };
}

/** The last running choice of each scope, so Resume returns to it. */
const resumeTo: Partial<Record<RefreshScope, RefreshChoice>> = {};

export function setRefreshChoice(scope: RefreshScope, value: RefreshChoice) {
  if (!valid(scope, value)) return;
  if (value === "off" && state.choice[scope] !== "off")
    resumeTo[scope] = state.choice[scope];
  const choice = { ...state.choice, [scope]: value };
  try {
    storage()?.setItem(storageKey, JSON.stringify(choice));
  } catch {
    /* blocked storage: the choice lasts for this page only */
  }
  publish({ ...state, choice });
}

/** Turns a paused scope back on at its last running choice. */
export function resumeRefresh(scope: RefreshScope) {
  setRefreshChoice(scope, resumeTo[scope] ?? defaults[scope]);
}

/** Loads the scope's data now (and restarts its timer). */
export function refreshNow(scope: RefreshScope) {
  publish({
    ...state,
    nonce: { ...state.nonce, [scope]: state.nonce[scope] + 1 },
  });
}

/** Every scope's choice, for a summary of several scopes. */
export function useRefreshChoices(): Readonly<
  Record<RefreshScope, RefreshChoice>
> {
  return useSyncExternalStore(
    subscribe,
    () => state.choice,
    () => defaults,
  );
}

/** The scope's choice and refresh counter; re-renders when either changes. */
export function useRefresh(scope: RefreshScope) {
  const choice = useSyncExternalStore(
    subscribe,
    () => state.choice[scope],
    () => defaults[scope],
  );
  const nonce = useSyncExternalStore(
    subscribe,
    () => state.nonce[scope],
    () => 0,
  );
  return { choice, nonce };
}
