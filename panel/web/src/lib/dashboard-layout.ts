// Which sections the dashboard shows and in what order, chosen by the user
// and kept in this browser. One order serves every screen: a phone reads it
// from top to bottom, a wide screen splits it into its two columns. The rules
// are framework-free; unit-tested in tests/dashboard-layout.test.mjs.
import { useSyncExternalStore } from "react";
import { mergeOrder } from "./order-list.ts";

export const dashboardSections = [
  "figures",
  "server",
  "attention",
  "map",
  "connections",
  "health",
] as const;
export type DashboardSection = (typeof dashboardSections)[number];
/** The column a section has on a wide screen; "top" spans both. */
export type DashboardColumn = "top" | "main" | "side";

export const sectionColumn: Readonly<
  Record<DashboardSection, DashboardColumn>
> = {
  figures: "top",
  server: "side",
  attention: "side",
  map: "main",
  connections: "main",
  health: "side",
};

/** It only shows up when something is wrong, so hiding it would hide a fault. */
export const alwaysShown: DashboardSection = "attention";

export type DashboardLayout = {
  order: readonly DashboardSection[];
  hidden: readonly DashboardSection[];
};

export const defaultLayout: DashboardLayout = {
  order: dashboardSections,
  hidden: [],
};

const isSection = (value: unknown): value is DashboardSection =>
  dashboardSections.includes(value as DashboardSection);

/**
 * Reads a stored layout. Unknown names are dropped; a section the stored
 * layout does not know (a later version added it) follows the one it follows
 * by default.
 */
export function parseLayout(stored: string | null): DashboardLayout {
  let saved: { order?: unknown; hidden?: unknown } = {};
  try {
    const value: unknown = stored ? JSON.parse(stored) : {};
    if (value && typeof value === "object") saved = value;
  } catch {
    /* a damaged value means the default layout */
  }
  const list = (value: unknown) => [
    ...new Set(Array.isArray(value) ? value.filter(isSection) : []),
  ];
  const order = list(saved.order);
  dashboardSections.forEach((section, i) => {
    if (order.includes(section)) return;
    const before = order.indexOf(dashboardSections[i - 1]);
    order.splice(before + 1, 0, section);
  });
  return {
    order,
    hidden: list(saved.hidden).filter((section) => section !== alwaysShown),
  };
}

export const isDefaultLayout = ({ order, hidden }: DashboardLayout) =>
  !hidden.length &&
  order.every((section, i) => section === dashboardSections[i]);

/** The sections of some columns, in the layout's order. */
export const sectionsOf = (
  { order }: DashboardLayout,
  columns: readonly DashboardColumn[],
) => order.filter((section) => columns.includes(sectionColumn[section]));

/** Puts a reordered group (one column, or all) back into the whole order. */
export const reorderSections = (
  layout: DashboardLayout,
  before: readonly string[],
  after: readonly string[],
): DashboardLayout => ({
  ...layout,
  order: mergeOrder(layout.order, before, after) as DashboardSection[],
});

export const showSection = (
  layout: DashboardLayout,
  section: DashboardSection,
  shown: boolean,
): DashboardLayout => ({
  ...layout,
  hidden: shown
    ? layout.hidden.filter((other) => other !== section)
    : [...new Set([...layout.hidden, section])],
});

const storageKey = "gtm.dashboard.v1";

function storage(): Storage | undefined {
  try {
    return globalThis.localStorage ?? undefined;
  } catch {
    return undefined;
  }
}

let layout = parseLayout(storage()?.getItem(storageKey) ?? null);
const listeners = new Set<() => void>();

function publish(next: DashboardLayout) {
  layout = next;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  // Another tab changed the layout: follow it.
  const sync = (event: StorageEvent) => {
    if (event.key === storageKey) publish(parseLayout(event.newValue));
  };
  globalThis.addEventListener?.("storage", sync);
  return () => {
    listeners.delete(listener);
    globalThis.removeEventListener?.("storage", sync);
  };
}

/** Changes the layout from its newest state, so two quick changes both count. */
export function changeLayout(
  change: (current: DashboardLayout) => DashboardLayout,
) {
  const next = change(layout);
  try {
    if (isDefaultLayout(next)) storage()?.removeItem(storageKey);
    else storage()?.setItem(storageKey, JSON.stringify(next));
  } catch {
    /* blocked storage: the layout lasts for this page only */
  }
  publish(next);
}

export const useDashboardLayout = () =>
  useSyncExternalStore(
    subscribe,
    () => layout,
    () => defaultLayout,
  );
