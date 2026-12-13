// Which sections the dashboard shows and in what order, chosen by the user
// and kept on the server with the other orders (use-dashboard-layout.ts). One
// order serves every screen: a phone reads it from top to bottom, a wide
// screen splits it into its two columns. Framework-free; unit-tested in
// tests/dashboard-layout.test.mjs.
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
 * Reads a saved layout. Unknown names are dropped; a section the saved layout
 * does not know (a later version added it) follows the one it follows by
 * default.
 */
export function parseLayout(saved: {
  order?: unknown;
  hidden?: unknown;
}): DashboardLayout {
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

/** The layout releases before the shared one kept in the browser, if changed. */
export function browserLayout(
  stored: string | null,
): DashboardLayout | undefined {
  try {
    const value: unknown = JSON.parse(stored || "null");
    if (!value || typeof value !== "object") return undefined;
    const layout = parseLayout(value);
    return isDefaultLayout(layout) ? undefined : layout;
  } catch {
    return undefined;
  }
}
