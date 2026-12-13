// The dashboard's layout editor: every section with its switch, in the order
// of the page. Changes show on the page behind at once. A row moves with its
// handle (or a press and hold on touch) and with its arrows; a section stays
// in its own column, so a wide page shows one list per column.
import type { ReactNode } from "react";
import {
  ChevronDown,
  ChevronUp,
  CircleAlert,
  Cpu,
  HeartPulse,
  LayoutGrid,
  Network,
  RotateCcw,
  Route,
} from "lucide-react";
import { DragHandle, SortableArea, SortableItem } from "@/components/sortable";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import {
  alwaysShown,
  defaultLayout,
  isDefaultLayout,
  reorderSections,
  sectionsOf,
  showSection,
  type DashboardColumn,
  type DashboardSection,
} from "@/lib/dashboard-layout";
import {
  useChangeLayout,
  useDashboardLayout,
} from "@/lib/use-dashboard-layout";
import { useT } from "@/lib/i18n";
import { useMoveBy } from "@/lib/use-sortable-item";

const icons: Record<DashboardSection, ReactNode> = {
  figures: <LayoutGrid />,
  server: <Cpu />,
  attention: <CircleAlert />,
  map: <Network />,
  connections: <Route />,
  health: <HeartPulse />,
};

function Row({
  section,
  index,
  count,
  shown,
}: {
  section: DashboardSection;
  index: number;
  count: number;
  shown: boolean;
}) {
  const t = useT();
  const changeLayout = useChangeLayout();
  const moveBy = useMoveBy();
  const name = t(`dashSection_${section}`);
  const fixed = section === alwaysShown;
  const arrow = (delta: number, key: string, icon: ReactNode) => (
    <Button
      variant="ghost"
      size="icon-sm"
      disabled={delta < 0 ? index === 0 : index === count - 1}
      aria-label={`${t(key)}: ${name}`}
      onClick={() => moveBy?.(section, delta)}
    >
      {icon}
    </Button>
  );
  return (
    <SortableItem id={section}>
      {(sortable) => (
        <li
          ref={sortable.setNodeRef}
          style={sortable.style}
          className="arrange-row"
          data-off={!shown || undefined}
          data-dragging={sortable.dragging || undefined}
          {...sortable.press}
        >
          {count > 1 ? (
            <DragHandle handle={sortable.handle} label={name} />
          ) : (
            <span className="arrange-no-handle" />
          )}
          <span className="arrange-icon" aria-hidden>
            {icons[section]}
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate font-medium">{name}</span>
            {fixed && (
              <span className="block text-xs text-muted-foreground">
                {t("dashAlwaysShown")}
              </span>
            )}
          </span>
          {count > 1 && (
            <span className="arrange-arrows">
              {arrow(-1, "moveUp", <ChevronUp />)}
              {arrow(1, "moveDown", <ChevronDown />)}
            </span>
          )}
          {fixed ? (
            <span className="w-11 shrink-0" />
          ) : (
            <Switch
              checked={shown}
              aria-label={`${t("dashShow")}: ${name}`}
              onCheckedChange={(on) =>
                changeLayout((now) => showSection(now, section, on))
              }
            />
          )}
        </li>
      )}
    </SortableItem>
  );
}

function Group({
  title,
  columns,
}: {
  /** Named only when the page has more than one list. */
  title?: string;
  columns: readonly DashboardColumn[];
}) {
  const layout = useDashboardLayout();
  const changeLayout = useChangeLayout();
  const sections = sectionsOf(layout, columns);
  return (
    <section>
      {title && <h3 className="arrange-title">{title}</h3>}
      <SortableArea
        ids={sections}
        onMove={(next) =>
          changeLayout((now) => reorderSections(now, sections, next))
        }
      >
        <ol className="arrange-list">
          {sections.map((section, index) => (
            <Row
              key={section}
              section={section}
              index={index}
              count={sections.length}
              shown={!layout.hidden.includes(section)}
            />
          ))}
        </ol>
      </SortableArea>
    </section>
  );
}

export function ArrangeDashboard({
  open,
  onOpenChange,
  columns,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The page has two columns now. */
  columns: boolean;
}) {
  const t = useT();
  const layout = useDashboardLayout();
  const changeLayout = useChangeLayout();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        closeLabel={t("close")}
        className="arrange-dialog sm:max-w-md"
      >
        <DialogHeader>
          <DialogTitle>{t("dashArrange")}</DialogTitle>
          <DialogDescription>{t("dashArrangeHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {columns ? (
            <>
              <Group title={t("dashColumn_top")} columns={["top"]} />
              <Group title={t("dashColumn_main")} columns={["main"]} />
              <Group title={t("dashColumn_side")} columns={["side"]} />
            </>
          ) : (
            <Group columns={["top", "main", "side"]} />
          )}
        </DialogBody>
        <DialogFooter>
          <Button
            variant="ghost"
            disabled={isDefaultLayout(layout)}
            onClick={() => changeLayout(() => defaultLayout)}
          >
            <RotateCcw data-icon="inline-start" />
            {t("dashArrangeReset")}
          </Button>
          <Button onClick={() => onOpenChange(false)}>{t("done")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
