// Places the dashboard's sections by the saved layout (lib/dashboard-layout).
// The page's own room decides, not the window: from 62rem there are two
// columns, below it one. The reading order is always the order on screen.
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  sectionsOf,
  type DashboardLayout,
  type DashboardSection,
} from "@/lib/dashboard-layout";
import { useFlip } from "@/lib/use-flip";

const columnsFrom = 62;

/** Whether the element has room for two columns, known before the first paint. */
function useColumns() {
  const ref = useRef<HTMLDivElement>(null);
  const [columns, setColumns] = useState(false);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const measure = () => {
      const rem = parseFloat(
        getComputedStyle(document.documentElement).fontSize,
      );
      setColumns(element.clientWidth >= columnsFrom * rem);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return { ref, columns };
}

/** Sections under each other; one that changes place glides there. */
function Column({
  sections,
  content,
  className,
}: {
  sections: readonly DashboardSection[];
  content: Record<DashboardSection, ReactNode>;
  className: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useFlip(ref, sections.join());
  return (
    <div ref={ref} className={className}>
      {sections.map((section) => (
        <div key={section} data-flip={section} data-section={section}>
          {content[section]}
        </div>
      ))}
    </div>
  );
}

export function DashboardGrid({
  layout,
  content,
  label,
  onColumns,
}: {
  layout: DashboardLayout;
  /** What each section draws; nothing leaves no gap. */
  content: Record<DashboardSection, ReactNode>;
  label: string;
  /** Reports the number of columns, so the layout editor can show the same. */
  onColumns: (columns: boolean) => void;
}) {
  const { ref, columns } = useColumns();
  useLayoutEffect(() => onColumns(columns), [columns, onColumns]);
  const shown = (section: DashboardSection) =>
    !layout.hidden.includes(section) && Boolean(content[section]);
  const top = sectionsOf(layout, ["top"]).filter(shown);
  const main = sectionsOf(layout, ["main"]).filter(shown);
  const side = sectionsOf(layout, ["side"]).filter(shown);
  return (
    <section ref={ref} className="dash-frame" aria-label={label}>
      {columns && main.length > 0 && side.length > 0 ? (
        <>
          <Column sections={top} content={content} className="dash-flow" />
          <div className="dash-columns">
            <Column sections={main} content={content} className="dash-flow" />
            <Column sections={side} content={content} className="dash-flow" />
          </div>
        </>
      ) : (
        <Column
          sections={layout.order.filter(shown)}
          content={content}
          className="dash-flow"
        />
      )}
    </section>
  );
}
