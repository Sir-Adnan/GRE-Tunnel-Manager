// The list's tools. On larger screens everything is in one row; on phones the
// search keeps the row and the rest moves behind two buttons, so the first
// connection starts near the top of the screen.
import { useRef, useState, type ReactNode } from "react";
import {
  ArrowUpDown,
  CheckSquare,
  Search,
  CircleX,
  SlidersHorizontal,
} from "lucide-react";
import { ActionMenu, type MenuAction } from "@/components/ActionMenu";
import { Segmented } from "@/components/Segmented";
import { Choice } from "@/components/shared";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useIsMobile } from "@/hooks/use-mobile";
import { useT } from "@/lib/i18n";

export type ToolbarChoice = {
  id: string;
  label: string;
  value: string;
  /** The value that means "nothing chosen". */
  fallback: string;
  /** Larger screens: each option starts with the label ("Sort by: Name"). */
  named?: boolean;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
};

export function ConnectionToolbar({
  query,
  onQuery,
  title,
  placeholder,
  filters,
  view,
  count,
  selecting = false,
  onSelecting,
  reorder = [],
}: {
  query: string;
  onQuery: (query: string) => void;
  /** Names the list, for the phone menu. */
  title: string;
  placeholder?: string;
  /** Status and sort: selects on larger screens, choices in a sheet on phones. */
  filters: ToolbarChoice[];
  view?: ToolbarChoice;
  count?: ReactNode;
  selecting?: boolean;
  /** Absent while there is nothing to select. */
  onSelecting?: (on: boolean) => void;
  /** One entry per list that can be put in order; several open a menu. */
  reorder?: MenuAction[];
}) {
  const t = useT();
  const mobile = useIsMobile();
  const field = useRef<HTMLInputElement>(null);
  const search = (
    <div className="connection-search">
      <Search
        aria-hidden
        className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <Input
        aria-label={t("search")}
        placeholder={placeholder ?? t("search")}
        value={query}
        onChange={(event) => onQuery(event.target.value)}
        ref={field}
        className="ps-9 pe-10"
        autoComplete="off"
        spellCheck={false}
        onKeyDown={(e) => {
          if (query && e.key === "Escape" && !e.nativeEvent.isComposing) {
            e.preventDefault();
            onQuery("");
          }
        }}
      />
      {query && (
        <button
          type="button"
          className="absolute end-0 top-1/2 grid size-9 -translate-y-1/2 place-items-center rounded-lg text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring max-sm:size-11"
          aria-label={t("commandClear")}
          onClick={() => {
            field.current?.focus();
            onQuery("");
          }}
        >
          <CircleX className="size-4" />
        </button>
      )}
    </div>
  );
  const select = onSelecting && (
    <Button
      variant={selecting ? "secondary" : "outline"}
      size="sm"
      className="@3xl:hidden"
      aria-pressed={selecting}
      onClick={() => onSelecting(!selecting)}
    >
      <CheckSquare data-icon="inline-start" />
      {t("selectMode")}
    </Button>
  );
  if (mobile)
    return (
      <div className="connection-toolbar is-phone">
        {search}
        <FilterSheet choices={view ? [view, ...filters] : filters} />
        {selecting
          ? select
          : (onSelecting || reorder.length > 0) && (
              <ActionMenu
                label={t("moreNavigation")}
                title={title}
                groups={[
                  [
                    ...(onSelecting
                      ? [
                          {
                            id: "select",
                            label: t("selectMode"),
                            icon: <CheckSquare />,
                            onSelect: () => onSelecting(true),
                          },
                        ]
                      : []),
                    ...(reorder.length === 1
                      ? [{ ...reorder[0], label: t("reorder") }]
                      : []),
                  ],
                  reorder.length > 1 ? reorder : [],
                ]}
              />
            )}
      </div>
    );
  return (
    <div className="connection-toolbar">
      {search}
      {filters.map((filter) => (
        <div key={filter.id} className="connection-filter">
          <Choice
            id={`connection-${filter.id}`}
            label={filter.label}
            labelHidden
            value={filter.value}
            onChange={filter.onChange}
            choices={
              filter.named
                ? filter.options.map((o) => ({
                    ...o,
                    label: `${filter.label}: ${o.label}`,
                  }))
                : filter.options
            }
          />
        </div>
      ))}
      {view && (
        <Segmented
          label={view.label}
          value={view.value}
          onChange={view.onChange}
          options={view.options}
        />
      )}
      <div className="connection-toolbar-end">
        {count && (
          <span className="me-auto text-xs text-muted-foreground">{count}</span>
        )}
        {select}
        {reorder.length === 1 && (
          <Button variant="outline" size="sm" onClick={reorder[0].onSelect}>
            <ArrowUpDown data-icon="inline-start" />
            {t("reorder")}
          </Button>
        )}
        {reorder.length > 1 && (
          <ActionMenu
            label={t("reorder")}
            title={t("reorder")}
            groups={[reorder]}
            text={
              <>
                <ArrowUpDown data-icon="inline-start" />
                {t("reorder")}
              </>
            }
          />
        )}
      </div>
    </div>
  );
}

/** Every list choice in one sheet; the button says how many are not the usual. */
function FilterSheet({ choices }: { choices: ToolbarChoice[] }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const changed = choices.filter((c) => c.value !== c.fallback);
  return (
    <>
      <Button
        variant="outline"
        size="icon"
        className="relative"
        data-active={changed.length > 0 || undefined}
        aria-label={
          changed.length
            ? `${t("listOptions")} · ${changed
                .map((c) => c.options.find((o) => o.value === c.value)?.label)
                .join(", ")}`
            : t("listOptions")
        }
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen(true)}
      >
        <SlidersHorizontal />
        {changed.length > 0 && (
          <span className="filter-count" aria-hidden>
            {changed.length}
          </span>
        )}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent closeLabel={t("close")} className="filter-sheet">
          <DialogHeader>
            <DialogTitle>{t("listOptions")}</DialogTitle>
            <DialogDescription className="sr-only">
              {t("listOptions")}
            </DialogDescription>
          </DialogHeader>
          {choices.map((choice) => (
            <section key={choice.id}>
              <h3 aria-hidden>{choice.label}</h3>
              <Segmented
                className="is-grid"
                label={choice.label}
                value={choice.value}
                onChange={choice.onChange}
                options={choice.options}
              />
            </section>
          ))}
          <DialogFooter className="flex-row">
            <Button
              variant="outline"
              className="flex-1"
              disabled={!changed.length}
              onClick={() => changed.forEach((c) => c.onChange(c.fallback))}
            >
              {t("listOptionsReset")}
            </Button>
            <Button className="flex-1" onClick={() => setOpen(false)}>
              {t("done")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
