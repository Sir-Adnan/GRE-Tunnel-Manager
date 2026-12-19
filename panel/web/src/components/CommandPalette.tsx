import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent, ReactNode } from "react";
import {
  ChevronLeft,
  ChevronRight,
  CornerDownLeft,
  Search,
  SearchX,
  X,
  CircleX,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { useT } from "@/lib/i18n";
import {
  findCommands,
  matchingEndpoint,
  searchQuery,
  indexCommand,
  moveResult,
  resultPage,
  resultLimit,
  type SearchConnection,
} from "@/lib/command-search";

export type Command = {
  id: string;
  group: string;
  label: string;
  keywords?: string;
  hint?: string;
  icon?: ReactNode;
  connection?: SearchConnection;
  children?: () => Command[];
  run?: () => void;
};

const scopes = [
  "commandAll",
  "connections",
  "commandPages",
  "commandActions",
] as const;
type Scope = (typeof scopes)[number];
type SearchState = { query: string; active: number };
const initial = { query: "", active: 0 };

export function CommandPalette({
  open,
  onOpenChange,
  commands,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  commands: Command[];
}) {
  const t = useT();
  const [scope, setScope] = useState<Scope>("commandAll");
  const [search, setSearch] = useState<SearchState>(initial);
  const [previous, setPrevious] = useState<{
    id: string;
    search: SearchState;
  }>();
  const { query, active } = search;
  const list = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  // Re-read by ID after refresh. A vanished parent must never run a different command.
  const parent = previous && commands.find((c) => c.id === previous.id);
  const go = t("commandGo");
  const index = useMemo(() => {
    if (previous) return (parent?.children?.() ?? []).map(indexCommand);
    return commands
      .filter((c) => {
        if (scope === "connections") return !!c.connection;
        if (scope === "commandPages") return c.group === go;
        if (scope === "commandActions") return !c.connection && c.group !== go;
        return true;
      })
      .map(indexCommand);
  }, [commands, go, parent, previous, scope]);
  const matches = useMemo(() => findCommands(index, query), [index, query]);
  const { current, start, end } = resultPage(active, matches.length);
  const selected = matches[current];
  const terms = useMemo(() => searchQuery(query), [query]);
  useLayoutEffect(() => {
    const pane = list.current;
    if (!pane) return;
    if (current === start) pane.scrollTop = 0;
    else
      pane
        .querySelector('[aria-selected="true"]')
        ?.scrollIntoView({ block: "nearest" });
  }, [current, start, scope, query, previous, selected?.id]);

  function focus() {
    input.current?.focus({ preventScroll: true });
  }
  function close() {
    onOpenChange(false);
    setScope("commandAll");
    setSearch(initial);
    setPrevious(undefined);
  }
  function back() {
    setSearch(previous?.search ?? initial);
    setPrevious(undefined);
    focus();
  }
  function choose(command?: Command) {
    if (!command) return;
    if (command.children) {
      setPrevious({
        id: command.id,
        search: { query, active: matches.indexOf(command) },
      });
      setSearch(initial);
      focus();
      return;
    }
    close();
    command.run?.();
  }
  function move(active: number) {
    setSearch({ query, active });
  }
  function keys(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229)
      return;
    if (["ArrowDown", "ArrowUp", "PageDown", "PageUp"].includes(event.key)) {
      event.preventDefault();
      move(moveResult(event.key, current, matches.length));
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (!event.repeat) choose(selected);
    } else if (event.key === "Backspace" && !query && previous) {
      event.preventDefault();
      back();
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => (next ? onOpenChange(true) : close())}
    >
      <DialogContent
        closeLabel={t("close")}
        showCloseButton={false}
        mobileLayout="dialog"
        className="command-palette"
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          focus();
        }}
        onEscapeKeyDown={(event) => {
          if (event.isComposing) {
            event.preventDefault();
            return;
          }
          if (previous) {
            event.preventDefault();
            back();
          }
        }}
      >
        <DialogTitle className="sr-only">{t("commandPalette")}</DialogTitle>
        <DialogDescription className="sr-only">
          {t("commandPaletteHelp")}
        </DialogDescription>
        <div className="command-input">
          <Search className="size-5 shrink-0 text-muted-foreground" />
          <input
            ref={input}
            role="combobox"
            aria-expanded
            aria-controls="command-list"
            aria-autocomplete="list"
            aria-activedescendant={
              selected ? "command-" + selected.id : undefined
            }
            aria-label={t("commandPalette")}
            dir={query ? "auto" : undefined}
            spellCheck={false}
            autoComplete="off"
            autoCapitalize="none"
            enterKeyHint="go"
            placeholder={t(previous ? "commandFindAction" : "commandFind")}
            value={query}
            onChange={(e) => setSearch({ query: e.target.value, active: 0 })}
            onKeyDown={keys}
          />
          {query && (
            <button
              type="button"
              aria-label={t("commandClear")}
              onClick={() => {
                setSearch(initial);
                focus();
              }}
            >
              <CircleX />
            </button>
          )}
          <button type="button" aria-label={t("close")} onClick={close}>
            <X className="sm:hidden" />
            <kbd className="kbd max-sm:hidden">Esc</kbd>
          </button>
        </div>
        {previous ? (
          <button type="button" className="command-crumb" onClick={back}>
            <ChevronLeft className="rtl:rotate-180" />
            {t("commandBack")}
            <bdi className="truncate font-medium text-foreground">
              {parent?.label ?? t("noMatch")}
            </bdi>
          </button>
        ) : (
          <div
            className="command-scopes"
            role="group"
            aria-label={t("commandPalette")}
          >
            {scopes.map((s) => (
              <button
                type="button"
                key={s}
                aria-pressed={s === scope}
                onClick={() => {
                  setScope(s);
                  move(0);
                  focus();
                }}
              >
                {t(s)}
              </button>
            ))}
          </div>
        )}
        <div
          id="command-list"
          role="listbox"
          aria-label={t("commandPalette")}
          ref={list}
          className="command-list"
        >
          {!selected && (
            <div
              role="presentation"
              className="px-3 py-7 text-center text-sm text-muted-foreground"
            >
              <SearchX className="mx-auto mb-2 size-6" />
              <strong className="block text-foreground">
                {t("commandEmpty")}
              </strong>
              {t("commandTry")}
            </div>
          )}
          {matches.slice(start, end).map((command, offset) => {
            const i = start + offset;
            const endpoint =
              command.connection && matchingEndpoint(command.connection, terms);
            return (
              <div key={command.id} role="presentation">
                {(i === start || matches[i - 1].group !== command.group) && (
                  <div className="command-group" role="presentation">
                    {command.group}
                  </div>
                )}
                <div
                  id={"command-" + command.id}
                  role="option"
                  aria-selected={i === current}
                  aria-posinset={i + 1}
                  aria-setsize={matches.length}
                  className="command-item"
                  onMouseMove={() => i !== current && move(i)}
                  onClick={() => choose(command)}
                >
                  <span className="command-icon">{command.icon}</span>
                  <span className="min-w-0 flex-1">
                    <bdi className="block truncate">{command.label}</bdi>
                    {command.hint && (
                      <bdi
                        dir={command.connection ? "ltr" : "auto"}
                        className="command-hint"
                      >
                        {command.hint}
                      </bdi>
                    )}
                    {endpoint && (
                      <bdi
                        dir="ltr"
                        className="command-hint font-mono"
                        title={endpoint}
                      >
                        {endpoint}
                      </bdi>
                    )}
                  </span>
                  {command.children ? (
                    <ChevronRight className="rtl:rotate-180" />
                  ) : (
                    i === current && <CornerDownLeft />
                  )}
                </div>
              </div>
            );
          })}
        </div>
        <div className="command-footer">
          <span className="max-sm:hidden">
            <kbd className="kbd">↑ ↓</kbd> {t("commandNavigate")}{" "}
            <kbd className="kbd ms-2">Enter</kbd> {t("commandRun")}
          </span>
          <span role="status" aria-live="polite">
            {t("commandCount").replace("{n}", String(matches.length))}
          </span>
          {matches.length > resultLimit && (
            <div className="command-pager">
              <button
                type="button"
                disabled={!start}
                aria-label={t("commandPrevious")}
                onClick={() => {
                  move(start - resultLimit);
                  focus();
                }}
              >
                <ChevronLeft className="rtl:rotate-180" />
              </button>
              <bdi dir="ltr">
                {start + 1}–{end}
              </bdi>
              <button
                type="button"
                disabled={end === matches.length}
                aria-label={t("commandNext")}
                onClick={() => {
                  move(end);
                  focus();
                }}
              >
                <ChevronRight className="rtl:rotate-180" />
              </button>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
