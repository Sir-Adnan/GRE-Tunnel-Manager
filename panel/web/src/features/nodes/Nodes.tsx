// The Servers page: the servers of this panel, every tunnel between them, and
// the Tunnel Lab that finds the best method for a new one.
import { useCallback, useContext, useEffect, useState } from "react";
import {
  FlaskConical,
  HelpCircle,
  History,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Route,
} from "lucide-react";
import { ActionMenu } from "@/components/ActionMenu";
import { ActionButton } from "@/components/help";
import { PageTitle } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { TunnelLab } from "@/features/lab/TunnelLab";
import { api } from "@/lib/api";
import { focusContainer } from "@/lib/focus";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { useOrders } from "@/lib/order";
import { applyOrder } from "@/lib/order-list";
import { usePanelRoute } from "@/lib/use-panel-route";
import { usePoll } from "@/lib/use-poll";
import { pairReadiness, readinessHint } from "./readiness";
import { LinkWorkspace, type LinkTask } from "./links/LinkWorkspace";
import { NodeGuide } from "./NodeGuide";
import { AddServers } from "./servers/AddServers";
import { ServerWorkspace } from "./servers/ServerWorkspace";
import { nodesTab, openTunnel } from "./tabs";
import type { Listing } from "./types";

export function Nodes({
  onChanged,
}: {
  /** This server's tunnels changed; the other pages read them again. */
  onChanged: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const [list, setList] = useState<Listing>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(false);
  const [help, setHelp] = useState(false);
  const [task, setTask] = useState<LinkTask>();
  const nodes = applyOrder(list?.nodes ?? [], useOrders().nodes, (n) => n.id);
  const enabled = !!list?.enabled;
  const readiness = pairReadiness(list);
  const joined = nodes.some((node) => !node.local && node.status !== "revoked");
  // The other tabs need the service that joined servers report to.
  const tab = list && !enabled ? "servers" : nodesTab(params.get("tab"));

  const refresh = useCallback(async () => {
    try {
      setList(await api<Listing>("nodes"));
      setError("");
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    const reload = () => void refresh();
    reload();
    window.addEventListener("gtm:nodes-refresh", reload);
    return () => window.removeEventListener("gtm:nodes-refresh", reload);
  }, [refresh]);
  // Agents report about once a minute.
  usePoll(refresh, { seconds: 30, enabled });

  async function reload() {
    setBusy(true);
    await refresh();
    setBusy(false);
  }
  const add = () => (enabled ? setAdding(true) : setHelp(true));
  const openTab = (next: string) =>
    // Each tab has its own search, filters and open row.
    updateParams({
      tab: next === "servers" ? "" : next,
      q: "",
      status: "",
      sort: "",
      engine: "",
      server: "",
      node: "",
      link: "",
      detail: "",
    });
  const guide = (
    <NodeGuide
      enabled={enabled}
      joined={joined}
      refresh={() => void reload()}
      onAdd={() => {
        setHelp(false);
        setAdding(true);
      }}
    />
  );
  const tools = (
    <ActionMenu
      label={t("moreActions")}
      title={t("links")}
      text={
        <>
          <MoreHorizontal data-icon="inline-start" />
          {t("linkTools")}
        </>
      }
      groups={[
        [
          {
            id: "forward",
            label: t("hubForward"),
            icon: <Route />,
            onSelect: () => setTask({ kind: "forward" }),
          },
          {
            id: "lab",
            label: t("labOpen"),
            icon: <FlaskConical />,
            onSelect: () => openTab("lab"),
          },
          {
            id: "history",
            label: t("jobHistory"),
            icon: <History />,
            onSelect: () => setTask({ kind: "history" }),
          },
        ],
        [
          {
            id: "add",
            label: t("addNode"),
            icon: <Plus />,
            onSelect: add,
          },
        ],
      ]}
    />
  );
  return (
    <div className="page-stack">
      <PageTitle
        title={t("nodes")}
        description={t("nodesSubtitle")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <ActionButton
              label={t("refresh")}
              variant="outline"
              size="icon"
              disabled={busy}
              onClick={() => void reload()}
            >
              <RefreshCw />
            </ActionButton>
            {tab === "links" ? (
              <>
                {tools}
                <Button
                  disabled={readiness !== "ready"}
                  onClick={() => setTask({ kind: "new" })}
                >
                  <Plus data-icon="inline-start" />
                  {t("linkNew")}
                </Button>
              </>
            ) : (
              <>
                <Button variant="outline" onClick={() => setHelp(true)}>
                  <HelpCircle data-icon="inline-start" />
                  {t("help")}
                </Button>
                <Button disabled={!list} onClick={add}>
                  <Plus data-icon="inline-start" />
                  {t("addNode")}
                </Button>
              </>
            )}
          </div>
        }
      />
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {!list && !error && <Skeleton className="h-60 w-full" />}
      {list && (
        <Tabs
          dir={locale === "fa" ? "rtl" : "ltr"}
          value={tab}
          onValueChange={openTab}
          className="gap-5"
        >
          <TabsList layout="fill" aria-label={t("nodes")}>
            <TabsTrigger value="servers">{t("nodes")}</TabsTrigger>
            <TabsTrigger value="links" disabled={!enabled}>
              {t("linksTab")}
            </TabsTrigger>
            <TabsTrigger value="lab" disabled={!enabled}>
              {t("lab")}
            </TabsTrigger>
          </TabsList>
          {joined &&
            (readiness === "permission" || readiness === "offline") && (
              <Alert>
                <HelpCircle aria-hidden />
                <AlertDescription>
                  {t(readinessHint[readiness])}
                </AlertDescription>
              </Alert>
            )}
          <TabsContent value="servers" className="flex min-w-0 flex-col gap-5">
            {!joined && (
              <section
                className="node-start"
                aria-labelledby="node-start-title"
              >
                <div className="node-start-head">
                  <h2 id="node-start-title">{t("nodeStartTitle")}</h2>
                  <p>{t("nodeStartHelp")}</p>
                </div>
                {guide}
              </section>
            )}
            <ServerWorkspace
              nodes={nodes}
              onAdd={add}
              onConnect={(node) => {
                openTab("links");
                setTask(openTunnel(node, nodes));
              }}
              onChanged={() => void refresh()}
            />
          </TabsContent>
          <TabsContent value="links">
            {enabled && (
              <LinkWorkspace
                nodes={nodes}
                task={task}
                onTask={setTask}
                onInvite={() => setAdding(true)}
                onChanged={onChanged}
              />
            )}
          </TabsContent>
          <TabsContent value="lab">
            {enabled && <TunnelLab nodes={nodes} />}
          </TabsContent>
        </Tabs>
      )}
      {adding && (
        <AddServers
          onClose={() => {
            setAdding(false);
            void refresh();
          }}
        />
      )}
      <Dialog open={help} onOpenChange={setHelp}>
        <DialogContent
          closeLabel={t("close")}
          className="sm:max-w-2xl"
          onOpenAutoFocus={focusContainer}
        >
          <DialogHeader>
            <DialogTitle>{t("nodeGuide")}</DialogTitle>
            <DialogDescription>{t("nodeGuideIntro")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {guide}
            {enabled && (
              <p className="text-xs leading-6 text-muted-foreground">
                {t("controllerEndpoint")}:{" "}
                <bdi className="font-mono break-all" dir="ltr">
                  {list?.url}
                </bdi>
                . {t("nodeBoundsHelp")}
              </p>
            )}
          </DialogBody>
        </DialogContent>
      </Dialog>
    </div>
  );
}
