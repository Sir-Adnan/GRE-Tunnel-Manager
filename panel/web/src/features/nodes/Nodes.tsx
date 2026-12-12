import { useCallback, useContext, useEffect, useState } from "react";
import { HelpCircle, Link2, Plus, RefreshCw } from "lucide-react";
import { api } from "@/lib/api";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { PageTitle, TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  Dialog,
  DialogContent,
  DialogBody,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { usePanelRoute } from "@/lib/use-panel-route";
import { FieldGroup } from "@/components/ui/field";
import { Skeleton } from "@/components/ui/skeleton";
import { ActionButton, HelpTip } from "@/components/help";

import type { Node, Listing, Invitation } from "./types";
import { NodeGuide } from "./NodeGuide";
import { EnrollSetup } from "./EnrollSetup";
import { NodeCard } from "./NodeCard";
import { NodeDetails } from "./NodeDetails";
import { PairedConnections } from "./PairedConnections";
import { Hub } from "./Hub";
import { TunnelLab } from "@/features/lab/TunnelLab";

export function Nodes() {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const tab = params.get("tab");
  const section =
    tab === "pairs" || tab === "hub" || tab === "lab" ? tab : "servers";
  const [list, setList] = useState<Listing>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [invitation, setInvitation] = useState<Invitation>();
  const [details, setDetails] = useState<Node>();
  const [revoking, setRevoking] = useState<Node>();
  const [help, setHelp] = useState(false);
  const orderedNodes = list?.nodes ?? [];
  const joined = orderedNodes.some((node) => !node.local);
  const refresh = useCallback(async () => {
    const value = await api<Listing>("nodes");
    setList(value);
    setError("");
    setDetails((old) => old && value.nodes.find((node) => node.id === old.id));
  }, []);
  useEffect(() => {
    const reload = () => {
      void refresh().catch((e) => setError(errorMessage(e)));
    };
    window.addEventListener("gtm:nodes-refresh", reload);
    return () => window.removeEventListener("gtm:nodes-refresh", reload);
  }, [refresh]);
  useEffect(() => {
    let active = true;
    api<Listing>("nodes")
      .then((value) => {
        if (active) setList(value);
      })
      .catch((e) => {
        if (active) setError(errorMessage(e));
      });
    return () => {
      active = false;
    };
  }, []);
  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  const closeAdd = () => {
    setAdding(false);
    setInvitation(undefined);
    setName("");
  };
  return (
    <div className="page-stack">
      <PageTitle
        title={t("nodes")}
        description={t("nodesSubtitle")}
        action={
          <div className="flex flex-wrap gap-2">
            <ActionButton
              label={t("refresh")}
              variant="outline"
              size="icon"
              disabled={busy}
              onClick={() => void perform(refresh)}
            >
              <RefreshCw />
            </ActionButton>
            <Button variant="outline" onClick={() => setHelp(true)}>
              <HelpCircle data-icon="inline-start" />
              {t("help")}
            </Button>
            <Button
              disabled={!list || busy}
              onClick={() => (list?.enabled ? setAdding(true) : setHelp(true))}
            >
              <Plus data-icon="inline-start" />
              {t("addNode")}
            </Button>
          </div>
        }
      />
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {list && !list.enabled && (
        <Alert>
          <AlertDescription>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>{t("controllerRequiredHelp")}</span>
              <Button variant="outline" size="sm" onClick={() => setHelp(true)}>
                {t("setupGuide")}
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}
      {list?.enabled && (
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <Link2 className="size-4" />
          <span>{t("controllerEndpoint")}</span>
          <bdi className="break-all" dir="ltr">
            {list.url}
          </bdi>
          <Badge variant="outline">
            {t("protocol")} {number(list.protocol, locale)}
          </Badge>
        </div>
      )}
      {!list && !error && <Skeleton className="h-60 w-full" />}
      <Tabs
        dir={locale === "fa" ? "rtl" : "ltr"}
        value={list?.enabled || section === "hub" ? section : "servers"}
        onValueChange={(tab) =>
          updateParams({ tab: tab === "servers" ? "" : tab })
        }
        className="gap-5"
      >
        <TabsList layout="fill" aria-label={t("nodes")}>
          <TabsTrigger value="servers">{t("nodes")}</TabsTrigger>
          <TabsTrigger value="hub">{t("hub")}</TabsTrigger>
          <TabsTrigger value="pairs" disabled={!list?.enabled}>
            {t("pairedConnections")}
          </TabsTrigger>
          <TabsTrigger value="lab" disabled={!list?.enabled}>
            {t("lab")}
          </TabsTrigger>
        </TabsList>
        <TabsContent value="servers" className="flex min-w-0 flex-col gap-5">
          {list && !joined && (
            <section className="node-start" aria-labelledby="node-start-title">
              <div className="node-start-head">
                <h2 id="node-start-title">{t("nodeStartTitle")}</h2>
                <p>{t("nodeStartHelp")}</p>
              </div>
              <NodeGuide
                enabled={list.enabled}
                joined={joined}
                refresh={() => void perform(refresh)}
                onAdd={() => setAdding(true)}
              />
            </section>
          )}
          <div className="card-grid">
            {orderedNodes.map((node) => (
              <NodeCard
                key={node.id}
                node={node}
                busy={busy}
                onDetails={() => setDetails(node)}
                onRevoke={() => setRevoking(node)}
              />
            ))}
          </div>
        </TabsContent>
        <TabsContent value="hub">
          {list && (
            <Hub
              nodes={list.nodes}
              enabled={list.enabled}
              onSetup={() => setHelp(true)}
            />
          )}
        </TabsContent>
        <TabsContent value="pairs">
          {list?.enabled && <PairedConnections nodes={list.nodes} />}
        </TabsContent>
        <TabsContent value="lab">
          {list?.enabled && <TunnelLab nodes={list.nodes} />}
        </TabsContent>
      </Tabs>
      <Dialog
        open={adding}
        onOpenChange={(open) => !open && !busy && closeAdd()}
      >
        <DialogContent
          closeLabel={t("close")}
          scrollLayout="body"
          className="dialog-shell sm:max-w-2xl"
        >
          <DialogHeader>
            <DialogTitle>{t("addNode")}</DialogTitle>
            <DialogDescription>
              {t(invitation ? "inviteSecretHelp" : "nodeNameHelp")}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {!invitation ? (
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  void perform(async () => {
                    setInvitation(
                      await api<Invitation>("nodes/invitations", {
                        name: name.trim(),
                      }),
                    );
                  });
                }}
              >
                <FieldGroup>
                  <TextField
                    id="node-name"
                    label={t("name")}
                    value={name}
                    maxLength={64}
                    required
                    onChange={(e) => setName(e.target.value)}
                  />
                  <Button type="submit" disabled={busy || !name.trim()}>
                    {t("createInvitation")}
                  </Button>
                </FieldGroup>
              </form>
            ) : (
              <EnrollSetup invitation={invitation} />
            )}
          </DialogBody>
        </DialogContent>
      </Dialog>
      <Dialog
        open={!!revoking}
        onOpenChange={(open) => !open && setRevoking(undefined)}
      >
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>{t("revokeNode")}</DialogTitle>
            <DialogDescription>{t("revokeNodeHelp")}</DialogDescription>
          </DialogHeader>
          <p>{revoking?.name}</p>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                await api("nodes/revoke", {
                  id: revoking!.id,
                  revision: revoking!.revision,
                });
                setRevoking(undefined);
                await refresh();
              })
            }
          >
            {t("revokeNode")}
          </Button>
        </DialogContent>
      </Dialog>
      {details && (
        <NodeDetails
          key={details.id}
          node={details}
          onClose={() => setDetails(undefined)}
        />
      )}
      <Dialog open={help} onOpenChange={setHelp}>
        <DialogContent
          closeLabel={t("close")}
          scrollLayout="body"
          className="dialog-shell sm:max-w-2xl"
        >
          <DialogHeader>
            <DialogTitle>{t("nodeGuide")}</DialogTitle>
            <DialogDescription>{t("nodeGuideIntro")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            <NodeGuide
              enabled={!!list?.enabled}
              joined={joined}
              refresh={() => void perform(refresh)}
              onAdd={() => {
                setHelp(false);
                setAdding(true);
              }}
            />
          </DialogBody>
        </DialogContent>
      </Dialog>
      <p className="flex items-center gap-1 text-xs text-muted-foreground">
        {t("nodeRefreshHelp")}
        <HelpTip label={t("help")}>{t("nodeBoundsHelp")}</HelpTip>
      </p>
    </div>
  );
}
