// The small dialogs of one server: its name, its Agent and cutting it off.
import { useState, type ReactNode } from "react";
import { CommandBlock } from "@/components/CommandBlock";
import { TextField } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { api } from "@/lib/api";
import { agentCommand } from "@/lib/commands";
import { errorMessage, useT } from "@/lib/i18n";
import type { Node } from "../types";

/** Sends one change of this server and closes; a failure stays in the dialog. */
function useChange(node: Node, onDone: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function send(path: string, body: object = {}) {
    setBusy(true);
    setError("");
    try {
      await api(path, { id: node.id, revision: node.revision, ...body });
      onDone();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }
  const alert: ReactNode = error && (
    <Alert variant="destructive" role="alert">
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  );
  return { busy, alert, send };
}

type Props = { node: Node; onDone: () => void; onClose: () => void };

export function RenameServer({ node, onDone, onClose }: Props) {
  const t = useT();
  const { busy, alert, send } = useChange(node, onDone);
  const [name, setName] = useState(node.name);
  const ready = name.trim() && name.trim() !== node.name;
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")}>
        <DialogHeader>
          <DialogTitle>{t("serverRename")}</DialogTitle>
          <DialogDescription>{t("serverRenameHelp")}</DialogDescription>
        </DialogHeader>
        {alert}
        <form
          id="server-rename"
          onSubmit={(event) => {
            event.preventDefault();
            if (ready) void send("nodes/rename", { name: name.trim() });
          }}
        >
          <TextField
            id="server-name"
            label={t("name")}
            value={name}
            maxLength={64}
            required
            onChange={(e) => setName(e.target.value)}
          />
        </form>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" form="server-rename" disabled={busy || !ready}>
            {t(busy ? "working" : "serverRenameSave")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function RevokeServer({ node, onDone, onClose }: Props) {
  const t = useT();
  const { busy, alert, send } = useChange(node, onDone);
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")}>
        <DialogHeader>
          <DialogTitle>
            {t("revokeNode")} · <bdi>{node.name}</bdi>
          </DialogTitle>
          <DialogDescription>{t("revokeNodeHelp")}</DialogDescription>
        </DialogHeader>
        {alert}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() => void send("nodes/revoke")}
          >
            {t(busy ? "working" : "revokeNode")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** The command that updates the Agent or gives it more to do. */
export function ServerAgent({
  node,
  onClose,
}: {
  node: Node;
  onClose: () => void;
}) {
  const t = useT();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>
            {t("serverAgent")} · <bdi>{node.name}</bdi>
          </DialogTitle>
          <DialogDescription>{t("serverAgentHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <CommandBlock text={agentCommand(["--operations"])} />
          <p className="text-xs leading-6 text-muted-foreground">
            {t("serverAgentTraffic")}
          </p>
          <CommandBlock text={agentCommand(["--operations", "--traffic"])} />
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
