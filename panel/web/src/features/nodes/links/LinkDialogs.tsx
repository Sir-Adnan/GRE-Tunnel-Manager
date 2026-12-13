// The questions a link asks before something happens to it on both servers:
// turning it off and deleting it.
import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { GreDependents } from "@/features/gre/GreDependents";
import { dependents } from "@/features/gre/model";
import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import {
  blockText,
  isGRELink,
  linkBlock,
  sidesOf,
  type ServerLink,
} from "./link-model";

/** The forwards of either server that go through this GRE tunnel. */
const ridersOf = (link: ServerLink): Connection[] =>
  isGRELink(link)
    ? sidesOf(link).flatMap((s) =>
        s.end ? dependents(s.end, s.node.inventory?.connections ?? []) : [],
      )
    : [];

export function AskLink({
  about,
  link,
  submit,
  onClose,
}: {
  about: "off" | "delete";
  link: ServerLink;
  /** Queues the job; throws what went wrong. */
  submit: (action: "off" | "delete", link: ServerLink) => Promise<string>;
  onClose: () => void;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const blocked = blockText(linkBlock(link), t);
  const riders = ridersOf(link);
  const refused = about === "delete" && riders.length > 0;
  async function go() {
    setBusy(true);
    setError("");
    const failed = await submit(about, link);
    if (failed) setError(failed);
    else onClose();
    setBusy(false);
  }
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")}>
        <DialogHeader>
          <DialogTitle>
            {t(about === "off" ? "linkOffTitle" : "linkDeleteTitle").replace(
              "{name}",
              link.name,
            )}
          </DialogTitle>
          <DialogDescription>
            {t(about === "off" ? "linkOffHelp" : "linkDeleteHelp")}
          </DialogDescription>
        </DialogHeader>
        <ul className="link-ask">
          {sidesOf(link).map((side) => (
            <li key={side.node.id}>
              <bdi>{side.node.name}</bdi>
              <bdi dir="ltr">
                {side.end
                  ? isGRELink(link)
                    ? side.service
                    : `${engineName(link.engine)} · ${side.end.bind ?? side.end.remote ?? ""}`
                  : t("linkNoEnd")}
              </bdi>
            </li>
          ))}
        </ul>
        <GreDependents list={riders} blocked={refused} />
        {(error || blocked) && (
          <Alert variant={error ? "destructive" : "default"} role="alert">
            <AlertDescription>{error || blocked}</AlertDescription>
          </Alert>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={busy || !!blocked || refused}
            onClick={() => void go()}
          >
            {t(busy ? "working" : about === "off" ? "linkTurnOff" : "delete")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
