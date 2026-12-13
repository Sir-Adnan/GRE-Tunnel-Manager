import { useState } from "react";
import { ClipboardPaste } from "lucide-react";
import { useT } from "@/lib/i18n";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { readPeerCode, type PeerCode } from "./peer-code";

/** "I have the other server's code": one paste fills the whole form. */
export function PeerCodeField({
  onCode,
}: {
  onCode: (code: PeerCode) => void;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [bad, setBad] = useState(false);
  if (!open)
    return (
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="self-start"
        onClick={() => setOpen(true)}
      >
        <ClipboardPaste data-icon="inline-start" />
        {t("peerCodeHave")}
      </Button>
    );
  function read(value: string) {
    setText(value);
    const code = value.trim() ? readPeerCode(value) : undefined;
    setBad(!!value.trim() && !code);
    if (code) {
      onCode(code);
      setText("");
      setOpen(false);
    }
  }
  return (
    <TextField
      id="reverse-peer-code"
      label={t("peerCode")}
      description={t("peerCodePaste")}
      error={bad ? t("peerCodeBad") : undefined}
      dir="ltr"
      autoFocus
      autoComplete="off"
      spellCheck={false}
      value={text}
      onChange={(e) => read(e.target.value)}
    />
  );
}
