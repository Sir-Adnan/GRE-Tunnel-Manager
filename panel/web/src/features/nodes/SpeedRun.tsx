// A speed test between a joined server and this panel through one GRE tunnel.
import { useContext, useEffect, useState } from "react";
import { Gauge, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { number } from "@/lib/format";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import type { Node, SpeedTest } from "./types";

export function SpeedRun({
  node,
  tunnel,
}: {
  node: Node;
  tunnel: { id: string };
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [test, setTest] = useState<SpeedTest>();
  const [error, setError] = useState("");
  const running = test && !["done", "failed"].includes(test.state);
  useEffect(() => {
    if (!running || !test) return;
    const timer = window.setInterval(() => {
      api<SpeedTest>(`nodes/speedtest?id=${test.id}`)
        .then(setTest)
        .catch((e) => setError(errorMessage(e)));
    }, 2000);
    return () => window.clearInterval(timer);
  }, [running, test]);
  async function start() {
    setError("");
    try {
      setTest(
        await api<SpeedTest>("nodes/speedtest", {
          node: node.id,
          tunnel: tunnel.id,
        }),
      );
    } catch (e) {
      setError(errorMessage(e));
    }
  }
  const mbps = (v?: number) =>
    v == null ? "—" : `${number(v, locale)} Mbit/s`;
  return (
    <div className="speed-run">
      <Button
        variant="outline"
        size="sm"
        disabled={Boolean(running)}
        onClick={() => void start()}
      >
        {running ? (
          <Loader2 data-icon="inline-start" className="animate-spin" />
        ) : (
          <Gauge data-icon="inline-start" />
        )}
        {running ? t(`speed_${test.state}`) : t("speedRun")}
      </Button>
      {test?.state === "done" && (
        <dl className="speed-result">
          <div>
            <dt>{t("speedUpload")}</dt>
            <dd>
              <bdi dir="ltr">{mbps(test.upload_mbps)}</bdi>
            </dd>
          </div>
          <div>
            <dt>{t("speedDownload")}</dt>
            <dd>
              <bdi dir="ltr">{mbps(test.download_mbps)}</bdi>
            </dd>
          </div>
        </dl>
      )}
      {(error || test?.state === "failed") && (
        <p className="text-xs text-destructive">{error || test?.error}</p>
      )}
    </div>
  );
}
