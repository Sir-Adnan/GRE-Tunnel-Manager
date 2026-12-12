// The dashboard's live network map: users, this server, and every far server
// with the paths that lead to it. Wires carry packets only while a measured
// rate exists, faster as it grows; a broken path shows a broken wire. The same
// facts are text in the cards, so the drawing itself is hidden from readers.
import { useContext, useMemo, useState } from "react";
import {
  ArrowLeftRight,
  ChevronDown,
  Globe,
  Home,
  Layers3,
  Map as MapIcon,
  Network,
  Server,
  Users,
  type LucideIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpTip } from "@/components/help";
import { RateCapsule } from "@/components/RateCapsule";
import type { Connection, Inventory } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import { toneLabel } from "@/lib/connection-tone";
import { bitRate, engineName, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { packetSeconds, type Rate } from "@/lib/packet-flow";
import { milliseconds } from "@/features/health/format";
import { QualityPill } from "@/features/health/QualityPill";
import type { Listing } from "@/features/nodes/types";
import type { HealthView } from "@/features/operations/types";
import { transportLabel } from "@/features/reverse/engines";
import { useLive } from "@/features/traffic/use-live";
import {
  mapShown,
  mapWires,
  networkMap,
  pathRate,
  type MapPath,
  type MapServer,
  type PathKind,
} from "./network-map";

type Navigate = (page: string, params?: Record<string, string>) => void;

const limit = 6;
const kindIcons: Record<PathKind, LucideIcon> = {
  direct: Globe,
  gre: Network,
  reverse: ArrowLeftRight,
};

/** Where a path row leads: the thing itself, or the list narrowed to it. */
function openPath(path: MapPath, server: MapServer, navigate: Navigate) {
  if (path.kind === "gre") navigate("gre");
  else if (path.kind === "reverse") navigate("reverse");
  else if (path.only) navigate("connections", { connection: path.only });
  else navigate("connections", { q: server.address ?? "" });
}

function PathRow({
  path,
  server,
  rate,
  transport,
  active,
  onActive,
  navigate,
}: {
  path: MapPath;
  server: MapServer;
  rate?: Rate;
  transport?: string;
  active: boolean;
  onActive: (id?: string) => void;
  navigate: Navigate;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const Icon = kindIcons[path.kind];
  const count =
    path.kind === "reverse"
      ? ""
      : t(
          path.connections === 1 ? "netOneConnection" : "netConnections",
        ).replace("{n}", number(path.connections, locale));
  const title =
    path.kind === "direct"
      ? t("routeDirect")
      : path.kind === "gre"
        ? path.name
        : `${engineName(path.engine ?? "")}${transport ? ` · ${transport}` : ""}`;
  return (
    <li>
      <button
        type="button"
        className="net-path"
        data-tone={path.tone}
        data-active={active || undefined}
        data-flow={
          rate && packetSeconds(rate.received + rate.sent) ? "" : undefined
        }
        onClick={() => openPath(path, server, navigate)}
        onMouseEnter={() => onActive(path.id)}
        onMouseLeave={() => onActive(undefined)}
        onFocus={() => onActive(path.id)}
        onBlur={() => onActive(undefined)}
      >
        <span className="net-path-icon">
          <Icon aria-hidden />
        </span>
        <span className="net-path-text">
          <span className="net-path-name">
            <bdi>{title}</bdi>
            <span className="sr-only"> · {t(toneLabel[path.tone])}</span>
          </span>
          <span className="net-path-note">
            {path.tone === "problem" || path.tone === "warn" ? (
              <strong>{t(toneLabel[path.tone])}</strong>
            ) : path.kind === "reverse" ? (
              <bdi>{path.name}</bdi>
            ) : (
              count
            )}
          </span>
        </span>
        {path.quality && (
          <span className="net-path-quality">
            <bdi dir="ltr">{milliseconds(path.quality.ping_ms, locale)}</bdi>
            <QualityPill quality={path.quality} />
          </span>
        )}
        {rate && <RateCapsule {...rate} className="net-rate" />}
      </button>
    </li>
  );
}

function ServerCard({
  server,
  children,
}: {
  server: MapServer;
  children: React.ReactNode;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const Icon = server.local ? Home : server.pool ? Layers3 : Server;
  const name = server.local ? t("netLocal") : server.name;
  const note = server.pool
    ? t("netPool").replace("{n}", number(server.pool, locale))
    : server.local
      ? t("netLocalNote")
      : server.address && server.address !== server.name
        ? server.address
        : !server.address
          ? t("netWaiting")
          : "";
  return (
    <li className="net-server" data-tone={server.tone}>
      <div className="net-server-head">
        <span className="net-server-icon" aria-hidden>
          <Icon />
        </span>
        <span className="net-server-text">
          <strong>
            <bdi>{name}</bdi>
          </strong>
          {note && (
            <small>
              <bdi>{note}</bdi>
            </small>
          )}
        </span>
        {server.node && (
          <span className="net-node" data-online={server.node === "online"}>
            {t(server.node === "online" ? "netNodeOnline" : "netNodeOffline")}
          </span>
        )}
      </div>
      <ul className="net-paths">{children}</ul>
    </li>
  );
}

/** One curve per path, from this server to its row; mirrored in RTL. */
function Wires({
  servers,
  rateOf,
  active,
}: {
  servers: MapServer[];
  rateOf: (path: MapPath) => Rate | undefined;
  active?: string;
}) {
  const { height, wires } = mapWires(servers);
  return (
    <div className="net-wires" aria-hidden>
      <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none">
        {wires.map(({ path, y }) => {
          const from = height / 2;
          const d = `M0 ${from} C55 ${from} 45 ${y} 100 ${y}`;
          const rate = rateOf(path);
          const packets = (["received", "sent"] as const).map((way) => ({
            way,
            seconds: rate && packetSeconds(rate[way]),
            // What a forward receives from users leaves for the far server;
            // a GRE interface receives from it.
            back: (way === "received") === (path.kind === "gre"),
          }));
          return (
            <g
              key={path.id}
              data-tone={path.tone}
              data-active={active === path.id || undefined}
              data-dim={(active && active !== path.id) || undefined}
            >
              <path className="net-wire" d={d} />
              {path.tone !== "problem" &&
                packets.map(
                  ({ way, seconds, back }) =>
                    seconds && (
                      <path
                        key={way}
                        className="net-packets"
                        data-way={way}
                        data-back={back || undefined}
                        d={d}
                        pathLength={100}
                        style={{ animationDuration: `${seconds}s` }}
                      />
                    ),
                )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function NetworkMap({
  inventory,
  health,
  nodes,
  toneOf,
  navigate,
}: {
  inventory: Inventory;
  health?: HealthView;
  nodes?: Listing;
  toneOf: (connection: Connection) => Tone;
  navigate: Navigate;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const live = useLive();
  const [all, setAll] = useState(false);
  const [active, setActive] = useState<string>();
  const { connections, resources, host } = inventory;
  const servers = useMemo(
    () =>
      networkMap({
        connections,
        resources,
        addresses: [
          ...host.addresses,
          ...(host.public_ip ? [host.public_ip] : []),
        ],
        owners: health?.settings.enabled ? health.owners : undefined,
        nodes: nodes?.nodes,
        toneOf,
      }),
    [connections, resources, host, health, nodes, toneOf],
  );
  if (!servers.length) return null;
  const shown = all ? servers : mapShown(servers, limit);
  const rates = live.ready ? live.rates : {};
  const rateOf = (path: MapPath) => pathRate(path, rates);
  const received = live.total.received.at(-1);
  const sent = live.total.sent.at(-1);
  const total =
    live.ready && received != null && sent != null
      ? { received, sent }
      : undefined;
  const transportOf = (id: string) => {
    const r = resources.find((x) => x.id === id);
    return r?.transport ? transportLabel(r.engine, r.transport) : undefined;
  };
  const broken = servers.filter((s) => s.tone === "problem").length;
  const busy = total ? packetSeconds(total.received + total.sent) : undefined;
  return (
    <Card className="net-card">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
          <CardTitle className="flex items-center gap-2">
            <MapIcon aria-hidden className="size-4" />
            {t("netTitle")}
            <HelpTip label={`${t("netTitle")} · ${t("help")}`}>
              {t("netHelp")}
            </HelpTip>
          </CardTitle>
          <p className="net-legend">
            {live.enabled === false ? (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => navigate("traffic")}
              >
                {t("netSpeedsOff")}
              </Button>
            ) : (
              <>
                <span data-way="in">
                  <i aria-hidden /> {t("received")}
                </span>
                <span data-way="out">
                  <i aria-hidden /> {t("sent")}
                </span>
              </>
            )}
            {broken > 0 && (
              <span data-way="broken">
                <i aria-hidden />{" "}
                {t("netBroken").replace("{n}", number(broken, locale))}
              </span>
            )}
          </p>
        </div>
      </CardHeader>
      <CardContent>
        <div className="net-frame">
          <div className="net-map" role="group" aria-label={t("netTitle")}>
            <div className="net-core">
              <div className="net-users">
                <span className="net-core-icon" aria-hidden>
                  <Users />
                </span>
                <span className="net-core-name">{t("netUsers")}</span>
              </div>
              <span
                className="net-inlet"
                data-flow={busy ? "" : undefined}
                style={busy ? { animationDuration: `${busy / 2}s` } : undefined}
                aria-hidden
              />
              <div className="net-host">
                <span className="net-core-icon is-host" aria-hidden>
                  <Server />
                </span>
                <span className="net-core-name">
                  <bdi>{host.hostname}</bdi>
                </span>
                <span className="net-core-role">{t("hubThisServer")}</span>
                {total && (
                  <span className="net-total">
                    <bdi dir="ltr">
                      {bitRate(total.received + total.sent, locale)}
                    </bdi>
                  </span>
                )}
              </div>
            </div>
            <Wires servers={shown} rateOf={rateOf} active={active} />
            <ul className="net-servers">
              {shown.map((server) => (
                <ServerCard key={server.key} server={server}>
                  {server.paths.map((path) => (
                    <PathRow
                      key={path.id}
                      path={path}
                      server={server}
                      rate={rateOf(path)}
                      transport={transportOf(path.id)}
                      active={active === path.id}
                      onActive={setActive}
                      navigate={navigate}
                    />
                  ))}
                </ServerCard>
              ))}
            </ul>
          </div>
        </div>
        {servers.length > limit && (
          <Button
            variant="ghost"
            size="sm"
            className="mt-3"
            aria-expanded={all}
            onClick={() => setAll(!all)}
          >
            {t(all ? "netLess" : "netMore").replace(
              "{n}",
              number(servers.length, locale),
            )}
            <ChevronDown
              data-icon="inline-end"
              className={all ? "rotate-180" : ""}
            />
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
