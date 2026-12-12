import {
  Braces,
  Globe,
  KeyRound,
  Layers,
  Lock,
  Network,
  Radio,
  Rocket,
  ShieldCheck,
  Zap,
} from "lucide-react";
import type { ReactNode } from "react";
import type { ReverseEngine, Trait } from "./engines";

export const ENGINE_ICONS: Record<ReverseEngine, ReactNode> = {
  backhaul: <Rocket />,
  gost: <Network />,
  rathole: <ShieldCheck />,
  frp: <Layers />,
};

// The most telling trait decides the icon: how the link looks on the wire
// before whether it shares streams.
const ORDER: [Trait, ReactNode][] = [
  ["https", <Lock key="https" />],
  ["gateway", <KeyRound key="gateway" />],
  ["api", <Braces key="api" />],
  ["udp", <Radio key="udp" />],
  ["noise", <ShieldCheck key="noise" />],
  ["tls", <Lock key="tls" />],
  ["web", <Globe key="web" />],
  ["mux", <Layers key="mux" />],
  ["plain", <Zap key="plain" />],
];

export function transportIcon(traits: Trait[]): ReactNode {
  return ORDER.find(([trait]) => traits.includes(trait))?.[1] ?? <Zap />;
}
