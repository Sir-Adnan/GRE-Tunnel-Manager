// Section icons for connection kinds; they match the sidebar's pages.
import {
  Archive,
  ArrowLeftRight,
  Layers3,
  Network,
  type LucideIcon,
} from "lucide-react";
import type { ConnectionGroup } from "@/lib/connection-groups";

export const groupIcons: Record<ConnectionGroup, LucideIcon> = {
  forward: Layers3,
  gre: Network,
  reverse: ArrowLeftRight,
  archived: Archive,
};
