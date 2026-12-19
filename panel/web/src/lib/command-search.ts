import { searchText } from "./search-text.ts";
import { portIn } from "./ports.ts";
type Endpoint = { ip: string; port?: number; port_last?: number };
export type SearchConnection = {
  id: string;
  name: string;
  engine: string;
  ports: string;
  protocol?: string;
  destination_group?: string;
  targets: Endpoint[];
  resolved?: Endpoint[];
};

function endpointText({ ip, port, port_last }: Endpoint) {
  if (!port) return ip;
  const host = ip.includes(":") ? "[" + ip + "]" : ip;
  return host + ":" + port + (port_last ? "-" + port_last : "");
}

export function matchingEndpoint(
  row: SearchConnection,
  query: ReturnType<typeof searchQuery>,
) {
  if (!query.text) return;
  for (const { port, word } of query.words) {
    if (port && portIn(row.ports, port)) continue;
    const match = (e: Endpoint) =>
      (port && inEndpoint(e, port)) ||
      (word.length >= 3 && endpointText(e).toLowerCase().includes(word));
    const target = row.targets.find(match) ?? row.resolved?.find(match);
    if (target) return endpointText(target);
  }
}

export function connectionTerms(row: SearchConnection) {
  const endpoints = [...row.targets, ...(row.resolved ?? [])].map(endpointText);
  const protocol = row.protocol?.toLowerCase();
  return [
    row.id,
    row.engine,
    row.ports,
    protocol,
    protocol === "both" ? "tcp udp" : "",
    row.destination_group,
    ...endpoints,
  ].join(" ");
}

type Searchable = {
  label: string;
  keywords?: string;
  group: string;
  connection?: SearchConnection;
};
export function indexCommand<T extends Searchable>(item: T) {
  const label = searchText(item.label);
  const terms = searchText((item.keywords ?? "") + " " + item.group);
  return { item, label, text: label + " " + terms };
}

export function searchQuery(query: string) {
  const text = searchText(query);
  const words = text
    .split(/\s+/)
    .filter(Boolean)
    .map((word) => ({
      word,
      port: /^\d{1,5}$/.test(word) ? Number(word) : 0,
    }));
  return { text, words };
}

function inEndpoint(e: Endpoint, port: number) {
  return !!e.port && e.port <= port && port <= (e.port_last || e.port);
}
function containsPort(row: SearchConnection, port: number) {
  const includes = (e: Endpoint) => inEndpoint(e, port);
  return (
    portIn(row.ports, port) ||
    row.targets.some(includes) ||
    row.resolved?.some(includes)
  );
}

export function matchRank(
  { item, label, text }: ReturnType<typeof indexCommand>,
  query: ReturnType<typeof searchQuery>,
) {
  const row = item.connection;
  if (label === query.text || row?.id.toLowerCase() === query.text) return 0;
  if (
    row &&
    query.words.length === 1 &&
    query.words[0].port &&
    containsPort(row, query.words[0].port)
  )
    return 1;
  if (label.startsWith(query.text)) return 2;
  return query.words.every(
    ({ word, port }) =>
      text.includes(word) || (port && row && containsPort(row, port)),
  )
    ? 3
    : -1;
}

/** Four stable buckets keep search linear and ties in the saved order. */
export function findCommands<T extends Searchable>(
  index: readonly ReturnType<typeof indexCommand<T>>[],
  value: string,
): T[] {
  const query = searchQuery(value);
  if (!query.text) return index.map((entry) => entry.item);
  const buckets: T[][] = [[], [], [], []];
  for (const entry of index) {
    const rank = matchRank(entry, query);
    if (rank >= 0) buckets[rank].push(entry.item);
  }
  return buckets.flat();
}

export function matchCommands<T extends Searchable>(
  commands: readonly T[],
  query: string,
) {
  return findCommands(commands.map(indexCommand), query);
}

export const resultLimit = 12;
export function resultPage(active: number, count: number) {
  const current = Math.max(0, Math.min(active, count - 1));
  const start = Math.floor(current / resultLimit) * resultLimit;
  return { current, start, end: Math.min(start + resultLimit, count) };
}

export function moveResult(key: string, current: number, count: number) {
  if (!count) return 0;
  if (key === "ArrowUp") return (current + count - 1) % count;
  if (key === "ArrowDown") return (current + 1) % count;
  if (key === "PageUp") return Math.max(0, current - resultLimit);
  if (key === "PageDown") return Math.min(count - 1, current + resultLimit);
  return current;
}
