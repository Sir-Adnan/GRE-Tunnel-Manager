// Feature message modules. Keys are global, so each key lives in exactly one module (tests enforce it).
import { common } from "./common.ts";
import { overview } from "./overview.ts";
import { connections } from "./connections.ts";
import { traffic } from "./traffic.ts";
import { nodes } from "./nodes.ts";
import { resources } from "./resources.ts";
import { gre } from "./gre.ts";
import { hub } from "./hub.ts";
import { links } from "./links.ts";
import { servers } from "./servers.ts";
import { lab } from "./lab.ts";
import { backups } from "./backups.ts";
import { system } from "./system.ts";
import { login } from "./login.ts";
import { health } from "./health.ts";
import { maintenance } from "./maintenance.ts";
import { optimize } from "./optimize.ts";
import { notifications } from "./notifications.ts";
import { history } from "./history.ts";
import { tunnels } from "./tunnels.ts";
import { scenario } from "./scenario.ts";
import { insights } from "./insights.ts";
import { destinationGroups } from "./destinationGroups.ts";
import { poolActions } from "./poolActions.ts";
import { forwarding } from "./forwarding.ts";
import { serverdns } from "./serverdns.ts";
import { access } from "./access.ts";
import { firewall } from "./firewall.ts";
import { addresses } from "./addresses.ts";
import { check } from "./check.ts";
import { errorhelp } from "./errorhelp.ts";
import { signin } from "./signin.ts";
import { server } from "./server.ts";
import { wizard } from "./wizard.ts";
import { guide } from "./guide.ts";
import { live } from "./live.ts";
import { groups } from "./groups.ts";
import { refresh } from "./refresh.ts";
import { usage } from "./usage.ts";
import { preflight } from "./preflight.ts";

export const modules = {
  access,
  common,
  overview,
  connections,
  traffic,
  nodes,
  resources,
  gre,
  hub,
  links,
  servers,
  lab,
  backups,
  system,
  login,
  health,
  maintenance,
  optimize,
  notifications,
  history,
  tunnels,
  scenario,
  insights,
  destinationGroups,
  poolActions,
  forwarding,
  serverdns,
  firewall,
  addresses,
  check,
  errorhelp,
  signin,
  server,
  wizard,
  guide,
  live,
  groups,
  refresh,
  usage,
  preflight,
};

export const messages = {
  ...access,
  ...common,
  ...overview,
  ...connections,
  ...traffic,
  ...nodes,
  ...resources,
  ...gre,
  ...hub,
  ...links,
  ...servers,
  ...lab,
  ...backups,
  ...system,
  ...login,
  ...health,
  ...maintenance,
  ...optimize,
  ...notifications,
  ...history,
  ...tunnels,
  ...scenario,
  ...insights,
  ...destinationGroups,
  ...poolActions,
  ...forwarding,
  ...serverdns,
  ...firewall,
  ...addresses,
  ...check,
  ...errorhelp,
  ...signin,
  ...server,
  ...wizard,
  ...guide,
  ...live,
  ...groups,
  ...refresh,
  ...usage,
  ...preflight,
};
