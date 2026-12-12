// The server's name for the sign-in page. The panel does not tell it to
// visitors who have not signed in, so this browser remembers it after the
// first sign-in; until then the page shows the address in the address bar.
const key = "gtm.server.name";

export function rememberServer(name: string | undefined) {
  try {
    if (name) localStorage.setItem(key, name.slice(0, 80));
  } catch {
    /* private mode: the address is shown instead */
  }
}

export function rememberedServer() {
  try {
    return localStorage.getItem(key) || "";
  } catch {
    return "";
  }
}
