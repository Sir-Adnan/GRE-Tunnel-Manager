// Whether a new connection opens as the short form or with all settings. The
// last choice is kept in this browser.
const key = "gtm.connection-form.v1";

export function prefersShortForm() {
  try {
    return localStorage.getItem(key) !== "full";
  } catch {
    return true;
  }
}
export function rememberForm(short: boolean) {
  try {
    localStorage.setItem(key, short ? "short" : "full");
  } catch {
    /* private mode: this page only */
  }
}
