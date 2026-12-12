// Shell commands the panel shows for copying. One place, so every page
// offers the same installer form as the README and docs/INSTALL.md.
//
// `sudo bash -c "$(curl …)"` downloads the whole script before it runs and
// keeps the keyboard on the terminal, so the installer can ask questions
// (and read a hidden enrollment code). Options follow the `@` placeholder.

export const installerURL =
  "https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh";

/** The one-line installer, optionally with fixed options such as --agent. */
export function installCommand(options: readonly string[] = []): string {
  const base = `sudo bash -c "$(curl -fsSL ${installerURL})"`;
  return options.length ? `${base} @ ${options.join(" ")}` : base;
}

/** An outbound Agent on another server; extras: --operations, --traffic. */
export function agentCommand(
  extras: readonly ("--operations" | "--traffic")[] = [],
): string {
  return installCommand(["--agent", ...extras]);
}

export const updateCommand = "sudo gtm update";
export const passwordCommand = "sudo gtm password";

/** Carries the enrollment code to the Agent installer; never in argv. */
export const enrollCodeVariable = "GTM_ENROLL_CODE";

/**
 * One line that installs the Agent and enrolls it with `code`. The code
 * travels in the environment (sudo keeps only that variable), so it is not
 * in the process list, and the leading space keeps the line out of the
 * shell history (HISTCONTROL=ignorespace, the Debian and Ubuntu default).
 * Only the invitation alphabet is accepted, so the quotes stay closed.
 */
export function enrollCommand(
  code: string,
  extras: readonly ("--operations" | "--traffic")[] = [],
): string | undefined {
  if (!/^[A-Za-z0-9_-]{1,4096}$/.test(code)) return undefined;
  const install = agentCommand(extras).replace(
    /^sudo /,
    `sudo --preserve-env=${enrollCodeVariable} `,
  );
  return ` ${enrollCodeVariable}='${code}' ${install}`;
}
