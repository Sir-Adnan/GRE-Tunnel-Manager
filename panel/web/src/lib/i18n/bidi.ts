// Persian sentences often carry Latin runs: IPs, paths, commands, product names.
// Left alone, the bidi algorithm reorders their neutral characters (dots, slashes,
// dashes), so "10.0.ID.0" shows as "ID.0.10.0" and "/30" as "30/". Each run is
// wrapped in a left-to-right isolate (LRI … PDI), so Latin text keeps its own order.
// A run with a placeholder gets a first-strong isolate (FSI) instead: the value
// filled in later may be Persian and then still reads right to left. (Browsers
// give an FSI without letters, such as "/30", the page direction, so plain runs
// need LRI.)
// Callers that split a message on a placeholder keep working: the isolate then
// spans the element they insert.

const LRI = "\u2066";
const FSI = "\u2068";
const PDI = "\u2069";

// Everything that is not Persian script (letters, marks, Persian punctuation) or a direction mark.
const run =
  /[^\p{Script_Extensions=Arabic}\p{M}\u200c\u200e\u200f\u2066-\u2069]+/gu;
const leading = new Set([..."()«»\"',;:!?·—…"]);
const trailing = new Set([..."(«»\"',;:!?·—….،"]);
const alnum = /[A-Za-z0-9]/;
const placeholder = /\{\w+\}/;

function space(char: string | undefined): boolean {
  return char === undefined || /\s/.test(char);
}

/** The run without the spaces and sentence punctuation that belong to the Persian text around it. */
function bounds(text: string): [number, number] {
  let start = 0;
  let end = text.length;
  while (
    start < end &&
    (space(text[start]) ||
      leading.has(text[start]) ||
      (text[start] === "." && space(text[start + 1])))
  )
    start++;
  while (
    end > start &&
    (space(text[end - 1]) ||
      trailing.has(text[end - 1]) ||
      (text[end - 1] === ")" && !text.slice(start, end).includes("(")))
  )
    end--;
  return [start, end];
}

/** Isolates the Latin runs of a right-to-left message. A placeholder is isolated too, so the
 *  value filled in later (an IP, a name in either script) keeps its own direction. */
export function isolateRuns(message: string): string {
  return message.replace(run, (segment) => {
    const [start, end] = bounds(segment);
    const core = segment.slice(start, end);
    if (!alnum.test(core)) return segment;
    const open = placeholder.test(core) ? FSI : LRI;
    return segment.slice(0, start) + open + core + PDI + segment.slice(end);
  });
}

/** Removes the marks added by isolateRuns, for text that leaves the page (search, clipboard). */
export function stripIsolates(text: string): string {
  return text.replace(/[\u2066-\u2069]/g, "");
}
