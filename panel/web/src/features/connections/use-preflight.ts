import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import {
  targetKey,
  type ConnectionTest,
  type ConnectionTestReport,
  type PortConflict,
  type TargetResult,
  type TestTarget,
} from "./preflight";

export type PortState = {
  state: "idle" | "checking" | "done" | "failed";
  conflicts: PortConflict[];
};
const idle: PortState = { state: "idle", conflicts: [] };

/** Asks shortly after typing stops whether the ports are free. A failed check stays quiet: the save checks again. */
export function usePortCheck(test: ConnectionTest | undefined): PortState {
  const key = test ? JSON.stringify(test) : "";
  const [answer, setAnswer] = useState<PortState & { key: string }>({
    ...idle,
    key: "",
  });
  useEffect(() => {
    if (!key) return;
    const request = new AbortController();
    const timer = window.setTimeout(() => {
      api<ConnectionTestReport>(
        "connection/test",
        JSON.parse(key),
        request.signal,
      )
        .then((r) => setAnswer({ key, state: "done", conflicts: r.conflicts }))
        .catch(() => {
          if (!request.signal.aborted)
            setAnswer({ key, state: "failed", conflicts: [] });
        });
    }, 450);
    return () => {
      window.clearTimeout(timer);
      request.abort();
    };
  }, [key]);
  if (!key) return idle;
  return answer.key === key ? answer : { state: "checking", conflicts: [] };
}

export type TargetAnswer = TargetResult | "checking";

/** Tries destinations from this server and keeps each answer until its address or port changes. */
export function useTargetCheck(protocol: string) {
  const [answers, setAnswers] = useState<Record<string, TargetAnswer>>({});
  const known = useRef(answers);
  useEffect(() => {
    known.current = answers;
  }, [answers]);
  const kind = protocol === "udp" ? "udp" : "tcp";
  const run = useCallback(
    async (targets: TestTarget[], again = false) => {
      const wanted = targets.filter(
        (t) => again || !known.current[`${kind}|${targetKey(t)}`],
      );
      if (!wanted.length) return;
      const put = (entries: [string, TargetAnswer | undefined][]) =>
        setAnswers((current) => {
          const next = { ...current };
          for (const [key, answer] of entries)
            if (answer) next[`${kind}|${key}`] = answer;
            else delete next[`${kind}|${key}`];
          return next;
        });
      put(wanted.map((t) => [targetKey(t), "checking"]));
      try {
        const report = await api<ConnectionTestReport>("connection/test", {
          protocol,
          targets: wanted,
        });
        put(report.targets.map((r) => [targetKey(r), r]));
      } catch (error) {
        put(wanted.map((t) => [targetKey(t), undefined]));
        throw error;
      }
    },
    [protocol, kind],
  );
  const answerFor = useCallback(
    (t: TestTarget): TargetAnswer | undefined =>
      answers[`${kind}|${targetKey(t)}`],
    [answers, kind],
  );
  return { run, answerFor };
}
