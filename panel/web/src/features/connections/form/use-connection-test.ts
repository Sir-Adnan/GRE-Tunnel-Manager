// Live checks of the draft: the ports as they are typed, a destination once
// its field is left, and everything again on "Test before saving".
import { useEffect, useRef, useState } from "react";
import type { Connection, Target } from "@/lib/api";
import { isHostname } from "@/lib/ports";
import { portTest, testTargets } from "./preflight";
import { usePortCheck, useTargetCheck } from "./use-preflight";
import type { Resolved } from "./use-resolved-hosts";

export function useConnectionTest(value: Connection, resolved: Resolved) {
  const ports = usePortCheck(value.enabled ? portTest(value) : undefined);
  const { run, answerFor } = useTargetCheck(value.protocol);
  const [checked, setChecked] = useState(0);
  const [running, setRunning] = useState(false);
  const [tested, setTested] = useState(false);
  const candidates = testTargets(value, resolved);
  const latest = useRef({ candidates, run });
  useEffect(() => {
    latest.current = { candidates, run };
  });
  const reachable = candidates.map((c) => c.address).join();
  useEffect(() => {
    if (checked)
      void latest.current.run(latest.current.candidates).catch(() => {});
  }, [checked, reachable]);
  const answer = (target: (typeof candidates)[number]) => ({
    target,
    answer: answerFor(target),
  });
  return {
    ports,
    running,
    /** The whole test ran at least once: its results stay in view. */
    tested,
    targets: candidates.map(answer),
    unresolved: value.targets
      .map((x) => x.ip)
      .filter((ip) => isHostname(ip) && !resolved[ip]?.length),
    answersOf: (target: Target) =>
      testTargets({ ...value, targets: [target] }, resolved).map(answer),
    /** A destination field was finished. */
    check: () => setChecked((n) => n + 1),
    async runAll() {
      setRunning(true);
      setTested(true);
      try {
        await run(candidates, true);
      } finally {
        setRunning(false);
      }
    },
  };
}
