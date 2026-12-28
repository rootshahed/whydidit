import { totalOccurrences } from "./events.js";
import type { DiagnosticEvent } from "./types.js";

export interface RuleContext {
  events: DiagnosticEvent[];
  windowMs: number;
  /** Source kinds that were attempted but unavailable/errored. */
  unavailableSources: string[];
  service: string | null;
  container: string | null;
}

export function byType(events: DiagnosticEvent[], ...types: string[]): DiagnosticEvent[] {
  return events.filter((e) => types.includes(e.eventType));
}

export function byTypePrefix(events: DiagnosticEvent[], prefix: string): DiagnosticEvent[] {
  return events.filter((e) => e.eventType.startsWith(prefix));
}

export function timeOf(e: DiagnosticEvent): number | null {
  return e.timestamp ? Date.parse(e.timestamp) : null;
}

/** Events within `windowMs` of any anchor event (timestamp-less anchors match all). */
export function withinWindow(
  candidates: DiagnosticEvent[],
  anchors: DiagnosticEvent[],
  windowMs: number,
): DiagnosticEvent[] {
  const anchorTimes = anchors.map(timeOf).filter((t): t is number => t !== null);
  if (anchorTimes.length === 0) return candidates;
  return candidates.filter((e) => {
    const t = timeOf(e);
    if (t === null) return true;
    const last = e.lastSeen ? Date.parse(e.lastSeen) : t;
    return anchorTimes.some((a) => Math.abs(t - a) <= windowMs || Math.abs(last - a) <= windowMs);
  });
}

/** Do at least two evidence groups overlap in time? */
export function temporallyConsistent(groups: DiagnosticEvent[][], windowMs: number): boolean {
  const timed = groups.filter((g) => g.some((e) => e.timestamp));
  if (timed.length < 2) return false;
  const [first, ...rest] = timed as [DiagnosticEvent[], ...DiagnosticEvent[][]];
  return rest.every((g) => withinWindow(g, first, windowMs).length > 0);
}

export function independentSourceCount(events: DiagnosticEvent[]): number {
  return new Set(events.map((e) => e.source)).size;
}

export function sharedKeys(a: DiagnosticEvent[], b: DiagnosticEvent[]): string[] {
  const keysB = new Set(b.flatMap((e) => e.correlationKeys));
  return [...new Set(a.flatMap((e) => e.correlationKeys))].filter((k) => keysB.has(k));
}

export function servicesOf(events: DiagnosticEvent[]): string[] {
  return [...new Set(events.map((e) => e.service).filter((s): s is string => !!s))];
}

/**
 * Success signals after the last failure for the same service — evidence the
 * problem may have recovered, which contradicts "still broken" readings.
 */
export function recoveryEvidence(
  ctx: RuleContext,
  failures: DiagnosticEvent[],
): DiagnosticEvent[] {
  const failureTimes = failures.map((e) => (e.lastSeen ? Date.parse(e.lastSeen) : timeOf(e)))
    .filter((t): t is number => t !== null);
  if (failureTimes.length === 0) return [];
  const lastFailure = failureTimes.reduce((a, b) => Math.max(a, b), -Infinity);
  const services = new Set(servicesOf(failures));
  const after = ctx.events.filter((e) => {
    const t = timeOf(e);
    return t !== null && t > lastFailure;
  });
  const successes = after.filter((e) => e.eventType === "http.success");
  const started = after.filter(
    (e) => e.eventType === "systemd.service_started" && e.service && services.has(e.service),
  );
  const out: DiagnosticEvent[] = [...started.slice(0, 2)];
  // A handful of successful responses after the last failure suggests recovery.
  if (totalOccurrences(successes) >= 3) out.push(...successes.slice(0, 3));
  return out.slice(0, 3);
}

export { totalOccurrences };
