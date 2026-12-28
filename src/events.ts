import { createHash } from "node:crypto";
import { hostname } from "node:os";
import { classify } from "./classify.js";
import { redact } from "./redact.js";
import type { DiagnosticEvent, Severity, SourceKind } from "./types.js";

let counter = 0;

export interface EventInput {
  timestamp: Date | null;
  source: SourceKind;
  sourceLabel: string;
  service?: string | null;
  message: string;
  severity?: Severity;
  eventType?: string;
  processId?: number | null;
  containerId?: string | null;
  correlationKeys?: string[];
  metadata?: Record<string, string | number | boolean | null>;
}

export function makeEvent(input: EventInput): DiagnosticEvent {
  const message = redact(input.message.trim()).slice(0, 2000);
  const c = classify(message);
  const keys = new Set<string>([...c.correlationKeys, ...(input.correlationKeys ?? [])]);
  if (input.service) keys.add(`service:${input.service.toLowerCase()}`);
  if (input.containerId) keys.add(`container:${input.containerId.toLowerCase()}`);
  const ts = input.timestamp && !Number.isNaN(input.timestamp.getTime())
    ? input.timestamp.toISOString() : null;
  counter += 1;
  const hash = createHash("sha1")
    .update(`${input.source}|${ts ?? ""}|${message}|${counter}`)
    .digest("hex").slice(0, 10);
  return {
    id: `ev-${hash}`,
    timestamp: ts,
    source: input.source,
    sourceLabel: input.sourceLabel,
    service: input.service ?? null,
    severity: input.severity ?? c.severity,
    eventType: input.eventType ?? c.eventType,
    message,
    host: hostname(),
    processId: input.processId ?? null,
    containerId: input.containerId ?? null,
    correlationKeys: [...keys],
    metadata: { ...c.metadata, ...(input.metadata ?? {}) },
    occurrences: 1,
    firstSeen: ts,
    lastSeen: ts,
  };
}

/**
 * Sort chronologically (timestamp-less events last, stable), then fold
 * repeated identical events (same source/type/message, numbers normalised)
 * into one entry that keeps the occurrence count and first/last seen.
 */
export function normalizeEvents(events: DiagnosticEvent[]): DiagnosticEvent[] {
  const sorted = [...events].sort((a, b) => {
    if (a.timestamp && b.timestamp) return a.timestamp.localeCompare(b.timestamp);
    if (a.timestamp) return -1;
    if (b.timestamp) return 1;
    return 0;
  });
  const byKey = new Map<string, DiagnosticEvent>();
  const out: DiagnosticEvent[] = [];
  for (const ev of sorted) {
    const normalized = ev.message.replace(/\d+/g, "#");
    const key = `${ev.source}|${ev.service ?? ""}|${ev.eventType}|${normalized}`;
    const existing = byKey.get(key);
    // Only fold events within 30 minutes of the previous occurrence.
    const gapOk = !existing || !existing.lastSeen || !ev.timestamp
      || Math.abs(Date.parse(ev.timestamp) - Date.parse(existing.lastSeen)) <= 30 * 60000;
    if (existing && gapOk) {
      existing.occurrences += ev.occurrences;
      if (ev.timestamp && (!existing.lastSeen || ev.timestamp > existing.lastSeen)) {
        existing.lastSeen = ev.timestamp;
      }
    } else {
      const copy = { ...ev };
      byKey.set(key, copy);
      out.push(copy);
    }
  }
  return out;
}

export function totalOccurrences(events: DiagnosticEvent[]): number {
  return events.reduce((sum, e) => sum + e.occurrences, 0);
}
