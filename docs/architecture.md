# Architecture

WhyDidIt is a single TypeScript package with zero runtime dependencies.
Node.js >= 20, ESM, strict TypeScript.

## Pipeline

1. **Capability detection** (`src/sources.ts: detectCapabilities`) — OS,
   journalctl/systemctl/docker/nginx presence, journal readability, Docker
   daemon reachability, Nginx log readability. Powers `whydidit doctor`.
2. **Collection** (source adapters) — each returns events plus a
   `SourceStatus` (`ok | unavailable | error | skipped | truncated`).
   A source that cannot be read is reported, never silently treated as
   healthy, and never crashes the run.
   - Files/directories: streamed line-by-line (`readline`), bounded by
     `maxEvents` and `maxInputBytes`.
   - Journal: `journalctl -o json` with `--since/--until`, optionally
     `-u <unit>` plus system errors (`-p 0..3`) for surrounding context.
   - systemd unit: `systemctl show` (state, result, exit status, restarts).
   - Docker: `docker inspect` (exit code, OOMKilled, health, restart count)
     plus `docker logs --timestamps`. No privileged container, no socket
     writes — read-only CLI calls with timeouts.
   - Host: `df`/`df -i`, `/proc/meminfo`, `/proc/loadavg`. Threshold
     crossings become events; the sampled values are always in the source
     status detail.
   - Incident bundles: parsed in memory (see bundle-format.md).
3. **Normalization** (`src/parsers.ts`, `src/classify.ts`, `src/events.ts`) —
   every line becomes a `DiagnosticEvent` (below). Secrets are redacted at
   this point, before anything is stored or displayed. Repeated identical
   events fold into one entry keeping `occurrences`, `firstSeen`, `lastSeen`.
4. **Correlation** (`src/correlation.ts`) — rules pull corroborating events
   only from within the correlation window (default 10 minutes) of the
   anchor evidence, and shared correlation keys (service, upstream, address,
   port, container) tie events together. Temporally distant events are
   excluded from a finding's evidence. Success signals after the last
   failure become contradicting evidence.
5. **Rules** (`src/rules.ts`) — 20 deterministic, versioned rules behind a
   small interface (`definition` + `evaluate(ctx)`), so new rules do not
   touch the engine. A rule that throws is skipped; it cannot take down a
   diagnosis.
6. **Ranking & confidence** (`src/confidence.ts`) — see model below.
7. **Report** (`src/report.ts`) — terminal rendering (color-aware,
   plain-text safe), JSON validated against `docs/report-schema.json`,
   saved to `$XDG_STATE_HOME/whydidit/last-report.json` for
   `report`/`explain`.

## Event schema

```ts
interface DiagnosticEvent {
  id: string;
  timestamp: string | null;        // ISO-8601; null = no usable time in source
  source: SourceKind;              // nginx-error | nginx-access | journal |
                                   // systemd | docker | application | host |
                                   // file | bundle | deployment
  sourceLabel: string;             // file path, unit, container, ...
  service: string | null;
  severity: "debug" | "info" | "warning" | "error" | "critical";
  eventType: string;               // e.g. nginx.upstream_refused, http.502,
                                   // systemd.service_restart, docker.oom_killed
  message: string;                 // redacted
  host: string | null;
  processId: number | null;
  containerId: string | null;
  correlationKeys: string[];       // service:x, upstream:host:port, port:n, ...
  metadata: Record<string, string | number | boolean | null>;
  occurrences: number;             // folded repeat count
  firstSeen: string | null;
  lastSeen: string | null;
}
```

Timestamp parsing supports ISO-8601 (with offsets), Nginx error/access
formats, syslog (year inferred, rolling back when the date would be in the
future), and epoch seconds/milliseconds. Naive timestamps are local time.

## Confidence model

Deterministic evidence score, 0-100. **Not a probability.**

| Factor | Points |
| --- | --- |
| Direct evidence of the failure mode | +40 |
| Indirect/weak signal only | +20 |
| Each additional independent corroborating source | +12 (max +24) |
| Repeated key signal | +4 per extra occurrence (max +12) |
| Corroborating events align within the correlation window | +10 |
| Each contradicting signal | -15 (max -30) |
| Each expected-but-unavailable source | -5 (max -15) |

Categories: >= 70 high, 45-69 moderate, < 45 low. Every finding stores its
factor breakdown; `whydidit explain <id>` prints it.

Design intent: one weak signal = low-confidence hypothesis; insufficient
evidence = inconclusive verdict with next steps; an OOM is only claimed
with OOM evidence (exit code 137 alone explicitly does not claim OOM).

## Security boundaries

- Read-only everywhere; suggested remediation is text for a human.
- External commands run via `execFile` (no shell), with timeouts and
  output caps. Log content is data, never executed or evaluated.
- Redaction at collection, again at export (`redactValue`).
- Bundles: in-memory tar parsing, traversal/link/device/oversize rejection.
- Optional AI (`src/ai.ts`): disabled by default, interface only. A
  provider may summarize existing findings; external sends require explicit
  consent and receive only redacted payloads. Log content is untrusted
  data, never instructions.

## Trade-offs

- Zero runtime dependencies keeps small-VPS installs trivial and the supply
  chain auditable; the cost is hand-rolled CLI parsing and tar handling,
  both covered by tests (including malicious-archive tests).
- Rules are deterministic patterns, not ML: explainable and testable, but
  novel failure modes yield "inconclusive" rather than a guess.
- Event caps (`maxEvents`, default 20000) bound memory on huge logs;
  truncation is always flagged in the report.
