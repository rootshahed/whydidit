# WhyDidIt

**Don't just read the logs. Find out why it failed.**

WhyDidIt is a local-first production debugging assistant for Linux servers. It correlates logs and system events from Nginx, systemd/journal, Docker, Node.js applications, and the host itself, then produces an evidence-driven diagnosis: the suspected cause, how confident it is and *why*, the supporting and contradicting evidence, what to check next, and what it could not see.

It is not a log viewer, a monitoring dashboard, or a chatbot. It is a deterministic diagnostic engine that works offline, needs no account, no AI API, and no external service — and it never changes anything on your system.

![WhyDidIt diagnosing an Nginx 502 fixture](docs/assets/example.svg)

*Actual output from `whydidit diagnose --source examples/fixtures/nginx-502` (full text: [docs/example-output.txt](docs/example-output.txt)).*

## Why

When production breaks, the evidence is scattered: Nginx says `connect() failed (111: Connection refused)`, the journal says the app exited, the access log shows 502s, and the app log shows it died trying to reach the database. Reading four logs and lining up timestamps by eye is slow and error-prone — especially at 3 a.m.

WhyDidIt collects those sources, normalizes them into one timeline, correlates events across services (time window + shared identity like upstream address, port, unit, container), runs 20 deterministic diagnostic rules, and ranks candidate root causes with an explainable confidence score. Weak evidence produces a low-confidence hypothesis or an honest "inconclusive" — never a fabricated certainty.

## Supported environments

- Ubuntu / Debian, and other systemd-based Linux distributions where `journalctl`/`systemctl` exist
- Node.js ≥ 20 (to run WhyDidIt itself)
- Nginx error/access logs, systemd services and journal, Docker Engine containers, Node.js application logs (plain or JSON), host resources (disk, inodes, memory, load)
- File and incident-bundle analysis work on any OS with Node ≥ 20, without root

Missing tools, unreadable logs, and absent Docker are detected and reported as unavailable sources in every report. Absence of evidence is never presented as evidence that nothing failed.

## Installation

> Pre-release (v0.1.0): not yet published to npm. Install from source:

```bash
git clone https://github.com/rootshahed/whydidit.git
cd whydidit
npm ci
npm run build
npm link          # puts `whydidit` on your PATH
whydidit doctor   # check what this machine exposes
```

Or build a tarball and install it anywhere:

```bash
npm pack
npm install -g ./whydidit-0.1.0.tgz
```

WhyDidIt has **zero runtime dependencies**.

## Quick start

Reproduce a diagnosis from the bundled fixture (no root, no services needed):

```bash
whydidit diagnose --source examples/fixtures/nginx-502
```

Diagnose the live machine:

```bash
whydidit doctor                              # what sources are available?
whydidit diagnose --since 30m                # last 30 minutes, all sources
whydidit diagnose --service nginx --since 15m
whydidit diagnose --service myapp.service --since 1h
whydidit diagnose --container my-container --since 20m
whydidit diagnose --source ./logs            # local log files/directory
```

Export, explain, and inspect:

```bash
whydidit diagnose --since 30m --json > report.json   # machine-readable
whydidit report --format json                        # most recent report
whydidit explain F-001                               # evidence + scoring breakdown
whydidit rules list                                  # all diagnostic rules
whydidit rules show nginx-upstream-unavailable
```

Package an incident for offline analysis (secrets are redacted before packaging; bundles are analyzed in memory — nothing is extracted or executed):

```bash
whydidit bundle create --source /var/log/myapp --output incident.tar.gz
whydidit analyze incident.tar.gz
```

## Example output

```text
WHYDIDIT — INCIDENT DIAGNOSTICS
Incident: Nginx upstream failures (connection refused)
Time range: all events in source (28/12/2026, 14:01:58 → 28/12/2026, 14:02:19)
Events analyzed: 11

Most likely: The upstream application at 127.0.0.1:3000 was not accepting
connections, so Nginx returned 502 Bad Gateway to clients.
Confidence: high (evidence score 86/100).

1. [F-001] Nginx upstream failures (connection refused)

LIKELY CAUSE
  The upstream application at 127.0.0.1:3000 was not accepting connections,
  so Nginx returned 502 Bad Gateway to clients.

CONFIDENCE
  HIGH (evidence score 86/100 — not a probability) — Strong, corroborated
  evidence from multiple signals.

SUPPORTING EVIDENCE
  14:02:09  ERROR  [myapp.service] Error: connect ECONNREFUSED 127.0.0.1:5432
  14:02:10  ERROR  [myapp.service] myapp.service: Main process exited, status=1
  14:02:11  ERROR  [nginx] connect() failed (111: Connection refused) ...
  14:02:11  ERROR  [nginx] GET / -> HTTP 502
  ...
```

Every finding includes supporting evidence, contradicting evidence (e.g. successful responses after the failures), competing hypotheses, next checks, possible fixes, missing evidence, and limitations.

## How confidence works

Confidence is a deterministic evidence score (0–100), **not a probability**. The documented model ([docs/architecture.md](docs/architecture.md)) adds points for direct evidence, corroboration from independent sources, repetition, and temporal alignment; it subtracts for contradicting evidence and unavailable expected sources. `whydidit explain <id>` shows the exact breakdown for any finding. Categories: ≥70 high, 45–69 moderate, <45 low.

Correlation is not causation: events must align in time *and* share identity (service, upstream, port, container) to corroborate each other, and temporally distant events are excluded from a finding's evidence.

## Privacy and safety model

- **Local-first:** analysis runs on your machine. No telemetry, no account, no network calls.
- **Read-only:** WhyDidIt never restarts services, edits configuration, deletes files, or changes firewall rules. Suggested commands are printed for you to review and run manually; destructive ones are labelled.
- **Redaction:** passwords, tokens, cookies, authorization headers, URL credentials, JWTs, cloud keys, and private keys are redacted at collection time, before display, JSON export, or bundle packaging.
- **Bundles are untrusted input:** path traversal, absolute paths, links, device entries, and oversized archives are rejected; nothing is extracted to disk or executed.
- **AI is optional and off:** the core engine is deterministic. A provider interface exists for future local/user-configured models; it may only summarize existing findings, requires explicit consent before any external send, and only ever receives redacted data.

## Commands and exit codes

| Command | Purpose |
| --- | --- |
| `whydidit doctor` | Environment, permissions, available sources |
| `whydidit diagnose` | Live or file-based diagnosis (`--since`, `--service`, `--container`, `--source`) |
| `whydidit analyze <bundle>` | Offline incident-bundle analysis |
| `whydidit bundle create` | Package redacted logs into a bundle |
| `whydidit report` | Re-print/export the most recent report (`--format text\|json`) |
| `whydidit rules list\|show` | Diagnostic rule catalogue |
| `whydidit explain <id>` | Evidence and confidence breakdown for a finding |

All commands accept `--json` (stdout stays machine-readable) and `--no-color` (colors also auto-disable for non-TTY output and `NO_COLOR`). Exit codes: `0` completed, `1` runtime error, `2` usage error, `3` findings produced with `--fail-on-finding` (for CI gates).

## Documentation

- [Architecture](docs/architecture.md) — event schema, correlation, confidence model
- [Diagnostic rules](docs/rules.md) — all 20 rules with checks and fixes
- [Incident bundle format](docs/bundle-format.md)
- [Configuration](docs/configuration.md) — limits, windows, example config
- [Report JSON schema](docs/report-schema.json)
- [Troubleshooting](docs/troubleshooting.md)
- [Performance](docs/performance.md) — measured benchmarks and method
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Limitations (honest list)

- Rules cover common failure modes; novel failures will be reported as inconclusive with the timeline, not guessed at.
- Host resource checks sample the moment of diagnosis; they may not reflect memory/disk during a past incident (log evidence is used for the past).
- No deployment history is collected unless deployment events appear in the logs you provide.
- Live Docker/systemd/Nginx paths are exercised through fixtures and capability probes; behaviour on your distro may vary — `whydidit doctor` shows what is reachable, and unavailable sources are always named in the report.
- Timestamps without timezone information are interpreted as local time.

## Development

```bash
npm ci
npm run build        # TypeScript -> dist/
npm test             # build + 58 unit/integration/CLI tests (node:test)
npm run lint         # typecheck + style gate
npm run benchmark    # measured performance on synthetic data
```

## License

[MIT](LICENSE) © rootshahed
