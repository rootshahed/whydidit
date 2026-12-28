# Changelog

All notable changes to WhyDidIt are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/); versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-28

First public release.

### Added

- CLI: `doctor`, `diagnose`, `analyze`, `bundle create`, `report`,
  `rules list|show`, `explain`, with `--json`, `--no-color`, documented
  exit codes, and `--fail-on-finding` for CI.
- Source adapters: log files/directories (streaming, bounded), systemd
  journal (`journalctl -o json`), systemd unit state, Docker
  (inspect + logs), Nginx error/access logs, host resources
  (disk/inodes/memory/load). Missing tools and permission failures are
  reported as unavailable sources.
- Event normalization: ISO/Nginx/syslog/epoch timestamps with timezone
  handling, severity, event-type classification, correlation keys,
  deduplication with occurrence counts.
- Cross-source correlation with a configurable time window; temporally
  distant events are excluded from a finding's evidence; recovery signals
  become contradicting evidence.
- 20 deterministic, versioned diagnostic rules (Nginx upstream/DNS/
  permission, HTTP 5xx, systemd restart loops and start failures, Docker
  OOM/exit/health, Node crashes/missing env, database and network
  failures, port conflicts, disk/inode exhaustion, host OOM, memory
  pressure, read-only filesystem, deployment-followed-by-failure).
- Explainable confidence scoring (documented model, per-finding factor
  breakdown via `whydidit explain`).
- Secret redaction at collection and export.
- Incident bundles: redacted creation, in-memory offline analysis,
  traversal/link/oversize rejection, manifest validation.
- JSON reports validated against a documented schema
  (`docs/report-schema.json`); most recent report persisted for
  `report`/`explain`.
- Optional AI provider interface, disabled by default.
- 7 sanitized fixture scenarios, unit/integration/CLI test suite,
  benchmark script with measured results, GitHub CI.
