# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security vulnerabilities. Use
GitHub's private vulnerability reporting for this repository
(Security tab -> Report a vulnerability), or contact the owner privately.

Include: affected version, reproduction steps, and impact. Sanitized logs
or a crafted bundle demonstrating the issue are welcome — never include
real secrets.

## Security model

WhyDidIt is designed to run on production servers, often with elevated
read access to logs. Its boundaries:

- **Read-only:** it never modifies services, configuration, files, or
  firewall rules. External commands are read-only queries run via
  `execFile` (no shell) with timeouts and output caps.
- **Local-first:** no telemetry, no network calls in the core engine.
- **Redaction:** common secrets are redacted at collection time, before
  display, export, or bundle packaging. Redaction is best-effort pattern
  matching — still review reports/bundles before sharing them.
- **Untrusted input:** log files and incident bundles are treated as
  hostile. Bundle analysis is in-memory only and rejects path traversal,
  absolute paths, links, device entries, and oversized archives. Log
  content is never executed or evaluated.
- **Optional AI:** disabled by default; external transmission requires
  explicit user consent and only redacted data may be sent.

## Supported versions

Pre-1.0: only the latest release receives security fixes.
