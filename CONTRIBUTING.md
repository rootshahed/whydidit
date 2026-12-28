# Contributing to WhyDidIt

Thanks for helping make incident diagnosis less miserable.

## Development setup

```bash
git clone https://github.com/rootshahed/whydidit.git
cd whydidit
npm ci
npm run build
npm test
npm run lint
```

Node.js >= 20. There are no runtime dependencies; please keep it that way
unless a dependency clearly earns its place (discuss in an issue first).

## Principles (please read before adding features)

1. **Evidence before conclusions.** A finding must cite events. If evidence
   is weak, confidence must be low; if insufficient, say inconclusive.
2. **Never fabricate.** Missing source != healthy source. No invented
   statistics, no probability theatre.
3. **Read-only.** No automatic restarts, config edits, deletions, or
   firewall changes — ever. Remediation is text for a human to review.
4. **Local-first & private.** No telemetry, no required network calls.
   Redact secrets at collection time.
5. **Deterministic core.** AI may only summarize existing findings, off by
   default, with explicit consent for external sends.

## Adding a diagnostic rule

1. Add the rule in `src/rules.ts` with a unique id, version `1.0.0`,
   description, next checks, and remediation.
2. If it needs new event types, add classification patterns in
   `src/classify.ts` (specific patterns before generic ones).
3. Add tests: a synthetic-evidence test in `tests/rules.test.ts`, and a
   fixture under `examples/fixtures/` if it represents a realistic incident.
4. Regenerate rule docs: the catalogue in `docs/rules.md` mirrors
   `whydidit rules list --json`.
5. Consider contradicting evidence and missing-source behaviour — what
   would make this rule wrong, and how does confidence reflect that?

## Adding a log source

Implement a collector in `src/sources.ts` returning events + `SourceStatus`.
Handle missing tools, permission errors, and timeouts gracefully; cap
output; never throw for an unavailable source.

## Pull requests

- Keep changes focused; include tests for new behaviour.
- `npm test` and `npm run lint` must pass.
- Update README/docs/CHANGELOG when behaviour changes.
- Do not commit real production logs. Sanitize fixtures (fake IPs from
  TEST-NET ranges, no secrets, no real hostnames/customers).
