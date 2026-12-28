# Configuration

WhyDidIt works with no configuration. Optional JSON config:

```bash
whydidit diagnose --since 1h --config ./whydidit.config.json
```

See `examples/whydidit.config.json` for a copyable starting point.

| Key | Default | Meaning |
| --- | --- | --- |
| `maxEvents` | `20000` | Cap on analyzed events per run; truncation is flagged in the report. CLI: `--max-events`. |
| `maxInputBytes` | `67108864` (64 MiB) | Cap on bytes read per file source / per bundle entry. |
| `maxBundleBytes` | `52428800` (50 MiB) | Cap on compressed incident-bundle size. |
| `correlationWindowMinutes` | `10` | Window within which events corroborate each other. CLI: `--window`. |
| `commandTimeoutMs` | `15000` | Timeout for external commands (journalctl, docker, df). |

All values must be positive numbers; invalid config is a clear error, not a
silent fallback. CLI flags override config file values.

The most recent report is saved to
`$XDG_STATE_HOME/whydidit/last-report.json` (default
`~/.local/state/whydidit/last-report.json`). Use `--no-save` to skip.
