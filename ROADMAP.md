# Roadmap

WhyDidIt prioritizes correctness, evidence quality, and security over
feature count. Items move when they are ready, not on a fixed schedule.

## Near term

- Publish to npm (`npm install -g whydidit`) and provide a standalone
  binary/install script for servers without Node.
- More rules: Apache, PHP-FPM, PostgreSQL/MySQL server-side errors,
  Redis, PM2, Kubernetes pod events (via exported logs/bundles first).
- `whydidit bundle create --live` to package journal/Nginx/Docker evidence
  from the running system in one step.
- Config file discovery (`./whydidit.config.json`, XDG config) and
  per-rule enable/disable.
- Shell completions (bash/zsh/fish).

## Medium term

- Deployment-event ingestion (git/CI markers, image digests) to strengthen
  deploy-correlation findings.
- Baseline comparison: error-rate change vs. the previous equivalent
  window, where access-log volume supports it.
- Additional bundle sources: `systemctl status` snapshots, `df`/`free`
  captures, container inspect JSON.
- Local-model AI summarization provider (opt-in, on-device only first).

## Explicitly not planned

- Hosted dashboard, accounts, or telemetry.
- Automatic remediation (restarts, config edits, deletions). WhyDidIt
  explains; humans act.
- Mandatory AI or any external service dependency.
