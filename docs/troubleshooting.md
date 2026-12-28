# Troubleshooting

## "Source unavailable: systemd journal"

`journalctl` is missing (non-systemd system) or your user cannot read the
journal. On many distros: `sudo usermod -aG systemd-journal $USER`, then
re-login — or run the diagnosis with sudo. File analysis
(`--source ./logs`) needs no privileges.

## "Docker daemon unreachable / permission denied"

The Docker CLI exists but the daemon/socket is not reachable by your user.
Check `docker ps`; socket access usually needs the `docker` group (note:
docker group membership is effectively root-equivalent — grant deliberately).

## Nginx logs "exists but not readable"

`/var/log/nginx/*` is often root/adm-only. Add your user to the `adm` group
where applicable, use sudo, or point `--source` at a readable copy/bundle.

## Diagnosis says "inconclusive"

That is the engine refusing to guess. Usual causes: the failure is outside
the time range (widen `--since`), key sources were unavailable (see the
SOURCES section), or the failure mode has no rule yet. The timeline still
shows the warnings/errors that were found. Consider filing an issue with a
redacted bundle: `whydidit bundle create --source ./logs --output incident.tar.gz`.

## Timestamps look shifted

Log lines without timezone information (Nginx error log, syslog, naive ISO)
are interpreted as local time on the machine running WhyDidIt. When
analyzing a bundle from another timezone, expect those lines to shift;
offset-aware formats (Nginx access, ISO with `Z`/`+06:00`, journal JSON)
are exact.

## Events truncated

Input hit `maxEvents`/`maxInputBytes`. Narrow the time range, target a
service (`--service`), or raise limits in config (see configuration.md) —
truncation is always flagged, and findings only use analyzed events.

## JSON output in scripts

`--json` keeps stdout purely machine-readable; progress goes to stderr and
only on a TTY. Exit codes: 0 ok, 1 runtime error, 2 usage error,
3 findings with `--fail-on-finding`.
