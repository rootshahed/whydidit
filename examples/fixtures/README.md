# Fixture scenarios

Sanitized, synthetic log sets used by the test suite and the README example.
Each directory is a self-contained incident:

| Fixture | Scenario | Expected top finding |
| --- | --- | --- |
| `nginx-502` | App died on a DB connection refusal; Nginx 502s | `nginx-upstream-unavailable` (high) |
| `systemd-crash-loop` | Service restart-loops on EADDRINUSE | `systemd-restart-loop` |
| `docker-oom` | Container OOM-killed, Nginx refused upstream | `docker-oom-killed` |
| `node-db-failure` | Node app cannot connect to its database | `database-connection-failure` |
| `disk-full` | ENOSPC across app, worker, PostgreSQL | `disk-exhaustion` |
| `unrelated-incident` | Old disk/DB errors near a brief 502 that recovered | Low-confidence hypothesis + contradicting evidence; unrelated errors are not merged |
| `insufficient-evidence` | One vague error line | Inconclusive, no fabricated cause |

Try any of them:

```bash
whydidit diagnose --source examples/fixtures/nginx-502
whydidit diagnose --source examples/fixtures/unrelated-incident
```
