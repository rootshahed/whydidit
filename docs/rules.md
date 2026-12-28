# Diagnostic rules

WhyDidIt ships 20 deterministic rules. Each rule is versioned; findings cite the rule id and version that produced them. Run `whydidit rules list` or `whydidit rules show <id>` for the same information from the binary.

## `nginx-upstream-unavailable` v1.0.0 [nginx]

**Nginx upstream not accepting connections**

Nginx reported connection refused to an upstream, usually with HTTP 502 responses, indicating the application behind Nginx was down, crashed, or listening elsewhere.

What to check next:

1. Check the upstream service status (systemctl status <service> / docker ps).
2. Verify the upstream address and port in the Nginx config match where the app actually listens (ss -tlnp).
3. Review the application startup logs around the first refusal.

Possible fixes (review before running anything):

- Start or fix the upstream application; Nginx itself is reporting, not causing, the refusal.
- If the app moved ports, update the proxy_pass/upstream config and reload Nginx (nginx -t && systemctl reload nginx).

## `nginx-upstream-timeout` v1.0.0 [nginx]

**Nginx upstream timed out**

Nginx waited for the upstream and gave up (usually HTTP 504), indicating a slow, hung, or overloaded application or a slow downstream dependency.

What to check next:

1. Check upstream latency and health directly (curl the upstream, bypassing Nginx).
2. Look for slow queries, lock waits, or thread-pool exhaustion in the application at that time.
3. Check host CPU/memory pressure during the timeout window.

Possible fixes (review before running anything):

- Fix the upstream slowness first; only raise proxy_read_timeout if the workload legitimately needs longer.
- Add upstream health checks / circuit breaking so slow instances stop receiving traffic.

## `nginx-upstream-closed` v1.0.0 [nginx]

**Upstream closed connection prematurely**

The upstream accepted a connection then closed/reset it mid-response, typical of an application crash, worker kill, or restart during request handling.

What to check next:

1. Check whether the application restarted or a worker was killed at that timestamp.
2. Inspect application logs for crashes/OOM around the resets.

Possible fixes (review before running anything):

- Fix the application crash or worker termination; consider graceful shutdown draining so restarts do not cut in-flight requests.

## `nginx-dns-failure` v1.0.0 [nginx]

**Nginx could not resolve upstream host**

Nginx failed to resolve an upstream hostname, pointing at DNS configuration or a missing resolver directive.

What to check next:

1. Resolve the upstream hostname manually (getent hosts <name> / dig <name>).
2. Check the resolver directive and /etc/resolv.conf on the Nginx host.

Possible fixes (review before running anything):

- Fix DNS/resolver configuration, or use a resolvable upstream name; reload Nginx after config changes.

## `nginx-file-permission` v1.0.0 [nginx]

**Nginx file permission / missing file errors**

Nginx could not open files due to permissions or missing paths, typically after a deploy changed ownership or document root.

What to check next:

1. Check ownership/permissions on the document root and every parent directory (namei -l <path>).
2. Verify the configured root/alias path exists after the last deploy.

Possible fixes (review before running anything):

- Restore correct ownership/permissions for the Nginx worker user; avoid world-writable fixes.

## `http-5xx-spike` v1.0.0 [http]

**Repeated HTTP 5xx responses**

Access logs show repeated server errors without a more specific upstream signature in the available evidence.

What to check next:

1. Correlate the 5xx timestamps with application and system logs.
2. Check whether errors concentrate on one route, upstream, or deploy.

Possible fixes (review before running anything):

- Fix the underlying application/upstream error identified from correlated logs.

## `systemd-restart-loop` v1.0.0 [systemd]

**systemd service restart loop**

A service restarted repeatedly in a short window, indicating it crashes or exits immediately after starting.

What to check next:

1. Run the service command manually (or check journalctl -u <service> -n 100) to see the startup error.
2. Check for missing config, environment variables, files, or port conflicts.
3. Review Restart=/RestartSec= policy so a broken service does not spin.

Possible fixes (review before running anything):

- Fix the startup failure; the restart loop is a symptom, not the cause.
- Consider StartLimitBurst/StartLimitIntervalSec to stop crash-looping a broken unit.

## `systemd-service-failed` v1.0.0 [systemd]

**systemd service failed to start/run**

A unit entered the failed state, with exit code/signal, missing executable, dependency, or timeout evidence where available.

What to check next:

1. Inspect systemctl status <service> and journalctl -u <service> for the exit code and last output.
2. Verify ExecStart path, working directory, user, and environment files exist.

Possible fixes (review before running anything):

- Fix the reported startup error, then systemctl reset-failed && systemctl start <service>.

## `docker-oom-killed` v1.0.0 [docker]

**Docker container OOM-killed**

Docker reports the container was killed for exceeding its memory limit (OOMKilled), or kernel OOM evidence aligns with the container exit.

What to check next:

1. Compare the container memory limit with actual usage (docker stats, application metrics).
2. Check for memory leaks or sudden load spikes before the kill.

Possible fixes (review before running anything):

- Fix memory growth or right-size the limit based on measured usage; raising limits blindly can OOM the host.

## `docker-container-exit` v1.0.0 [docker]

**Docker container exited unexpectedly**

A container exited with a non-zero code, restarted repeatedly, or became unhealthy.

What to check next:

1. Inspect docker logs <container> --tail 200 and docker inspect for exit code/state.
2. Check image/config changes, env vars, and mounted files from the last deploy.

Possible fixes (review before running anything):

- Fix the application/config error causing the exit; verify restart policy matches intent.

## `node-unhandled-exception` v1.0.0 [node]

**Unhandled exception / rejection crashed the app**

Application logs show an uncaught exception or unhandled promise rejection, which terminates Node.js by default.

What to check next:

1. Read the stack trace in the evidence and find the throwing code path.
2. Check whether the crash correlates with a deploy or specific input.

Possible fixes (review before running anything):

- Fix the throwing code path; add top-level handlers only as a safety net, not a substitute for fixing the bug.

## `node-missing-env` v1.0.0 [node]

**Missing environment variable**

The application failed because a required environment variable was not set.

What to check next:

1. Compare the service environment (systemd EnvironmentFile, docker env, .env) with documented requirements — check names, not secret values.
2. Confirm the variable is set for the service user/context that actually runs the app.

Possible fixes (review before running anything):

- Set the missing variable in the service configuration and restart the service.

## `database-connection-failure` v1.0.0 [application]

**Database connection failure**

The application could not connect to its database/cache, causing request failures or startup failure.

What to check next:

1. Check the database service/container status and whether it accepts connections.
2. Verify host, port, credentials (names only), and network/firewall path from the app host.
3. Look for database restarts, connection-limit exhaustion, or disk-full on the DB host.

Possible fixes (review before running anything):

- Restore database availability or fix connection configuration; add retry/backoff so brief DB outages do not crash the app.

## `port-already-in-use` v1.0.0 [application]

**Port already in use (EADDRINUSE)**

The application tried to bind a port that another process already holds — often an old instance that never stopped.

What to check next:

1. Find the process holding the port (ss -tlnp | grep <port>).
2. Check for duplicate service instances or a stale process from a previous deploy.

Possible fixes (review before running anything):

- Stop the conflicting process or change the configured port; ensure only one supervisor owns the app.

## `network-connectivity-failure` v1.0.0 [network]

**DNS / network connectivity failure**

Name resolution or network reachability failed for a dependency the application needs.

What to check next:

1. Test resolution/connectivity from the host (getent hosts, curl the dependency).
2. Check /etc/resolv.conf, firewall, and cloud security groups.

Possible fixes (review before running anything):

- Restore DNS/network path; add timeouts/retries so dependency outages degrade gracefully.

## `disk-exhaustion` v1.0.0 [host]

**Disk or inode exhaustion**

Writes failed with ENOSPC, or filesystem/inode usage is at/near 100%, breaking logs, databases, uploads, and temp files.

What to check next:

1. Inspect capacity and inodes before deleting anything (df -h, df -i, du -xhd1 /var).
2. Find what grew: logs, Docker images/volumes, backups, database files.

Possible fixes (review before running anything):

- Free space safely (rotate/compress logs, prune unused Docker data after review), then add monitoring/alerts and log rotation.
- Deleting files is destructive — review each target manually; WhyDidIt never deletes anything.

## `host-oom-kill` v1.0.0 [host]

**Kernel OOM killer terminated a process**

Kernel evidence shows the OOM killer terminated a process due to host memory exhaustion.

What to check next:

1. Identify the killed process and its memory growth (journalctl -k, application metrics).
2. Check total host memory vs the sum of service/container limits.

Possible fixes (review before running anything):

- Reduce memory usage or add RAM/swap deliberately; set per-service limits so one process cannot starve the host.

## `host-memory-pressure` v1.0.0 [host]

**Host memory pressure**

Available memory is critically low, which can cause swapping, latency, and eventual OOM kills.

What to check next:

1. Check top memory consumers (ps aux --sort=-%mem) and container limits.
2. Look for leaks: steadily growing RSS over time.

Possible fixes (review before running anything):

- Reduce memory footprint or add capacity before it becomes an OOM kill.

## `filesystem-readonly` v1.0.0 [host]

**Filesystem became read-only**

Writes failed because the filesystem is read-only — often the kernel remounting after I/O errors.

What to check next:

1. Check kernel logs for disk/I/O errors (journalctl -k) and SMART/health of the volume.
2. Verify mount options and whether a snapshot/backup froze the filesystem.

Possible fixes (review before running anything):

- Fix the underlying storage problem first; remounting read-write without fixing I/O errors risks corruption. This is a manual, reviewed operation.

## `deployment-followed-by-failure` v1.0.0 [deployment]

**Failure began after a deployment**

Service failures started shortly after a recorded deployment event. Temporal proximity alone does not prove the deploy caused it, but it is the first thing to check.

What to check next:

1. Diff what the deployment changed: code, config, environment, migrations, image tag.
2. Check whether failures affect only the deployed service or everything on the host.

Possible fixes (review before running anything):

- Roll back or hotfix the deployment if the change correlates; verify with error rates after rollback.
