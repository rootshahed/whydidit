import { scoreConfidence } from "./confidence.js";
import {
  byType, independentSourceCount, recoveryEvidence, servicesOf,
  temporallyConsistent, totalOccurrences, withinWindow, type RuleContext,
} from "./correlation.js";
import type { DiagnosticEvent, Finding, RuleDefinition } from "./types.js";

export type { RuleContext };

type FindingDraft = Omit<Finding, "id">;

export interface Rule {
  definition: RuleDefinition;
  evaluate(ctx: RuleContext): FindingDraft[];
}

interface DraftParams {
  definition: RuleDefinition;
  title: string;
  suspectedCause: string;
  direct: boolean;
  supporting: DiagnosticEvent[];
  contradicting?: DiagnosticEvent[];
  temporalGroups?: DiagnosticEvent[][];
  likelyImpact: string;
  missingEvidence?: string[];
  competingHypotheses?: string[];
  limitations?: string[];
  extraNextChecks?: string[];
  extraRemediation?: string[];
}

function draft(ctx: RuleContext, p: DraftParams): FindingDraft {
  const supporting = [...new Map(p.supporting.map((e) => [e.id, e])).values()]
    .sort((a, b) => (a.timestamp ?? "9999").localeCompare(b.timestamp ?? "9999"));
  const contradicting = p.contradicting ?? recoveryEvidence(ctx, supporting);
  const groups = p.temporalGroups ?? [supporting];
  const confidence = scoreConfidence({
    direct: p.direct,
    independentSources: independentSourceCount(supporting),
    repetitions: totalOccurrences(supporting),
    temporalConsistency: temporallyConsistent(groups, ctx.windowMs),
    contradictions: contradicting.length,
    missingSources: (p.missingEvidence ?? []).length,
  });
  const times = supporting.map((e) => e.timestamp).filter((t): t is string => !!t).sort();
  const lastTimes = supporting.map((e) => e.lastSeen ?? e.timestamp).filter((t): t is string => !!t).sort();
  return {
    ruleId: p.definition.id,
    ruleVersion: p.definition.version,
    title: p.title,
    suspectedCause: p.suspectedCause,
    confidence,
    supportingEvidence: supporting.map((e) => e.id),
    contradictingEvidence: contradicting.map((e) => e.id),
    affectedServices: servicesOf(supporting),
    likelyImpact: p.likelyImpact,
    nextChecks: [...p.definition.nextChecks, ...(p.extraNextChecks ?? [])],
    remediation: [...p.definition.remediation, ...(p.extraRemediation ?? [])],
    missingEvidence: p.missingEvidence ?? [],
    competingHypotheses: p.competingHypotheses ?? [],
    limitations: p.limitations ?? [],
    firstEvidenceAt: times[0] ?? null,
    lastEvidenceAt: lastTimes[lastTimes.length - 1] ?? null,
  };
}

function def(
  id: string, title: string, category: string, description: string,
  nextChecks: string[], remediation: string[],
): RuleDefinition {
  return { id, version: "1.0.0", title, category, description, nextChecks, remediation };
}

function groupByService(events: DiagnosticEvent[]): Map<string, DiagnosticEvent[]> {
  const map = new Map<string, DiagnosticEvent[]>();
  for (const e of events) {
    const key = e.service ?? e.containerId ?? "unknown";
    const arr = map.get(key) ?? [];
    arr.push(e);
    map.set(key, arr);
  }
  return map;
}

function missing(ctx: RuleContext, kinds: string[], label: string): string[] {
  return kinds.some((k) => ctx.unavailableSources.includes(k)) ? [label] : [];
}

/* ------------------------------- Nginx ---------------------------------- */

const nginxUpstreamUnavailable: Rule = {
  definition: def(
    "nginx-upstream-unavailable", "Nginx upstream not accepting connections", "nginx",
    "Nginx reported connection refused to an upstream, usually with HTTP 502 responses, indicating the application behind Nginx was down, crashed, or listening elsewhere.",
    [
      "Check the upstream service status (systemctl status <service> / docker ps).",
      "Verify the upstream address and port in the Nginx config match where the app actually listens (ss -tlnp).",
      "Review the application startup logs around the first refusal.",
    ],
    [
      "Start or fix the upstream application; Nginx itself is reporting, not causing, the refusal.",
      "If the app moved ports, update the proxy_pass/upstream config and reload Nginx (nginx -t && systemctl reload nginx).",
    ],
  ),
  evaluate(ctx) {
    const refused = byType(ctx.events, "nginx.upstream_refused");
    if (refused.length === 0) return [];
    const http502 = withinWindow(byType(ctx.events, "http.502"), refused, ctx.windowMs);
    const appDown = withinWindow(
      byType(ctx.events, "systemd.service_failed", "docker.container_exit",
        "node.unhandled_exception", "node.unhandled_rejection",
        "app.connection_refused", "app.db_connection_failed"),
      refused, ctx.windowMs,
    );
    const upstreamKeys = [...new Set(refused.flatMap((e) => e.correlationKeys)
      .filter((k) => k.startsWith("upstream:"))
      .map((k) => k.slice("upstream:".length)))];
    return [draft(ctx, {
      definition: this.definition,
      title: "Nginx upstream failures (connection refused)",
      suspectedCause:
        `The upstream application${upstreamKeys.length ? ` at ${upstreamKeys.join(", ")}` : ""} was not accepting connections, so Nginx returned 502 Bad Gateway to clients.`,
      direct: true,
      supporting: [...refused, ...http502, ...appDown],
      temporalGroups: [refused, http502, appDown].filter((g) => g.length > 0),
      likelyImpact: "Requests proxied through Nginx fail with HTTP 502 while the upstream is down.",
      missingEvidence: [
        ...missing(ctx, ["journal", "systemd"], "No systemd/journal evidence was available to confirm why the upstream stopped."),
        ...(appDown.length === 0 ? ["No application crash/restart event was found near the refusals; the upstream may be misconfigured rather than crashed."] : []),
      ],
      competingHypotheses: appDown.length === 0
        ? ["The upstream address/port in the Nginx config may simply be wrong, with the app healthy elsewhere."]
        : ["A firewall or bind-address change could also refuse connections without the app crashing."],
    })];
  },
};

const nginxUpstreamTimeout: Rule = {
  definition: def(
    "nginx-upstream-timeout", "Nginx upstream timed out", "nginx",
    "Nginx waited for the upstream and gave up (usually HTTP 504), indicating a slow, hung, or overloaded application or a slow downstream dependency.",
    [
      "Check upstream latency and health directly (curl the upstream, bypassing Nginx).",
      "Look for slow queries, lock waits, or thread-pool exhaustion in the application at that time.",
      "Check host CPU/memory pressure during the timeout window.",
    ],
    [
      "Fix the upstream slowness first; only raise proxy_read_timeout if the workload legitimately needs longer.",
      "Add upstream health checks / circuit breaking so slow instances stop receiving traffic.",
    ],
  ),
  evaluate(ctx) {
    const timeouts = byType(ctx.events, "nginx.upstream_timeout");
    if (timeouts.length === 0) return [];
    const http504 = withinWindow(byType(ctx.events, "http.504"), timeouts, ctx.windowMs);
    const pressure = withinWindow(
      byType(ctx.events, "host.memory_pressure", "host.cpu_saturation", "app.db_connection_failed", "app.timeout"),
      timeouts, ctx.windowMs,
    );
    return [draft(ctx, {
      definition: this.definition,
      title: "Nginx upstream timeouts (504)",
      suspectedCause: "The upstream application accepted connections but did not respond in time, so Nginx returned 504 Gateway Timeout.",
      direct: true,
      supporting: [...timeouts, ...http504, ...pressure],
      temporalGroups: [timeouts, http504, pressure].filter((g) => g.length > 0),
      likelyImpact: "Slow or failed requests (HTTP 504) for proxied routes; possible cascading retries.",
      competingHypotheses: [
        "A slow downstream dependency (database/API) may be the real bottleneck rather than the app itself.",
        "Timeouts set too low for a legitimately slow endpoint can produce the same signature.",
      ],
    })];
  },
};

const nginxUpstreamClosed: Rule = {
  definition: def(
    "nginx-upstream-closed", "Upstream closed connection prematurely", "nginx",
    "The upstream accepted a connection then closed/reset it mid-response, typical of an application crash, worker kill, or restart during request handling.",
    [
      "Check whether the application restarted or a worker was killed at that timestamp.",
      "Inspect application logs for crashes/OOM around the resets.",
    ],
    [
      "Fix the application crash or worker termination; consider graceful shutdown draining so restarts do not cut in-flight requests.",
    ],
  ),
  evaluate(ctx) {
    const closed = byType(ctx.events, "nginx.upstream_closed");
    if (closed.length === 0) return [];
    const crashes = withinWindow(
      byType(ctx.events, "systemd.service_failed", "systemd.service_restart",
        "docker.container_exit", "host.oom_kill", "node.unhandled_exception"),
      closed, ctx.windowMs,
    );
    return [draft(ctx, {
      definition: this.definition,
      title: "Upstream prematurely closed connections",
      suspectedCause: "The upstream process closed or reset connections mid-response, consistent with a crash, kill, or restart during request handling.",
      direct: true,
      supporting: [...closed, ...crashes],
      temporalGroups: [closed, crashes].filter((g) => g.length > 0),
      likelyImpact: "Intermittent HTTP 502 responses, especially under load or during deploys/restarts.",
    })];
  },
};

const nginxDns: Rule = {
  definition: def(
    "nginx-dns-failure", "Nginx could not resolve upstream host", "nginx",
    "Nginx failed to resolve an upstream hostname, pointing at DNS configuration or a missing resolver directive.",
    [
      "Resolve the upstream hostname manually (getent hosts <name> / dig <name>).",
      "Check the resolver directive and /etc/resolv.conf on the Nginx host.",
    ],
    [
      "Fix DNS/resolver configuration, or use a resolvable upstream name; reload Nginx after config changes.",
    ],
  ),
  evaluate(ctx) {
    const dns = byType(ctx.events, "nginx.dns_failure");
    if (dns.length === 0) return [];
    return [draft(ctx, {
      definition: this.definition,
      title: "Nginx upstream DNS resolution failure",
      suspectedCause: "Nginx could not resolve the upstream hostname, so it had nowhere to proxy requests.",
      direct: true,
      supporting: dns,
      likelyImpact: "HTTP 502 for routes using that upstream until DNS resolution works.",
    })];
  },
};

const nginxPermission: Rule = {
  definition: def(
    "nginx-file-permission", "Nginx file permission / missing file errors", "nginx",
    "Nginx could not open files due to permissions or missing paths, typically after a deploy changed ownership or document root.",
    [
      "Check ownership/permissions on the document root and every parent directory (namei -l <path>).",
      "Verify the configured root/alias path exists after the last deploy.",
    ],
    [
      "Restore correct ownership/permissions for the Nginx worker user; avoid world-writable fixes.",
    ],
  ),
  evaluate(ctx) {
    const perm = byType(ctx.events, "nginx.permission");
    const notFound = byType(ctx.events, "nginx.not_found");
    if (perm.length === 0 && totalOccurrences(notFound) < 5) return [];
    const supporting = [...perm, ...notFound];
    return [draft(ctx, {
      definition: this.definition,
      title: perm.length ? "Nginx permission denied opening files" : "Nginx repeatedly missing files",
      suspectedCause: perm.length
        ? "The Nginx worker could not read files it is configured to serve (permission denied)."
        : "Nginx repeatedly looked for files that do not exist, suggesting a wrong document root or incomplete deploy.",
      direct: perm.length > 0,
      supporting,
      likelyImpact: "HTTP 403/404 responses for affected paths.",
    })];
  },
};

const http5xxSpike: Rule = {
  definition: def(
    "http-5xx-spike", "Repeated HTTP 5xx responses", "http",
    "Access logs show repeated server errors without a more specific upstream signature in the available evidence.",
    [
      "Correlate the 5xx timestamps with application and system logs.",
      "Check whether errors concentrate on one route, upstream, or deploy.",
    ],
    ["Fix the underlying application/upstream error identified from correlated logs."],
  ),
  evaluate(ctx) {
    // Only when no specific nginx rule already explains the 5xx.
    const specific = byType(ctx.events,
      "nginx.upstream_refused", "nginx.upstream_timeout", "nginx.upstream_closed");
    if (specific.length > 0) return [];
    const errors = byType(ctx.events, "http.502", "http.504", "http.5xx");
    if (totalOccurrences(errors) < 5) return [];
    return [draft(ctx, {
      definition: this.definition,
      title: "Repeated HTTP 5xx responses",
      suspectedCause: "Clients received repeated server errors; the available logs do not include a specific upstream error signature.",
      direct: false,
      supporting: errors.slice(0, 10),
      likelyImpact: "Failing requests for affected routes.",
      missingEvidence: ["No Nginx error-log or application evidence was available to explain the 5xx responses."],
    })];
  },
};

/* ------------------------------ systemd --------------------------------- */

const systemdRestartLoop: Rule = {
  definition: def(
    "systemd-restart-loop", "systemd service restart loop", "systemd",
    "A service restarted repeatedly in a short window, indicating it crashes or exits immediately after starting.",
    [
      "Run the service command manually (or check journalctl -u <service> -n 100) to see the startup error.",
      "Check for missing config, environment variables, files, or port conflicts.",
      "Review Restart=/RestartSec= policy so a broken service does not spin.",
    ],
    [
      "Fix the startup failure; the restart loop is a symptom, not the cause.",
      "Consider StartLimitBurst/StartLimitIntervalSec to stop crash-looping a broken unit.",
    ],
  ),
  evaluate(ctx) {
    const restarts = byType(ctx.events, "systemd.service_restart");
    const failures = byType(ctx.events, "systemd.service_failed");
    const findings: FindingDraft[] = [];
    const services = new Set([...servicesOf(restarts), ...servicesOf(failures)]);
    for (const service of services) {
      const svcRestarts = restarts.filter((e) => e.service === service);
      const svcFailures = failures.filter((e) => e.service === service);
      const restartCount = totalOccurrences(svcRestarts);
      const failureCount = totalOccurrences(svcFailures);
      if (restartCount < 3 && !(restartCount >= 2 && failureCount >= 2)) continue;
      const causes = withinWindow(
        ctx.events.filter((e) =>
          ["node.unhandled_exception", "node.unhandled_rejection", "node.missing_env",
           "app.port_in_use", "app.db_connection_failed", "systemd.missing_executable",
           "systemd.timeout", "systemd.dependency_failed", "host.oom_kill"]
            .includes(e.eventType)),
        [...svcRestarts, ...svcFailures], ctx.windowMs,
      );
      findings.push(draft(ctx, {
        definition: this.definition,
        title: `${service} is restart-looping`,
        suspectedCause: `${service} restarted ${restartCount} time(s) with ${failureCount} failure(s) in the window; it appears to exit or crash shortly after each start.`,
        direct: true,
        supporting: [...svcRestarts, ...svcFailures, ...causes],
        temporalGroups: [svcRestarts, svcFailures, causes].filter((g) => g.length > 0),
        likelyImpact: `Service ${service} is effectively unavailable or flapping.`,
        competingHypotheses: causes.length === 0
          ? ["The underlying startup error is not in the collected evidence; it may be in application logs outside the journal."]
          : [],
      }));
    }
    return findings;
  },
};

const systemdServiceFailed: Rule = {
  definition: def(
    "systemd-service-failed", "systemd service failed to start/run", "systemd",
    "A unit entered the failed state, with exit code/signal, missing executable, dependency, or timeout evidence where available.",
    [
      "Inspect systemctl status <service> and journalctl -u <service> for the exit code and last output.",
      "Verify ExecStart path, working directory, user, and environment files exist.",
    ],
    ["Fix the reported startup error, then systemctl reset-failed && systemctl start <service>."],
  ),
  evaluate(ctx) {
    // Restart-loop rule covers repeated failures; this covers single/clear failures
    // and specific start errors (missing exec, dependency, timeout).
    const specific = byType(ctx.events,
      "systemd.missing_executable", "systemd.dependency_failed", "systemd.timeout");
    const failures = byType(ctx.events, "systemd.service_failed");
    const findings: FindingDraft[] = [];
    for (const [service, svcSpecific] of groupByService(specific)) {
      const svcFailures = failures.filter((e) => e.service === service);
      const kinds = [...new Set(svcSpecific.map((e) => e.eventType))];
      const cause = kinds.includes("systemd.missing_executable")
        ? `${service} could not execute its configured command (missing file or bad permissions).`
        : kinds.includes("systemd.dependency_failed")
          ? `${service} failed because a unit it depends on failed.`
          : `${service} timed out during startup/shutdown.`;
      findings.push(draft(ctx, {
        definition: this.definition,
        title: `${service} failed to start`,
        suspectedCause: cause,
        direct: true,
        supporting: [...svcSpecific, ...svcFailures],
        temporalGroups: [svcSpecific, svcFailures].filter((g) => g.length > 0),
        likelyImpact: `Service ${service} is down.`,
      }));
    }
    if (specific.length === 0) {
      for (const [service, svcFailures] of groupByService(failures)) {
        if (totalOccurrences(svcFailures) >= 3) continue; // restart loop territory
        const exitInfo = svcFailures.find((e) => e.metadata.exitCode !== undefined);
        findings.push(draft(ctx, {
          definition: this.definition,
          title: `${service} entered failed state`,
          suspectedCause: `${service} failed${exitInfo ? ` with exit code ${exitInfo.metadata.exitCode}` : ""}; see evidence for the unit's last output.`,
          direct: true,
          supporting: svcFailures,
          likelyImpact: `Service ${service} is down until restarted successfully.`,
          missingEvidence: ["Application-level logs may explain the exit better than the journal alone."],
        }));
      }
    }
    return findings;
  },
};

/* ------------------------------- Docker --------------------------------- */

const dockerOom: Rule = {
  definition: def(
    "docker-oom-killed", "Docker container OOM-killed", "docker",
    "Docker reports the container was killed for exceeding its memory limit (OOMKilled), or kernel OOM evidence aligns with the container exit.",
    [
      "Compare the container memory limit with actual usage (docker stats, application metrics).",
      "Check for memory leaks or sudden load spikes before the kill.",
    ],
    [
      "Fix memory growth or right-size the limit based on measured usage; raising limits blindly can OOM the host.",
    ],
  ),
  evaluate(ctx) {
    const oom = byType(ctx.events, "docker.oom_killed");
    if (oom.length === 0) return [];
    const exits = withinWindow(byType(ctx.events, "docker.container_exit"), oom, ctx.windowMs);
    const hostOom = withinWindow(byType(ctx.events, "host.oom_kill"), oom, ctx.windowMs);
    const impact = withinWindow(
      byType(ctx.events, "nginx.upstream_refused", "http.502"), oom, ctx.windowMs,
    );
    return [draft(ctx, {
      definition: this.definition,
      title: "Container was OOM-killed",
      suspectedCause: "The container exceeded its memory limit and was killed by the kernel cgroup OOM killer.",
      direct: true,
      supporting: [...oom, ...exits, ...hostOom, ...impact],
      temporalGroups: [oom, exits, hostOom, impact].filter((g) => g.length > 0),
      likelyImpact: "Container terminated abruptly (exit 137); in-flight work lost until restart.",
    })];
  },
};

const dockerExit: Rule = {
  definition: def(
    "docker-container-exit", "Docker container exited unexpectedly", "docker",
    "A container exited with a non-zero code, restarted repeatedly, or became unhealthy.",
    [
      "Inspect docker logs <container> --tail 200 and docker inspect for exit code/state.",
      "Check image/config changes, env vars, and mounted files from the last deploy.",
    ],
    ["Fix the application/config error causing the exit; verify restart policy matches intent."],
  ),
  evaluate(ctx) {
    const exits = byType(ctx.events, "docker.container_exit");
    const unhealthy = byType(ctx.events, "docker.health_unhealthy");
    if (exits.length === 0 && unhealthy.length === 0) return [];
    if (byType(ctx.events, "docker.oom_killed").length > 0 && unhealthy.length === 0) return [];
    const appErrors = withinWindow(
      byType(ctx.events, "node.unhandled_exception", "node.unhandled_rejection",
        "node.missing_env", "app.db_connection_failed", "app.port_in_use"),
      [...exits, ...unhealthy], ctx.windowMs,
    );
    const codes = [...new Set(exits.map((e) => e.metadata.exitCode).filter((c) => c !== undefined))];
    return [draft(ctx, {
      definition: this.definition,
      title: unhealthy.length && exits.length === 0
        ? "Container health check failing"
        : "Container exited unexpectedly",
      suspectedCause: exits.length
        ? `The container exited${codes.length ? ` with code ${codes.join(", ")}` : ""}${totalOccurrences(exits) > 1 ? ` (${totalOccurrences(exits)} exits)` : ""}.`
        : "The container is running but its health check reports unhealthy.",
      direct: true,
      supporting: [...exits, ...unhealthy, ...appErrors],
      temporalGroups: [[...exits, ...unhealthy], appErrors].filter((g) => g.length > 0),
      likelyImpact: "Containerised service unavailable or flapping.",
      competingHypotheses: codes.includes(137)
        ? ["Exit 137 means SIGKILL — often OOM, but no OOMKilled evidence was collected, so do not assume it."]
        : [],
    })];
  },
};

/* --------------------------- Node / application -------------------------- */

function appRule(
  definition: RuleDefinition, types: string[], cause: (svc: string) => string,
  impact: string, direct = true,
): Rule {
  return {
    definition,
    evaluate(ctx) {
      const events = byType(ctx.events, ...types);
      if (events.length === 0) return [];
      return [...groupByService(events).entries()].map(([service, svcEvents]) => {
        const restarts = withinWindow(
          byType(ctx.events, "systemd.service_restart", "systemd.service_failed", "docker.container_exit"),
          svcEvents, ctx.windowMs,
        );
        return draft(ctx, {
          definition,
          title: definition.title,
          suspectedCause: cause(service),
          direct,
          supporting: [...svcEvents, ...restarts],
          temporalGroups: [svcEvents, restarts].filter((g) => g.length > 0),
          likelyImpact: impact,
        });
      });
    },
  };
}

const nodeCrash = appRule(
  def("node-unhandled-exception", "Unhandled exception / rejection crashed the app", "node",
    "Application logs show an uncaught exception or unhandled promise rejection, which terminates Node.js by default.",
    [
      "Read the stack trace in the evidence and find the throwing code path.",
      "Check whether the crash correlates with a deploy or specific input.",
    ],
    [
      "Fix the throwing code path; add top-level handlers only as a safety net, not a substitute for fixing the bug.",
    ]),
  ["node.unhandled_exception", "node.unhandled_rejection"],
  (svc) => `${svc} crashed on an unhandled exception/rejection.`,
  "Process exits; requests fail until the supervisor restarts it.",
);

const nodeMissingEnv = appRule(
  def("node-missing-env", "Missing environment variable", "node",
    "The application failed because a required environment variable was not set.",
    [
      "Compare the service environment (systemd EnvironmentFile, docker env, .env) with documented requirements — check names, not secret values.",
      "Confirm the variable is set for the service user/context that actually runs the app.",
    ],
    ["Set the missing variable in the service configuration and restart the service."],
  ),
  ["node.missing_env"],
  (svc) => `${svc} failed to start because a required environment variable is missing.`,
  "Application does not start (or starts degraded) until configuration is fixed.",
);

const dbConnection = appRule(
  def("database-connection-failure", "Database connection failure", "application",
    "The application could not connect to its database/cache, causing request failures or startup failure.",
    [
      "Check the database service/container status and whether it accepts connections.",
      "Verify host, port, credentials (names only), and network/firewall path from the app host.",
      "Look for database restarts, connection-limit exhaustion, or disk-full on the DB host.",
    ],
    [
      "Restore database availability or fix connection configuration; add retry/backoff so brief DB outages do not crash the app.",
    ]),
  ["app.db_connection_failed"],
  (svc) => `${svc} could not connect to its database/cache dependency.`,
  "Requests needing the database fail; app may crash-loop if it requires DB at startup.",
);

const portInUse = appRule(
  def("port-already-in-use", "Port already in use (EADDRINUSE)", "application",
    "The application tried to bind a port that another process already holds — often an old instance that never stopped.",
    [
      "Find the process holding the port (ss -tlnp | grep <port>).",
      "Check for duplicate service instances or a stale process from a previous deploy.",
    ],
    ["Stop the conflicting process or change the configured port; ensure only one supervisor owns the app."],
  ),
  ["app.port_in_use"],
  (svc) => `${svc} failed to bind its port because another process is already listening on it.`,
  "Application cannot start; the old process may be serving stale code.",
);

const networkFailure = appRule(
  def("network-connectivity-failure", "DNS / network connectivity failure", "network",
    "Name resolution or network reachability failed for a dependency the application needs.",
    [
      "Test resolution/connectivity from the host (getent hosts, curl the dependency).",
      "Check /etc/resolv.conf, firewall, and cloud security groups.",
    ],
    ["Restore DNS/network path; add timeouts/retries so dependency outages degrade gracefully."],
  ),
  ["network.dns_failure", "network.unreachable"],
  (svc) => `${svc} hit DNS or network reachability failures talking to a dependency.`,
  "Dependency calls fail; user-facing errors depend on how the app handles them.",
);

/* -------------------------------- Host ---------------------------------- */

const diskExhaustion: Rule = {
  definition: def(
    "disk-exhaustion", "Disk or inode exhaustion", "host",
    "Writes failed with ENOSPC, or filesystem/inode usage is at/near 100%, breaking logs, databases, uploads, and temp files.",
    [
      "Inspect capacity and inodes before deleting anything (df -h, df -i, du -xhd1 /var).",
      "Find what grew: logs, Docker images/volumes, backups, database files.",
    ],
    [
      "Free space safely (rotate/compress logs, prune unused Docker data after review), then add monitoring/alerts and log rotation.",
      "Deleting files is destructive — review each target manually; WhyDidIt never deletes anything.",
    ],
  ),
  evaluate(ctx) {
    const disk = byType(ctx.events, "host.disk_full");
    const inode = byType(ctx.events, "host.inode_full");
    if (disk.length === 0 && inode.length === 0) return [];
    const appErrors = withinWindow(
      ctx.events.filter((e) => e.severity === "error" || e.severity === "critical"),
      [...disk, ...inode], ctx.windowMs,
    ).filter((e) => ![...disk, ...inode].includes(e)).slice(0, 5);
    return [draft(ctx, {
      definition: this.definition,
      title: inode.length && disk.length === 0 ? "Inode exhaustion" : "Disk exhaustion",
      suspectedCause: inode.length && disk.length === 0
        ? "The filesystem ran out of inodes, so new files cannot be created even though bytes remain."
        : "The filesystem filled up, so writes (logs, database, uploads, temp files) started failing.",
      direct: true,
      supporting: [...disk, ...inode, ...appErrors],
      temporalGroups: [[...disk, ...inode], appErrors].filter((g) => g.length > 0),
      likelyImpact: "Write failures across services; databases and logging are often first to break.",
    })];
  },
};

const hostOom: Rule = {
  definition: def(
    "host-oom-kill", "Kernel OOM killer terminated a process", "host",
    "Kernel evidence shows the OOM killer terminated a process due to host memory exhaustion.",
    [
      "Identify the killed process and its memory growth (journalctl -k, application metrics).",
      "Check total host memory vs the sum of service/container limits.",
    ],
    [
      "Reduce memory usage or add RAM/swap deliberately; set per-service limits so one process cannot starve the host.",
    ],
  ),
  evaluate(ctx) {
    const oom = byType(ctx.events, "host.oom_kill");
    if (oom.length === 0) return [];
    if (byType(ctx.events, "docker.oom_killed").length > 0) return []; // docker rule owns it
    const deaths = withinWindow(
      byType(ctx.events, "systemd.service_failed", "docker.container_exit"),
      oom, ctx.windowMs,
    );
    return [draft(ctx, {
      definition: this.definition,
      title: "Kernel OOM killer terminated a process",
      suspectedCause: "The host ran out of memory and the kernel OOM killer terminated a process.",
      direct: true,
      supporting: [...oom, ...deaths],
      temporalGroups: [oom, deaths].filter((g) => g.length > 0),
      likelyImpact: "Killed service down until restart; possible data loss for in-flight work.",
    })];
  },
};

const memoryPressure: Rule = {
  definition: def(
    "host-memory-pressure", "Host memory pressure", "host",
    "Available memory is critically low, which can cause swapping, latency, and eventual OOM kills.",
    [
      "Check top memory consumers (ps aux --sort=-%mem) and container limits.",
      "Look for leaks: steadily growing RSS over time.",
    ],
    ["Reduce memory footprint or add capacity before it becomes an OOM kill."],
  ),
  evaluate(ctx) {
    const pressure = byType(ctx.events, "host.memory_pressure");
    if (pressure.length === 0) return [];
    if (byType(ctx.events, "host.oom_kill", "docker.oom_killed").length > 0) return [];
    return [draft(ctx, {
      definition: this.definition,
      title: "Host memory pressure",
      suspectedCause: "Available memory is critically low; the host is at risk of swapping heavily or OOM-killing processes.",
      direct: false,
      supporting: pressure,
      likelyImpact: "Latency, swapping, and possible OOM kills if pressure grows.",
      limitations: ["Memory was sampled at diagnosis time; it may not reflect memory during the incident."],
    })];
  },
};

const readonlyFs: Rule = {
  definition: def(
    "filesystem-readonly", "Filesystem became read-only", "host",
    "Writes failed because the filesystem is read-only — often the kernel remounting after I/O errors.",
    [
      "Check kernel logs for disk/I/O errors (journalctl -k) and SMART/health of the volume.",
      "Verify mount options and whether a snapshot/backup froze the filesystem.",
    ],
    [
      "Fix the underlying storage problem first; remounting read-write without fixing I/O errors risks corruption. This is a manual, reviewed operation.",
    ],
  ),
  evaluate(ctx) {
    const ro = byType(ctx.events, "host.readonly_fs");
    if (ro.length === 0) return [];
    return [draft(ctx, {
      definition: this.definition,
      title: "Filesystem is read-only",
      suspectedCause: "The filesystem rejected writes as read-only, commonly after kernel I/O errors or a storage failure.",
      direct: true,
      supporting: ro,
      likelyImpact: "All writes fail: logs, database, uploads, sessions.",
    })];
  },
};

const deploymentFailure: Rule = {
  definition: def(
    "deployment-followed-by-failure", "Failure began after a deployment", "deployment",
    "Service failures started shortly after a recorded deployment event. Temporal proximity alone does not prove the deploy caused it, but it is the first thing to check.",
    [
      "Diff what the deployment changed: code, config, environment, migrations, image tag.",
      "Check whether failures affect only the deployed service or everything on the host.",
    ],
    [
      "Roll back or hotfix the deployment if the change correlates; verify with error rates after rollback.",
    ],
  ),
  evaluate(ctx) {
    const deploys = byType(ctx.events, "deployment.event");
    if (deploys.length === 0) return [];
    const failures = ctx.events.filter((e) =>
      ["systemd.service_failed", "docker.container_exit", "node.unhandled_exception",
       "nginx.upstream_refused", "http.502", "http.5xx"].includes(e.eventType));
    const after = failures.filter((f) => {
      const ft = f.timestamp ? Date.parse(f.timestamp) : null;
      if (ft === null) return false;
      return deploys.some((d) => {
        const dt = d.timestamp ? Date.parse(d.timestamp) : null;
        return dt !== null && ft >= dt && ft - dt <= ctx.windowMs * 3;
      });
    });
    if (after.length === 0) return [];
    return [draft(ctx, {
      definition: this.definition,
      title: "Failures began shortly after a deployment",
      suspectedCause: "Failures started within the correlation window after a deployment event; the deployment is a prime suspect, not a proven cause.",
      direct: false,
      supporting: [...deploys, ...after.slice(0, 8)],
      temporalGroups: [deploys, after],
      likelyImpact: "Depends on the failing service; see the specific failure findings.",
      limitations: ["Correlation in time is not causation; host or dependency failures can coincide with deploys."],
    })];
  },
};

export const RULES: Rule[] = [
  nginxUpstreamUnavailable,
  nginxUpstreamTimeout,
  nginxUpstreamClosed,
  nginxDns,
  nginxPermission,
  http5xxSpike,
  systemdRestartLoop,
  systemdServiceFailed,
  dockerOom,
  dockerExit,
  nodeCrash,
  nodeMissingEnv,
  dbConnection,
  portInUse,
  networkFailure,
  diskExhaustion,
  hostOom,
  memoryPressure,
  readonlyFs,
  deploymentFailure,
];

export function runRules(ctx: RuleContext): Finding[] {
  const drafts: FindingDraft[] = [];
  for (const rule of RULES) {
    try {
      drafts.push(...rule.evaluate(ctx));
    } catch {
      // A broken rule must never take down the whole diagnosis.
    }
  }
  drafts.sort((a, b) =>
    b.confidence.score - a.confidence.score
    || (a.firstEvidenceAt ?? "").localeCompare(b.firstEvidenceAt ?? ""));
  return drafts.map((d, i) => ({ id: `F-${String(i + 1).padStart(3, "0")}`, ...d }));
}
