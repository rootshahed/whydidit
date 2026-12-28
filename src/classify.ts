import type { Severity } from "./types.js";

export interface Classification {
  eventType: string;
  severity: Severity;
  correlationKeys: string[];
  metadata: Record<string, string | number | boolean | null>;
}

interface Pattern {
  eventType: string;
  severity: Severity;
  re: RegExp;
}

/** Ordered: most specific first. First match wins. */
const PATTERNS: Pattern[] = [
  { eventType: "docker.oom_killed", severity: "critical", re: /\bOOMKilled\b["']?\s*[:=]\s*true|container .* (?:was )?oom[- ]?killed|oom[- ]?kill(?:ed)? .*container/i },
  { eventType: "host.oom_kill", severity: "critical", re: /out of memory: killed process|oom-killer|memory cgroup out of memory|killed process \d+ \(.*\) total-vm/i },
  { eventType: "host.disk_full", severity: "critical", re: /no space left on device|ENOSPC|disk (?:is )?full|filesystem .* (?:100%|full)/i },
  { eventType: "host.inode_full", severity: "critical", re: /no inodes? (?:left|available)|inode (?:exhaustion|usage (?:is )?100%)/i },
  { eventType: "host.readonly_fs", severity: "error", re: /read-only file system|EROFS/i },
  { eventType: "nginx.upstream_refused", severity: "error", re: /connect\(\) failed \(111: Connection refused\) while connecting to upstream|upstream .*connection refused/i },
  { eventType: "nginx.upstream_timeout", severity: "error", re: /upstream timed out|upstream .*timed? ?out while (?:reading|connecting)/i },
  { eventType: "nginx.upstream_closed", severity: "error", re: /upstream prematurely closed connection|recv\(\) failed \(104: Connection reset by peer\) while reading response header from upstream|upstream .*connection reset/i },
  { eventType: "nginx.dns_failure", severity: "error", re: /host not found in upstream|resolver .* (?:failed|timed out)|no resolver defined to resolve/i },
  { eventType: "nginx.permission", severity: "error", re: /open\(\) ".*" failed \(13: Permission denied\)|permission denied.*while (?:reading|opening)|access forbidden by rule/i },
  { eventType: "nginx.not_found", severity: "warning", re: /open\(\) ".*" failed \(2: No such file or directory\)/i },
  { eventType: "app.port_in_use", severity: "error", re: /EADDRINUSE|address already in use/i },
  { eventType: "node.missing_env", severity: "error", re: /(?:missing|required) environment variable|environment variable .* (?:is )?(?:not set|missing|required)|process\.env\.[A-Z_]+ (?:is )?(?:undefined|not set)/i },
  { eventType: "node.unhandled_rejection", severity: "critical", re: /unhandled ?(?:promise )?rejection|UnhandledPromiseRejection/i },
  { eventType: "node.unhandled_exception", severity: "critical", re: /uncaught exception|unhandled exception/i },
  { eventType: "app.db_connection_failed", severity: "error", re: /(?:database|postgres|postgresql|mysql|mariadb|mongodb|mongo|redis|prisma|sequelize|typeorm|knex).{0,80}(?:connection (?:refused|failed|timed out|terminated)|ECONNREFUSED|ETIMEDOUT|could not connect|failed to connect)|(?:could not|failed to) connect to (?:database|postgres|mysql|mongo|redis)|connection to server at .* failed/i },
  { eventType: "network.dns_failure", severity: "error", re: /EAI_AGAIN|getaddrinfo (?:ENOTFOUND|EAI_AGAIN)|name or service not known|temporary failure in name resolution/i },
  { eventType: "network.unreachable", severity: "error", re: /ENETUNREACH|network is unreachable|EHOSTUNREACH|no route to host/i },
  { eventType: "systemd.dependency_failed", severity: "error", re: /dependency failed for|failed to start .*dependency|transaction .* is destructive/i },
  { eventType: "systemd.missing_executable", severity: "error", re: /failed to execute|exec(?:utable)? .* (?:not found|no such file)|status=203\/EXEC|203\/EXEC/i },
  { eventType: "systemd.timeout", severity: "error", re: /start operation timed out|timed out\.? (?:killing|terminating)|watchdog timeout|status=.*\/TIMEOUT/i },
  { eventType: "systemd.service_restart", severity: "warning", re: /scheduled restart job|restart counter is at|service restart|restarting .*\.service|start request repeated too quickly/i },
  { eventType: "systemd.service_failed", severity: "error", re: /failed to start |entered failed state|unit .* failed|main process exited, code=|failed with result|activating \(auto-restart\)/i },
  { eventType: "systemd.service_started", severity: "info", re: /started .*\.service|started .* - /i },
  { eventType: "docker.health_unhealthy", severity: "error", re: /health(?:check|_status)?[^\n]*(?:unhealthy|failed)|container .* unhealthy/i },
  { eventType: "docker.container_exit", severity: "error", re: /container .* exited with code|exit code [1-9]\d*|container died/i },
  { eventType: "deployment.event", severity: "info", re: /\b(deploy(?:ment|ed)?|release|rollback|git pull|pm2 reload|docker compose up)\b.*\b(started|completed|finished|succeeded|failed|v?\d+\.\d+)/i },
  { eventType: "app.connection_refused", severity: "error", re: /ECONNREFUSED|connection refused/i },
  { eventType: "app.timeout", severity: "warning", re: /ETIMEDOUT|connection timed out|request timed out/i },
];

export function extractCorrelationKeys(message: string): string[] {
  const keys = new Set<string>();
  // upstream: http://127.0.0.1:3000  or upstream: "http://app:8080"
  const upstream = /upstream:\s*"?https?:\/\/([^/"\s,]+)/i.exec(message);
  if (upstream) keys.add(`upstream:${(upstream[1] as string).toLowerCase()}`);
  const addrPort = /\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b/.exec(message);
  if (addrPort) {
    keys.add(`addr:${addrPort[1]}:${addrPort[2]}`);
    keys.add(`port:${addrPort[2]}`);
  }
  const port = /\bport[:\s]+(\d{2,5})\b/i.exec(message);
  if (port) keys.add(`port:${port[1]}`);
  const unit = /\b([A-Za-z0-9_.@-]+\.service)\b/.exec(message);
  if (unit) keys.add(`service:${(unit[1] as string).toLowerCase()}`);
  const container = /\bcontainer[:\s]+([A-Za-z0-9_.-]+)/i.exec(message);
  if (container) keys.add(`container:${(container[1] as string).toLowerCase()}`);
  return [...keys];
}

export function classify(message: string): Classification {
  const metadata: Record<string, string | number | boolean | null> = {};
  const exit = /exit(?:ed)? (?:with )?(?:code|status)[=:\s]+(-?\d+)/i.exec(message)
    ?? /status=(\d+)\//.exec(message);
  if (exit) metadata.exitCode = Number(exit[1]);
  const signal = /(?:killed by|terminated by|signal)[=:\s]+(SIG[A-Z]+|\d+)/i.exec(message);
  if (signal) metadata.signal = signal[1] as string;

  for (const p of PATTERNS) {
    if (p.re.test(message)) {
      return {
        eventType: p.eventType,
        severity: p.severity,
        correlationKeys: extractCorrelationKeys(message),
        metadata,
      };
    }
  }
  const lower = message.toLowerCase();
  if (/\b(fatal|panic|critical|emerg|alert)\b/.test(lower)) {
    return { eventType: "generic.error", severity: "critical", correlationKeys: extractCorrelationKeys(message), metadata };
  }
  if (/\b(error|failed|failure|exception|denied|refused)\b/.test(lower)) {
    return { eventType: "generic.error", severity: "error", correlationKeys: extractCorrelationKeys(message), metadata };
  }
  if (/\b(warn|warning|deprecated|retry|retrying)\b/.test(lower)) {
    return { eventType: "generic.warning", severity: "warning", correlationKeys: extractCorrelationKeys(message), metadata };
  }
  return { eventType: "generic.info", severity: "info", correlationKeys: extractCorrelationKeys(message), metadata };
}

/** Classify an HTTP status code from an access log. */
export function classifyHttp(status: number): Classification {
  if (status === 502) return { eventType: "http.502", severity: "error", correlationKeys: [], metadata: { httpStatus: status } };
  if (status === 504) return { eventType: "http.504", severity: "error", correlationKeys: [], metadata: { httpStatus: status } };
  if (status >= 500) return { eventType: "http.5xx", severity: "error", correlationKeys: [], metadata: { httpStatus: status } };
  if (status >= 400) return { eventType: "http.4xx", severity: "warning", correlationKeys: [], metadata: { httpStatus: status } };
  return { eventType: "http.success", severity: "info", correlationKeys: [], metadata: { httpStatus: status } };
}
