import { basename } from "node:path";
import { classifyHttp } from "./classify.js";
import { makeEvent } from "./events.js";
import { extractTimestamp } from "./time.js";
import type { DiagnosticEvent, Severity, SourceKind } from "./types.js";

export interface ParseContext {
  sourceLabel: string;
  /** Hint from filename: "nginx-error" | "nginx-access" | service name etc. */
  hint?: string;
  reference?: Date;
}

export function hintFromFilename(name: string): string {
  const base = basename(name).toLowerCase();
  if (/nginx.*error|error\.log$/.test(base) && base.includes("nginx")) return "nginx-error";
  if (/nginx.*access|access\.log$/.test(base) && base.includes("nginx")) return "nginx-access";
  if (base === "error.log") return "nginx-error";
  if (base === "access.log") return "nginx-access";
  if (/journal|systemd/.test(base)) return "journal";
  if (/docker|container/.test(base)) return "docker";
  return base.replace(/\.(log|txt|json|ndjson)$/, "");
}

const PRIORITY_SEVERITY: Severity[] = [
  "critical", "critical", "critical", "error", "warning", "info", "info", "debug",
];

function parseJsonLine(line: string, ctx: ParseContext): DiagnosticEvent | null {
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object") return null;

  // systemd journal -o json
  if ("__REALTIME_TIMESTAMP" in obj || "_SYSTEMD_UNIT" in obj) {
    const usec = Number(obj.__REALTIME_TIMESTAMP);
    const ts = Number.isFinite(usec) && usec > 0 ? new Date(usec / 1000) : null;
    let unit = typeof obj._SYSTEMD_UNIT === "string" ? obj._SYSTEMD_UNIT : null;
    // Manager messages ("myapp.service: Scheduled restart job…") arrive under
    // init.scope; attribute them to the unit they mention.
    const mentioned = /\b([A-Za-z0-9_.@-]+\.service)\b/.exec(String(obj.MESSAGE ?? ""));
    if (mentioned && (!unit || unit === "init.scope" || obj.SYSLOG_IDENTIFIER === "systemd")) {
      unit = mentioned[1] as string;
    }
    const priority = Number(obj.PRIORITY);
    return makeEvent({
      timestamp: ts,
      source: "journal",
      sourceLabel: ctx.sourceLabel,
      service: unit,
      message: String(obj.MESSAGE ?? ""),
      severity: Number.isInteger(priority) ? PRIORITY_SEVERITY[priority] : undefined,
      processId: obj._PID ? Number(obj._PID) : null,
      metadata: {
        ...(typeof obj.SYSLOG_IDENTIFIER === "string" ? { identifier: obj.SYSLOG_IDENTIFIER } : {}),
        ...(typeof obj._BOOT_ID === "string" ? { bootId: obj._BOOT_ID } : {}),
      },
    });
  }

  // Structured application log (pino/winston/bunyan-ish)
  const msg = obj.msg ?? obj.message ?? obj.event;
  if (typeof msg === "string") {
    const rawTime = obj.time ?? obj.timestamp ?? obj.ts ?? obj["@timestamp"];
    let ts: Date | null = null;
    if (typeof rawTime === "number") ts = new Date(rawTime < 1e12 ? rawTime * 1000 : rawTime);
    else if (typeof rawTime === "string") {
      const d = new Date(rawTime);
      ts = Number.isNaN(d.getTime()) ? null : d;
    }
    const level = typeof obj.level === "string" ? obj.level.toLowerCase()
      : typeof obj.level === "number" ? (obj.level >= 50 ? "error" : obj.level >= 40 ? "warning" : "info")
      : "";
    const severity: Severity | undefined =
      level === "fatal" || level === "critical" ? "critical"
      : level === "error" ? "error"
      : level === "warn" || level === "warning" ? "warning"
      : level === "debug" || level === "trace" ? "debug"
      : level === "info" ? "info" : undefined;
    const extra = [obj.err, obj.error, obj.code, obj.stack]
      .filter((v) => typeof v === "string")
      .join(" ");
    return makeEvent({
      timestamp: ts,
      source: "application",
      sourceLabel: ctx.sourceLabel,
      service: typeof obj.service === "string" ? obj.service
        : typeof obj.name === "string" ? obj.name
        : ctx.hint && !ctx.hint.includes("-") ? ctx.hint : null,
      message: extra ? `${msg} ${extra}` : msg,
      severity,
    });
  }
  return null;
}

const ACCESS_RE = /^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^"]*?) HTTP\/[\d.]+" (\d{3}) (\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?(.*)$/;
const NGINX_ERROR_RE = /^\[(emerg|alert|crit|error|warn|notice|info|debug)\]\s+(\d+)#\d+:\s*(?:\*\d+\s+)?(.*)$/;
const SYSLOG_RE = /^(\S+)\s+([A-Za-z0-9_.@/-]+)(?:\[(\d+)\])?:\s+(.*)$/;

export function parseLine(rawLine: string, ctx: ParseContext): DiagnosticEvent | null {
  const line = rawLine.replace(/\r$/, "");
  if (!line.trim()) return null;
  // Pure stack frames add noise; the Error line above them is the evidence.
  if (/^\s+at\s+\S+.*\(.*:\d+:\d+\)\s*$/.test(line)) return null;

  if (line.trimStart().startsWith("{")) {
    const ev = parseJsonLine(line.trim(), ctx);
    if (ev) return ev;
  }

  const { date, rest } = extractTimestamp(line, ctx.reference);

  // Nginx / Apache access log
  const access = ACCESS_RE.exec(line);
  if (access) {
    const status = Number(access[5]);
    const c = classifyHttp(status);
    const tail = (access[9] ?? "").trim();
    return makeEvent({
      timestamp: date,
      source: "nginx-access",
      sourceLabel: ctx.sourceLabel,
      service: "nginx",
      message: `${access[3]} ${access[4]} -> HTTP ${status}${tail ? ` ${tail}` : ""}`,
      severity: c.severity,
      eventType: c.eventType,
      metadata: { httpStatus: status, clientIp: access[1] as string },
    });
  }

  // Nginx error log (after timestamp extraction)
  const nginxErr = NGINX_ERROR_RE.exec(rest);
  if (nginxErr) {
    const level = nginxErr[1] as string;
    const severity: Severity =
      level === "emerg" || level === "alert" || level === "crit" ? "critical"
      : level === "error" ? "error"
      : level === "warn" ? "warning"
      : level === "debug" ? "debug" : "info";
    return makeEvent({
      timestamp: date,
      source: "nginx-error",
      sourceLabel: ctx.sourceLabel,
      service: "nginx",
      message: nginxErr[3] as string,
      severity,
      processId: Number(nginxErr[2]),
    });
  }

  // Syslog / journal short format: host unit[pid]: message
  if (date && ctx.hint === "journal") {
    const sys = SYSLOG_RE.exec(rest);
    if (sys) {
      return makeEvent({
        timestamp: date,
        source: "journal",
        sourceLabel: ctx.sourceLabel,
        service: (() => {
          const mentioned = /\b([A-Za-z0-9_.@-]+\.service)\b/.exec(sys[4] as string);
          if (sys[2] === "systemd" && mentioned) return mentioned[1] as string;
          return (sys[2] as string).includes(".") ? (sys[2] as string) : `${sys[2]}.service`;
        })(),
        message: sys[4] as string,
        processId: sys[3] ? Number(sys[3]) : null,
      });
    }
  }

  // Generic line. Infer source/service from the filename hint.
  const hint = ctx.hint ?? "";
  const source: SourceKind =
    hint === "nginx-error" ? "nginx-error"
    : hint === "nginx-access" ? "nginx-access"
    : hint === "journal" ? "journal"
    : hint === "docker" ? "docker"
    : "application";
  let message = rest;
  let service: string | null = null;
  const bracket = /^\[([A-Za-z0-9_.@-]+)\]\s*(.*)$/.exec(message);
  if (bracket && !/^(error|warn|info|debug|fatal)$/i.test(bracket[1] as string)) {
    service = bracket[1] as string;
    message = bracket[2] as string;
  } else if (hint && !["nginx-error", "nginx-access", "journal", "docker", "logs", "log"].includes(hint)) {
    service = hint;
  }
  if (source === "nginx-error" || source === "nginx-access") service = "nginx";
  return makeEvent({
    timestamp: date,
    source,
    sourceLabel: ctx.sourceLabel,
    service,
    message,
  });
}

export function parseText(text: string, ctx: ParseContext): DiagnosticEvent[] {
  const events: DiagnosticEvent[] = [];
  for (const line of text.split("\n")) {
    const ev = parseLine(line, ctx);
    if (ev) events.push(ev);
  }
  return events;
}
