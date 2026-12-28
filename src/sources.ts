import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { access, readdir, readFile, stat } from "node:fs/promises";
import { constants } from "node:fs";
import { cpus, platform, release } from "node:os";
import { extname, join } from "node:path";
import { createInterface } from "node:readline";
import { makeEvent } from "./events.js";
import { hintFromFilename, parseLine } from "./parsers.js";
import type { DiagnosticEvent, EngineConfig, SourceStatus } from "./types.js";

export interface CollectResult {
  events: DiagnosticEvent[];
  status: SourceStatus;
  truncated: boolean;
}

interface ExecResult {
  stdout: string;
  stderr: string;
  code: number | null;
  errorCode: string | null;
}

export function runCommand(
  command: string, args: string[], timeoutMs: number, maxBuffer = 32 * 1024 * 1024,
): Promise<ExecResult> {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: timeoutMs, maxBuffer, windowsHide: true },
      (error, stdout, stderr) => {
        const err = error as (Error & { code?: string | number }) | null;
        resolve({
          stdout: stdout ?? "",
          stderr: stderr ?? "",
          code: typeof err?.code === "number" ? err.code : err ? null : 0,
          errorCode: typeof err?.code === "string" ? err.code : null,
        });
      });
  });
}

export async function commandExists(command: string): Promise<boolean> {
  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(":")) {
    if (!dir) continue;
    try {
      await access(join(dir, command), constants.X_OK);
      return true;
    } catch { /* keep looking */ }
  }
  return false;
}

function errDetail(errorCode: string | null, stderr: string, fallback: string): string {
  if (errorCode === "ENOENT") return "command not found on this system";
  if (errorCode === "EACCES" || /permission denied/i.test(stderr)) {
    return "permission denied (try running with sufficient privileges, e.g. sudo, or add your user to the relevant group)";
  }
  const firstLine = stderr.trim().split("\n")[0];
  return firstLine ? firstLine.slice(0, 300) : fallback;
}

/* --------------------------------- files -------------------------------- */

const LOG_EXTENSIONS = new Set([".log", ".txt", ".json", ".ndjson", ""]);

export async function listLogFiles(path: string, depth = 0): Promise<string[]> {
  const st = await stat(path);
  if (st.isFile()) return [path];
  if (!st.isDirectory() || depth > 3) return [];
  const entries = await readdir(path, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.name.startsWith(".")) continue;
    const full = join(path, entry.name);
    if (entry.isDirectory()) files.push(...await listLogFiles(full, depth + 1));
    else if (entry.isFile() && LOG_EXTENSIONS.has(extname(entry.name).toLowerCase())) files.push(full);
  }
  return files;
}

export async function collectFromPath(
  path: string, config: EngineConfig,
  range: { from: Date | null; to: Date | null },
): Promise<CollectResult> {
  const events: DiagnosticEvent[] = [];
  let truncated = false;
  let bytesRead = 0;
  let files: string[];
  try {
    files = await listLogFiles(path);
  } catch (e) {
    const code = (e as { code?: string }).code;
    return {
      events, truncated,
      status: {
        kind: "file", label: path, status: "error", eventCount: 0,
        detail: code === "ENOENT" ? `path does not exist: ${path}`
          : code === "EACCES" ? `permission denied reading: ${path}`
          : `could not read ${path}: ${(e as Error).message}`,
      },
    };
  }
  if (files.length === 0) {
    return {
      events, truncated,
      status: { kind: "file", label: path, status: "unavailable", eventCount: 0, detail: "no log files found at this path" },
    };
  }
  for (const file of files) {
    if (events.length >= config.maxEvents || bytesRead >= config.maxInputBytes) {
      truncated = true;
      break;
    }
    const hint = hintFromFilename(file);
    try {
      const stream = createReadStream(file, { encoding: "utf8" });
      const rl = createInterface({ input: stream, crlfDelay: Infinity });
      for await (const line of rl) {
        bytesRead += line.length + 1;
        if (bytesRead > config.maxInputBytes) { truncated = true; rl.close(); stream.destroy(); break; }
        if (line.includes("\0")) continue; // binary junk
        const ev = parseLine(line.slice(0, 8192), { sourceLabel: file, hint });
        if (!ev) continue;
        if (ev.timestamp) {
          const t = Date.parse(ev.timestamp);
          if (range.from && t < range.from.getTime()) continue;
          if (range.to && t > range.to.getTime()) continue;
        }
        events.push(ev);
        if (events.length >= config.maxEvents) { truncated = true; rl.close(); stream.destroy(); break; }
      }
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code === "EACCES") {
        return {
          events, truncated,
          status: { kind: "file", label: path, status: "error", eventCount: events.length, detail: `permission denied reading ${file}` },
        };
      }
      // Skip unreadable individual files, keep going with the rest.
    }
  }
  return {
    events, truncated,
    status: {
      kind: "file", label: path,
      status: truncated ? "truncated" : "ok",
      eventCount: events.length,
      detail: `${files.length} file(s)${truncated ? `; stopped at configured limits (max ${config.maxEvents} events / ${Math.round(config.maxInputBytes / 1048576)} MiB)` : ""}`,
    },
  };
}

/* -------------------------------- journal ------------------------------- */

export async function collectJournal(
  config: EngineConfig, range: { from: Date; to: Date }, service: string | null,
): Promise<CollectResult> {
  const label = service ? `journal (${service} + system errors)` : "systemd journal";
  if (!(await commandExists("journalctl"))) {
    return { events: [], truncated: false, status: { kind: "journal", label, status: "unavailable", eventCount: 0, detail: "journalctl not found (non-systemd system?)" } };
  }
  const baseArgs = [
    "--since", `@${Math.floor(range.from.getTime() / 1000)}`,
    "--until", `@${Math.floor(range.to.getTime() / 1000)}`,
    "-o", "json", "--no-pager", "-n", String(config.maxEvents),
  ];
  const queries: string[][] = service
    ? [[...baseArgs, "-u", service], [...baseArgs, "-p", "0..3"]]
    : [baseArgs];
  const events: DiagnosticEvent[] = [];
  let lastError: ExecResult | null = null;
  for (const args of queries) {
    const res = await runCommand("journalctl", args, config.commandTimeoutMs);
    if (res.code !== 0 && res.stdout.trim() === "") { lastError = res; continue; }
    for (const line of res.stdout.split("\n")) {
      if (!line.trim()) continue;
      const ev = parseLine(line, { sourceLabel: "journal", hint: "journal" });
      if (ev) events.push(ev);
      if (events.length >= config.maxEvents) break;
    }
  }
  if (events.length === 0 && lastError) {
    return {
      events, truncated: false,
      status: { kind: "journal", label, status: "unavailable", eventCount: 0, detail: errDetail(lastError.errorCode, lastError.stderr, "journalctl returned no entries") },
    };
  }
  return {
    events, truncated: events.length >= config.maxEvents,
    status: { kind: "journal", label, status: "ok", eventCount: events.length, detail: events.length ? "journal entries collected" : "no journal entries in range" },
  };
}

export async function collectSystemdUnit(
  config: EngineConfig, unit: string,
): Promise<CollectResult> {
  const label = `systemd unit ${unit}`;
  if (!(await commandExists("systemctl"))) {
    return { events: [], truncated: false, status: { kind: "systemd", label, status: "unavailable", eventCount: 0, detail: "systemctl not found" } };
  }
  const props = "ActiveState,SubState,Result,ExecMainStatus,ExecMainCode,NRestarts,ExecMainExitTimestamp,LoadState";
  const res = await runCommand("systemctl", ["show", unit, "-p", props], config.commandTimeoutMs);
  if (res.code !== 0) {
    return { events: [], truncated: false, status: { kind: "systemd", label, status: "unavailable", eventCount: 0, detail: errDetail(res.errorCode, res.stderr, "systemctl show failed") } };
  }
  const kv = new Map<string, string>();
  for (const line of res.stdout.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) kv.set(line.slice(0, idx), line.slice(idx + 1));
  }
  if (kv.get("LoadState") === "not-found") {
    return { events: [], truncated: false, status: { kind: "systemd", label, status: "unavailable", eventCount: 0, detail: `unit ${unit} not found` } };
  }
  const events: DiagnosticEvent[] = [];
  const active = kv.get("ActiveState") ?? "unknown";
  const restarts = Number(kv.get("NRestarts") ?? 0);
  const exitStatus = kv.get("ExecMainStatus");
  const exitTsRaw = kv.get("ExecMainExitTimestamp");
  const exitTs = exitTsRaw ? new Date(exitTsRaw.replace(/^[A-Za-z]{3}\s+/, "")) : null;
  const ts = exitTs && !Number.isNaN(exitTs.getTime()) ? exitTs : null;
  if (active === "failed" || (kv.get("Result") && kv.get("Result") !== "success")) {
    events.push(makeEvent({
      timestamp: ts, source: "systemd", sourceLabel: label, service: unit,
      message: `${unit} is in failed state (Result=${kv.get("Result")}, ExecMainStatus=${exitStatus})`,
      eventType: "systemd.service_failed", severity: "error",
      metadata: { exitCode: exitStatus ? Number(exitStatus) : null, nRestarts: restarts },
    }));
  }
  if (restarts >= 3) {
    events.push(makeEvent({
      timestamp: ts, source: "systemd", sourceLabel: label, service: unit,
      message: `${unit} restart counter is at ${restarts}`,
      eventType: "systemd.service_restart", severity: "warning",
      metadata: { nRestarts: restarts },
    }));
  }
  return {
    events, truncated: false,
    status: { kind: "systemd", label, status: "ok", eventCount: events.length, detail: `ActiveState=${active}, SubState=${kv.get("SubState")}, NRestarts=${restarts}` },
  };
}

/* -------------------------------- Docker -------------------------------- */

export async function collectDocker(
  config: EngineConfig, container: string, range: { from: Date; to: Date },
): Promise<CollectResult> {
  const label = `docker container ${container}`;
  if (!(await commandExists("docker"))) {
    return { events: [], truncated: false, status: { kind: "docker", label, status: "unavailable", eventCount: 0, detail: "docker CLI not found" } };
  }
  const inspect = await runCommand("docker", ["inspect", container], config.commandTimeoutMs);
  if (inspect.code !== 0) {
    return {
      events: [], truncated: false,
      status: { kind: "docker", label, status: "unavailable", eventCount: 0, detail: errDetail(inspect.errorCode, inspect.stderr, "docker inspect failed (daemon down, no socket permission, or no such container)") },
    };
  }
  const events: DiagnosticEvent[] = [];
  try {
    const parsed = JSON.parse(inspect.stdout) as Array<Record<string, any>>;
    const info = parsed[0] ?? {};
    const state = (info.State ?? {}) as Record<string, any>;
    const name = String(info.Name ?? container).replace(/^\//, "");
    const finished = state.FinishedAt ? new Date(state.FinishedAt) : null;
    const ts = finished && finished.getFullYear() > 2000 ? finished : null;
    if (state.OOMKilled === true) {
      events.push(makeEvent({
        timestamp: ts, source: "docker", sourceLabel: label, service: name,
        containerId: String(info.Id ?? container).slice(0, 12),
        message: `Container ${name} OOMKilled=true (exit code ${state.ExitCode})`,
        eventType: "docker.oom_killed", severity: "critical",
        metadata: { exitCode: Number(state.ExitCode ?? 137), image: String(info.Config?.Image ?? "") },
      }));
    } else if (typeof state.ExitCode === "number" && state.ExitCode !== 0
      && ["exited", "dead"].includes(String(state.Status))) {
      events.push(makeEvent({
        timestamp: ts, source: "docker", sourceLabel: label, service: name,
        containerId: String(info.Id ?? container).slice(0, 12),
        message: `Container ${name} exited with code ${state.ExitCode}`,
        eventType: "docker.container_exit", severity: "error",
        metadata: { exitCode: state.ExitCode, image: String(info.Config?.Image ?? ""), restartCount: Number(info.RestartCount ?? 0) },
      }));
    }
    const health = state.Health?.Status;
    if (health === "unhealthy") {
      events.push(makeEvent({
        timestamp: new Date(), source: "docker", sourceLabel: label, service: name,
        containerId: String(info.Id ?? container).slice(0, 12),
        message: `Container ${name} health check status: unhealthy`,
        eventType: "docker.health_unhealthy", severity: "error",
      }));
    }
    if (Number(info.RestartCount ?? 0) >= 3 && state.OOMKilled !== true) {
      events.push(makeEvent({
        timestamp: ts, source: "docker", sourceLabel: label, service: name,
        containerId: String(info.Id ?? container).slice(0, 12),
        message: `Container ${name} exited with code ${state.ExitCode} (restart count ${info.RestartCount})`,
        eventType: "docker.container_exit", severity: "error",
        metadata: { exitCode: Number(state.ExitCode ?? 0), restartCount: Number(info.RestartCount) },
      }));
    }
  } catch {
    // Inspect output unparseable; logs below may still help.
  }

  const logs = await runCommand("docker", [
    "logs", "--since", range.from.toISOString(), "--until", range.to.toISOString(),
    "--timestamps", "--tail", "5000", container,
  ], config.commandTimeoutMs);
  const logText = `${logs.stdout}\n${logs.stderr}`;
  for (const line of logText.split("\n")) {
    if (!line.trim()) continue;
    const ev = parseLine(line, { sourceLabel: label, hint: "docker" });
    if (ev) {
      ev.service = ev.service ?? container;
      ev.containerId = container;
      events.push(ev);
    }
    if (events.length >= config.maxEvents) break;
  }
  return {
    events, truncated: events.length >= config.maxEvents,
    status: { kind: "docker", label, status: "ok", eventCount: events.length, detail: "inspect + logs collected" },
  };
}

/* --------------------------------- host --------------------------------- */

async function dfPercent(args: string[], timeoutMs: number): Promise<number | null> {
  const res = await runCommand("df", args, timeoutMs);
  if (res.code !== 0) return null;
  const lines = res.stdout.trim().split("\n");
  const last = lines[lines.length - 1] ?? "";
  const m = /(\d+)%/.exec(last);
  return m ? Number(m[1]) : null;
}

export async function collectHost(config: EngineConfig): Promise<CollectResult> {
  const label = "host resources";
  if (platform() !== "linux") {
    return { events: [], truncated: false, status: { kind: "host", label, status: "skipped", eventCount: 0, detail: `host checks support Linux; this is ${platform()}` } };
  }
  const events: DiagnosticEvent[] = [];
  const notes: string[] = [];
  const now = new Date();

  const diskPct = await dfPercent(["-P", "/"], config.commandTimeoutMs);
  if (diskPct !== null) {
    notes.push(`disk / at ${diskPct}%`);
    if (diskPct >= 100) {
      events.push(makeEvent({ timestamp: now, source: "host", sourceLabel: label, service: "host", message: `Filesystem / is 100% full (df)`, eventType: "host.disk_full", severity: "critical", metadata: { diskPercent: diskPct } }));
    } else if (diskPct >= 95) {
      events.push(makeEvent({ timestamp: now, source: "host", sourceLabel: label, service: "host", message: `Filesystem / at ${diskPct}% — nearly full, writes may start failing`, eventType: "host.disk_full", severity: "warning", metadata: { diskPercent: diskPct } }));
    }
  }
  const inodePct = await dfPercent(["-i", "-P", "/"], config.commandTimeoutMs);
  if (inodePct !== null) {
    notes.push(`inodes / at ${inodePct}%`);
    if (inodePct >= 95) {
      events.push(makeEvent({ timestamp: now, source: "host", sourceLabel: label, service: "host", message: `Inode usage on / at ${inodePct}%`, eventType: "host.inode_full", severity: inodePct >= 100 ? "critical" : "warning", metadata: { inodePercent: inodePct } }));
    }
  }
  try {
    const meminfo = await readFile("/proc/meminfo", "utf8");
    const total = /MemTotal:\s+(\d+) kB/.exec(meminfo);
    const available = /MemAvailable:\s+(\d+) kB/.exec(meminfo);
    if (total && available) {
      const pct = Math.round((Number(available[1]) / Number(total[1])) * 100);
      notes.push(`memory available ${pct}%`);
      if (pct < 5) {
        events.push(makeEvent({ timestamp: now, source: "host", sourceLabel: label, service: "host", message: `Only ${pct}% memory available (${Math.round(Number(available[1]) / 1024)} MiB of ${Math.round(Number(total[1]) / 1024)} MiB)`, eventType: "host.memory_pressure", severity: "warning", metadata: { memAvailablePercent: pct } }));
      }
    }
    const loadavg = await readFile("/proc/loadavg", "utf8");
    const load1 = Number(loadavg.split(" ")[0]);
    const cores = cpus().length || 1;
    notes.push(`load1 ${load1} on ${cores} core(s)`);
    if (load1 > cores * 2) {
      events.push(makeEvent({ timestamp: now, source: "host", sourceLabel: label, service: "host", message: `Load average ${load1} on ${cores} core(s) — CPU saturation`, eventType: "host.cpu_saturation", severity: "warning", metadata: { load1, cores } }));
    }
  } catch { /* /proc unavailable */ }

  return {
    events, truncated: false,
    status: { kind: "host", label, status: "ok", eventCount: events.length, detail: notes.join("; ") || "host metrics collected" },
  };
}

/* -------------------------------- doctor -------------------------------- */

export interface Capability {
  name: string;
  available: boolean;
  detail: string;
}

export async function detectCapabilities(config: EngineConfig): Promise<Capability[]> {
  const caps: Capability[] = [];
  caps.push({
    name: "Operating system",
    available: platform() === "linux",
    detail: `${platform()} ${release()}${platform() === "linux" ? "" : " (file/bundle analysis still works; system integrations need Linux)"}`,
  });
  caps.push({ name: "Node.js", available: true, detail: process.version });

  for (const [cmd, label] of [["journalctl", "systemd journal (journalctl)"], ["systemctl", "systemd (systemctl)"], ["docker", "Docker CLI"], ["nginx", "Nginx binary"], ["df", "df (disk checks)"]] as const) {
    const exists = await commandExists(cmd);
    caps.push({ name: label, available: exists, detail: exists ? "found in PATH" : "not found in PATH" });
  }

  // Journal readability (bounded probe)
  if (await commandExists("journalctl")) {
    const res = await runCommand("journalctl", ["-n", "1", "--no-pager", "-o", "json"], 5000);
    caps.push({
      name: "Journal access",
      available: res.code === 0,
      detail: res.code === 0 ? "readable" : errDetail(res.errorCode, res.stderr, "journalctl probe failed"),
    });
  }

  // Docker daemon/socket reachability (bounded probe)
  if (await commandExists("docker")) {
    const res = await runCommand("docker", ["version", "--format", "{{.Server.Version}}"], 5000);
    caps.push({
      name: "Docker daemon",
      available: res.code === 0,
      detail: res.code === 0 ? `server ${res.stdout.trim()}` : errDetail(res.errorCode, res.stderr, "daemon unreachable or socket permission denied"),
    });
  }

  for (const logPath of ["/var/log/nginx/error.log", "/var/log/nginx/access.log"]) {
    try {
      await access(logPath, constants.R_OK);
      caps.push({ name: logPath, available: true, detail: "readable" });
    } catch (e) {
      const code = (e as { code?: string }).code;
      caps.push({
        name: logPath, available: false,
        detail: code === "ENOENT" ? "does not exist" : "exists but not readable by this user",
      });
    }
  }
  void config;
  return caps;
}
