#!/usr/bin/env node
import { access, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import { createBundle } from "./bundle.js";
import { loadConfig } from "./config.js";
import { runDiagnosis, VERSION } from "./engine.js";
import { redactValue } from "./redact.js";
import { loadReport, renderExplain, renderReport, saveReport } from "./report.js";
import { RULES } from "./rules.js";
import { detectCapabilities } from "./sources.js";
import { parseTimeArg } from "./time.js";
import type { DiagnosticReport, EngineConfig } from "./types.js";

/**
 * Exit codes:
 *   0  command completed (diagnosis may still contain findings)
 *   1  runtime error (missing source, invalid bundle, no saved report, ...)
 *   2  usage error (unknown command/option, bad value)
 *   3  --fail-on-finding was given and findings were produced
 */

const HELP = `whydidit ${VERSION} — Don't just read the logs. Find out why it failed.

Usage:
  whydidit doctor [--json]
  whydidit diagnose [options]
  whydidit analyze <bundle.tar.gz> [--json]
  whydidit bundle create --source <path> --output <file.tar.gz> [--force]
  whydidit report [--format text|json] [--output <file>]
  whydidit rules list [--json]
  whydidit rules show <rule-id>
  whydidit explain <finding-id> [--report <file>] [--json]
  whydidit --help | --version

Diagnose options:
  --since <30m|1h|2d|ISO time>   start of range (live default: 30m; file default: all)
  --until <duration|ISO|now>     end of range (default: now)
  --service <name>               focus a systemd service / nginx (e.g. nginx, myapp.service)
  --container <name>             include a Docker container (inspect + logs)
  --source <path>                log file or directory (repeatable; no root needed)
  --host                         also check host resources with --source
  --window <minutes>             correlation window (default 10)
  --max-events <n>               cap analyzed events
  --config <file>                JSON config (see docs/configuration.md)
  --json                         machine-readable report on stdout
  --no-color                     disable terminal colors
  --no-save                      do not save as the most recent report
  --fail-on-finding              exit 3 when findings are produced (for CI)

Global:
  --json, --no-color are accepted by every command.
  Colors auto-disable when stdout is not a TTY or NO_COLOR is set.
  WhyDidIt is local-first and read-only: no accounts, no telemetry,
  no automatic restarts or config changes.
`;

class UsageError extends Error {}

interface ParsedArgs {
  positional: string[];
  flags: Map<string, string[]>;
}

function parseArgs(argv: string[], valueFlags: Set<string>, boolFlags: Set<string>): ParsedArgs {
  const positional: string[] = [];
  const flags = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      if (boolFlags.has(name)) {
        if (eq !== -1) throw new UsageError(`--${name} does not take a value`);
        flags.set(name, [...(flags.get(name) ?? []), "true"]);
      } else if (valueFlags.has(name)) {
        const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
        if (value === undefined || value.startsWith("--")) {
          throw new UsageError(`--${name} requires a value`);
        }
        flags.set(name, [...(flags.get(name) ?? []), value]);
      } else {
        throw new UsageError(`unknown option: --${name} (see "whydidit --help")`);
      }
    } else if (arg.startsWith("-") && arg !== "-") {
      throw new UsageError(`unknown option: ${arg} (see "whydidit --help")`);
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function flag(args: ParsedArgs, name: string): string | undefined {
  const values = args.flags.get(name);
  return values ? values[values.length - 1] : undefined;
}
function has(args: ParsedArgs, name: string): boolean {
  return args.flags.has(name);
}

function useColor(args: ParsedArgs): boolean {
  if (has(args, "no-color") || has(args, "json")) return false;
  if (process.env.NO_COLOR) return false;
  return Boolean(process.stdout.isTTY);
}

function progress(args: ParsedArgs, message: string): void {
  if (!has(args, "json") && process.stderr.isTTY) {
    process.stderr.write(`${message}\n`);
  }
}

async function configFrom(args: ParsedArgs): Promise<EngineConfig> {
  const config = await loadConfig(flag(args, "config"));
  const window = flag(args, "window");
  if (window !== undefined) {
    const n = Number(window);
    if (!Number.isFinite(n) || n <= 0) throw new UsageError("--window must be a positive number of minutes");
    config.correlationWindowMinutes = n;
  }
  const maxEvents = flag(args, "max-events");
  if (maxEvents !== undefined) {
    const n = Number(maxEvents);
    if (!Number.isInteger(n) || n <= 0) throw new UsageError("--max-events must be a positive integer");
    config.maxEvents = n;
  }
  return config;
}

async function emitReport(
  args: ParsedArgs, report: DiagnosticReport,
): Promise<void> {
  if (!has(args, "no-save")) {
    try {
      await saveReport(report);
    } catch (e) {
      process.stderr.write(`warning: could not save report: ${(e as Error).message}\n`);
    }
  }
  if (has(args, "json")) {
    process.stdout.write(`${JSON.stringify(redactValue(report), null, 2)}\n`);
  } else {
    process.stdout.write(`${renderReport(report, { color: useColor(args) })}\n`);
  }
}

const DIAGNOSE_VALUE = new Set(["since", "until", "service", "container", "source", "window", "max-events", "config"]);
const DIAGNOSE_BOOL = new Set(["json", "no-color", "no-save", "host", "fail-on-finding"]);

async function cmdDiagnose(argv: string[]): Promise<number> {
  const args = parseArgs(argv, DIAGNOSE_VALUE, DIAGNOSE_BOOL);
  if (args.positional.length) throw new UsageError(`unexpected argument: ${args.positional[0]}`);
  const config = await configFrom(args);
  const now = new Date();
  const sourcePaths = args.flags.get("source") ?? [];
  const sinceRaw = flag(args, "since");
  const untilRaw = flag(args, "until");
  const from = sinceRaw ? parseTimeArg(sinceRaw, now) : null;
  if (sinceRaw && !from) throw new UsageError(`invalid --since value: ${sinceRaw} (try 30m, 1h, 2d, or an ISO timestamp)`);
  const to = untilRaw ? parseTimeArg(untilRaw, now) : null;
  if (untilRaw && !to) throw new UsageError(`invalid --until value: ${untilRaw}`);
  if (from && to && from > to) throw new UsageError("--since must be before --until");

  progress(args, "Collecting evidence…");
  const report = await runDiagnosis({
    config,
    from: from ?? (sourcePaths.length ? null : new Date(now.getTime() - 30 * 60000)),
    to,
    rangeDescription: sinceRaw
      ? `since ${sinceRaw} ago${untilRaw ? ` until ${untilRaw}` : ""}`
      : sourcePaths.length ? "all events in source" : "last 30 minutes",
    service: flag(args, "service") ?? null,
    container: flag(args, "container") ?? null,
    sourcePaths,
    bundlePath: null,
    includeHost: has(args, "host"),
  });

  const explicitSourceFailed = sourcePaths.length > 0
    && report.sources.some((s) => s.kind === "file" && s.status === "error")
    && report.eventCount === 0;
  await emitReport(args, report);
  if (explicitSourceFailed) return 1;
  if (has(args, "fail-on-finding") && report.findings.length > 0) return 3;
  return 0;
}

async function cmdAnalyze(argv: string[]): Promise<number> {
  const args = parseArgs(argv,
    new Set(["window", "max-events", "config"]),
    new Set(["json", "no-color", "no-save", "fail-on-finding"]));
  const bundlePath = args.positional[0];
  if (!bundlePath) throw new UsageError("usage: whydidit analyze <bundle.tar.gz>");
  if (args.positional.length > 1) throw new UsageError(`unexpected argument: ${args.positional[1]}`);
  const config = await configFrom(args);
  progress(args, "Analyzing bundle (in memory; nothing is extracted or executed)…");
  const report = await runDiagnosis({
    config,
    from: null,
    to: null,
    rangeDescription: `offline bundle ${bundlePath}`,
    service: null,
    container: null,
    sourcePaths: [],
    bundlePath,
  });
  await emitReport(args, report);
  if (has(args, "fail-on-finding") && report.findings.length > 0) return 3;
  return 0;
}

async function cmdDoctor(argv: string[]): Promise<number> {
  const args = parseArgs(argv, new Set(["config"]), new Set(["json", "no-color"]));
  if (args.positional.length) throw new UsageError(`unexpected argument: ${args.positional[0]}`);
  const config = await configFrom(args);
  const caps = await detectCapabilities(config);
  if (has(args, "json")) {
    process.stdout.write(`${JSON.stringify({ tool: "whydidit", version: VERSION, capabilities: caps }, null, 2)}\n`);
    return 0;
  }
  const lines = [
    `WHYDIDIT DOCTOR — environment check (v${VERSION})`,
    "",
    ...caps.map((c) => `  [${c.available ? "ok" : "--"}] ${c.name}: ${c.detail}`),
    "",
    "File and bundle analysis work without root:  whydidit diagnose --source ./logs",
    "Live diagnosis reads the journal, Nginx logs, Docker, and host metrics where accessible.",
    "Missing sources are reported as unavailable in every report — never silently treated as healthy.",
  ];
  process.stdout.write(`${lines.join("\n")}\n`);
  return 0;
}

async function cmdBundle(argv: string[]): Promise<number> {
  const [sub, ...rest] = argv;
  if (sub !== "create") {
    throw new UsageError("usage: whydidit bundle create --source <path> --output <file.tar.gz> [--force]");
  }
  const args = parseArgs(rest, new Set(["source", "output", "config"]), new Set(["json", "no-color", "force"]));
  const source = flag(args, "source");
  const output = flag(args, "output");
  if (!source || !output) throw new UsageError("bundle create requires --source and --output");
  if (!has(args, "force")) {
    try {
      await access(output, constants.F_OK);
      throw new Error(`output already exists: ${output} (use --force to overwrite)`);
    } catch (e) {
      if ((e as { code?: string }).code !== "ENOENT") throw e;
    }
  }
  const config = await configFrom(args);
  const result = await createBundle(source, output, config);
  if (has(args, "json")) {
    process.stdout.write(`${JSON.stringify({ bundle: output, files: result.files, bytes: result.bytes }, null, 2)}\n`);
  } else {
    process.stdout.write(
      `Bundle written: ${output} (${Math.round(result.bytes / 1024)} KiB, ${result.files.length} log file(s), secrets redacted)\n`
      + `Analyze it anywhere with: whydidit analyze ${output}\n`,
    );
  }
  return 0;
}

async function cmdReport(argv: string[]): Promise<number> {
  const args = parseArgs(argv, new Set(["format", "output", "report"]), new Set(["json", "no-color"]));
  const format = has(args, "json") ? "json" : (flag(args, "format") ?? "text");
  if (format !== "text" && format !== "json") throw new UsageError("--format must be text or json");
  const report = await loadReport(flag(args, "report"));
  const rendered = format === "json"
    ? `${JSON.stringify(redactValue(report), null, 2)}\n`
    : `${renderReport(report, { color: useColor(args) && !flag(args, "output") })}\n`;
  const output = flag(args, "output");
  if (output) {
    await writeFile(output, rendered, "utf8");
    process.stderr.write(`Report written to ${output}\n`);
  } else {
    process.stdout.write(rendered);
  }
  return 0;
}

async function cmdRules(argv: string[]): Promise<number> {
  const [sub, ...rest] = argv;
  if (sub === "list" || sub === undefined) {
    const args = parseArgs(rest, new Set(), new Set(["json", "no-color"]));
    if (has(args, "json")) {
      process.stdout.write(`${JSON.stringify(RULES.map((r) => r.definition), null, 2)}\n`);
      return 0;
    }
    const lines = [`WHYDIDIT DIAGNOSTIC RULES (${RULES.length})`, ""];
    for (const rule of RULES) {
      const d = rule.definition;
      lines.push(`  ${d.id}  v${d.version}  [${d.category}]`);
      lines.push(`    ${d.title}`);
    }
    lines.push("", "Details: whydidit rules show <rule-id>");
    process.stdout.write(`${lines.join("\n")}\n`);
    return 0;
  }
  if (sub === "show") {
    const args = parseArgs(rest, new Set(), new Set(["json", "no-color"]));
    const id = args.positional[0];
    if (!id) throw new UsageError("usage: whydidit rules show <rule-id>");
    const rule = RULES.find((r) => r.definition.id === id);
    if (!rule) throw new Error(`unknown rule: ${id} (see "whydidit rules list")`);
    const d = rule.definition;
    if (has(args, "json")) {
      process.stdout.write(`${JSON.stringify(d, null, 2)}\n`);
      return 0;
    }
    process.stdout.write([
      `${d.id} v${d.version} [${d.category}]`,
      d.title,
      "",
      d.description,
      "",
      "What to check next:",
      ...d.nextChecks.map((c, i) => `  ${i + 1}. ${c}`),
      "",
      "Possible fixes (review before running anything):",
      ...d.remediation.map((r) => `  - ${r}`),
      "",
    ].join("\n"));
    return 0;
  }
  throw new UsageError(`unknown rules subcommand: ${sub} (expected list|show)`);
}

async function cmdExplain(argv: string[]): Promise<number> {
  const args = parseArgs(argv, new Set(["report"]), new Set(["json", "no-color"]));
  const id = args.positional[0];
  if (!id) throw new UsageError("usage: whydidit explain <finding-id> (e.g. F-001)");
  const report = await loadReport(flag(args, "report"));
  const finding = report.findings.find(
    (f) => f.id.toLowerCase() === id.toLowerCase() || f.ruleId === id,
  );
  if (!finding) {
    throw new Error(
      `finding ${id} not in the most recent report (available: ${report.findings.map((f) => f.id).join(", ") || "none"})`,
    );
  }
  if (has(args, "json")) {
    const byId = new Map(report.timeline.map((e) => [e.id, e]));
    process.stdout.write(`${JSON.stringify(redactValue({
      finding,
      supportingEvidence: finding.supportingEvidence.map((eid) => byId.get(eid)).filter(Boolean),
      contradictingEvidence: finding.contradictingEvidence.map((eid) => byId.get(eid)).filter(Boolean),
    }), null, 2)}\n`);
    return 0;
  }
  process.stdout.write(`${renderExplain(report, finding, useColor(args))}\n`);
  return 0;
}

export async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case undefined:
      case "--help":
      case "-h":
      case "help":
        process.stdout.write(HELP);
        return 0;
      case "--version":
      case "-v":
      case "version":
        process.stdout.write(`whydidit ${VERSION}\n`);
        return 0;
      case "doctor": return await cmdDoctor(rest);
      case "diagnose": return await cmdDiagnose(rest);
      case "analyze": return await cmdAnalyze(rest);
      case "bundle": return await cmdBundle(rest);
      case "report": return await cmdReport(rest);
      case "rules": return await cmdRules(rest);
      case "explain": return await cmdExplain(rest);
      default:
        throw new UsageError(`unknown command: ${command} (see "whydidit --help")`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`error: ${e.message}\n`);
      return 2;
    }
    process.stderr.write(`error: ${(e as Error).message}\n`);
    return 1;
  }
}

// Run only when invoked as the CLI binary, not when imported by tests.
const invokedDirectly = process.argv[1]
  && (process.argv[1].endsWith("cli.js") || process.argv[1].endsWith("whydidit"));
if (invokedDirectly) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (e) => {
      process.stderr.write(`error: ${(e as Error).message}\n`);
      process.exitCode = 1;
    },
  );
}
