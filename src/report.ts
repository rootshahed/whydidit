import { mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { redactValue } from "./redact.js";
import { formatClock, formatDateTime } from "./time.js";
import type { DiagnosticEvent, DiagnosticReport, Finding } from "./types.js";

export function stateDir(): string {
  const xdg = process.env.XDG_STATE_HOME;
  return xdg ? join(xdg, "whydidit") : join(homedir(), ".local", "state", "whydidit");
}

export function lastReportPath(): string {
  return join(stateDir(), "last-report.json");
}

export async function saveReport(report: DiagnosticReport, path = lastReportPath()): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, JSON.stringify(redactValue(report), null, 2), "utf8");
}

export async function loadReport(path = lastReportPath()): Promise<DiagnosticReport> {
  let raw: string;
  try {
    raw = await readFile(path, "utf8");
  } catch {
    throw new Error(`no saved report found at ${path} — run "whydidit diagnose" first`);
  }
  const parsed = JSON.parse(raw) as DiagnosticReport;
  const errors = validateReport(parsed);
  if (errors.length) throw new Error(`saved report is invalid: ${errors.join("; ")}`);
  return parsed;
}

/** Structural validation against the documented report schema (docs/report-schema.json). */
export function validateReport(value: unknown): string[] {
  const errors: string[] = [];
  if (!value || typeof value !== "object") return ["report must be an object"];
  const r = value as Record<string, any>;
  if (r.schemaVersion !== 1) errors.push("schemaVersion must be 1");
  if (r.tool?.name !== "whydidit") errors.push("tool.name must be 'whydidit'");
  if (typeof r.generatedAt !== "string") errors.push("generatedAt must be a string");
  if (!r.incident || typeof r.incident.title !== "string") errors.push("incident.title is required");
  if (!["findings", "inconclusive", "no-failures-detected"].includes(r.verdict)) {
    errors.push("verdict must be findings|inconclusive|no-failures-detected");
  }
  if (!Array.isArray(r.sources)) errors.push("sources must be an array");
  if (!Array.isArray(r.timeline)) errors.push("timeline must be an array");
  if (!Array.isArray(r.findings)) errors.push("findings must be an array");
  if (Array.isArray(r.findings)) {
    for (const f of r.findings) {
      if (!f.id || !f.ruleId || !f.ruleVersion) errors.push("each finding needs id, ruleId, ruleVersion");
      if (!f.confidence || typeof f.confidence.score !== "number"
        || !["low", "moderate", "high"].includes(f.confidence.category)) {
        errors.push(`finding ${f.id ?? "?"} has invalid confidence`);
      }
      if (!Array.isArray(f.supportingEvidence)) errors.push(`finding ${f.id ?? "?"} missing supportingEvidence`);
    }
  }
  if (Array.isArray(r.timeline)) {
    for (const e of r.timeline) {
      if (!e.id || !e.source || !e.eventType || typeof e.message !== "string") {
        errors.push("each timeline event needs id, source, eventType, message");
        break;
      }
    }
  }
  return errors;
}

/* ------------------------------ rendering ------------------------------- */

const ANSI = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  red: "\x1b[31m", yellow: "\x1b[33m", green: "\x1b[32m", cyan: "\x1b[36m",
};

function paint(enabled: boolean, code: string, text: string): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function severityTag(e: DiagnosticEvent, color: boolean): string {
  const label = e.severity.toUpperCase().padEnd(8);
  if (!color) return label;
  const code = e.severity === "critical" || e.severity === "error" ? ANSI.red
    : e.severity === "warning" ? ANSI.yellow : ANSI.dim;
  return paint(true, code, label);
}

function evidenceLine(e: DiagnosticEvent, color: boolean): string {
  const repeat = e.occurrences > 1 ? ` (x${e.occurrences})` : "";
  const svc = e.service ? ` [${e.service}]` : "";
  return `  ${formatClock(e.timestamp)}  ${severityTag(e, color)}${svc} ${e.message}${repeat}`;
}

function renderFinding(
  report: DiagnosticReport, finding: Finding, index: number, color: boolean,
): string[] {
  const byId = new Map(report.timeline.map((e) => [e.id, e]));
  const lines: string[] = [];
  const confColor = finding.confidence.category === "high" ? ANSI.red
    : finding.confidence.category === "moderate" ? ANSI.yellow : ANSI.cyan;
  lines.push(paint(color, ANSI.bold,
    `${index + 1}. [${finding.id}] ${finding.title}`));
  lines.push("");
  lines.push(paint(color, ANSI.bold, "LIKELY CAUSE"));
  lines.push(`  ${finding.suspectedCause}`);
  lines.push("");
  lines.push(paint(color, ANSI.bold, "CONFIDENCE"));
  lines.push(`  ${paint(color, confColor, finding.confidence.category.toUpperCase())} (evidence score ${finding.confidence.score}/100 — not a probability) — ${finding.confidence.explanation}`);
  lines.push(`  Rule: ${finding.ruleId} v${finding.ruleVersion}  |  Run "whydidit explain ${finding.id}" for the scoring breakdown.`);
  if (finding.affectedServices.length) {
    lines.push(`  Affected: ${finding.affectedServices.join(", ")}`);
  }
  lines.push(`  Likely impact: ${finding.likelyImpact}`);
  lines.push("");
  lines.push(paint(color, ANSI.bold, "SUPPORTING EVIDENCE"));
  for (const id of finding.supportingEvidence) {
    const e = byId.get(id);
    if (e) lines.push(evidenceLine(e, color));
  }
  if (finding.contradictingEvidence.length) {
    lines.push("");
    lines.push(paint(color, ANSI.bold, "CONTRADICTING EVIDENCE"));
    for (const id of finding.contradictingEvidence) {
      const e = byId.get(id);
      if (e) lines.push(evidenceLine(e, color));
    }
    lines.push("  (Success signals after the failures — the problem may have recovered, or be intermittent.)");
  }
  if (finding.competingHypotheses.length) {
    lines.push("");
    lines.push(paint(color, ANSI.bold, "OTHER POSSIBILITIES"));
    for (const h of finding.competingHypotheses) lines.push(`  - ${h}`);
  }
  lines.push("");
  lines.push(paint(color, ANSI.bold, "WHAT TO CHECK NEXT"));
  finding.nextChecks.forEach((c, i) => lines.push(`  ${i + 1}. ${c}`));
  lines.push("");
  lines.push(paint(color, ANSI.bold, "POSSIBLE FIXES (review before running anything)"));
  for (const r of finding.remediation) lines.push(`  - ${r}`);
  const limits = [...finding.missingEvidence, ...finding.limitations];
  if (limits.length) {
    lines.push("");
    lines.push(paint(color, ANSI.bold, "LIMITATIONS"));
    for (const l of limits) lines.push(`  - ${l}`);
  }
  return lines;
}

export function renderReport(report: DiagnosticReport, options: { color: boolean }): string {
  const { color } = options;
  const lines: string[] = [];
  lines.push(paint(color, ANSI.bold, "WHYDIDIT — INCIDENT DIAGNOSTICS"));
  lines.push(`Incident: ${report.incident.title}`);
  lines.push(`Time range: ${report.incident.timeRange.description}`
    + (report.incident.timeRange.from
      ? ` (${formatDateTime(report.incident.timeRange.from)} → ${formatDateTime(report.incident.timeRange.to)})`
      : ""));
  lines.push(`Events analyzed: ${report.eventCount}${report.truncated ? " (truncated at configured limits)" : ""}`);
  lines.push("");
  lines.push(report.summary);
  lines.push("");

  lines.push(paint(color, ANSI.bold, "SOURCES"));
  for (const s of report.sources) {
    const mark = s.status === "ok" ? "ok" : s.status;
    lines.push(`  [${mark}] ${s.label} — ${s.detail} (${s.eventCount} events)`);
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push(paint(color, ANSI.bold,
      report.verdict === "no-failures-detected" ? "NO FAILURES DETECTED" : "INCONCLUSIVE"));
    lines.push(report.verdict === "no-failures-detected"
      ? "  No failure patterns matched the collected evidence. That is not proof nothing failed — check the source list above for gaps."
      : "  The available evidence is not enough to name a likely cause. Widen the time range, add log sources, or run with privileges that can read the journal/Docker.");
    lines.push("");
  } else {
    report.findings.forEach((finding, i) => {
      lines.push(...renderFinding(report, finding, i, color));
      lines.push("");
      lines.push("-".repeat(72));
      lines.push("");
    });
  }

  const notable = report.timeline.filter((e) => e.severity === "error" || e.severity === "critical" || e.severity === "warning");
  if (notable.length) {
    lines.push(paint(color, ANSI.bold, "TIMELINE (warnings and errors)"));
    for (const e of notable.slice(0, 50)) lines.push(evidenceLine(e, color));
    if (notable.length > 50) lines.push(`  … and ${notable.length - 50} more (see JSON report)`);
    lines.push("");
  }

  if (report.limitations.length) {
    lines.push(paint(color, ANSI.bold, "ANALYSIS LIMITATIONS"));
    for (const l of report.limitations) lines.push(`  - ${l}`);
    lines.push("");
  }
  lines.push(paint(color, ANSI.dim,
    "WhyDidIt is read-only: it never restarts services, edits config, or deletes files. Suggested commands are for you to review and run manually."));
  return lines.join("\n");
}

export function renderExplain(report: DiagnosticReport, finding: Finding, color: boolean): string {
  const byId = new Map(report.timeline.map((e) => [e.id, e]));
  const lines: string[] = [];
  lines.push(paint(color, ANSI.bold, `WHYDIDIT — EXPLAIN ${finding.id}`));
  lines.push(`${finding.title} (rule ${finding.ruleId} v${finding.ruleVersion})`);
  lines.push("");
  lines.push(`Suspected cause: ${finding.suspectedCause}`);
  lines.push("");
  lines.push(paint(color, ANSI.bold, "CONFIDENCE CALCULATION"));
  lines.push("  Deterministic evidence score (not a probability). Model: docs/architecture.md");
  for (const factor of finding.confidence.factors) {
    lines.push(`  ${factor.points >= 0 ? "+" : ""}${factor.points}  ${factor.label}`);
  }
  lines.push(`  = ${finding.confidence.score}/100 → ${finding.confidence.category.toUpperCase()} — ${finding.confidence.explanation}`);
  lines.push("");
  lines.push(paint(color, ANSI.bold, "SUPPORTING EVIDENCE"));
  for (const id of finding.supportingEvidence) {
    const e = byId.get(id);
    if (e) lines.push(`${evidenceLine(e, color)}\n      source=${e.source} (${e.sourceLabel}) type=${e.eventType} keys=${e.correlationKeys.join(",") || "-"}`);
  }
  if (finding.contradictingEvidence.length) {
    lines.push("");
    lines.push(paint(color, ANSI.bold, "CONTRADICTING EVIDENCE"));
    for (const id of finding.contradictingEvidence) {
      const e = byId.get(id);
      if (e) lines.push(evidenceLine(e, color));
    }
  }
  if (finding.missingEvidence.length || finding.limitations.length) {
    lines.push("");
    lines.push(paint(color, ANSI.bold, "WHAT WOULD CHANGE THIS CONCLUSION"));
    for (const l of [...finding.missingEvidence, ...finding.limitations]) lines.push(`  - ${l}`);
  }
  return lines.join("\n");
}
