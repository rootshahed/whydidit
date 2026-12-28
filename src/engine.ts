import { access } from "node:fs/promises";
import { constants } from "node:fs";
import { analyzeBundle } from "./bundle.js";
import { normalizeEvents, totalOccurrences } from "./events.js";
import { runRules } from "./rules.js";
import {
  collectDocker, collectFromPath, collectHost, collectJournal, collectSystemdUnit,
  type CollectResult,
} from "./sources.js";
import type {
  DiagnosticEvent, DiagnosticReport, EngineConfig, SourceStatus,
} from "./types.js";

export const VERSION = "0.1.0";

export interface DiagnoseOptions {
  config: EngineConfig;
  /** Null = no lower bound (file/bundle analysis of everything present). */
  from: Date | null;
  to: Date | null;
  rangeDescription: string;
  service: string | null;
  container: string | null;
  sourcePaths: string[];
  bundlePath: string | null;
  /** Include live host resource checks (default: only for live diagnosis). */
  includeHost?: boolean;
}

const NGINX_LOGS = ["/var/log/nginx/error.log", "/var/log/nginx/access.log"];

export async function runDiagnosis(options: DiagnoseOptions): Promise<DiagnosticReport> {
  const { config } = options;
  const now = new Date();
  const to = options.to ?? now;
  const from = options.from;
  const results: CollectResult[] = [];
  const extraStatuses: SourceStatus[] = [];
  let truncated = false;

  if (options.bundlePath) {
    const bundle = await analyzeBundle(options.bundlePath, config);
    results.push({
      events: bundle.events,
      truncated: bundle.truncated,
      status: {
        kind: "bundle", label: options.bundlePath, status: "ok",
        eventCount: bundle.events.length,
        detail: bundle.manifest
          ? `bundle created ${bundle.manifest.createdAt}`
          : "bundle without manifest",
      },
    });
    extraStatuses.push(...bundle.statuses);
  } else if (options.sourcePaths.length > 0) {
    for (const path of options.sourcePaths) {
      results.push(await collectFromPath(path, config, { from, to: options.to }));
    }
    if (options.container) {
      results.push(await collectDocker(config, options.container, { from: from ?? new Date(now.getTime() - 3600000), to }));
    }
    if (options.includeHost) results.push(await collectHost(config));
  } else {
    // Live diagnosis from system sources.
    const liveFrom = from ?? new Date(now.getTime() - 30 * 60000);
    results.push(await collectJournal(config, { from: liveFrom, to }, options.service));
    if (options.service) {
      const unit = options.service.includes(".") ? options.service : `${options.service}.service`;
      results.push(await collectSystemdUnit(config, unit));
    }
    for (const logPath of NGINX_LOGS) {
      try {
        await access(logPath, constants.R_OK);
        results.push(await collectFromPath(logPath, config, { from: liveFrom, to }));
      } catch (e) {
        const code = (e as { code?: string }).code;
        extraStatuses.push({
          kind: logPath.includes("error") ? "nginx-error" : "nginx-access",
          label: logPath,
          status: "unavailable",
          eventCount: 0,
          detail: code === "ENOENT" ? "does not exist on this host" : "exists but not readable by this user",
        });
      }
    }
    if (options.container) {
      results.push(await collectDocker(config, options.container, { from: liveFrom, to }));
    }
    results.push(await collectHost(config));
  }

  const allEvents: DiagnosticEvent[] = [];
  const statuses: SourceStatus[] = [];
  for (const result of results) {
    for (const e of result.events) allEvents.push(e);
    statuses.push(result.status);
    truncated = truncated || result.truncated;
  }
  statuses.push(...extraStatuses);

  // Optional service focus: keep surrounding system evidence for correlation,
  // but the incident is labelled with the requested service.
  const normalized = normalizeEvents(allEvents);
  const unavailableSources = statuses
    .filter((s) => s.status === "unavailable" || s.status === "error")
    .map((s) => s.kind);

  const findings = runRules({
    events: normalized,
    windowMs: config.correlationWindowMinutes * 60000,
    unavailableSources,
    service: options.service,
    container: options.container,
  });

  const errorEvents = normalized.filter((e) => e.severity === "error" || e.severity === "critical");
  const verdict: DiagnosticReport["verdict"] =
    findings.length > 0 ? "findings"
    : errorEvents.length > 0 || unavailableSources.length > 0 ? "inconclusive"
    : "no-failures-detected";

  const top = findings[0];
  const title = top ? top.title
    : options.service ? `Diagnosis for ${options.service}`
    : options.container ? `Diagnosis for container ${options.container}`
    : "Incident diagnosis";

  const summary = top
    ? `Most likely: ${top.suspectedCause} Confidence: ${top.confidence.category} (evidence score ${top.confidence.score}/100). ${findings.length > 1 ? `${findings.length - 1} additional finding(s) below.` : ""}`
    : verdict === "inconclusive"
      ? "Evidence was collected but is insufficient to name a likely cause. See sources and limitations below for what is missing."
      : "No failure patterns matched the collected evidence in this range.";

  const limitations: string[] = [];
  for (const s of statuses) {
    if (s.status === "unavailable" || s.status === "error") {
      limitations.push(`Source unavailable: ${s.label} — ${s.detail}. Absence of evidence from this source is not evidence nothing happened there.`);
    }
  }
  if (truncated) {
    limitations.push(`Input was truncated at configured limits (max ${config.maxEvents} events / ${Math.round(config.maxInputBytes / 1048576)} MiB per source). Older or excess events were not analyzed.`);
  }
  const timeless = normalized.filter((e) => !e.timestamp).length;
  if (timeless > 0) {
    limitations.push(`${timeless} event(s) had no parseable timestamp; temporal correlation for them is approximate.`);
  }
  if (!normalized.some((e) => e.eventType === "deployment.event")) {
    limitations.push("No deployment history was available, so the analysis cannot tell whether a deploy triggered the failure.");
  }
  limitations.push("Correlation shows events that align in time and identity; it does not by itself prove causation.");

  const timelineCap = 1000;
  const timeline = normalized.slice(0, timelineCap);
  if (normalized.length > timelineCap) truncated = true;

  const eventTimes = normalized.map((e) => e.timestamp).filter((t): t is string => !!t).sort();
  return {
    schemaVersion: 1,
    tool: { name: "whydidit", version: VERSION },
    generatedAt: now.toISOString(),
    incident: {
      title,
      timeRange: {
        from: from ? from.toISOString() : (eventTimes[0] ?? null),
        to: options.to ? to.toISOString()
          : from ? to.toISOString()
          : (eventTimes[eventTimes.length - 1] ?? to.toISOString()),
        description: options.rangeDescription,
      },
      service: options.service,
      container: options.container,
    },
    verdict,
    summary,
    sources: statuses,
    eventCount: totalOccurrences(normalized),
    truncated,
    timeline,
    findings,
    limitations,
  };
}
