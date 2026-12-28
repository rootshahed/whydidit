export type Severity = "debug" | "info" | "warning" | "error" | "critical";
export type ConfidenceCategory = "low" | "moderate" | "high";
export type SourceKind =
  | "nginx-error" | "nginx-access" | "journal" | "systemd" | "docker"
  | "application" | "host" | "file" | "bundle" | "deployment";

export interface DiagnosticEvent {
  id: string;
  /** ISO-8601 timestamp, or null when the source line carried no usable time. */
  timestamp: string | null;
  source: SourceKind;
  /** Human label of where the event came from, e.g. a file path or unit name. */
  sourceLabel: string;
  service: string | null;
  severity: Severity;
  eventType: string;
  message: string;
  host: string | null;
  processId: number | null;
  containerId: string | null;
  correlationKeys: string[];
  metadata: Record<string, string | number | boolean | null>;
  /** How many identical events were folded into this one during deduplication. */
  occurrences: number;
  firstSeen: string | null;
  lastSeen: string | null;
}

export interface SourceStatus {
  kind: SourceKind | "capability";
  label: string;
  status: "ok" | "unavailable" | "error" | "skipped" | "truncated";
  detail: string;
  eventCount: number;
}

export interface ConfidenceFactor {
  label: string;
  points: number;
}

export interface Finding {
  id: string;
  ruleId: string;
  ruleVersion: string;
  title: string;
  suspectedCause: string;
  confidence: {
    /** Deterministic evidence score 0-100. Not a statistical probability. */
    score: number;
    category: ConfidenceCategory;
    explanation: string;
    factors: ConfidenceFactor[];
  };
  supportingEvidence: string[]; // event ids
  contradictingEvidence: string[]; // event ids
  affectedServices: string[];
  likelyImpact: string;
  nextChecks: string[];
  remediation: string[];
  missingEvidence: string[];
  competingHypotheses: string[];
  limitations: string[];
  firstEvidenceAt: string | null;
  lastEvidenceAt: string | null;
}

export interface DiagnosticReport {
  schemaVersion: 1;
  tool: { name: "whydidit"; version: string };
  generatedAt: string;
  incident: {
    title: string;
    timeRange: { from: string | null; to: string | null; description: string };
    service: string | null;
    container: string | null;
  };
  verdict: "findings" | "inconclusive" | "no-failures-detected";
  summary: string;
  sources: SourceStatus[];
  eventCount: number;
  truncated: boolean;
  timeline: DiagnosticEvent[];
  findings: Finding[];
  limitations: string[];
}

export interface RuleDefinition {
  id: string;
  version: string;
  title: string;
  category: string;
  description: string;
  remediation: string[];
  nextChecks: string[];
}

export interface EngineConfig {
  maxEvents: number;
  maxInputBytes: number;
  maxBundleBytes: number;
  correlationWindowMinutes: number;
  commandTimeoutMs: number;
}

export const DEFAULT_CONFIG: EngineConfig = {
  maxEvents: 20000,
  maxInputBytes: 64 * 1024 * 1024,
  maxBundleBytes: 50 * 1024 * 1024,
  correlationWindowMinutes: 10,
  commandTimeoutMs: 15000,
};
