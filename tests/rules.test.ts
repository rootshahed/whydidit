import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { runDiagnosis } from "../src/engine.js";
import { makeEvent, normalizeEvents } from "../src/events.js";
import { RULES, runRules, type RuleContext } from "../src/rules.js";
import { DEFAULT_CONFIG, type DiagnosticEvent, type SourceKind } from "../src/types.js";

const FIXTURES = join(process.cwd(), "examples", "fixtures");

async function diagnoseFixture(name: string) {
  return runDiagnosis({
    config: { ...DEFAULT_CONFIG },
    from: null, to: null,
    rangeDescription: "fixture",
    service: null, container: null,
    sourcePaths: [join(FIXTURES, name)],
    bundlePath: null,
  });
}

test("fixture: nginx 502 from unavailable upstream, high confidence, multi-source", async () => {
  const report = await diagnoseFixture("nginx-502");
  const top = report.findings[0];
  assert.equal(top?.ruleId, "nginx-upstream-unavailable");
  assert.equal(top?.confidence.category, "high");
  const sources = new Set(
    report.timeline.filter((e) => top?.supportingEvidence.includes(e.id)).map((e) => e.source),
  );
  assert.ok(sources.size >= 3, `expected >=3 corroborating sources, got ${[...sources]}`);
});

test("fixture: systemd restart loop with port-in-use cause", async () => {
  const report = await diagnoseFixture("systemd-crash-loop");
  const ids = report.findings.map((f) => f.ruleId);
  assert.ok(ids.includes("systemd-restart-loop"));
  assert.ok(ids.includes("port-already-in-use"));
  assert.equal(report.findings[0]?.ruleId, "systemd-restart-loop");
});

test("fixture: docker OOM kill is the top finding", async () => {
  const report = await diagnoseFixture("docker-oom");
  assert.equal(report.findings[0]?.ruleId, "docker-oom-killed");
});

test("fixture: node database connection failure", async () => {
  const report = await diagnoseFixture("node-db-failure");
  assert.equal(report.findings[0]?.ruleId, "database-connection-failure");
});

test("fixture: disk exhaustion", async () => {
  const report = await diagnoseFixture("disk-full");
  assert.equal(report.findings[0]?.ruleId, "disk-exhaustion");
});

test("fixture: unrelated errors are not merged into one confident cause", async () => {
  const report = await diagnoseFixture("unrelated-incident");
  const nginx = report.findings.find((f) => f.ruleId === "nginx-upstream-unavailable");
  assert.ok(nginx);
  // Recovery evidence (200s after) must contradict and cap confidence.
  assert.ok(nginx.contradictingEvidence.length > 0);
  assert.notEqual(nginx.confidence.category, "high");
  // The days-old disk error must not be evidence for the nginx finding.
  const evidenceMessages = report.timeline
    .filter((e) => nginx.supportingEvidence.includes(e.id))
    .map((e) => e.message)
    .join(" ");
  assert.ok(!/ENOSPC|no space/.test(evidenceMessages));
});

test("fixture: insufficient evidence is inconclusive, not fabricated", async () => {
  const report = await diagnoseFixture("insufficient-evidence");
  assert.equal(report.findings.length, 0);
  assert.equal(report.verdict, "inconclusive");
});

/* ------------------------- synthetic rule coverage ------------------------ */

const T0 = new Date("2026-12-28T14:00:00Z").getTime();
function ev(
  message: string, source: SourceKind = "application",
  service: string | null = "api", offsetSec = 0,
  eventType?: string,
): DiagnosticEvent {
  return makeEvent({
    timestamp: new Date(T0 + offsetSec * 1000),
    source, sourceLabel: "test", service, message,
    ...(eventType ? { eventType } : {}),
  });
}

function ctx(events: DiagnosticEvent[], unavailable: string[] = []): RuleContext {
  return {
    events: normalizeEvents(events),
    windowMs: 10 * 60000,
    unavailableSources: unavailable,
    service: null, container: null,
  };
}

function ruleIds(events: DiagnosticEvent[], unavailable: string[] = []): string[] {
  return runRules(ctx(events, unavailable)).map((f) => f.ruleId);
}

test("every rule has metadata and remediation", () => {
  assert.ok(RULES.length >= 18);
  for (const rule of RULES) {
    const d = rule.definition;
    assert.ok(d.id && d.version && d.title && d.description, d.id);
    assert.ok(d.nextChecks.length > 0 && d.remediation.length > 0, d.id);
  }
  const ids = RULES.map((r) => r.definition.id);
  assert.equal(new Set(ids).size, ids.length, "rule ids must be unique");
});

test("rule: nginx upstream timeout + 504", () => {
  const ids = ruleIds([
    ev("upstream timed out (110: Connection timed out) while reading response header from upstream", "nginx-error", "nginx"),
    ev("GET / -> HTTP 504", "nginx-access", "nginx", 5, "http.504"),
  ]);
  assert.ok(ids.includes("nginx-upstream-timeout"));
});

test("rule: nginx upstream closed, dns, permission", () => {
  assert.ok(ruleIds([ev("upstream prematurely closed connection while reading response header from upstream", "nginx-error", "nginx")])
    .includes("nginx-upstream-closed"));
  assert.ok(ruleIds([ev('host not found in upstream "app.internal"', "nginx-error", "nginx")])
    .includes("nginx-dns-failure"));
  assert.ok(ruleIds([ev('open() "/var/www/index.html" failed (13: Permission denied)', "nginx-error", "nginx")])
    .includes("nginx-file-permission"));
});

test("rule: repeated 5xx without upstream signature is low-confidence", () => {
  const events = Array.from({ length: 6 }, (_, i) =>
    ev(`GET /x${i} -> HTTP 500`, "nginx-access", "nginx", i * 10, "http.5xx"));
  const findings = runRules(ctx(events));
  const spike = findings.find((f) => f.ruleId === "http-5xx-spike");
  assert.ok(spike);
  assert.equal(spike.confidence.category, "low");
  assert.ok(spike.missingEvidence.length > 0);
});

test("rule: systemd missing executable / dependency / timeout", () => {
  assert.ok(ruleIds([ev("myapp.service: Failed to execute /opt/myapp/run.sh: No such file or directory", "journal", "myapp.service")])
    .includes("systemd-service-failed"));
  assert.ok(ruleIds([ev("Dependency failed for myapp.service", "journal", "myapp.service")])
    .includes("systemd-service-failed"));
});

test("rule: docker exit 137 without OOM evidence does not claim OOM", () => {
  const findings = runRules(ctx([
    ev("Container api exited with code 137", "docker", "api"),
  ]));
  const ids = findings.map((f) => f.ruleId);
  assert.ok(ids.includes("docker-container-exit"));
  assert.ok(!ids.includes("docker-oom-killed"));
  const exit = findings.find((f) => f.ruleId === "docker-container-exit");
  assert.ok(exit?.competingHypotheses.some((h) => /do not assume/i.test(h)));
});

test("rule: node crash, missing env, network failure", () => {
  assert.ok(ruleIds([ev("UnhandledPromiseRejection: Error: boom")]).includes("node-unhandled-exception"));
  assert.ok(ruleIds([ev("Missing environment variable: DATABASE_URL is required")]).includes("node-missing-env"));
  assert.ok(ruleIds([ev("getaddrinfo EAI_AGAIN api.internal")]).includes("network-connectivity-failure"));
});

test("rule: host OOM, memory pressure, read-only fs", () => {
  assert.ok(ruleIds([ev("Out of memory: Killed process 2210 (node) total-vm:2048MB", "journal", "kernel")])
    .includes("host-oom-kill"));
  assert.ok(ruleIds([ev("Only 3% memory available", "host", "host", 0, "host.memory_pressure")])
    .includes("host-memory-pressure"));
  assert.ok(ruleIds([ev("failed to write: Read-only file system")]).includes("filesystem-readonly"));
});

test("rule: deployment followed by failure is a hypothesis, not proof", () => {
  const findings = runRules(ctx([
    ev("deployment v1.4.2 completed", "deployment", "api", 0),
    ev("myapp.service: Main process exited, code=exited, status=1/FAILURE", "journal", "myapp.service", 120),
  ]));
  const deploy = findings.find((f) => f.ruleId === "deployment-followed-by-failure");
  assert.ok(deploy);
  assert.notEqual(deploy.confidence.category, "high");
  assert.ok(deploy.limitations.some((l) => /not causation/i.test(l)));
});

test("missing sources lower confidence and are reported as missing evidence", () => {
  const events = [
    ev('connect() failed (111: Connection refused) while connecting to upstream, upstream: "http://127.0.0.1:3000/"', "nginx-error", "nginx"),
  ];
  const withJournal = runRules(ctx(events));
  const withoutJournal = runRules(ctx(events, ["journal", "systemd"]));
  const a = withJournal.find((f) => f.ruleId === "nginx-upstream-unavailable");
  const b = withoutJournal.find((f) => f.ruleId === "nginx-upstream-unavailable");
  assert.ok(a && b);
  assert.ok(b.confidence.score <= a.confidence.score);
  assert.ok(b.missingEvidence.some((m) => /journal/i.test(m)));
});

test("temporally distant corroboration is not counted as supporting evidence", () => {
  const findings = runRules(ctx([
    ev('connect() failed (111: Connection refused) while connecting to upstream, upstream: "http://127.0.0.1:3000/"', "nginx-error", "nginx", 0),
    // Service failure 3 days earlier — unrelated.
    ev("myapp.service: Main process exited, code=exited, status=1/FAILURE", "journal", "myapp.service", -3 * 86400),
  ]));
  const nginx = findings.find((f) => f.ruleId === "nginx-upstream-unavailable");
  assert.ok(nginx);
  assert.equal(nginx.supportingEvidence.length, 1);
});
