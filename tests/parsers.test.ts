import assert from "node:assert/strict";
import { test } from "node:test";
import { parseLine, hintFromFilename } from "../src/parsers.js";
import { normalizeEvents } from "../src/events.js";
import { classify } from "../src/classify.js";

test("nginx error log: upstream refused classified with correlation keys", () => {
  const ev = parseLine(
    '2026/12/28 14:02:11 [error] 1234#1234: *881 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.10, upstream: "http://127.0.0.1:3000/", host: "example.com"',
    { sourceLabel: "nginx-error.log", hint: "nginx-error" },
  );
  assert.ok(ev);
  assert.equal(ev.eventType, "nginx.upstream_refused");
  assert.equal(ev.source, "nginx-error");
  assert.equal(ev.service, "nginx");
  assert.ok(ev.correlationKeys.includes("upstream:127.0.0.1:3000"));
  assert.ok(ev.correlationKeys.includes("port:3000"));
});

test("nginx access log: status classified, timestamp with timezone", () => {
  const ev = parseLine(
    '203.0.113.10 - - [28/Dec/2026:14:02:11 +0600] "GET /api HTTP/1.1" 502 157 "-" "curl/8"',
    { sourceLabel: "access.log", hint: "nginx-access" },
  );
  assert.equal(ev?.eventType, "http.502");
  assert.equal(ev?.metadata.httpStatus, 502);
  assert.equal(ev?.timestamp, "2026-12-28T08:02:11.000Z");
});

test("journal JSON: unit, priority, manager-message attribution", () => {
  const ev = parseLine(JSON.stringify({
    __REALTIME_TIMESTAMP: "1798436531000000",
    MESSAGE: "myapp.service: Scheduled restart job, restart counter is at 2.",
    _SYSTEMD_UNIT: "init.scope",
    SYSLOG_IDENTIFIER: "systemd",
    PRIORITY: "6",
    _PID: "1",
  }), { sourceLabel: "journal", hint: "journal" });
  assert.equal(ev?.service, "myapp.service");
  assert.equal(ev?.eventType, "systemd.service_restart");
  assert.equal(ev?.source, "journal");
});

test("structured app JSON log (pino style)", () => {
  const ev = parseLine(
    '{"level":50,"time":"2026-12-28T10:05:11+06:00","service":"api","msg":"database connection failed"}',
    { sourceLabel: "app.log", hint: "app" },
  );
  assert.equal(ev?.eventType, "app.db_connection_failed");
  assert.equal(ev?.severity, "error");
  assert.equal(ev?.service, "api");
});

test("syslog format with unit attribution", () => {
  const ev = parseLine(
    "Dec 28 09:15:01 web1 systemd[1]: Failed to start myapp.service - MyApp.",
    { sourceLabel: "journal.log", hint: "journal" },
  );
  assert.equal(ev?.service, "myapp.service");
  assert.equal(ev?.eventType, "systemd.service_failed");
});

test("malformed lines never throw; stack frames are skipped", () => {
  assert.equal(parseLine("    at Object.<anonymous> (/app/index.js:10:5)", { sourceLabel: "x" }), null);
  assert.equal(parseLine("", { sourceLabel: "x" }), null);
  const ev = parseLine("{not json at all", { sourceLabel: "x" });
  assert.ok(ev); // falls back to generic parsing
  const junk = parseLine("\x00\x01 binary-ish", { sourceLabel: "x" });
  assert.ok(junk === null || typeof junk.message === "string");
});

test("secrets in log lines are redacted at parse time", () => {
  const ev = parseLine(
    "2026-12-28T10:00:00Z [api] connecting with password=hunter2secret",
    { sourceLabel: "app.log", hint: "app" },
  );
  assert.ok(ev && !ev.message.includes("hunter2secret"));
});

test("classify: OOM requires evidence, exit 137 alone is not OOM", () => {
  assert.equal(classify("Container api OOMKilled=true").eventType, "docker.oom_killed");
  assert.notEqual(classify("container exited with code 137").eventType, "docker.oom_killed");
  assert.equal(classify("Out of memory: Killed process 1234 (node)").eventType, "host.oom_kill");
});

test("hintFromFilename", () => {
  assert.equal(hintFromFilename("/var/log/nginx/error.log"), "nginx-error");
  assert.equal(hintFromFilename("nginx-access.log"), "nginx-access");
  assert.equal(hintFromFilename("journal.log"), "journal");
  assert.equal(hintFromFilename("myapp.log"), "myapp");
});

test("normalizeEvents dedupes repeats but keeps occurrence count", () => {
  const lines = [0, 1, 2].map((i) => parseLine(
    `2026/12/28 14:02:1${i} [error] 1#1: *${i} connect() failed (111: Connection refused) while connecting to upstream, upstream: "http://127.0.0.1:3000/"`,
    { sourceLabel: "e.log", hint: "nginx-error" },
  )!).filter(Boolean);
  const normalized = normalizeEvents(lines);
  assert.equal(normalized.length, 1);
  assert.equal(normalized[0]?.occurrences, 3);
  assert.ok(normalized[0]?.firstSeen && normalized[0]?.lastSeen);
  assert.notEqual(normalized[0]?.firstSeen, normalized[0]?.lastSeen);
});
