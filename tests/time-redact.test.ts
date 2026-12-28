import assert from "node:assert/strict";
import { test } from "node:test";
import { extractTimestamp, parseDurationMs, parseTimeArg } from "../src/time.js";
import { redact, redactValue } from "../src/redact.js";
import { scoreConfidence } from "../src/confidence.js";

test("parseDurationMs handles units and rejects junk", () => {
  assert.equal(parseDurationMs("30m"), 30 * 60000);
  assert.equal(parseDurationMs("1h"), 3600000);
  assert.equal(parseDurationMs("2d"), 2 * 86400000);
  assert.equal(parseDurationMs("45s"), 45000);
  assert.equal(parseDurationMs("soon"), null);
  assert.equal(parseDurationMs("30"), null);
});

test("parseTimeArg: duration is relative, ISO is absolute", () => {
  const now = new Date("2026-12-28T12:00:00Z");
  assert.equal(parseTimeArg("30m", now)?.toISOString(), "2026-12-28T11:30:00.000Z");
  assert.equal(parseTimeArg("2026-12-28T10:00:00Z", now)?.toISOString(), "2026-12-28T10:00:00.000Z");
  assert.equal(parseTimeArg("now", now), now);
  assert.equal(parseTimeArg("gibberish", now), null);
});

test("extractTimestamp: nginx access timezone offset is honoured", () => {
  const { date } = extractTimestamp('1.2.3.4 - - [28/Dec/2026:14:02:11 +0600] "GET / HTTP/1.1" 502 1');
  assert.equal(date?.toISOString(), "2026-12-28T08:02:11.000Z");
});

test("extractTimestamp: ISO with offset, nginx error, epoch", () => {
  assert.equal(
    extractTimestamp("2026-12-28T14:02:11+06:00 hello").date?.toISOString(),
    "2026-12-28T08:02:11.000Z",
  );
  const nginx = extractTimestamp("2026/12/28 14:02:11 [error] boom");
  assert.equal(nginx.date?.getHours(), 14);
  assert.match(nginx.rest, /\[error\]/);
  assert.equal(
    extractTimestamp("1798436531 hello").date?.getUTCFullYear(),
    new Date(1798436531 * 1000).getUTCFullYear(),
  );
});

test("extractTimestamp: syslog year rolls back for future dates", () => {
  const ref = new Date(2027, 0, 1, 0, 5, 0); // Jan 1 2027 local
  const { date } = extractTimestamp("Dec 31 23:59:00 host app[1]: hi", ref);
  assert.equal(date?.getFullYear(), 2026);
});

test("redact removes common secrets but keeps the message readable", () => {
  const cases: Array<[string, string]> = [
    ["Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"],
    ["password=hunter2secret connecting", "hunter2secret"],
    ["postgres://user:s3cr3tpw@db.internal:5432/app", "s3cr3tpw"],
    ['{"api_key": "sk-live-1234567890abcdef"}', "sk-live-1234567890abcdef"],
    ["Cookie: session=abcdef123456; Path=/", "abcdef123456"],
    ["token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart", "eyJhbGciOiJIUzI1NiJ9"],
    ["aws key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"],
    ["-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"],
  ];
  for (const [input, secret] of cases) {
    const out = redact(input);
    assert.ok(!out.includes(secret), `secret leaked in: ${out}`);
    assert.match(out, /REDACTED/);
  }
  assert.equal(redact("connection refused to 127.0.0.1:3000"), "connection refused to 127.0.0.1:3000");
});

test("redactValue redacts nested structures and secret-named keys", () => {
  const out = redactValue({ a: { password: "hunter2", note: "Bearer abcdefghijklmnop" } });
  assert.equal(out.a.password, "[REDACTED]");
  assert.ok(!out.a.note.includes("abcdefghijklmnop"));
});

test("confidence: corroboration raises, contradiction and missing data lower", () => {
  const strong = scoreConfidence({
    direct: true, independentSources: 3, repetitions: 5,
    temporalConsistency: true, contradictions: 0, missingSources: 0,
  });
  assert.equal(strong.category, "high");
  const weak = scoreConfidence({
    direct: false, independentSources: 1, repetitions: 1,
    temporalConsistency: false, contradictions: 0, missingSources: 0,
  });
  assert.equal(weak.category, "low");
  const contradicted = scoreConfidence({
    direct: true, independentSources: 2, repetitions: 3,
    temporalConsistency: true, contradictions: 2, missingSources: 2,
  });
  assert.ok(contradicted.score < strong.score);
  assert.ok(contradicted.factors.some((f) => f.points < 0));
  // Score is bounded.
  const max = scoreConfidence({
    direct: true, independentSources: 99, repetitions: 99,
    temporalConsistency: true, contradictions: 0, missingSources: 0,
  });
  assert.ok(max.score <= 100);
});
