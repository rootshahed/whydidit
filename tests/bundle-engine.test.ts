import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import {
  analyzeBundle, buildTarGz, createBundle, parseTar, validateEntryName,
} from "../src/bundle.js";
import { runDiagnosis } from "../src/engine.js";
import { validateReport } from "../src/report.js";
import { collectFromPath, collectJournal } from "../src/sources.js";
import { DEFAULT_CONFIG } from "../src/types.js";

const config = { ...DEFAULT_CONFIG };

async function tempDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), "whydidit-test-"));
}

/** Craft a raw tar buffer (allows entries buildTarGz would refuse). */
function rawTar(entries: Array<{ name: string; type: string; data: string }>): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data, "utf8");
    const header = Buffer.alloc(512, 0);
    header.write(entry.name.slice(0, 100), 0, 100, "utf8");
    header.write(data.length.toString(8).padStart(11, "0") + "\0", 124, 12, "utf8");
    header.fill(0x20, 148, 156);
    header[156] = entry.type.charCodeAt(0);
    header.write("ustar\0", 257, 6, "utf8");
    let checksum = 0;
    for (const b of header) checksum += b;
    header.write(checksum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "utf8");
    chunks.push(header, data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

test("bundle round-trip: create (redacted) then analyze offline", async () => {
  const dir = await tempDir();
  await writeFile(join(dir, "nginx-error.log"),
    '2026/12/28 14:02:11 [error] 1#1: *1 connect() failed (111: Connection refused) while connecting to upstream, upstream: "http://127.0.0.1:3000/" password=hunter2secret\n');
  const bundlePath = join(dir, "incident.tar.gz");
  const created = await createBundle(dir, bundlePath, config);
  assert.equal(created.files.length, 1);
  const raw = await readFile(bundlePath);
  assert.ok(!raw.includes("hunter2secret"), "secret must be redacted before packaging");

  const analysis = await analyzeBundle(bundlePath, config);
  assert.equal(analysis.manifest?.format, "whydidit-bundle");
  assert.ok(analysis.events.some((e) => e.eventType === "nginx.upstream_refused"));

  const report = await runDiagnosis({
    config, from: null, to: null, rangeDescription: "bundle",
    service: null, container: null, sourcePaths: [], bundlePath,
  });
  assert.equal(report.findings[0]?.ruleId, "nginx-upstream-unavailable");
  assert.deepEqual(validateReport(report), []);
});

test("malicious bundle: path traversal is rejected", async () => {
  const dir = await tempDir();
  const evil = join(dir, "evil.tar.gz");
  await writeFile(evil, gzipSync(rawTar([
    { name: "../../etc/cron.d/pwn", type: "0", data: "* * * * * root id\n" },
  ])));
  await assert.rejects(() => analyzeBundle(evil, config), /path traversal/);
});

test("malicious bundle: absolute paths and symlinks are rejected", async () => {
  const dir = await tempDir();
  const abs = join(dir, "abs.tar.gz");
  await writeFile(abs, gzipSync(rawTar([{ name: "/etc/passwd", type: "0", data: "x" }])));
  await assert.rejects(() => analyzeBundle(abs, config), /absolute path/);

  const link = join(dir, "link.tar.gz");
  await writeFile(link, gzipSync(rawTar([{ name: "logs/evil.log", type: "2", data: "" }])));
  await assert.rejects(() => analyzeBundle(link, config), /not allowed/);
});

test("bundle limits: oversized bundle and entries are rejected", async () => {
  const dir = await tempDir();
  const bundlePath = join(dir, "big.tar.gz");
  await writeFile(bundlePath, buildTarGz([
    { name: "logs/app.log", data: Buffer.alloc(100000, 0x61) },
  ]));
  await assert.rejects(
    () => analyzeBundle(bundlePath, { ...config, maxBundleBytes: 100 }),
    /over the .* limit/,
  );
  assert.throws(
    () => parseTar(rawTar([{ name: "a.log", type: "0", data: "x".repeat(5000) }]),
      { maxEntries: 10, maxEntryBytes: 100, maxTotalBytes: 10000 }),
    /too large/,
  );
});

test("bundle: manifest listing a missing source is reported, not hidden", async () => {
  const dir = await tempDir();
  const bundlePath = join(dir, "partial.tar.gz");
  await writeFile(bundlePath, buildTarGz([
    {
      name: "manifest.json",
      data: Buffer.from(JSON.stringify({
        format: "whydidit-bundle", version: 1, createdAt: "2026-12-28T00:00:00Z",
        sources: [
          { name: "app.log", kind: "app", path: "logs/app.log" },
          { name: "journal.log", kind: "journal", path: "logs/journal.log" },
        ],
      })),
    },
    { name: "logs/app.log", data: Buffer.from("2026-12-28T10:00:00Z [api] INFO started\n") },
  ]));
  const analysis = await analyzeBundle(bundlePath, config);
  assert.ok(analysis.statuses.some(
    (s) => s.status === "unavailable" && /missing from the archive/.test(s.detail),
  ));
});

test("validateEntryName normalises safe names", () => {
  assert.equal(validateEntryName("./logs/app.log"), "logs/app.log");
  assert.throws(() => validateEntryName("../secret"));
  assert.throws(() => validateEntryName("/abs/path"));
});

test("engine: missing source path is an error status, not a crash or fake success", async () => {
  const report = await runDiagnosis({
    config, from: null, to: null, rangeDescription: "test",
    service: null, container: null,
    sourcePaths: ["/definitely/does/not/exist-xyz"],
    bundlePath: null,
  });
  assert.equal(report.eventCount, 0);
  assert.ok(report.sources.some((s) => s.status === "error"));
  assert.equal(report.verdict, "inconclusive");
  assert.ok(report.limitations.some((l) => /Source unavailable/.test(l)));
});

test("engine: healthy logs produce no-failures-detected", async () => {
  const dir = await tempDir();
  await writeFile(join(dir, "app.log"),
    "2026-12-28T10:00:00Z [api] INFO started\n2026-12-28T10:01:00Z [api] INFO request ok\n");
  const report = await runDiagnosis({
    config, from: null, to: null, rangeDescription: "test",
    service: null, container: null, sourcePaths: [dir], bundlePath: null,
  });
  assert.equal(report.verdict, "no-failures-detected");
  assert.equal(report.findings.length, 0);
});

test("large log handling: bounded by maxEvents with truncation flagged", async () => {
  const dir = await tempDir();
  const lines = Array.from({ length: 30000 }, (_, i) =>
    `2026-12-28T10:00:00Z [api] INFO request ${i} completed`).join("\n");
  const file = join(dir, "big.log");
  await writeFile(file, lines);
  const result = await collectFromPath(file, { ...config, maxEvents: 1000 }, { from: null, to: null });
  assert.equal(result.events.length, 1000);
  assert.equal(result.truncated, true);
  assert.equal(result.status.status, "truncated");
});

test("missing tool: journal collection reports unavailable instead of throwing", async () => {
  const oldPath = process.env.PATH;
  process.env.PATH = "";
  try {
    const result = await collectJournal(config,
      { from: new Date(Date.now() - 60000), to: new Date() }, null);
    assert.equal(result.status.status, "unavailable");
    assert.match(result.status.detail, /journalctl not found/);
    assert.equal(result.events.length, 0);
  } finally {
    process.env.PATH = oldPath;
  }
});

test("report validation catches structural problems", () => {
  assert.ok(validateReport(null).length > 0);
  assert.ok(validateReport({ schemaVersion: 2 }).length > 0);
  assert.ok(validateReport({
    schemaVersion: 1, tool: { name: "whydidit" }, generatedAt: "x",
    incident: { title: "t" }, verdict: "findings",
    sources: [], timeline: [], findings: [{ id: "F-001" }],
  }).length > 0);
});

test("large input beyond spread limits does not overflow the stack", async () => {
  const dir = await tempDir();
  const lines = Array.from({ length: 60000 }, (_, i) =>
    `2026-12-28T10:00:00Z [api] INFO request ${i} completed`).join("\n");
  const file = join(dir, "huge.log");
  await writeFile(file, lines);
  const report = await runDiagnosis({
    config: { ...config, maxEvents: 100000 },
    from: null, to: null, rangeDescription: "test",
    service: null, container: null, sourcePaths: [file], bundlePath: null,
  });
  assert.equal(report.eventCount, 60000);
});
