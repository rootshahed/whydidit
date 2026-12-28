#!/usr/bin/env node
// Benchmark: generate a large synthetic log, run file-based diagnosis,
// report wall time and peak RSS. Run: npm run benchmark
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir, cpus, platform, release, totalmem } from "node:os";
import { join } from "node:path";
import { runDiagnosis, DEFAULT_CONFIG } from "../dist/index.js";

const LINES = Number(process.env.BENCH_LINES ?? 200000);
const dir = mkdtempSync(join(tmpdir(), "whydidit-bench-"));
const file = join(dir, "app.log");
const chunks = [];
for (let i = 0; i < LINES; i++) {
  const sec = String(i % 60).padStart(2, "0");
  const min = String(Math.floor(i / 60) % 60).padStart(2, "0");
  if (i % 10000 === 9999) {
    chunks.push(`2026-12-28T10:${min}:${sec}Z [api] Error: ENOSPC: no space left on device`);
  } else {
    chunks.push(`2026-12-28T10:${min}:${sec}Z [api] INFO request ${i} completed status=200 duration=12ms`);
  }
}
writeFileSync(file, chunks.join("\n"));

console.log(`node ${process.version} on ${platform()} ${release()}`);
console.log(`cpu: ${cpus()[0]?.model ?? "unknown"} x${cpus().length}, RAM ${Math.round(totalmem() / 1073741824)} GiB`);
console.log(`dataset: ${LINES} log lines (${Math.round(chunks.join("\n").length / 1048576)} MiB), maxEvents=${DEFAULT_CONFIG.maxEvents}`);

const maxEvents = Number(process.env.BENCH_MAX_EVENTS ?? DEFAULT_CONFIG.maxEvents);
console.log(`maxEvents for this run: ${maxEvents}`);
for (let run = 1; run <= 3; run++) {
  const start = performance.now();
  const report = await runDiagnosis({
    config: { ...DEFAULT_CONFIG, maxEvents },
    from: null, to: null, rangeDescription: "benchmark",
    service: null, container: null, sourcePaths: [file], bundlePath: null,
  });
  const ms = performance.now() - start;
  const rss = Math.round(process.memoryUsage().rss / 1048576);
  console.log(
    `run ${run}: ${ms.toFixed(0)} ms, events analyzed=${report.eventCount}, `
    + `findings=${report.findings.length}, truncated=${report.truncated}, RSS=${rss} MiB`,
  );
}
