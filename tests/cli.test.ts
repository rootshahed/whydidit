import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const CLI = join(process.cwd(), "dist", "cli.js");
const FIXTURE = join(process.cwd(), "examples", "fixtures", "nginx-502");

interface RunResult { stdout: string; stderr: string; code: number }

function run(args: string[], env: NodeJS.ProcessEnv = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args],
      { env: { ...process.env, ...env }, timeout: 30000 },
      (error, stdout, stderr) => {
        resolve({
          stdout, stderr,
          code: error && typeof (error as { code?: unknown }).code === "number"
            ? (error as { code: number }).code : 0,
        });
      });
  });
}

test("cli: --help and --version exit 0", async () => {
  const help = await run(["--help"]);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /whydidit diagnose/);
  const version = await run(["--version"]);
  assert.equal(version.code, 0);
  assert.match(version.stdout, /^whydidit \d+\.\d+\.\d+/);
});

test("cli: unknown command/option is a usage error (exit 2)", async () => {
  assert.equal((await run(["frobnicate"])).code, 2);
  assert.equal((await run(["diagnose", "--bogus"])).code, 2);
  assert.equal((await run(["diagnose", "--since", "gibberish"])).code, 2);
  assert.equal((await run(["explain"])).code, 2);
});

test("cli: diagnose --json keeps stdout machine-readable", async () => {
  const res = await run(["diagnose", "--source", FIXTURE, "--json", "--no-save"]);
  assert.equal(res.code, 0);
  const report = JSON.parse(res.stdout); // throws if stdout has any extra text
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.findings[0].ruleId, "nginx-upstream-unavailable");
  assert.ok(Array.isArray(report.timeline));
});

test("cli: diagnose text output has the documented sections", async () => {
  const res = await run(["diagnose", "--source", FIXTURE, "--no-save", "--no-color"]);
  assert.equal(res.code, 0);
  for (const section of ["WHYDIDIT", "LIKELY CAUSE", "CONFIDENCE", "SUPPORTING EVIDENCE", "WHAT TO CHECK NEXT", "LIMITATIONS"]) {
    assert.match(res.stdout, new RegExp(section));
  }
  assert.ok(!res.stdout.includes("\x1b["), "no ANSI codes with --no-color / non-TTY");
});

test("cli: missing source exits 1 with a clear error in the report", async () => {
  const res = await run(["diagnose", "--source", "/nope/not-here-xyz", "--no-save"]);
  assert.equal(res.code, 1);
  assert.match(res.stdout, /does not exist/);
});

test("cli: --fail-on-finding exits 3 when findings exist", async () => {
  const res = await run(["diagnose", "--source", FIXTURE, "--no-save", "--fail-on-finding"]);
  assert.equal(res.code, 3);
});

test("cli: doctor, rules list/show", async () => {
  const doctor = await run(["doctor", "--json"]);
  assert.equal(doctor.code, 0);
  const parsed = JSON.parse(doctor.stdout);
  assert.ok(Array.isArray(parsed.capabilities) && parsed.capabilities.length >= 5);

  const rules = await run(["rules", "list", "--json"]);
  assert.equal(rules.code, 0);
  assert.ok(JSON.parse(rules.stdout).length >= 18);

  const show = await run(["rules", "show", "nginx-upstream-unavailable"]);
  assert.equal(show.code, 0);
  assert.match(show.stdout, /connection refused/i);
  assert.equal((await run(["rules", "show", "no-such-rule"])).code, 1);
});

test("cli: diagnose saves report; report + explain read it back", async () => {
  const state = await mkdtemp(join(tmpdir(), "whydidit-state-"));
  const env = { XDG_STATE_HOME: state };
  const diag = await run(["diagnose", "--source", FIXTURE], env);
  assert.equal(diag.code, 0);

  const report = await run(["report", "--format", "json"], env);
  assert.equal(report.code, 0);
  assert.equal(JSON.parse(report.stdout).findings[0].id, "F-001");

  const explain = await run(["explain", "F-001"], env);
  assert.equal(explain.code, 0);
  assert.match(explain.stdout, /CONFIDENCE CALCULATION/);
  assert.match(explain.stdout, /Direct evidence/);

  const missing = await run(["explain", "F-999"], env);
  assert.equal(missing.code, 1);
});

test("cli: report with no saved report errors clearly", async () => {
  const state = await mkdtemp(join(tmpdir(), "whydidit-state-empty-"));
  const res = await run(["report"], { XDG_STATE_HOME: state });
  assert.equal(res.code, 1);
  assert.match(res.stderr, /run "whydidit diagnose" first/);
});

test("cli: bundle create + analyze round-trip", async () => {
  const dir = await mkdtemp(join(tmpdir(), "whydidit-bundle-"));
  const bundle = join(dir, "incident.tar.gz");
  const create = await run(["bundle", "create", "--source", FIXTURE, "--output", bundle]);
  assert.equal(create.code, 0);
  // Refuses to overwrite without --force.
  assert.equal((await run(["bundle", "create", "--source", FIXTURE, "--output", bundle])).code, 1);
  const analyze = await run(["analyze", bundle, "--json", "--no-save"]);
  assert.equal(analyze.code, 0);
  assert.equal(JSON.parse(analyze.stdout).findings[0].ruleId, "nginx-upstream-unavailable");
});
