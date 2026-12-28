#!/usr/bin/env node
// Lightweight style gate (no extra dependencies): no tabs, no trailing
// whitespace, final newline, no console.log in src (CLI writes via stdout).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const roots = ["src", "tests", "scripts"];
let problems = 0;

function walk(dir) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) walk(path);
    else if (/\.(ts|mjs)$/.test(entry)) check(path);
  }
}

function check(path) {
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    if (line.includes("\t")) report(path, i + 1, "tab character");
    if (/[ \t]+$/.test(line)) report(path, i + 1, "trailing whitespace");
  });
  if (!text.endsWith("\n")) report(path, lines.length, "missing final newline");
  if (path.startsWith("src/") && /console\.(log|debug)/.test(text)) {
    report(path, 0, "console.log in src (use process.stdout/stderr)");
  }
}

function report(path, line, message) {
  console.error(`${path}:${line}: ${message}`);
  problems += 1;
}

for (const root of roots) walk(root);
if (problems > 0) {
  console.error(`check-style: ${problems} problem(s)`);
  process.exit(1);
}
console.log("check-style: ok");
