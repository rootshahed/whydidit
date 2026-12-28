import { readFile, stat, writeFile } from "node:fs/promises";
import { basename } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { hintFromFilename, parseText } from "./parsers.js";
import { redact } from "./redact.js";
import { listLogFiles } from "./sources.js";
import type { DiagnosticEvent, EngineConfig, SourceStatus } from "./types.js";

/**
 * Incident bundles: a .tar.gz containing manifest.json plus redacted log
 * files under logs/. See docs/bundle-format.md.
 *
 * Security: archives are parsed in memory only — nothing is extracted to
 * disk, nothing is executed. Absolute paths, ".." traversal, links, device
 * entries, and oversized entries are rejected outright.
 */

export interface BundleManifest {
  format: "whydidit-bundle";
  version: 1;
  createdAt: string;
  host?: string;
  sources: Array<{ name: string; kind: string; path: string }>;
}

export interface TarEntry {
  name: string;
  type: string;
  data: Buffer;
}

const BLOCK = 512;

function readString(buf: Buffer, offset: number, length: number): string {
  const slice = buf.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? length : end).toString("utf8");
}

function readOctal(buf: Buffer, offset: number, length: number): number {
  const raw = readString(buf, offset, length).trim();
  if (!raw) return 0;
  // GNU base-256 encoding for large sizes
  if ((buf[offset] as number) & 0x80) {
    let value = 0;
    for (let i = 0; i < length; i++) value = value * 256 + ((buf[offset + i] as number) & (i === 0 ? 0x7f : 0xff));
    return value;
  }
  const value = parseInt(raw, 8);
  if (Number.isNaN(value)) throw new Error("invalid tar header (bad size field)");
  return value;
}

export function validateEntryName(name: string): string {
  if (!name || name.includes("\0")) throw new Error("invalid bundle entry name");
  if (name.startsWith("/") || /^[A-Za-z]:[\\/]/.test(name) || name.startsWith("\\\\")) {
    throw new Error(`unsafe bundle entry (absolute path): ${name}`);
  }
  const parts = name.split(/[\\/]+/).filter((p) => p !== "" && p !== ".");
  if (parts.some((p) => p === "..")) {
    throw new Error(`unsafe bundle entry (path traversal): ${name}`);
  }
  return parts.join("/");
}

export function parseTar(
  buffer: Buffer,
  limits: { maxEntries: number; maxEntryBytes: number; maxTotalBytes: number },
): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  let total = 0;
  let pendingLongName: string | null = null;
  let pendingPaxPath: string | null = null;

  while (offset + BLOCK <= buffer.length) {
    const header = buffer.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) break; // end-of-archive marker
    const name = readString(header, 0, 100);
    const size = readOctal(header, 124, 12);
    const type = String.fromCharCode(header[156] as number);
    const prefix = readString(header, 345, 155);
    const fullName = pendingPaxPath ?? pendingLongName ?? (prefix ? `${prefix}/${name}` : name);
    pendingLongName = null;
    pendingPaxPath = null;

    if (size < 0 || size > limits.maxEntryBytes) {
      throw new Error(`bundle entry too large: ${fullName} (${size} bytes)`);
    }
    total += size;
    if (total > limits.maxTotalBytes) throw new Error("bundle decompressed size exceeds limit");
    const dataStart = offset + BLOCK;
    const data = buffer.subarray(dataStart, dataStart + size);
    if (data.length < size) throw new Error("truncated bundle archive");
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (type === "L") { // GNU long name
      pendingLongName = data.toString("utf8").replace(/\0.*$/, "");
      continue;
    }
    if (type === "x" || type === "g") { // pax extended header
      const text = data.toString("utf8");
      const m = /\d+ path=([^\n]+)\n/.exec(text);
      if (m && type === "x") pendingPaxPath = m[1] as string;
      continue;
    }
    if (type === "5") continue; // directory
    if (type !== "0" && type !== "\0") {
      throw new Error(
        `unsafe bundle entry type '${type}' for ${fullName} (links/devices are not allowed)`,
      );
    }
    const safeName = validateEntryName(fullName);
    entries.push({ name: safeName, type, data: Buffer.from(data) });
    if (entries.length > limits.maxEntries) throw new Error("bundle contains too many entries");
  }
  return entries;
}

export interface BundleAnalysis {
  events: DiagnosticEvent[];
  statuses: SourceStatus[];
  manifest: BundleManifest | null;
  truncated: boolean;
}

export async function analyzeBundle(path: string, config: EngineConfig): Promise<BundleAnalysis> {
  const st = await stat(path);
  if (!st.isFile()) throw new Error(`bundle path is not a file: ${path}`);
  if (st.size > config.maxBundleBytes) {
    throw new Error(
      `bundle is ${Math.round(st.size / 1048576)} MiB, over the ${Math.round(config.maxBundleBytes / 1048576)} MiB limit (raise maxBundleBytes in config if this is expected)`,
    );
  }
  const raw = await readFile(path);
  const isGzip = raw.length > 2 && raw[0] === 0x1f && raw[1] === 0x8b;
  let tarBuffer: Buffer;
  try {
    tarBuffer = isGzip
      ? gunzipSync(raw, { maxOutputLength: config.maxInputBytes * 4 })
      : raw;
  } catch (e) {
    throw new Error(`could not decompress bundle: ${(e as Error).message}`);
  }
  const entries = parseTar(tarBuffer, {
    maxEntries: 1000,
    maxEntryBytes: config.maxInputBytes,
    maxTotalBytes: config.maxInputBytes * 4,
  });

  let manifest: BundleManifest | null = null;
  const manifestEntry = entries.find((e) => e.name === "manifest.json");
  if (manifestEntry) {
    try {
      const parsed = JSON.parse(manifestEntry.data.toString("utf8")) as BundleManifest;
      if (parsed.format !== "whydidit-bundle" || parsed.version !== 1) {
        throw new Error("unsupported bundle manifest format/version");
      }
      manifest = parsed;
    } catch (e) {
      throw new Error(`invalid bundle manifest: ${(e as Error).message}`);
    }
  }

  const events: DiagnosticEvent[] = [];
  const statuses: SourceStatus[] = [];
  let truncated = false;
  const seen = new Set<string>();
  for (const entry of entries) {
    if (entry.name === "manifest.json") continue;
    if (!/\.(log|txt|json|ndjson)$/i.test(entry.name) && entry.name.includes(".")) {
      statuses.push({
        kind: "bundle", label: entry.name, status: "skipped", eventCount: 0,
        detail: "unsupported file type in bundle (not executed, not parsed)",
      });
      continue;
    }
    seen.add(entry.name);
    const text = entry.data.toString("utf8");
    const parsedEvents = parseText(text, {
      sourceLabel: `bundle:${entry.name}`,
      hint: hintFromFilename(entry.name),
    });
    for (const ev of parsedEvents) {
      if (events.length >= config.maxEvents) { truncated = true; break; }
      events.push(ev);
    }
    statuses.push({
      kind: "bundle", label: entry.name,
      status: truncated ? "truncated" : "ok",
      eventCount: parsedEvents.length,
      detail: manifest ? "from bundle manifest" : "no manifest in bundle; parsed by filename/content",
    });
  }
  if (manifest) {
    for (const source of manifest.sources) {
      if (!seen.has(source.path)) {
        statuses.push({
          kind: "bundle", label: source.path, status: "unavailable", eventCount: 0,
          detail: `listed in manifest (${source.kind}) but missing from the archive`,
        });
      }
    }
  }
  if (entries.length === 0) throw new Error("bundle contains no entries");
  return { events, statuses, manifest, truncated };
}

/* ------------------------------ creation -------------------------------- */

function tarHeader(name: string, size: number): Buffer {
  const header = Buffer.alloc(BLOCK, 0);
  const write = (value: string, offset: number, length: number) => {
    header.write(value.slice(0, length), offset, length, "utf8");
  };
  const writeOctal = (value: number, offset: number, length: number) => {
    write(value.toString(8).padStart(length - 1, "0") + "\0", offset, length);
  };
  write(name, 0, 100);
  writeOctal(0o644, 100, 8);
  writeOctal(0, 108, 8);
  writeOctal(0, 116, 8);
  writeOctal(size, 124, 12);
  writeOctal(Math.floor(Date.now() / 1000), 136, 12);
  header.fill(0x20, 148, 156); // checksum field = spaces while computing
  header[156] = "0".charCodeAt(0);
  write("ustar\0", 257, 6);
  write("00", 263, 2);
  let checksum = 0;
  for (const byte of header) checksum += byte;
  write(checksum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
  return header;
}

export function buildTarGz(files: Array<{ name: string; data: Buffer }>): Buffer {
  const chunks: Buffer[] = [];
  for (const file of files) {
    const safeName = validateEntryName(file.name);
    if (safeName.length > 100) throw new Error(`bundle entry name too long: ${safeName}`);
    chunks.push(tarHeader(safeName, file.data.length));
    chunks.push(file.data);
    const padding = (BLOCK - (file.data.length % BLOCK)) % BLOCK;
    if (padding) chunks.push(Buffer.alloc(padding, 0));
  }
  chunks.push(Buffer.alloc(BLOCK * 2, 0));
  return gzipSync(Buffer.concat(chunks));
}

export async function createBundle(
  sourcePath: string, outputPath: string, config: EngineConfig,
): Promise<{ files: string[]; bytes: number }> {
  const files = await listLogFiles(sourcePath);
  if (files.length === 0) throw new Error(`no log files found at ${sourcePath}`);
  const bundleFiles: Array<{ name: string; data: Buffer }> = [];
  const manifest: BundleManifest = {
    format: "whydidit-bundle",
    version: 1,
    createdAt: new Date().toISOString(),
    sources: [],
  };
  const usedNames = new Set<string>();
  for (const file of files) {
    const st = await stat(file);
    if (st.size > config.maxInputBytes) {
      throw new Error(`${file} exceeds the ${Math.round(config.maxInputBytes / 1048576)} MiB per-file limit`);
    }
    let name = `logs/${basename(file)}`;
    let n = 2;
    while (usedNames.has(name)) name = `logs/${n++}-${basename(file)}`;
    usedNames.add(name);
    const text = await readFile(file, "utf8");
    // Redact before anything is packaged.
    const redacted = text.split("\n").map((line) => redact(line)).join("\n");
    bundleFiles.push({ name, data: Buffer.from(redacted, "utf8") });
    manifest.sources.push({ name: basename(file), kind: hintFromFilename(file), path: name });
  }
  bundleFiles.unshift({
    name: "manifest.json",
    data: Buffer.from(JSON.stringify(manifest, null, 2), "utf8"),
  });
  const archive = buildTarGz(bundleFiles);
  if (archive.length > config.maxBundleBytes) {
    throw new Error("resulting bundle exceeds the configured size limit");
  }
  await writeFile(outputPath, archive);
  return { files: manifest.sources.map((s) => s.path), bytes: archive.length };
}
