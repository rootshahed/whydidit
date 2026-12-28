import { readFile } from "node:fs/promises";
import { DEFAULT_CONFIG, type EngineConfig } from "./types.js";

const NUMERIC_KEYS = [
  "maxEvents", "maxInputBytes", "maxBundleBytes",
  "correlationWindowMinutes", "commandTimeoutMs",
] as const;

export async function loadConfig(path?: string): Promise<EngineConfig> {
  const config = { ...DEFAULT_CONFIG };
  if (!path) return config;
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(path, "utf8"));
  } catch (e) {
    throw new Error(`could not load config ${path}: ${(e as Error).message}`);
  }
  if (!parsed || typeof parsed !== "object") throw new Error(`config ${path} must be a JSON object`);
  for (const key of NUMERIC_KEYS) {
    const value = (parsed as Record<string, unknown>)[key];
    if (value === undefined) continue;
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      throw new Error(`config value ${key} must be a positive number`);
    }
    config[key] = value;
  }
  return config;
}
