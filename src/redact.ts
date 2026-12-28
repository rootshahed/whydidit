/**
 * Secret redaction. Applied to every event message at collection time and
 * again to whole reports before export, so secrets never reach the terminal,
 * JSON output, incident bundles, or any optional AI provider.
 */
const PATTERNS: Array<[RegExp, string]> = [
  // PEM private keys (possibly multi-line content already joined)
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]"],
  // Authorization headers / bearer tokens
  [/\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED]"],
  [/\bbearer\s+[A-Za-z0-9._~+/=-]{10,}/gi, "Bearer [REDACTED]"],
  // Cookies
  [/\b(cookie|set-cookie)\s*[:=]\s*[^\s;]+(?:;[^\n]*)?/gi, "$1: [REDACTED]"],
  // key=value / key: value secrets
  [/\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, "$1$2[REDACTED]"],
  // JSON-style "password": "..."
  [/("(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|client[_-]?secret)"\s*:\s*)"[^"]*"/gi, '$1"[REDACTED]"'],
  // URL credentials scheme://user:pass@host
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi, "$1[REDACTED]@"],
  // JWTs
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g, "[REDACTED JWT]"],
  // AWS access key ids
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, "[REDACTED AWS KEY]"],
  // GitHub / Slack / Stripe style tokens
  [/\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g, "[REDACTED TOKEN]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED TOKEN]"],
  [/\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{16,}\b/g, "[REDACTED TOKEN]"],
  // Generic long hex/base64 secrets following a secret-ish word
  [/\b(secret|key|credential)\b(\s+)([A-Za-z0-9+/=_-]{24,})/gi, "$1$2[REDACTED]"],
];

export function redact(text: string): string {
  let out = text;
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return out;
}

export function redactValue<T>(value: T): T {
  if (typeof value === "string") return redact(value) as T;
  if (Array.isArray(value)) return value.map((v) => redactValue(v)) as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = /password|secret|token|api[_-]?key|authorization|cookie/i.test(k) && typeof v === "string"
        ? "[REDACTED]"
        : redactValue(v);
    }
    return out as T;
  }
  return value;
}
