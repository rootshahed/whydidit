const DURATION_RE = /^(\d+(?:\.\d+)?)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks)$/i;
const UNIT_MS: Record<string, number> = {
  s: 1000, sec: 1000, secs: 1000, second: 1000, seconds: 1000,
  m: 60000, min: 60000, mins: 60000, minute: 60000, minutes: 60000,
  h: 3600000, hr: 3600000, hrs: 3600000, hour: 3600000, hours: 3600000,
  d: 86400000, day: 86400000, days: 86400000,
  w: 604800000, week: 604800000, weeks: 604800000,
};

/** Parse "30m", "1h", "2d" into milliseconds. Returns null when invalid. */
export function parseDurationMs(value: string): number | null {
  const m = DURATION_RE.exec(value.trim());
  if (!m) return null;
  const unit = UNIT_MS[(m[2] as string).toLowerCase()];
  if (unit === undefined) return null;
  return Math.round(parseFloat(m[1] as string) * unit);
}

/**
 * Parse a --since/--until value: a duration ("30m" = that long ago),
 * an ISO-8601 timestamp, or "now".
 */
export function parseTimeArg(value: string, now: Date): Date | null {
  const v = value.trim();
  if (v.toLowerCase() === "now") return now;
  const dur = parseDurationMs(v);
  if (dur !== null) return new Date(now.getTime() - dur);
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

const MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

/**
 * Extract a timestamp from the start of a log line.
 * Supports ISO-8601, nginx error (2026/12/28 14:02:11), nginx access
 * ([28/Dec/2026:14:02:11 +0600]), syslog (Dec 28 14:02:11), and epoch
 * seconds/milliseconds. Naive timestamps are interpreted as local time.
 * Returns the date and the remainder of the line.
 */
export function extractTimestamp(
  line: string,
  reference: Date = new Date(),
): { date: Date | null; rest: string } {
  let m: RegExpExecArray | null;

  // ISO-8601, optionally bracketed
  m = /^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+/.exec(line);
  if (m) {
    const d = new Date((m[1] as string).replace(" ", "T"));
    if (!Number.isNaN(d.getTime())) return { date: d, rest: line.slice(m[0].length) };
  }

  // nginx error log: 2026/12/28 14:02:11
  m = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2})\s+/.exec(line);
  if (m) {
    const d = new Date(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!, +m[6]!);
    return { date: d, rest: line.slice(m[0].length) };
  }

  // nginx/apache access log: [28/Dec/2026:14:02:11 +0600]
  m = /\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]/.exec(line);
  if (m && MONTHS[m[2] as string] !== undefined) {
    const iso = `${m[3]}-${String(MONTHS[m[2] as string]! + 1).padStart(2, "0")}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${(m[7] as string).slice(0, 3)}:${(m[7] as string).slice(3)}`;
    const d = new Date(iso);
    if (!Number.isNaN(d.getTime())) return { date: d, rest: line };
  }

  // syslog: Dec 28 14:02:11 (no year — assume reference year, step back if far future)
  m = /^([A-Za-z]{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s+/.exec(line);
  if (m && MONTHS[m[1] as string] !== undefined) {
    let d = new Date(reference.getFullYear(), MONTHS[m[1] as string]!, +m[2]!, +m[3]!, +m[4]!, +m[5]!);
    if (d.getTime() - reference.getTime() > 24 * 3600 * 1000) {
      d = new Date(reference.getFullYear() - 1, MONTHS[m[1] as string]!, +m[2]!, +m[3]!, +m[4]!, +m[5]!);
    }
    return { date: d, rest: line.slice(m[0].length) };
  }

  // epoch seconds or milliseconds at line start
  m = /^(\d{13}|\d{10})(?:\s+|$)/.exec(line);
  if (m) {
    const raw = Number(m[1]);
    const d = new Date((m[1] as string).length === 13 ? raw : raw * 1000);
    if (d.getFullYear() >= 2000 && d.getFullYear() <= 2100) {
      return { date: d, rest: line.slice(m[0].length) };
    }
  }

  return { date: null, rest: line };
}

export function formatClock(iso: string | null): string {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return "unknown time";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "unknown time";
  return d.toLocaleString("en-GB", { hour12: false });
}
