const DASH = "—";

/**
 * The API is ISO-8601 UTC everywhere. The UI is always the viewer's locale and
 * timezone — we never format into a fixed zone. Tests pin TZ=UTC so output is
 * deterministic in CI.
 */
function parse(iso: string | null | undefined): Date | null {
  if (!iso) return null;
  // Tolerate a missing zone designator by assuming UTC, which is what the API
  // documents it emits. Without this, "2026-08-08T14:30:00" would be read as
  // local time and drift by the viewer's offset.
  const normalized = /[zZ]|[+-]\d{2}:?\d{2}$/.test(iso) ? iso : `${iso}Z`;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(iso: string | null | undefined): string {
  const date = parse(iso);
  if (!date) return DASH;
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatDate(iso: string | null | undefined): string {
  const date = parse(iso);
  if (!date) return DASH;
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  }).format(date);
}

const UNITS: Array<[Intl.RelativeTimeFormatUnit, number]> = [
  ["year", 365 * 24 * 3600_000],
  ["month", 30 * 24 * 3600_000],
  ["day", 24 * 3600_000],
  ["hour", 3600_000],
  ["minute", 60_000],
  ["second", 1000],
];

export function formatRelative(iso: string | null | undefined, now: Date = new Date()): string {
  const date = parse(iso);
  if (!date) return DASH;
  const deltaMs = date.getTime() - now.getTime();
  const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: "always" });
  for (const [unit, ms] of UNITS) {
    if (Math.abs(deltaMs) >= ms || unit === "second") {
      return formatter.format(Math.round(deltaMs / ms), unit);
    }
  }
  return DASH;
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function toDayString(date: Date): string {
  return `${date.getUTCFullYear()}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())}`;
}

/**
 * Default audit range: the last N days as inclusive YYYY-MM-DD day strings,
 * matching the API's inclusive to_date (see requests.py::_within_dates /
 * the audit router). `to_date` is the UTC day of `now`; `from_date` is
 * `n - 1` days earlier so the window spans exactly `n` distinct inclusive
 * days (lastNDays(7) => 7 days counting both endpoints, lastNDays(1) =>
 * from_date === to_date). Both values are derived from the UTC calendar day,
 * independent of the viewer's local timezone, since the API's day strings are
 * UTC dates, not local ones.
 */
export function lastNDays(n: number, now: Date = new Date()): { from_date: string; to_date: string } {
  const to_date = toDayString(now);
  const from = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - (n - 1)),
  );
  const from_date = toDayString(from);
  return { from_date, to_date };
}
