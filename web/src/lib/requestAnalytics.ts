import type { AuditEvent, RequestRecord } from "../api/types";

// API timestamps are UTC. Reject loose Date.parse inputs and calendar rollovers.
function timestamp(value: string | null) {
  if (!value || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?$/.test(value)) return NaN;
  const day = value.slice(0, 10);
  const date = new Date(day);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== day) return NaN;
  return Date.parse(/[Z+-]/.test(value.slice(10)) ? value : value + "Z");
}

export function requestSummary(rows: readonly RequestRecord[]) {
  const seen = new Set<string>();
  const providers = new Map<string, number>();
  let grantedHours = 0;
  let missingDuration = 0;
  for (const row of rows) {
    if (!row.request_id?.trim() || seen.has(row.request_id)) continue;
    seen.add(row.request_id);
    // Restrict dynamic CSV fields to provider identifiers.
    const provider = /^[a-z][a-z0-9_-]{0,63}$/i.test(row.provider) ? row.provider : "unknown";
    providers.set(provider, (providers.get(provider) ?? 0) + 1);

    // Successful grants pass through finalizing to approved. Only include
    // those states when the grant timestamp confirms provisioning.
    if (!["granted", "finalizing", "approved", "expired", "revoked"].includes(row.status)) continue;
    const start = timestamp(row.granted_at);
    if ((row.status === "finalizing" || row.status === "approved") && !Number.isFinite(start)) continue;
    const hours = row.expires_at == null
      ? row.approved_duration_hours
      : (timestamp(row.expires_at) - start) / 3_600_000;
    if (Number.isFinite(start) && hours != null && Number.isFinite(hours) && hours >= 0) {
      grantedHours += hours;
    } else {
      missingDuration++;
    }
  }
  return {
    requests: seen.size, grantedHours, missingDuration,
    providers: [...providers].sort(([a], [b]) => a.localeCompare(b)),
  };
}

type ApprovalEvent = Pick<AuditEvent, "request_id" | "action" | "timestamp">;

export function approvalSummary(events: readonly ApprovalEvent[]) {
  const pairs = new Map<string, { created: number; approvals: number[] }>();
  for (const { request_id, action, timestamp: time } of events) {
    if (!request_id?.trim()) continue;
    if (action !== "request.created" && action !== "request.approved" && action !== "request.auto_approved") continue;
    const pair = pairs.get(request_id) ?? { created: Infinity, approvals: [] as number[] };
    pairs.set(request_id, pair);
    const ms = timestamp(time);
    if (!Number.isFinite(ms)) continue;
    if (action === "request.created") pair.created = Math.min(pair.created, ms);
    else pair.approvals.push(ms);
  }

  const seconds: number[] = [];
  for (const { created, approvals } of pairs.values()) {
    let first = Infinity;
    for (const approval of approvals) {
      if (approval >= created) first = Math.min(first, approval);
    }
    if (Number.isFinite(first)) seconds.push((first - created) / 1000);
  }
  seconds.sort((a, b) => a - b);
  const samples = seconds.length;
  const middle = Math.floor(samples / 2);
  const medianSeconds = samples === 0 ? null
    : samples % 2 ? seconds[middle] : (seconds[middle - 1] + seconds[middle]) / 2;
  return { medianSeconds, samples, unmatched: pairs.size - samples };
}

type Summary = ReturnType<typeof requestSummary | typeof approvalSummary>;

export function summaryCsv(summary: Summary, partial: boolean) {
  const lines = ["metric,value", "coverage," + (partial ? "partial" : "filtered")];
  if ("requests" in summary) {
    lines.push(
      "unique_requests," + summary.requests,
      "granted_hours," + summary.grantedHours,
      "missing_duration," + summary.missingDuration,
      ...summary.providers.map(([provider, count]) => "provider_" + provider + "," + count),
    );
  } else {
    lines.push(
      "median_seconds," + (summary.medianSeconds ?? ""),
      "valid_pairs," + summary.samples,
      "unmatched_requests," + summary.unmatched,
    );
  }
  return lines.join("\r\n") + "\r\n";
}
