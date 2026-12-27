// web/src/features/sandbox/lib/csv.ts
//
// The FinOps per-lease attribution export (the spec's "Tagging (best effort)"):
// one row per lease, RFC 4180, CRLF records, every field a spreadsheet user may
// open. Two rules are load-bearing:
//
//  - A text field is neutralised BEFORE it is quoted, so a value a person typed
//    (justification, Jira ref, team) cannot run as a formula when the file is
//    opened. The leading `'` is what Excel and Sheets use to mean "this is text".
//  - A number is written as a number and never goes through that guard, so a
//    negative amount is not rewritten to `'-1.5`. `last_spend_usd` is never
//    negative on the backend; a value that is not finite is written empty rather
//    than as `NaN`.
import type { SandboxLease } from "../types";

export const CSV_COLUMNS = [
  "lease_id",
  "holder_email",
  "team",
  "account_id",
  "account_name",
  "status",
  "end_reason",
  "created_at",
  "started_at",
  "expires_at",
  "extended",
  "last_spend_usd",
  "jira_ref",
  "justification",
] as const;

const RECORD_END = "\r\n";

/**
 * A formula starts with `=`, `+`, `-` or `@`; a leading tab or carriage return
 * is itself a known trigger, and some spreadsheets skip leading whitespace
 * before reading the first character, so that character is checked too.
 */
const FORMULA_START = /^(?:[\t\r]|[\t\r\n ]*[=+\-@])/;

function neutralise(text: string): string {
  return FORMULA_START.test(text) ? `'${text}` : text;
}

function quote(text: string): string {
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function textField(value: string | null | undefined): string {
  if (value === null || value === undefined || value === "") return "";
  return quote(neutralise(value));
}

function numberField(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value) ? String(value) : "";
}

function row(lease: SandboxLease): string {
  return [
    textField(lease.lease_id),
    textField(lease.holder_email),
    textField(lease.team),
    textField(lease.account_id),
    textField(lease.account_name),
    textField(lease.status),
    textField(lease.end_reason),
    textField(lease.created_at),
    textField(lease.started_at),
    textField(lease.expires_at),
    lease.extension?.status === "confirmed" ? "true" : "false",
    numberField(lease.last_spend_usd),
    textField(lease.jira_ref),
    textField(lease.justification),
  ].join(",");
}

export function leasesToCsv(leases: SandboxLease[]): string {
  return [CSV_COLUMNS.join(","), ...leases.map(row)].join(RECORD_END) + RECORD_END;
}
