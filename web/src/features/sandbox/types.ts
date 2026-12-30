// web/src/features/sandbox/types.ts
//
// The wire models of `src/api/routers/sandbox.py`, in snake_case exactly as the
// router emits them. The backend as built is the authority: every nullable
// field here is nullable there (`SandboxLease`, `MySandbox`, `AdminSandboxLeases`).

/** `leases.py` lease lifecycle. Terminal: `ended`, `failed`. */
export type SandboxLeaseStatus =
  | "requested"
  | "provisioning"
  | "activating"
  | "active"
  | "frozen"
  | "ended"
  | "failed";

/** Why a lease reached `ended` / `failed`. Null while it is still running. */
export type SandboxEndReason =
  | "expired"
  | "terminated"
  | "budget_exceeded"
  | "provisioning_failed"
  | "pool_empty"
  | "admin";

/**
 * Only the status and the target ever leave the server (the extension's
 * idempotency key and attempt bookkeeping do not). Both are nullable on the
 * wire.
 */
export interface SandboxExtension {
  status: "pending" | "confirmed" | "failed" | "cancelled" | null;
  target_expires_at: string | null;
}

/** Who has access now. `expires_at` is null for a grant with no end. */
export interface SandboxGrant {
  email: string;
  role: string;
  expires_at: string | null;
}

export interface SandboxLease {
  lease_id: string;
  status: SandboxLeaseStatus;
  end_reason: SandboxEndReason | null;
  holder_email: string;
  team: string | null;
  account_id: string | null;
  account_name: string | null;
  justification: string | null;
  /** A bare Jira key (`RND-1234`) or an `https://` URL. */
  jira_ref: string | null;
  created_at: string | null;
  started_at: string | null;
  expires_at: string | null;
  extension: SandboxExtension | null;
  provisioning_delayed: boolean;
  can_extend: boolean;
  last_spend_usd: number | null;
  last_spend_at: string | null;
  /**
   * Null = not loaded (every list and every write response carries null) or
   * unreadable. Only `GET /v1/sandbox/leases/mine` loads it.
   */
  grants: SandboxGrant[] | null;
}

/** The displayed terms. Numbers come from the server, never hard-coded. */
export interface SandboxTerms {
  lease_days: number;
  extend_total_days: number;
  notice_usd: number;
  freeze_usd: number;
}

export interface MySandbox {
  lease: SandboxLease | null;
  /**
   * Null = the directory could not be read (retry), never an empty list, which
   * means "this person is in no team".
   */
  teams: string[] | null;
  terms: SandboxTerms;
  /** Whether new requests are open (the flag); false = paused. */
  accepting: boolean;
  /** The role to preselect for access on an active lease; null when not known. */
  default_role: string | null;
}

export interface CreateSandboxLeaseBody {
  justification: string;
  jira_ref?: string;
  team?: string;
}

export interface SandboxPoolSummary {
  total: number | null;
  leased: number | null;
  idle: number | null;
}

export interface AdminSandboxPage {
  items: SandboxLease[];
  next_token: string | null;
  pool: SandboxPoolSummary;
}
