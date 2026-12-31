// web/src/mocks/sandbox.ts
//
// MSW handlers and fixtures for the AWS-sandbox routes of
// `src/api/routers/sandbox.py`. The BACKEND AS BUILT is the authority, not the
// plan: create and extend answer 202, the idempotency key is checked first
// (400 `missing_idempotency_key`), a paused lane and a person with no team are
// both 422 `policy_violation`, "you already have one" and "already extended"
// are 409 `invalid_state`, and an unknown or foreign lease is 404 `not_found`.
//
// The routes need the caller's identity and the API origin, both of which live
// in `handlers.ts` (which spreads this module into `handlers`); they are passed
// in rather than imported so the two files do not import each other.
import { http, HttpResponse } from "msw";
import type { Me } from "../api/types";
import type {
  AdminSandboxPage,
  CreateSandboxLeaseBody,
  MySandbox,
  SandboxLease,
  SandboxLeaseStatus,
  SandboxTerms,
} from "../features/sandbox/types";

export const SANDBOX_TERMS: SandboxTerms = {
  lease_days: 7,
  extend_total_days: 30,
  notice_usd: 100,
  freeze_usd: 150,
};

const HOLDER = "alex.lee@example.org";

function lease(overrides: Partial<SandboxLease> & Pick<SandboxLease, "lease_id" | "status">): SandboxLease {
  return {
    end_reason: null,
    holder_email: HOLDER,
    team: "Team-RnD",
    account_id: null,
    account_name: null,
    justification: "Reproducing a customer scan failure",
    jira_ref: null,
    created_at: "2026-10-20T09:00:00+00:00",
    started_at: null,
    expires_at: null,
    extension: null,
    provisioning_delayed: false,
    can_extend: false,
    last_spend_usd: null,
    last_spend_at: null,
    grants: null,
    ...overrides,
  };
}

const RUNNING = {
  account_id: "111122223333",
  account_name: "sandbox-pool-007",
  started_at: "2026-10-20T09:03:00+00:00",
  expires_at: "2026-10-27T09:03:00+00:00",
} as const;

/** One lease per status, keyed by status. Terminal ones carry their `end_reason`. */
export const SANDBOX_LEASES: Record<SandboxLeaseStatus, SandboxLease> = {
  requested: lease({ lease_id: "lease-requested", status: "requested" }),
  provisioning: lease({ lease_id: "lease-provisioning", status: "provisioning" }),
  activating: lease({
    lease_id: "lease-activating",
    status: "activating",
    account_id: RUNNING.account_id,
    account_name: RUNNING.account_name,
  }),
  active: lease({
    lease_id: "lease-active",
    status: "active",
    ...RUNNING,
    jira_ref: "RND-1234",
    can_extend: true,
    last_spend_usd: 36.4,
    last_spend_at: "2026-10-21T08:00:00+00:00",
    grants: [{ email: HOLDER, role: "SandboxAdmin", expires_at: RUNNING.expires_at }],
  }),
  frozen: lease({
    lease_id: "lease-frozen",
    status: "frozen",
    ...RUNNING,
    last_spend_usd: 152.1,
    last_spend_at: "2026-10-21T08:00:00+00:00",
    grants: [],
  }),
  ended: lease({
    lease_id: "lease-ended",
    status: "ended",
    end_reason: "expired",
    ...RUNNING,
    last_spend_usd: 42,
    last_spend_at: "2026-10-27T09:00:00+00:00",
  }),
  failed: lease({
    lease_id: "lease-failed",
    status: "failed",
    end_reason: "provisioning_failed",
  }),
};

/** `provisioning` for longer than the server's delay threshold (`provisioning_delayed`). */
export const SANDBOX_LEASE_DELAYED: SandboxLease = lease({
  lease_id: "lease-delayed",
  status: "provisioning",
  created_at: "2026-10-20T07:00:00+00:00",
  provisioning_delayed: true,
});

/** `active` with an extension the worker has not confirmed yet (the poll keeps running). */
export const SANDBOX_LEASE_EXTENSION_PENDING: SandboxLease = lease({
  lease_id: "lease-extending",
  status: "active",
  ...RUNNING,
  extension: { status: "pending", target_expires_at: "2026-11-03T09:03:00+00:00" },
  can_extend: false,
  grants: [{ email: HOLDER, role: "SandboxAdmin", expires_at: RUNNING.expires_at }],
});

/** Everything the admin list shows, newest first. */
export const SANDBOX_ADMIN_LEASES: SandboxLease[] = [
  SANDBOX_LEASES.requested,
  SANDBOX_LEASE_DELAYED,
  SANDBOX_LEASES.provisioning,
  SANDBOX_LEASES.activating,
  SANDBOX_LEASES.active,
  SANDBOX_LEASE_EXTENSION_PENDING,
  SANDBOX_LEASES.frozen,
  SANDBOX_LEASES.ended,
  SANDBOX_LEASES.failed,
];

const ADMIN_PAGE_SIZE = 4;
const ADMIN_POOL = { total: 12, leased: 5, idle: 7 };

const PAUSED_MESSAGE = "New sandboxes are paused right now.";
const NO_TEAM_MESSAGE =
  "You're not in a team group in the directory, so a sandbox can't be tagged to a team. " +
  "Ask IT to add you to your Team-… group.";
const ALREADY_EXTENDED_MESSAGE = "This sandbox was already extended.";
const ONE_LEASE_MESSAGE = "You already have a sandbox. Find it under Sandbox › My sandbox.";
const JUSTIFICATION_MESSAGE =
  "Tell us what you'll use the sandbox for: a justification is required.";

interface SandboxState {
  /** The caller's own lease, as `GET /v1/sandbox/leases/mine` reports it. */
  lease: SandboxLease | null;
  /** Null reproduces "the directory could not be read". */
  teams: string[] | null;
  accepting: boolean;
  /** Idempotency-Key -> the lease it created, so a replay answers identically. */
  created: Map<string, SandboxLease>;
  /** Lease id -> the Idempotency-Key that won its extension, so only THAT key replays. */
  extensionKeys: Map<string, string>;
  nextId: number;
}

function initialState(): SandboxState {
  return {
    lease: null,
    teams: ["Team-RnD"],
    accepting: true,
    created: new Map(),
    extensionKeys: new Map(),
    nextId: 1,
  };
}

let state: SandboxState = initialState();

export function resetSandbox(): void {
  state = initialState();
}

/** Test seam: shape what the next `GET /v1/sandbox/leases/mine` reports. */
export function setMockSandbox(
  next: Partial<Pick<SandboxState, "lease" | "teams" | "accepting">>,
): void {
  state = { ...state, ...structuredClone(next) };
}

function errorBody(code: string, message: string, status: number) {
  return HttpResponse.json(
    { code, message, request_id: "req-mock" },
    { status, headers: { "x-request-id": "req-mock" } },
  );
}

/**
 * `present_lease`'s rule (leases.py): `can_extend` is derived per response, never
 * stored: active, no extension yet, the viewer is the holder, and the lane is
 * accepting. The `can_extend` on a fixture is only its "healthy" starting value.
 */
function withCanExtend(item: SandboxLease, viewerEmail: string, accepting: boolean): SandboxLease {
  const holder = item.holder_email.trim().toLowerCase();
  const viewer = viewerEmail.trim().toLowerCase();
  return {
    ...item,
    can_extend:
      item.status === "active" && item.extension === null && viewer !== "" && viewer === holder && accepting,
  };
}

/**
 * `mine()`'s grants rule (leases.py): only an active lease has grants to read;
 * every other status answers `[]`. Null survives on an ACTIVE lease and means
 * "the grants could not be read", which is different from nobody.
 */
function withMineGrants(item: SandboxLease): SandboxLease {
  return item.status === "active" ? item : { ...item, grants: [] };
}

function missingKey(request: Request): Response | null {
  const key = request.headers.get("Idempotency-Key");
  if (key && key.trim()) return null;
  return errorBody("missing_idempotency_key", "Idempotency-Key header is required", 400);
}

export function makeSandboxHandlers({
  apiBase,
  getIdentity,
}: {
  apiBase: string;
  getIdentity: () => Me;
}) {
  return [
    http.get(`${apiBase}/v1/sandbox/leases/mine`, () => {
      const body: MySandbox = {
        // `/mine` is the caller's own lease by definition, so the viewer IS the holder.
        lease: state.lease
          ? withMineGrants(withCanExtend(state.lease, state.lease.holder_email, state.accepting))
          : null,
        teams: state.teams,
        terms: SANDBOX_TERMS,
        accepting: state.accepting,
        default_role: state.lease?.status === "active" ? "DevAdminAccess" : null,
      };
      return HttpResponse.json(body);
    }),

    http.post(`${apiBase}/v1/sandbox/leases`, async ({ request }) => {
      const absent = missingKey(request);
      if (absent) return absent;
      const key = (request.headers.get("Idempotency-Key") ?? "").trim();

      const replay = state.created.get(key);
      if (replay) return HttpResponse.json(replay, { status: 202 });

      const body = (await request.json()) as Partial<CreateSandboxLeaseBody>;
      if (!state.accepting) return errorBody("policy_violation", PAUSED_MESSAGE, 422);
      if (typeof body.justification !== "string" || !body.justification.trim()) {
        return errorBody("policy_violation", JUSTIFICATION_MESSAGE, 422);
      }
      if (state.teams === null) {
        return errorBody("transient", "Your teams could not be read; try again.", 503);
      }
      if (state.teams.length === 0) return errorBody("policy_violation", NO_TEAM_MESSAGE, 422);
      if (state.lease) return errorBody("invalid_state", ONE_LEASE_MESSAGE, 409);

      const created = lease({
        lease_id: `lease-new-${state.nextId}`,
        status: "requested",
        holder_email: getIdentity().email,
        team: body.team ?? state.teams[0],
        justification: body.justification,
        jira_ref: body.jira_ref ?? null,
        created_at: "2026-10-27T10:00:00+00:00",
      });
      state.nextId += 1;
      state.lease = created;
      state.created.set(key, created);
      return HttpResponse.json(created, { status: 202 });
    }),

    // Mirrors `extend_lease` (leases.py) step for step: ownership (404), then an
    // existing extension (the SAME key replays as 202, any other key is 409), then
    // the paused gate (422), then the status check (409), then the write.
    http.post(`${apiBase}/v1/sandbox/leases/:id/extend`, ({ request, params }) => {
      const absent = missingKey(request);
      if (absent) return absent;
      const key = (request.headers.get("Idempotency-Key") ?? "").trim();

      const current = state.lease;
      // "Not found" and "not yours" are the same response by construction.
      if (!current || current.lease_id !== params.id) {
        return errorBody("not_found", "Sandbox not found.", 404);
      }
      // Every write response carries `grants: null` (not loaded).
      const present = (item: SandboxLease) => ({
        ...withCanExtend(item, getIdentity().email, state.accepting),
        grants: null,
      });
      if (current.extension) {
        if (state.extensionKeys.get(current.lease_id) === key) {
          return HttpResponse.json(present(current), { status: 202 });
        }
        return errorBody("invalid_state", ALREADY_EXTENDED_MESSAGE, 409);
      }
      if (!state.accepting) return errorBody("policy_violation", PAUSED_MESSAGE, 422);
      if (current.status !== "active") {
        return errorBody("invalid_state", "Only an active sandbox can be extended.", 409);
      }
      const extended: SandboxLease = {
        ...current,
        extension: { status: "pending", target_expires_at: "2026-11-03T09:03:00+00:00" },
      };
      state.lease = extended;
      state.extensionKeys.set(current.lease_id, key);
      return HttpResponse.json(present(extended), { status: 202 });
    }),

    http.get(`${apiBase}/v1/admin/sandbox/leases`, ({ request }) => {
      const me = getIdentity();
      if (!me.is_admin && (me.permissions?.sandboxes ?? "none") === "none") {
        return errorBody("not_authorized", "Administrator privileges are required", 403);
      }
      const start = Number(new URL(request.url).searchParams.get("next_token") ?? "0");
      // A list never loads grants: every item carries `grants: null`.
      // The backend's admin list never passes a viewer to `present_lease`
      // (leases.py `admin_page`), so `can_extend` is false for every item, even
      // when the admin is the holder.
      const items = SANDBOX_ADMIN_LEASES.slice(start, start + ADMIN_PAGE_SIZE).map((item) => ({
        ...withCanExtend(item, "", state.accepting),
        grants: null,
      }));
      const body: AdminSandboxPage = {
        items,
        next_token:
          start + ADMIN_PAGE_SIZE < SANDBOX_ADMIN_LEASES.length
            ? String(start + ADMIN_PAGE_SIZE)
            : null,
        pool: ADMIN_POOL,
      };
      return HttpResponse.json(body);
    }),
  ];
}
