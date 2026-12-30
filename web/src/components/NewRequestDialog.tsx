// web/src/components/NewRequestDialog.tsx
//
// Task 9 — the user-facing New Request flow. Provider select -> account
// picker (searchable by name AND id, matching Slack's behavior, spec §6) ->
// role picker (populated from useRoles(provider, accountId), account-scoped
// once an account is chosen so eligibility filtering matches what submit
// will actually enforce; disabled until a provider is chosen) ->
// justification textarea. Submit is disabled until all four are non-empty.
//
// THE IDEMPOTENCY-KEY RULE, stated once here rather than split across
// comments: ONE key per submit ATTEMPT, held in a ref and minted lazily on
// the FIRST submit of that attempt. A retry of the same attempt (click
// Submit/Retry again without touching any field) reuses the ref verbatim. Any
// field edit — provider, account, role, or justification — clears the ref, so
// the next submit is a genuinely NEW attempt and mints a fresh key. This is
// the only place in the SPA that mints a key for a brand-new user-initiated
// request; RequestAgainButton mints its own, independently, per click.
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { Select } from "./ui/select";
import { useMe } from "../api/ApiProvider";
import { useAccounts } from "../hooks/useAccounts";
import { useCreateRequest } from "../hooks/useCreateRequest";
import { useRoles } from "../hooks/useRoles";
import { newIdempotencyKey } from "../lib/idempotency";
import { errorStatus, isUncertainOutcome, reconcileOnActionError } from "../lib/adminActionError";
import {
  GITHUB_IDENTITY_QUERY_KEY,
  GITHUB_REQUESTS_QUERY_KEY,
  GITHUB_TEAMS_QUERY_KEY,
  useCreateGitHubRequest,
  useGitHubIdentity,
  useGitHubRepositories,
  useGitHubTeams,
} from "../api/github";
import type { GitHubRequestCreated, GitHubRole, GitHubTeams, Provider } from "../api/types";
import { GITHUB_PROVIDER_OPTION, PROVIDER_OPTIONS, groupedProviderOptions, type GroupedProviderOption } from "../lib/searchParams";
import { useProviders } from "../hooks/useProviders";
import { matchesAccountSearch } from "../lib/accountSearch";
import { formatDate, formatDateTime } from "../lib/time";
import { ADMIN_SCOPE_NOTE, GITHUB_IDENTITY_UNRESOLVED_HINT, KEEP_WORK_WARNING } from "../lib/githubDisplay";

/**
 * Task 12: the fixed duration ladder, mirroring Slack's own picker
 * (`src/handlers/modals.py::_DURATION_CHOICES`) so the two doors offer the
 * same vocabulary. `""` means "Role default" -- the server-side behavior of
 * omitting `duration_hours` entirely, and the initial/reset selection.
 */
const DURATION_CHOICES = [1, 2, 4, 8, 12, 24] as const;

/** `web_github.parse_submit_body` accepts exactly these, least to most privileged. */
const GITHUB_ROLES: readonly GitHubRole[] = ["read", "triage", "write", "maintain", "admin"];
const GITHUB_JUSTIFICATION_MAX = 1000;

const PERMANENT = "permanent";
/** Mirrors Slack's team form (`handlers/github_team.py::duration_choices`). */
const TEAM_HOURS_LADDER = [1, 2, 4, 8, 12, 24, 48, 72, 168];
const TEAM_LONGEST_HOURS = 168;
/** Sends no duration, so the policy's default applies. */
const ROLE_DEFAULT = "";

function durationLabel(hours: number): string {
  if (hours % 24 === 0) return `${hours / 24} day${hours === 24 ? "" : "s"}`;
  return `${hours} hour${hours === 1 ? "" : "s"}`;
}

/** The team choices within the policy's limit, and the one to preselect. */
function teamDurationChoices(limits: GitHubTeams["duration_limits"]): {
  choices: [string, string][];
  initial: string;
} {
  const permanent: [string, string] = [PERMANENT, "Permanent (always needs approval)"];
  if (!limits) return { choices: [[ROLE_DEFAULT, "Role default"], permanent], initial: ROLE_DEFAULT };
  const limit = Math.min(limits.maximum_hours, TEAM_LONGEST_HOURS);
  const fallback = limits.default_hours;
  const choices: [string, string][] = [...new Set([...TEAM_HOURS_LADDER, fallback, limit])]
    .filter((hours) => hours <= limit)
    .sort((a, b) => a - b)
    .map((hours) => [String(hours), durationLabel(hours) + (hours === fallback ? " (default)" : "")]);
  if (fallback > limit) return { choices: [[ROLE_DEFAULT, "Role default"], ...choices, permanent], initial: ROLE_DEFAULT };
  return { choices: [...choices, permanent], initial: String(fallback) };
}
const TEAM_HINT_ID = "new-request-github-team-until";

/**
 * Error-code -> friendly prefix, per the brief's Step 3 table. The raw
 * `code` and `message` are ALWAYS shown alongside this prefix (never
 * substituted for them) — see `SubmitError` below.
 */
function friendlyPrefix(code: string | undefined, status: number | undefined): string | null {
  if (isUncertainOutcome(code, status)) {
    // A retry is safe: it reuses this attempt's idempotency key, so the server replays rather than creates twice.
    return "The server did not confirm this in time, so it may have been created. The list has been refreshed. Retry is safe: it reuses this submission's idempotency key.";
  }
  switch (code) {
    case "github_subject_mismatch":
      // The form showed one GitHub account and the server now resolves another;
      // only a fresh form (a fresh identity read) can show the right one.
      return "The GitHub account for your login changed since this form loaded. Close this dialog and reopen it, then submit again.";
    case "idempotency_key_reused":
      return "This submission key was already used for a different request. Close this dialog and reopen it, then submit again.";
    case "idempotency_conflict":
      return "This request was already submitted.";
    case "invalid_state":
      return "Someone else already acted on this.";
    case "transient":
      return "Temporarily unavailable — retry.";
    default:
      return null;
  }
}

/** Duck-typed, not `instanceof ApiError` — a mocked hook error in tests is a plain `Error` with `code`/`requestId` assigned, not a real `ApiError`. */
function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null
    ? (error as { code?: string }).code
    : undefined;
}

function errorRequestId(error: unknown): string | null {
  const id =
    typeof error === "object" && error !== null
      ? (error as { requestId?: string | null }).requestId
      : undefined;
  return id ?? null;
}

/**
 * The submit error's own id — associated with the justification field (the
 * one field every documented error code plausibly implicates: a policy
 * violation names a role/account combination the form itself chose, and a
 * conflict/transient/invalid-state failure is about the submission as a
 * whole) via `aria-describedby`, so a screen-reader user hears the failure
 * the moment focus lands back on the control they're about to retry from,
 * not only if they happen to tab or arrow down to the alert itself.
 */
const SUBMIT_ERROR_ID = "new-request-submit-error";

/** Render a submit failure verbatim: friendly prefix (if any), then code, then message, then request id. Never substitutes the server's copy. */
function SubmitError({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : "Something went wrong.";
  const code = errorCode(error);
  const requestId = errorRequestId(error);
  const prefix = friendlyPrefix(code, errorStatus(error));

  return (
    <div
      id={SUBMIT_ERROR_ID}
      role="alert"
      className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm"
    >
      {prefix && <p className="font-medium text-status-fail">{prefix}</p>}
      <p className="text-status-fail">
        {code && <span className="font-mono text-xs">{code}</span>}
        {code && ": "}
        {message}
      </p>
      {requestId && <p className="mt-1 font-mono text-xs text-ink-muted">Reference: {requestId}</p>}
    </div>
  );
}

/** Every element type that can hold keyboard focus, for the Tab-trap's boundary scan. Mirrors the shipped `readOnly.ts` enumeration style: an explicit list, not a guess. */
const FOCUSABLE_SELECTOR = [
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "a[href]",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

/** A leased pool account reads as a sandbox, with its holder (when the server discloses one) and end date. */
function sandboxAccountLabel(
  name: string,
  sandbox: { holder_email: string | null; expires_at: string },
): string {
  const parts = [name, "Sandbox"];
  if (sandbox.holder_email) parts.push(sandbox.holder_email);
  parts.push(`ends ${formatDate(sandbox.expires_at)}`);
  return parts.join(" \u00b7 ");
}

export function NewRequestDialog({
  open,
  onOpenChange,
  onGitHubCreated,
  defaults,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called with the server's answer after a GitHub request is created, so the page can show its status. */
  onGitHubCreated?: (created: GitHubRequestCreated) => void;
  defaults?: {
    provider?: Provider;
    accountId?: string;
    role?: string;
    justification?: string;
  };
}) {
  const me = useMe();
  const isAdmin = me.data?.is_admin ?? false;

  // A group is only a picker choice. Its defaults cannot identify a tenant's account or role.
  const defaultGroup = defaults?.provider?.startsWith("group:") ? defaults.provider : "";
  const defaultProvider = defaultGroup ? "" : defaults?.provider ?? "";
  const defaultAccountId = defaultGroup ? "" : defaults?.accountId ?? "";
  const defaultRole = defaultGroup ? "" : defaults?.role ?? "";

  const [pendingGroup, setPendingGroup] = useState(defaultGroup);
  const [provider, setProvider] = useState<Provider | "">(defaultProvider);
  const [accountId, setAccountId] = useState(defaultAccountId);
  const [accountSearch, setAccountSearch] = useState("");
  const [role, setRole] = useState(defaultRole);
  const [justification, setJustification] = useState(defaults?.justification ?? "");
  const [requesterEmail, setRequesterEmail] = useState("");
  // "" = "Role default" (omit duration_hours entirely); a numeric string
  // otherwise. A stale higher value left selected after switching to a
  // shorter-max role is a guaranteed 400 the requester cannot see the cause
  // of, so the effect below resets to "" whenever the CURRENT selection
  // exceeds the newly-selected role's own maximum.
  const [durationChoice, setDurationChoice] = useState("");

  // One key per submit ATTEMPT. `null` means "no attempt in flight yet, or
  // the form changed since the last one" — the mint happens lazily in
  // `handleSubmit`, not here, so simply rendering the dialog never burns a key.
  const keyRef = useRef<string | null>(null);

  const accountMutation = useCreateRequest();
  const githubMutation = useCreateGitHubRequest();
  const queryClient = useQueryClient();

  // GitHub live-panel state. The identity read is the gate: while the server
  // says anything other than "web requests are on" (a 409/503, a network
  // error, `web_requests_enabled: false`, still loading) the dialog shows
  // today's presentation-only panel, never a blank or broken one.
  const isGitHubSelected = provider === "github";
  const githubIdentity = useGitHubIdentity(isGitHubSelected);
  const identityOrgs = githubIdentity.data?.organizations ?? [];
  const githubLive =
    isGitHubSelected &&
    !githubIdentity.isError &&
    githubIdentity.data?.web_requests_enabled === true &&
    identityOrgs.length > 0;
  const githubRepositories = useGitHubRepositories(githubLive);
  // A refreshed identity can change the body a held key was minted for.
  useEffect(() => {
    keyRef.current = null;
  }, [githubIdentity.data]);
  const [githubOrgChoice, setGithubOrgChoice] = useState("");
  const [githubRepoId, setGithubRepoId] = useState("");
  const [githubRepoSearch, setGithubRepoSearch] = useState("");
  const [githubRole, setGithubRole] = useState<GitHubRole | "">("");
  const githubOrg = identityOrgs.find((o) => o.organization_id === githubOrgChoice) ?? identityOrgs[0];
  const offeredRepositories = (githubRepositories.data?.items ?? []).filter(
    (r) =>
      githubOrg !== undefined &&
      r.organization_id === githubOrg.organization_id &&
      r.writable &&
      !r.archived &&
      r.name.toLowerCase().includes(githubRepoSearch.trim().toLowerCase()),
  );
  const githubRepo = offeredRepositories.find((r) => r.repository_id === githubRepoId);

  const teamsEnabled = githubLive && githubIdentity.data?.teams_enabled === true;
  const githubTeams = useGitHubTeams(teamsEnabled);
  const [githubKind, setGithubKind] = useState<"repository" | "team">("repository");
  const [githubTeamId, setGithubTeamId] = useState("");
  // `null` until the person picks one: the preselection follows the list's policy.
  const [teamDurationChoice, setTeamDuration] = useState<string | null>(null);
  const teamDurations = teamDurationChoices(githubTeams.data?.duration_limits);
  const teamDuration = teamDurations.choices.some(([value]) => value === teamDurationChoice)
    ? teamDurationChoice!
    : teamDurations.initial;
  // Only the list names the organization that takes team requests. A list that could not be loaded
  // names none, so the choice stays to show the error and the retry.
  const teamsFailed = githubTeams.data === undefined && githubTeams.errorUpdateCount > 0;
  const teamChoiceShown =
    teamsEnabled &&
    (githubTeams.data ? githubTeams.data.organization_id === githubOrg?.organization_id : teamsFailed);
  const teamMode = teamChoiceShown && githubKind === "team";
  const teamRadioRef = useRef<HTMLInputElement>(null);
  const githubTeam = githubTeams.data?.teams.find((t) => t.team_id === githubTeamId);
  const temporaryUntil =
    githubTeam?.temporary_until && Date.parse(githubTeam.temporary_until) > Date.now()
      ? githubTeam.temporary_until
      : null;

  // The submit control follows whichever mutation the current provider uses.
  const { isPending, isError, error } = githubLive ? githubMutation : accountMutation;
  // Fetched WHOLESALE, never `{ provider }` — Task 2's provider `<select>`
  // derives its options from which providers are actually present in this
  // set (see `offerableProviders` below), so filtering the fetch itself
  // would collapse that derivation to whatever provider happens to be
  // selected already. Per-provider narrowing for the account picker still
  // happens client-side in `filteredAccounts`, same as the existing
  // name/id search filter.
  const accounts = useAccounts({});
  const providers = useProviders();
  // Account-scoped, not fetched wholesale like `accounts` above: `/v1/roles`
  // eligibility-filters against the account (bug fix — an omitted account
  // used to make `evaluate_ruleset` see a blank account_id, which matches
  // only wildcard rules and hides every account-scoped allow rule while
  // letting account-scoped denies through undetected until submit).
  // `accountId || undefined` so the not-yet-chosen "" state still resolves
  // to today's accountless request rather than a literal `account=`.
  const roles = useRoles(provider || null, accountId || undefined);

  // REAL MODALITY, matching the `aria-modal="true"` this dialog claims
  // (code review, round 2 — asserting modality without implementing it tells
  // assistive tech the rest of the page is inert when it is still reachable,
  // which is worse than not asserting it at all):
  //
  //  1. INITIAL FOCUS moves into the dialog when it opens, onto its first
  //     focusable control (the close button), rather than leaving focus
  //     wherever the trigger left it.
  //  2. FOCUS IS TRAPPED while open: Tab/Shift+Tab cycle within the dialog's
  //     own focusable set instead of escaping into the page behind it.
  //  3. ESCAPE closes the dialog, the same as clicking Cancel/Close.
  //  4. FOCUS IS RESTORED to whatever had it before the dialog opened (the
  //     "New request" trigger, in practice) once it closes — a screen-reader
  //     or keyboard user is returned exactly where they left off, not
  //     dropped at the top of the document.
  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = document.activeElement;
    const dialog = dialogRef.current;
    const first = dialog?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    first?.focus();

    return () => {
      // Restore focus to the trigger ONLY if it is still attached — a row
      // that disappeared from the underlying list (e.g. the request this
      // dialog just created moves it out of "ended") would otherwise throw.
      const trigger = triggerRef.current;
      if (trigger instanceof HTMLElement && document.contains(trigger)) {
        trigger.focus();
      }
    };
  }, [open]);

  function handleKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (e.key === "Escape") {
      e.stopPropagation();
      onOpenChange(false);
      return;
    }
    if (e.key !== "Tab") return;

    const dialog = dialogRef.current;
    if (!dialog) return;
    const focusable = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  if (!open) return null;

  /**
   * The providers actually offerable right now (Task 2 — graceful
   * degradation): `PROVIDER_OPTIONS` filtered to whichever providers have at
   * least one account in the fetched set. `GET /v1/accounts` already
   * excludes accounts with no usable `available_roles`, so a provider absent
   * here (alicloud, currently) has genuinely nowhere for a request to land —
   * offering it would only dead-end the account/role pickers below. A
   * provider reappears the moment an account with roles exists for it, with
   * no code change, because this is derived from the fetch, not hard-coded.
   *
   * FALLS BACK TO THE PROVIDER CATALOG while the accounts fetch has not yet
   * SUCCEEDED (`isLoading`, or `isError`) — `accounts.data` is `undefined` in
   * both states, and deriving from an empty/absent set would otherwise
   * present a transient "no providers configured" on every single open
   * (loading) or after any transport failure (error), which is a false claim
   * about configuration rather than a data or network state. The degraded
   * view only applies once the fetch has genuinely SUCCEEDED with an empty
   * or narrow result.
   */
  const catalogUnavailable = providers.isLoading || providers.isError;
  const accountProviders = new Set(accounts.data?.map((account) => account.provider));
  const derivedProviders: GroupedProviderOption[] =
    catalogUnavailable || accounts.isLoading || accounts.isError
      ? PROVIDER_OPTIONS
      : providers.data
        ? groupedProviderOptions(providers.data.items.filter((item) => accountProviders.has(item.id)))
        : PROVIDER_OPTIONS.filter((option) => accountProviders.has(option.value));

  const selectedGroup = derivedProviders.find((option) =>
    option.members?.some((member) => member.value === provider) || option.value === pendingGroup,
  );

  /**
   * Task 23 / Ruling 3 — github is UNIONED IN, never derived.
   *
   * The derivation above is left exactly as it was, and the three shipped
   * providers still come from `accounts.data` with graceful degradation
   * intact (pinned by `NewRequestDialog.github.test.tsx`, which fails if any
   * of them stops appearing AND fails if the derivation stops being live).
   *
   * GitHub cannot participate in that derivation: the accounts table holds no
   * github rows by design, so deriving it would filter it out permanently.
   * Repositories come from the GitHub catalog, which is a different store
   * reached through the trusted boundary (Task 23b).
   */
  const offerableProviders = [...derivedProviders, GITHUB_PROVIDER_OPTION];

  /**
   * GitHub is presentation-only in this console until Task 23b lands the
   * boundary routes (repository catalog read, and the authority-owned submit).
   *
   * The option is offered, the repository control is DISABLED with its reason
   * stated, and nothing submits. That is deliberate rather than hiding the
   * provider: `POST /v1/requests` refuses `provider=github` permanently
   * (`src/core/requests.py:558`), so a form that submitted would earn a
   * guaranteed 4xx the requester could do nothing about. When 23b lands, this
   * flag is the single branch that flips.
   */
  const isGitHub = provider === "github";

  const accountsForProvider = (accounts.data ?? []).filter((a) => a.provider === provider);
  const filteredAccounts = accountsForProvider.filter((a) => matchesAccountSearch(a, accountSearch));

  /**
   * The selected role's own catalog entry — `Role.time_limited`/
   * `Role.duration_hours` already carried on the fetched `GET /v1/roles`
   * payload (types.ts:138-143), so no API change is needed here. `undefined`
   * while the role list has not resolved yet or names no match.
   */
  const selectedRole = (roles.data ?? []).find((r) => r.name === role);

  /**
   * The duration select renders ONLY for a time-limited role: offering one
   * for a permanent role promises an expiry the grant does not have, and the
   * server rejects it as `duration_not_supported`. `duration_hours` is the
   * role's own ceiling; the ladder is filtered to `<= duration_hours` so a
   * choice the server would reject is never even offered.
   */
  const offeredDurations =
    selectedRole?.time_limited && selectedRole.duration_hours != null
      ? DURATION_CHOICES.filter((hours) => hours <= selectedRole.duration_hours!)
      : [];

  // `!isGitHub` is the whole of the github submit block: no repository can be
  // chosen, so nothing can be valid. Placed here rather than in
  // `handleSubmit` so the button is visibly disabled instead of silently
  // doing nothing when clicked.
  const githubValid =
    githubLive &&
    githubOrg?.github_login != null &&
    githubOrg.github_user_id != null &&
    (teamMode ? githubTeam !== undefined : githubRepo !== undefined && githubRole !== "") &&
    justification.trim() !== "" &&
    justification.trim().length <= GITHUB_JUSTIFICATION_MAX;
  const isValid = githubLive
    ? githubValid
    : !isGitHub &&
      provider !== "" &&
      accountId !== "" &&
      role !== "" &&
      justification.trim() !== "";

  /** Any field edit invalidates the held key — the payload changed, so reusing it would earn a legitimate 409. */
  function onFieldChange<T>(setter: (v: T) => void) {
    return (value: T) => {
      keyRef.current = null;
      setter(value);
    };
  }

  /**
   * Back to a blank attempt: every field to its default AND the held key
   * cleared. Called after a successful submit — without this, a second
   * "New request" click in the same dialog session would still be holding
   * the PREVIOUS attempt's key, and the server's idempotent 201 would quietly
   * mean "no new request was actually created" instead of the fresh one the
   * user just asked for.
   */
  function resetForm() {
    setPendingGroup(defaultGroup);
    setProvider(defaultProvider);
    setAccountId(defaultAccountId);
    setAccountSearch("");
    setRole(defaultRole);
    setJustification(defaults?.justification ?? "");
    setRequesterEmail("");
    setDurationChoice("");
    resetGitHubFields();
    keyRef.current = null;
  }

  function resetGitHubFields() {
    setGithubOrgChoice("");
    setGithubRepoId("");
    setGithubRepoSearch("");
    setGithubRole("");
    setGithubKind("repository");
    setGithubTeamId("");
    setTeamDuration(null);
  }

  function changeProvider(next: string) {
    resetGitHubFields();
    keyRef.current = null;
    const isGroup = next.startsWith("group:");
    setPendingGroup(isGroup ? next : "");
    setProvider(isGroup ? "" : next);
    setAccountId("");
    setAccountSearch("");
    setRole("");
    setDurationChoice("");
  }

  /** The retry button goes away with the error, so focus moves to a control that stays. */
  function retryTeams() {
    teamRadioRef.current?.focus();
    void githubTeams.refetch().then(({ data }) => {
      // Another organization's list takes the choice away, so the organization takes the focus.
      if (data && data.organization_id !== githubOrg?.organization_id) {
        dialogRef.current?.querySelector<HTMLElement>("#new-request-github-org")?.focus();
      }
    });
  }

  function handleGitHubSubmit() {
    if (!githubValid || !githubOrg) return;
    // Same one-key-per-attempt rule as the account path; every GitHub field
    // edit clears the ref, so a retry of an untouched form replays.
    keyRef.current ??= newIdempotencyKey();
    const hours = durationChoice === "" ? undefined : Number(durationChoice);
    const justified = justification.trim();
    const shown = {
      shown_github_user_id: githubOrg.github_user_id!,
      shown_github_login: githubOrg.github_login!,
    };
    // The repository body keeps its key order: the server's replay check hashes the raw bytes.
    const body = teamMode
      ? {
          organization_id: githubOrg.organization_id,
          target_kind: "team" as const,
          team_id: githubTeam!.team_id,
          ...(teamDuration === PERMANENT
            ? { grant_mode: "permanent" as const }
            : {
                grant_mode: "temporary" as const,
                ...(teamDuration === ROLE_DEFAULT ? {} : { duration_hours: Number(teamDuration) }),
              }),
          justification: justified,
          ...shown,
        }
      : {
          organization_id: githubOrg.organization_id,
          repository_id: githubRepo!.repository_id,
          role: githubRole as GitHubRole,
          justification: justified,
          ...shown,
          ...(hours !== undefined ? { requested_duration_hours: hours } : {}),
        };
    githubMutation.mutate(
      {
        body,
        idempotencyKey: keyRef.current,
      },
      {
        onSuccess: (created) => {
          resetForm();
          onOpenChange(false);
          onGitHubCreated?.(created);
        },
        // A timed-out create may still have landed.
        onError: (err: unknown) => {
          reconcileOnActionError(queryClient, err);
          void queryClient.invalidateQueries({ queryKey: GITHUB_REQUESTS_QUERY_KEY });
          // The account we showed is no longer the one the server resolves.
          if (errorCode(err) === "github_subject_mismatch") {
            void queryClient.invalidateQueries({ queryKey: GITHUB_IDENTITY_QUERY_KEY });
            void queryClient.invalidateQueries({ queryKey: GITHUB_TEAMS_QUERY_KEY });
          }
        },
      },
    );
  }

  function handleSubmit() {
    if (githubLive) {
      handleGitHubSubmit();
      return;
    }
    if (!isValid) return;
    // Lazily mint on first submit of this attempt; reuse verbatim on retry.
    keyRef.current ??= newIdempotencyKey();
    // Ruling 30 (this phase's ledger): an INTEGER or nothing, never a bool,
    // float, or string. `durationChoice` is always either "" (Role default)
    // or one of the fixed DURATION_CHOICES rendered as its own string form,
    // so `Number(...)` here can only ever produce a whole number from that
    // closed ladder -- never user-typed text, and never sent at all when "".
    const durationHours = durationChoice === "" ? undefined : Number(durationChoice);
    accountMutation.mutate(
      {
        provider: provider as Provider,
        accountId,
        role,
        justification,
        ...(isAdmin && requesterEmail ? { requesterEmail } : {}),
        ...(durationHours !== undefined ? { durationHours } : {}),
        idempotencyKey: keyRef.current,
      },
      {
        // On success, close and reset — this is a NEW submission the next
        // time the dialog opens, so the next attempt mints its own key
        // rather than inheriting one whose request has already landed.
        onSuccess: () => {
          resetForm();
          onOpenChange(false);
        },
        // A timed-out create may still have landed, so refetch the lists it would appear in.
        onError: (err: unknown) => reconcileOnActionError(queryClient, err),
      },
    );
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-request-title"
      onKeyDown={handleKeyDown}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="max-h-[calc(100dvh-2rem)] w-full max-w-[520px] overflow-y-auto rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id="new-request-title" className="font-display text-[19px] font-medium text-ink">
            New request
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close" onClick={() => onOpenChange(false)}>
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-4">
          <Field label="Provider" htmlFor="new-request-provider">
            <Select
              id="new-request-provider"
              value={selectedGroup?.value ?? provider}
              onChange={(e) => {
                const next = e.target.value;
                const members = derivedProviders.find((option) => option.value === next)?.members;
                changeProvider(members?.length === 1 ? members[0].value : next);
              }}
            >
              <option value="">Select a provider…</option>
              {offerableProviders.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </Field>

          {selectedGroup?.members && (
            <Field label="Tenant" htmlFor="new-request-tenant">
              <Select
                id="new-request-tenant"
                value={provider}
                onChange={(e) => changeProvider(e.target.value || selectedGroup.value)}
              >
                <option value="">Select a tenant…</option>
                {selectedGroup.members.map((member) => (
                  <option key={member.value} value={member.value}>
                    {member.label}
                  </option>
                ))}
              </Select>
            </Field>
          )}

          {/* Task 23 — the GitHub panel. Rendered INSTEAD of the account/role
              controls, which speak the accounts-table vocabulary github has
              no rows in. Everything here is presentation: the principal is
              server-reported, the repository control is disabled pending Task
              23b's catalog route, and nothing submits. */}
          {githubLive && githubOrg && (
            <div className="space-y-4 rounded-lg border border-border-subtle bg-surface-raised p-4">
              <div>
                <span className="mb-1 block text-xs font-medium text-ink-muted">
                  GitHub access is granted to
                </span>
                {/* The login the server resolved for the signed-in person. Text, not an input:
                    the submit carries it back only as "what was shown". */}
                {githubOrg.github_login ? (
                  <p data-testid="github-login" className="text-sm text-ink">
                    {githubOrg.github_login}
                  </p>
                ) : (
                  <p data-testid="github-identity-unresolved" className="text-sm text-status-fail">
                    Your GitHub account could not be resolved for {githubOrg.organization_login} (
                    {githubOrg.unresolved_reason ?? "unknown"}). {GITHUB_IDENTITY_UNRESOLVED_HINT} Or
                    request access in Slack with <code className="font-mono">/request-access</code>.
                  </p>
                )}
                <p className="mt-1 text-xs text-ink-muted">
                  {teamMode ? "Team membership" : "Repository access"} can be requested only for yourself.
                </p>
              </div>

              {identityOrgs.length > 1 && (
                <Field label="Organization" htmlFor="new-request-github-org">
                  <Select
                    id="new-request-github-org"
                    value={githubOrg.organization_id}
                    onChange={(e) => {
                      keyRef.current = null;
                      setGithubOrgChoice(e.target.value);
                      setGithubRepoId("");
                      setGithubRepoSearch("");
                      setGithubKind("repository");
                      setGithubTeamId("");
                      setTeamDuration(null);
                    }}
                  >
                    {identityOrgs.map((o) => (
                      <option key={o.organization_id} value={o.organization_id}>
                        {o.organization_login}
                      </option>
                    ))}
                  </Select>
                </Field>
              )}

              {teamChoiceShown && (
                <fieldset>
                  <legend className="mb-1 block text-xs font-medium text-ink-muted">Request access to</legend>
                  <div className="flex gap-4">
                    {(["repository", "team"] as const).map((kind) => (
                      <label key={kind} className="flex items-center gap-2 text-sm text-ink">
                        <input
                          ref={kind === "team" ? teamRadioRef : undefined}
                          type="radio"
                          name="new-request-github-kind"
                          checked={githubKind === kind}
                          onChange={() => onFieldChange<"repository" | "team">(setGithubKind)(kind)}
                        />
                        <span>{kind === "team" ? "Team" : "Repository"}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              )}

              {!teamMode && (
                <>
                  <Field label="Search repositories" htmlFor="new-request-github-repo-search">
                    <Input
                      id="new-request-github-repo-search"
                      placeholder="owner/name"
                      value={githubRepoSearch}
                      onChange={(e) => {
                        keyRef.current = null;
                        setGithubRepoSearch(e.target.value);
                      }}
                    />
                  </Field>
                  <Field label="Repository" htmlFor="new-request-github-repo">
                    <Select
                      id="new-request-github-repo"
                      value={githubRepo ? githubRepo.repository_id : ""}
                      disabled={githubRepositories.isLoading || githubRepositories.isError}
                      onChange={(e) => onFieldChange<string>(setGithubRepoId)(e.target.value)}
                    >
                      <option value="">
                        {githubRepositories.isLoading
                          ? "Loading repositories…"
                          : githubRepositories.isError
                            ? "Repository list unavailable"
                            : "Select a repository…"}
                      </option>
                      {offeredRepositories.map((r) => (
                        <option key={r.repository_id} value={r.repository_id}>
                          {r.name}
                        </option>
                      ))}
                    </Select>
                  </Field>

                  <Field label="Role" htmlFor="new-request-github-role">
                    <Select
                      id="new-request-github-role"
                      value={githubRole}
                      onChange={(e) => onFieldChange<GitHubRole | "">(setGithubRole)(e.target.value as GitHubRole | "")}
                    >
                      <option value="">Select a role…</option>
                      {GITHUB_ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </Select>
                  </Field>

                  <Field label="Duration" htmlFor="new-request-github-duration">
                    <Select
                      id="new-request-github-duration"
                      value={durationChoice}
                      onChange={(e) => onFieldChange<string>(setDurationChoice)(e.target.value)}
                    >
                      <option value="">Role default</option>
                      {DURATION_CHOICES.map((hours) => (
                        <option key={hours} value={hours}>
                          {hours} {hours === 1 ? "hour" : "hours"}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </>
              )}

              {teamMode && (
                <>
                  {!githubTeams.data ? (
                    githubTeams.isError ? (
                      <div role="alert" className="flex items-center justify-between gap-3">
                        <p className="text-sm text-status-fail">The team list could not be loaded.</p>
                        <Button variant="outline" size="sm" onClick={retryTeams}>
                          Try again
                        </Button>
                      </div>
                    ) : (
                      <p role="status" className="text-sm text-ink-muted">
                        Loading teams…
                      </p>
                    )
                  ) : githubTeams.data.teams.length === 0 ? (
                    <p className="text-sm text-ink-muted">There are no teams you can request right now.</p>
                  ) : (
                    <div>
                      <Field label="Team" htmlFor="new-request-github-team">
                        <Select
                          id="new-request-github-team"
                          value={githubTeam ? githubTeam.team_id : ""}
                          aria-describedby={temporaryUntil ? TEAM_HINT_ID : undefined}
                          onChange={(e) => onFieldChange<string>(setGithubTeamId)(e.target.value)}
                        >
                          <option value="">Select a team…</option>
                          {githubTeams.data.teams.map((t) => (
                            <option key={t.team_id} value={t.team_id}>
                              {t.name}
                            </option>
                          ))}
                        </Select>
                      </Field>
                      {temporaryUntil && (
                        <p id={TEAM_HINT_ID} className="mt-1 text-xs text-ink-muted">
                          Temporary access until {formatDateTime(temporaryUntil)}
                        </p>
                      )}
                    </div>
                  )}

                  <Field label="Duration" htmlFor="new-request-github-team-duration">
                    <Select
                      id="new-request-github-team-duration"
                      value={teamDuration}
                      onChange={(e) => onFieldChange<string>(setTeamDuration)(e.target.value)}
                    >
                      {teamDurations.choices.map(([value, label]) => (
                        <option key={value} value={value}>
                          {label}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </>
              )}

              {(!teamMode || teamDuration !== PERMANENT) && (
                <p data-testid="github-keep-work-warning" className="text-xs text-ink-muted">
                  {KEEP_WORK_WARNING}
                </p>
              )}
              {/* The Admin caveat is about repository roles. */}
              {!teamMode && (
                <p
                  data-testid="github-admin-scope-note"
                  className="border-t border-border-subtle pt-3 text-xs text-ink-muted"
                >
                  {ADMIN_SCOPE_NOTE}
                </p>
              )}
            </div>
          )}

          {isGitHub && !githubLive && (
            <div className="space-y-4 rounded-lg border border-border-subtle bg-surface-raised p-4">
              {/* THE PRINCIPAL IS RENDERED AS TEXT, NOT AS AN INPUT.
                  Not reading a principal from the form is strictly stronger
                  than validating one — there is no field here for a
                  substituted address to be typed into. Self-only is ALSO
                  enforced server-side (`write_requests.py::_require_github_self`,
                  which explicitly does NOT honour the admin exemption), so
                  this client is not the only thing enforcing it. */}
              <div>
                <span className="mb-1 block text-xs font-medium text-ink-muted">
                  GitHub access is granted to
                </span>
                <p data-testid="github-principal" className="text-sm text-ink">
                  {me.data?.email ?? "your signed-in account"}
                </p>
                <p className="mt-1 text-xs text-ink-muted">
                  {githubKind === "team" ? "Team membership" : "Repository access"} can be requested only for
                  yourself.
                </p>
              </div>

              <Field label="Repository" htmlFor="new-request-repository">
                <Select id="new-request-repository" value="" disabled onChange={() => {}}>
                  <option value="">Repository list unavailable…</option>
                </Select>
              </Field>
              {/* The stated reason. A disabled control with no explanation is
                  indistinguishable from a bug. */}
              <p className="text-xs text-ink-muted">
                Requesting GitHub repository access is not yet available in the web console. Use the{" "}
                <code className="font-mono">/request-access</code> command in Slack.
              </p>

              {/* THE ADMIN SCOPE LIMIT, stated where Admin is offered. A
                  permanent role the user already held is NOT removed when a
                  temporary grant expires — expiry restores the verified
                  direct baseline. Worded so it never reads as a rollback of
                  all access. */}
              <p
                data-testid="github-admin-scope-note"
                className="border-t border-border-subtle pt-3 text-xs text-ink-muted"
              >
                {ADMIN_SCOPE_NOTE}
              </p>
            </div>
          )}

          {!isGitHub && (
          <Field label="Search accounts" htmlFor="new-request-account-search">
            <Input
              id="new-request-account-search"
              placeholder="Name or account ID"
              value={accountSearch}
              onChange={(e) => {
                const nextSearch = e.target.value;
                setAccountSearch(nextSearch);
                // Narrowing the search can filter the currently-selected
                // account out of the list entirely, which would otherwise
                // leave `accountId` pointing at an option that no longer
                // exists — a blank-looking select that still reports valid.
                const stillVisible = accountsForProvider.some(
                  (a) => a.account_id === accountId && matchesAccountSearch(a, nextSearch),
                );
                if (accountId && !stillVisible) onFieldChange<string>(setAccountId)("");
              }}
              disabled={!provider}
            />
          </Field>
          )}

          {!isGitHub && (
          <>
          {/* The "Account" select's own filtered <option>s ARE the visible
              account list once a search narrows it — a second rendering of
              the same names (e.g. a preview <ul>) would just duplicate this
              control's content for no added information. */}
          <Field label="Account" htmlFor="new-request-account">
            <Select
              id="new-request-account"
              value={accountId}
              onChange={(e) => {
                const nextAccountId = e.target.value;
                // `useRoles(provider, accountId)` is account-scoped (see the
                // hook comment): its fetched list can differ completely
                // between two accounts, so a role chosen on the OLD account
                // can easily not even appear in the new one's list. Left
                // alone, `role` stays stale and non-empty — the Role
                // <select> silently falls back to showing no selection
                // (there's no matching <option>) while `isValid` still
                // reports true, so submit fires with a role the server
                // rejects as `policy_violation` for an error the requester
                // never saw coming. Guarded on a REAL change (`!==`), not
                // unconditionally, so re-selecting the already-selected
                // account is a no-op rather than gratuitously wiping a role
                // that is still perfectly valid for it.
                if (nextAccountId !== accountId) {
                  onFieldChange<string>(setRole)("");
                  // Mirrors the role onChange's own reset directly below:
                  // any dependent-state left over from the old role (the
                  // duration ladder is keyed to the OLD role's own ceiling)
                  // must not survive either, even though clearing `role`
                  // already hides the duration select for it.
                  setDurationChoice("");
                }
                onFieldChange<string>(setAccountId)(nextAccountId);
              }}
              disabled={!provider}
            >
              <option value="">Select an account…</option>
              {filteredAccounts.map((a) => (
                <option key={a.account_id} value={a.account_id}>
                  {a.sandbox
                    ? sandboxAccountLabel(a.account_name ?? a.account_id, a.sandbox)
                    : `${a.account_name ?? a.account_id} (${a.account_id})`}
                </option>
              ))}
            </Select>
          </Field>

          <Field label="Role" htmlFor="new-request-role">
            <Select
              id="new-request-role"
              value={role}
              onChange={(e) => {
                const nextRoleName = e.target.value;
                onFieldChange<string>(setRole)(nextRoleName);
                // Reset to "Role default" on every role change rather than
                // only when the new ceiling is lower: a role that turns out
                // to be permanent (no duration select at all) must not leave
                // a stale numeric choice sitting in state either, even though
                // it renders nothing — the next role picked could easily be
                // time-limited again with the previous value still selected
                // in memory. A stale 12 left over after switching to a 4-hour
                // role is a guaranteed 400 the requester cannot see the cause
                // of.
                setDurationChoice("");
              }}
              disabled={!provider}
            >
              <option value="">Select a role…</option>
              {(roles.data ?? []).map((r) => (
                <option key={r.name} value={r.name}>
                  {r.name}
                </option>
              ))}
            </Select>
          </Field>

          {/* Task 12: renders ONLY for a time-limited role. `Role.time_limited`/
              `Role.duration_hours` already ride the fetched roles payload, so no
              API change was needed. "Role default" (the empty value) omits
              `duration_hours` from the create body entirely -- never `0`,
              never a string, never sent as `null`. */}
          {offeredDurations.length > 0 && (
            <Field label="Duration" htmlFor="new-request-duration">
              <Select
                id="new-request-duration"
                value={durationChoice}
                onChange={(e) => onFieldChange<string>(setDurationChoice)(e.target.value)}
              >
                <option value="">Role default</option>
                {offeredDurations.map((hours) => (
                  <option key={hours} value={hours}>
                    {hours} {hours === 1 ? "hour" : "hours"}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          </>
          )}

          {!isGitHub && isAdmin && (
            <Field label="Requester (admin only, defaults to you)" htmlFor="new-request-requester">
              <Input
                id="new-request-requester"
                type="email"
                placeholder="someone@example.org"
                value={requesterEmail}
                onChange={(e) => onFieldChange<string>(setRequesterEmail)(e.target.value)}
              />
            </Field>
          )}

          <Field label="Justification" htmlFor="new-request-justification">
            <textarea
              id="new-request-justification"
              className="min-h-20 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 py-2.5 text-sm text-ink placeholder:text-ink-muted"
              value={justification}
              onChange={(e) => onFieldChange<string>(setJustification)(e.target.value)}
              placeholder="Why do you need this access?"
              aria-invalid={isError || undefined}
              aria-describedby={isError ? SUBMIT_ERROR_ID : undefined}
            />
          </Field>

          {isError && <SubmitError error={error} />}

          <div className="mt-5 flex justify-end gap-2.5">
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button onClick={handleSubmit} disabled={!isValid || isPending}>
              {isPending ? "Submitting…" : isError ? "Retry" : "Submit request"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

function Field({
  label,
  htmlFor,
  children,
}: {
  label: string;
  htmlFor: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="mb-1 block text-xs font-medium text-ink-muted">
        {label}
      </label>
      {children}
    </div>
  );
}
