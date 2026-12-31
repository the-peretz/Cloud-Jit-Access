"""The single read path for every feature flag (design 2026-09-10, 4.4).

ONE PARSE, ONE NAME, ONE READ. Every flag is a bool projected by terraform
as `FLAG_<UPPER_SNAKE>` (`env_var_name`), and `rollout_value` is the only
thing that parses it: exact "true" after stripping is on, an ABSENT variable
falls back to the flag's registered `default`, and anything else is off.
Nothing outside this module may read a `FLAG_*` variable with `os.environ`.

WHY EXACT "true" AND NOT A SPELLING ALLOWLIST. terraform emits
`tostring(true)` -> "true" and nothing else, so every additional accepted
spelling is a way for a hand-edit to turn a lane on that review never saw.
Plan 2's adapters honoured three different legacy parses ("1"/"true"/"yes"
for the revoke seam, a casefolded "true" for intake, and mere presence of a
function name for the grant seam); Plan 4 Task 11 collapsed all three onto
this one, together with the terraform rename that made it safe to do so. The
removed spellings are pinned as removed in
tests/services/test_grant_execution_flag_migration.py.

ABSENT MEANS `default`, WHICH IS WHY THE TIERS DIFFER. Rollout flags default
False, so a deployment that forgot the variable is dark, not open. Kill-tier
flags have no terraform variable at all and default True, so they are on
everywhere until `scripts/kill_switch.py kill` subtracts them.

THE KILL TIER SUBTRACTS, NEVER ADDS. `is_enabled` is
`rollout_value(name) and not _killed(name)`, and `_killed` reads
src.core.kill_switches' 30-second cache over the CloudAccess-KillSwitches
table. Because the kill is an `and not`, no row in that table -- and no
absence of one -- can turn a lane on that a terraform variable and a reviewed
PR did not already turn on. That asymmetry is the whole reason the kill write
path is allowed to live outside the PR process.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date
from typing import Literal


class UnknownFlag(KeyError):
    """A name that is not in FLAGS.

    Raised rather than defaulting to False: a typo would otherwise disable a
    lane permanently and look identical to the flag being off on purpose.
    """


@dataclass(frozen=True)
class Flag:
    name: str
    tier: Literal["rollout", "kill"]
    default: bool
    owner: str
    description: str
    added: date
    remove_by: date | None = None


FLAGS: dict[str, Flag] = {
    "provider.revoke_via_worker": Flag(
        name="provider.revoke_via_worker",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Route provider revokes through the private revoke worker instead of calling the "
            "provider directly from the caller's Lambda (2026-09-01 public-exposure reduction, "
            "spec step 2). TWO GATES, NOT ONE: src/services/grant_execution.py's "
            "revoke_worker_enabled() also requires REVOKE_LAMBDA_NAME to be non-blank, because "
            "that variable is ALREADY set on the api Lambda for scim_deprovision's unrelated "
            "enqueue -- the function name being present must never be mistaken for 'the seam is "
            "live'. Was the string variable provider_revoke_via_worker with an allowlist of "
            "1/true/yes; now a bool. LIVE VALUE IS TRUE."
        ),
        added=date(2026, 9, 1),
        remove_by=None,
    ),
    "provider.grant_via_worker": Flag(
        name="provider.grant_via_worker",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Route grants through the private grant worker (src/services/grant_execution.py). "
            "UNUSUAL AMONG THESE SIX: it also gates a terraform-TIME value -- lambda.tf and "
            "api_v1.tf set GRANT_WORKER_FUNCTION_NAME to the worker's alias or to the empty "
            "string from this same variable, and grant_worker_enabled() requires that name to "
            "be non-blank as well. Both halves are kept: the blank name is a second belt, so a "
            "flag flipped on before the worker's image exists still yields no invoke "
            "rather than an invoke "
            "against nothing. Was enable_grant_worker_seam. LIVE VALUE IS TRUE."
        ),
        added=date(2026, 9, 1),
        remove_by=None,
    ),
    "slack.account_scoped_permission_picker": Flag(
        name="slack.account_scoped_permission_picker",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Show permissions scoped to the selected account in the Slack request picker. "
            "Picker UX only: submit-time check_eligibility is unchanged, and OFF renders today's form byte for byte."
        ),
        added=date(2026, 9, 28),
        remove_by=None,
    ),
    "provider.aws_gov": Flag(
        name="provider.aws_gov",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer AWS GovCloud (aws-gov) on every request surface. "
            "OFF hides aws-gov and refuses new access; revoke, expiry and reconciliation never read it."
        ),
        added=date(2026, 9, 28),
        remove_by=None,
    ),
    "provider.oci": Flag(
        name="provider.oci",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer Oracle Cloud (oci) on every request surface; OFF refuses new adds; "
            "removes, lists, expiry and reconciliation never read it."
        ),
        added=date(2026, 11, 18),
        remove_by=None,
    ),
    "provider.gcp": Flag(
        name="provider.gcp",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer Google Cloud (gcp) on every request surface; OFF refuses new adds; "
            "removes, lists, expiry and reconciliation never read it."
        ),
        added=date(2026, 11, 20),
        remove_by=None,
    ),
    "provider.azure_primary": Flag(
        name="provider.azure_primary",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer Azure · Primary (azure-primary) on every request surface; OFF refuses new adds; "
            "removes, lists, expiry and reconciliation never read it."
        ),
        added=date(2026, 12, 20),
        remove_by=None,
    ),
    "provider.azure_dev": Flag(
        name="provider.azure_dev",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer Azure · Dev (azure-dev) on every request surface; OFF refuses new adds; "
            "removes, lists, expiry and reconciliation never read it."
        ),
        added=date(2026, 12, 20),
        remove_by=None,
    ),
    "provider.azure_research": Flag(
        name="provider.azure_research",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Offer Azure · Research (azure-research) on every request surface; OFF refuses new adds; "
            "removes, lists, expiry and reconciliation never read it."
        ),
        added=date(2026, 12, 20),
        remove_by=None,
    ),
    "lanes.gcp_prune_expired_bindings": Flag(
        name="lanes.gcp_prune_expired_bindings",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "When a Google add is refused at the 20-bindings-per-role-and-member limit, the GCP lane first "
            "deletes up to five of the bot's own bindings for that role and member that expired more than 24 h "
            "ago (one etag-guarded write each), then retries the add once. Off or killed, the add is refused "
            "as today. Removes never read it."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "requests.replace_automated_pending": Flag(
        name="requests.replace_automated_pending",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Let a human's own web/Slack request REPLACE their pending mcp/api request for the "
            "same account instead of being refused as a duplicate. "
            "Read at BOTH guard sites (core.requests.create_request and "
            "services.submission_delivery._resolve_submission_snapshot) through "
            "core.request_replacement.replacement_permitted. OFF is today's duplicate refusal byte "
            "for byte; the self_submitted row stamp is written either way."
        ),
        added=date(2026, 10, 1),
        remove_by=None,
    ),
    "requests.refuse_recent_identical_grant": Flag(
        name="requests.refuse_recent_identical_grant",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Refuse a new request when the same requester already has an approved, granted, finalizing, "
            "live-processing or grant_pending request for the same provider, account and permission created "
            "within the last 120 s (a double submit; incident 2026-11-02). Read at BOTH guard sites "
            "(core.requests.create_request and services.submission_delivery._resolve_submission_snapshot) "
            "through core.requests.recent_identical_request. OFF is today's behavior byte for byte."
        ),
        added=date(2026, 11, 8),
        remove_by=None,
    ),
    "revoke.expiry_verify_close": Flag(
        name="revoke.expiry_verify_close",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "When enabled, a failed scheduled AWS or AWS GovCloud delete checks ListAccountAssignments "
            "and closes the row only on an exact verified-gone result; assignment verification must also "
            "be enabled in config. Off preserves today's failed-delete behavior."
        ),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "revoke.expiry_retry": Flag(
        name="revoke.expiry_retry",
        tier="rollout",
        default=False,
        owner="platform",
        description="Bounded fenced retries for failed scheduled expiry deletes.",
        added=date(2026, 10, 7),
    ),
    "revoke.expiry_sweep": Flag(
        name="revoke.expiry_sweep",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Turns on the revoke Lambda's sweep_grant_invariants action, which detects request rows "
            "whose expiry state is inconsistent and alerts operators. It ships alert-only: on its own, "
            "it never deletes access or changes a row's status; any automatic action is a separate flag. "
            "Off or killed, the action returns disabled after reading "
            "only the kill cache."
        ),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "revoke.expiry_sweep_auto_revoke": Flag(
        name="revoke.expiry_sweep_auto_revoke",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "With revoke.expiry_sweep also on, the sweep re-drives the normal scheduled-expiry revoke "
            "for approved Tencent, Alicloud, AWS and AWS GovCloud grants still live past their expiry: "
            "at most five rows per tick, each at most once every 30 minutes, never on an unknown "
            "coverage result or a truncated read. Off or killed, the sweep is alert-only."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "revoke.coverage_truncation_holds": Flag(
        name="revoke.coverage_truncation_holds",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "When the scheduled expiry's coverage walk is truncated (so a later covering grant cannot be "
            "ruled out), hold the delete instead of deleting: first fire schedules one retry, "
            "and a retry or an unavailable retry pages and deletes nothing. Off or killed, the "
            "scheduled expiry deletes as before. Reconciliation expiry, the sweep and sandbox retire "
            "never read it."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "agent_sessions.close_expired": Flag(
        name="agent_sessions.close_expired",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Every 6-hourly sync_accounts run moves expired agent_session rows from approved to expired "
            "(bounded walk, conditional write, one grant.expired audit row each). Off or killed, expired "
            "rows stay approved as today. Vending refuses an expired row either way."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "revoke.tencent_absent_codes": Flag(
        name="revoke.tencent_absent_codes",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "On adds ResourceNotFound.UserNotExist (unverified for this API) to delete-side already-gone "
            "successes for every Tencent revoke caller. FailedOperation.RoleAssignmentNotExists succeeds, and "
            "RoleConfigurationAuthorizationNotFound succeeds once the assignment listing shows it is gone, "
            "whatever this flag says."
        ),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "revoke.alicloud_exact_absent_codes": Flag(
        name="revoke.alicloud_exact_absent_codes",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Narrow Alicloud delete-side already-gone handling to exact error codes. "
            "The candidate codes are UNVERIFIED; OFF keeps today's substring rule."
        ),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "revoke.aws_confirm_deletion": Flag(
        name="revoke.aws_confirm_deletion",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "When enabled, an AWS or AWS GovCloud revoke succeeds only after "
            "DescribeAccountAssignmentDeletionStatus reports SUCCEEDED (or FAILED with "
            "ListAccountAssignments verifying the assignment absent); FAILED, still IN_PROGRESS "
            "after 12 s, or an unreadable status is a revoke failure. Scheduled-expiry retries "
            "re-check a pending deletion by request id. Off preserves today's "
            "accept-and-succeed behavior."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "grants.keep_schedule_on_decline": Flag(
        name="grants.keep_schedule_on_decline",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "On keeps the revoke-<id> schedule after a provider declines a create attempt. "
            "Off preserves today's schedule cancellation behavior."
        ),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "console.roles": Flag(
        name="console.roles",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "The slack boundary reads it for named console roles. Off removes delegated "
            "console permissions (Settings and the admin pages) and disables role management; "
            "it never removes admin and does not revoke keys already minted."
        ),
        added=date(2026, 12, 1),
        remove_by=None,
    ),
    "api_keys.revoke_on_offboarding": Flag(
        name="api_keys.revoke_on_offboarding",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "The slack boundary reads it. On revokes every unrevoked API key owned by a SCIM user on a "
            "deactivate or delete edge, plus every key that user created. A JumpCloud group unbind/rebind therefore revokes members' keys, and keys "
            "are never un-revoked."
        ),
        added=date(2026, 12, 8),
        remove_by=None,
    ),
    "grants.create_conflict_retry": Flag(
        name="grants.create_conflict_retry",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "On re-attempts a create that hit ConflictException (an in-flight provider delete) up to twice, "
            "after 3 s and 5 s, inside the already-claimed approval and only while the caller budget fits a "
            "full grant invoke. Off keeps today's single attempt."
        ),
        added=date(2026, 11, 8),
        remove_by=None,
    ),
    "grants.refuse_permanent_roles": Flag(
        name="grants.refuse_permanent_roles",
        tier="rollout",
        default=False,
        owner="platform",
        description=("Cloud-provider catalog validation leaves out a permanent role and refuses requests for it."),
        added=date(2026, 10, 7),
        remove_by=None,
    ),
    "slack.account_search_projection": Flag(
        name="slack.account_search_projection",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Serve the Slack account picker's search from a projection row in the Config table instead of paging the "
            "accounts table's cloud_provider index under a 500 ms budget. "
            "OFF is byte-identical to today; ON also enables the sync publisher (the writer that "
            "maintains the projection, run by revoke's sync_accounts action) as well as the Slack reader."
        ),
        added=date(2026, 10, 11),
        remove_by=None,
    ),
    "sync.provider_role_catalogs": Flag(
        name="sync.provider_role_catalogs",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Sync Tencent and Alicloud role catalogs from the cloud into the Config table and every account's "
            "available_roles at 9h, run by revoke's sync_accounts action. "
            "OFF is byte-identical to today: no catalog list call, no write, no alert."
        ),
        added=date(2026, 10, 14),
        remove_by=None,
    ),
    "github_jit.accept_requests": Flag(
        name="github_jit.accept_requests",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "INTAKE: whether the trusted boundary may CREATE a new GitHub JIT request "
            "(src/security/web_github.py accepting_requests). It gates intake and NOTHING else "
            "-- the revoke worker, revoke broker, reconciliation sweep, expiry schedules, "
            "catalog sync and the approve/deny path all read neither this nor the variable "
            "behind it, so pausing intake during an incident cannot end cleanup for grants "
            "already outstanding. FAILS CLOSED: unset means accept nothing. Was "
            "github_jit_accept_requests."
        ),
        added=date(2026, 9, 8),
        remove_by=None,
    ),
    "github_jit.workers_enabled": Flag(
        name="github_jit.workers_enabled",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "THE MASTER SWITCH for the GitHub JIT execution surface: queues, workers, "
            "schedules. A terraform `count` gate with NO Python reader -- it is registered so "
            "the contract tests and the readiness action can see it uniformly, and it is "
            "projected onto the JIT functions inside their own count blocks where its value is "
            "tautologically true. TURNING IT OFF IS A TEARDOWN, NOT A ROLLBACK: it removes the "
            "revoke worker and the reconciliation sweep, and every outstanding lease would "
            "reach its deadline with nothing left to revoke it. Roll back grant_enabled, then "
            "accept_requests, and leave this on. Was github_jit_workers_enabled."
        ),
        added=date(2026, 9, 8),
        remove_by=None,
    ),
    "github_jit.grant_enabled": Flag(
        name="github_jit.grant_enabled",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "GRANTING: whether the GitHub grant lane exists -- the grant worker, its event "
            "source mapping and the grant credential broker -- AND whether new grants are "
            "authorized at all. Both a terraform `count` gate and a runtime flag: the authority "
            "(step 7, before a token is sent) and the grant worker (before execute_grant, so "
            "it also stops a token already queued) read it through is_enabled, so a kill switch "
            "is the EMERGENCY BRAKE and stops new grants within ~30 s with no release. A kill "
            "cannot enable anything, and a grant already inside execute_grant completes. "
            "SEPARATE FROM INTAKE ON PURPOSE (accepting requests for review "
            "while granting stays off is a real pilot state) and SEPARATE FROM CLEANUP ON "
            "PURPOSE, which matters more: the revoke lane and the reconciliation sweep do not "
            "read it, so turning it off stops NEW access and leaves every outstanding lease on "
            "its way out. Was github_jit_grant_enabled."
        ),
        added=date(2026, 9, 8),
        remove_by=None,
    ),
    "github_jit.multi_org_picker": Flag(
        name="github_jit.multi_org_picker",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Slack org step for GitHub JIT: with several organizations configured, the requester "
            "picks the organization first. Off, the authority and the grant worker refuse every "
            "non-primary organization (the first entry of GITHUB_ORGANIZATIONS): the authority "
            "cancels the intent as granting_paused, and the grant worker ACKs the delivery before "
            "any claim as organization_paused. Revoke, expiry, reconcile and sync never read it, "
            "so outstanding leases and the catalog sync are unaffected. A kill is a playground-only "
            "stop within 30 s; it cannot enable anything and never touches the primary organization."
        ),
        added=date(2026, 12, 14),
        remove_by=None,
    ),
    "github_jit.web_requests": Flag(
        name="github_jit.web_requests",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Gates creating GitHub repository access requests from the web console (/v1/github routes) and listing them. The intake flag github_jit.accept_requests is still checked first, so "
            "turning this on cannot open intake by itself. Read only by the slack boundary "
            "(src.app_identity_boundary) at request time. No worker, revoke, expiry, sync or "
            "approval path reads it, so turning it off stops new requests from this surface and "
            "leaves every outstanding lease and pending decision untouched. A kill is a "
            "subtract-only stop within 30 s; it cannot enable anything."
        ),
        added=date(2026, 12, 20),
        remove_by=None,
    ),
    "github_jit.mcp_requests": Flag(
        name="github_jit.mcp_requests",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Gates the four GitHub tools served to MCP clients (request, list, status and repository lookup). The intake flag github_jit.accept_requests is still checked first, so "
            "turning this on cannot open intake by itself. Read only by the slack boundary "
            "(src.app_identity_boundary) at request time. No worker, revoke, expiry, sync or "
            "approval path reads it, so turning it off stops new requests from this surface and "
            "leaves every outstanding lease and pending decision untouched. A kill is a "
            "subtract-only stop within 30 s; it cannot enable anything."
        ),
        added=date(2026, 12, 20),
        remove_by=None,
    ),
    "github_jit.team_requests": Flag(
        name="github_jit.team_requests",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Whether the bot adds people to GitHub teams. Read only by the team grant worker before an add, "
            "together with github_jit.grant_enabled; off or killed, the queued add is dropped and nothing is "
            "written. Verifying an unconfirmed add, removal, expiry, reconcile and the brokers never read it."
        ),
        added=date(2026, 12, 22),
        remove_by=None,
    ),
    "sandbox.leases": Flag(
        name="sandbox.leases",
        tier="rollout",
        default=False,
        owner="platform",
        description=(
            "Whether the console accepts NEW AWS sandbox lease and extension requests. "
            "Off pauses new work only; accepted work, convergence, notices and the read routes continue."
        ),
        added=date(2026, 10, 25),
        remove_by=None,
    ),
    "platform.kill_switch_selftest": Flag(
        name="platform.kill_switch_selftest",
        tier="kill",
        default=True,
        owner="platform",
        description=(
            "Exercises the kill-switch path end to end and gates nothing else. Spec 8's "
            "phase-5 live test kills it against production and expects every function's "
            "readiness action to report it false within 60 seconds, then unkills it. "
            "Kill-tier: no terraform variable, default True, so a kill switch is the only thing "
            "that can move it. PERMANENT ON PURPOSE -- it is the only way to prove the "
            "mechanism still works without subtracting something real."
        ),
        added=date(2026, 9, 10),
        remove_by=None,
    ),
}


def _killed(name: str) -> bool:
    """Whether a kill switch currently subtracts ``name``.

    Plan 2 stubbed this as "never killed" so the registry could ship before
    the store existed. It now reads src.core.kill_switches, whose cache
    refreshes at most every 30 seconds off a monotonic clock. That module
    owns all three failure semantics -- read failure keeps the last cached
    value, never-read-yet is NOT killed, an unknown name is NOT killed -- and
    logs the failure itself. Nothing is re-wrapped here: a try/except at this
    layer would swallow the same failures a second time and hide that ERROR
    line, which is the only signal that a function's kills are not landing.

    THE IMPORT IS AT CALL TIME, not at module top. src.core.kill_switches
    imports src.config, which is imported by essentially everything -- a
    module-level import here would put flags.py inside that cycle. It is also
    what keeps `import src.core.flags` free of a boto3 import for the tooling
    (scripts/kill_switch.py, the registry contract tests) that only wants the
    registry.
    """
    from src.core import kill_switches

    return kill_switches.is_killed(name)


def env_var_name(name: str) -> str:
    """ "github_jit.accept_requests" -> "FLAG_GITHUB_JIT_ACCEPT_REQUESTS".

    THE one source of truth for the projection: terraform emits these keys
    (lambda.tf, api_v1.tf, trusted_authority.tf, github_jit.tf), rollout_value
    below reads them, and tests/terraform's contract tests derive the expected
    key from this function rather than restating it.
    """
    return "FLAG_" + name.replace(".", "_").upper()


def rollout_value(name: str) -> bool:
    """The pre-kill value: the FLAG_* variable terraform projects for this flag.

    ABSENT falls back to `flag.default` rather than to False. That is what
    makes the kill tier work: `platform.kill_switch_selftest` has no terraform
    variable and no projection, so it is True everywhere until a kill switch
    subtracts it. For the rollout tier the default is False, so the fallback
    is the dark answer anyway.

    PRESENT-BUT-NOT-"true" is off, never the default: an operator who typed
    "false" into the Lambda console during an incident gets off, not the
    registered default, which for a kill-tier flag would be on.
    """
    try:
        flag = FLAGS[name]
    except KeyError as error:
        raise UnknownFlag(f"{name!r} is not a registered flag; add it to src/core/flags.py") from error

    raw = os.environ.get(env_var_name(name))
    if raw is None:
        return flag.default
    return raw.strip() == "true"


def is_enabled(name: str) -> bool:
    """The ONLY read path. Effective value is `rollout_value(name) and not _killed(name)`.

    NOT short-circuited on a False rollout value, deliberately (controller
    ruling, Plan 4 fix round 1). `_killed` is consulted even when the answer
    cannot change, because the call is what warms the kill-switch cache --
    `kill_switches.cache_is_loaded()`, which readiness reports, is only
    meaningful if every flag read actually touches the table. Skipping the
    call for dark flags would leave a function reporting "never read the kill
    table" for as long as its flags stayed off.
    """
    value = rollout_value(name)  # raises UnknownFlag first
    if _killed(name):
        return False
    return value
