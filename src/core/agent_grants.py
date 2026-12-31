"""agent_session state machine (spec v7 Phase 1): create, owner/admin decide, timeout.

This is the single entry point through which an agent-initiated request is
created, deduped, and walked through owner confirmation and (when a scope
requires it) admin approval, to a terminal ``approved``/``denied``/
``owner_confirmation_timeout`` status. Task 11's MCP tool is the only caller
of :func:`create_agent_request`; Task 7's Slack adapter is the only caller of
:func:`owner_decision`/:func:`admin_decision`; Task 8's scheduler is the only
caller of :func:`timeout_owner_confirmation`. Nothing here imports Slack --
that boundary is what keeps this module testable without a bot token.

**Vending generation (flipped in Task 18).** ``create_agent_request`` now
stamps ``vending_generation="v1"`` on every row it creates -- reaching
``approved`` freezes the facts and the compiled session policy that
``src.core.vending.vend`` (Task 17) hands to STS to actually mint a
credential (``src.app_vend``, Task 18). Every row this codebase wrote BEFORE
this flip still carries ``vending_generation="none"`` in DynamoDB and stays
that way forever (D14) -- nothing migrates old rows, and ``vend``'s
``not_vendable_generation`` guard is what keeps a pre-flip row from ever
being handed a real credential.

**Rolling per-user limits are enforced (Task 12).** ``create_agent_request``
caps a caller at ``AGENT_REQUESTS_PER_HOUR`` requests per rolling hour and
``AGENT_REQUESTS_PER_DAY`` per rolling 24 hours, checked AFTER dedupe (a
deduped reuse never creates a new row, so it never counts) and BEFORE the
single-outstanding-DM-slot claim (this caps the owner-confirmation DMs the
slot itself gates). A denied/timed-out/revoked request still counts -- it
still consumed a DM slot at create time. Per-scope limits are out of scope
for this phase. The underlying count is a page-capped DynamoDB walk
(``dynamo_service.count_agent_requests_since``) that can truncate before
proving a window's count complete; :func:`_enforce_rolling_limits` fails
OPEN on that window rather than ever blocking on an unprovable count, but
does so OBSERVABLY -- emitting ``agent.request.rate_limit_degraded`` and
logging at error -- never silently.

**State transitions are conditional UpdateItem, always.** Every transition in
this module goes through :func:`_transition`, which uses DynamoDB's
``ConditionExpression`` so a replayed click and a losing timeout race can
never both "win" -- exactly one caller observes ``True``. The other reads the
now-current row and returns it (idempotent replay) or raises (genuine
conflict), per function below.
"""

import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

from src.core import audit
from src.core.agent_facts import build_request_facts, sha256_hex
from src.core.agent_scope_catalog import CATALOG_VERSION, SCOPES, compile_session_policy, definition_sha256
from src.core.config import get_admin_user_ids as get_admin_users
from src.core.errors import InvalidState, NotAuthorized, NotFound, PolicyViolation, Transient
from src.core.provider_gate import OP_AGENT_APPROVE, OP_AGENT_REQUEST, require_provider_enabled
from src.core.provider_catalog import get as get_provider
from src.core.policies import evaluate_request
from src.models.request import AccessRequest
from src.services import dynamo as dynamo_service
from src.services import tombstones as tombstones_service
from src.services.dynamo import get_account
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS
from src.services.scheduler import create_one_shot_schedule

logger = logging.getLogger(__name__)

#: Reason validation (brief D2 / step 1).
_REASON_MIN_LENGTH = 10
_REASON_MAX_LENGTH = 500

#: Task 8: how long the owner has to confirm an agent-initiated request
#: before it self-expires. Drives both the EventBridge Scheduler entry
#: create_agent_request creates and the logical-expiry check owner_decision
#: runs before processing a click -- the two must agree, so this is the
#: single source of truth for both.
AGENT_CONFIRMATION_TIMEOUT_MINUTES = 15

#: Grace window for the self-heal orphan-slot check in _self_heal_stale_slot.
#: claim_agent_dm_slot's PutItem and create_agent_request's later
#: save_access_request are two SEPARATE writes with a real gap between them
#: (facts-building, policy evaluation, etc. all happen in between) -- a
#: concurrent create for the SAME owner that loses the slot race can observe
#: the winner's request row as "missing" simply because it hasn't been
#: persisted yet, not because it was ever actually orphaned. Without this
#: grace, that losing caller would delete the winner's live slot out from
#: under it and both callers would go on to DM the same owner. Any holder
#: whose row is still missing after this many seconds is genuinely orphaned
#: (the winner crashed/errored between claim and persist), not merely
#: in-flight.
AGENT_SLOT_ORPHAN_GRACE_SECONDS = 60

#: Dedupe requires the reused grant's remaining lifetime to be at least this
#: long, per spec D2 -- a request that would expire imminently is not a
#: useful reuse even when every other field matches exactly.
_DEDUPE_MIN_REMAINING_SECONDS = 900

#: How many ``approved`` pages the dedupe walk scans before giving up and
#: creating a fresh request. Mirrors ``core.requests.pending_request_for_
#: account``'s ``_DUPLICATE_SCAN_MAX_PAGES`` -- a safety stop, not an expected
#: limit; exhausting it logs rather than silently skipping the dedupe.
_DEDUPE_SCAN_MAX_PAGES = 10
_DEDUPE_SCAN_PAGE_SIZE = 100

#: Task 12: rolling per-user caps on agent-initiated requests. The hour cap
#: bounds request volume generally; the day cap is the one that actually
#: bounds owner-confirmation DM volume, since every non-deduped create sends
#: exactly one. Checked in create_agent_request AFTER dedupe (a reuse never
#: creates a row, so it never counts) and BEFORE the DM-slot claim.
AGENT_REQUESTS_PER_HOUR = 10
AGENT_REQUESTS_PER_DAY = 20


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def is_owner_confirmation_expired(request: AccessRequest) -> bool:
    """Whether ``request`` is a ``pending_owner_confirmation`` row whose
    ``AGENT_CONFIRMATION_TIMEOUT_MINUTES`` window has already elapsed.

    Shared predicate for the identical ``created_at + AGENT_CONFIRMATION_
    TIMEOUT_MINUTES < now`` comparison this module already makes twice
    (``owner_decision``'s logical-expiry guard, ``_self_heal_stale_slot``'s
    staleness check). Also used by ``src.api.mcp_agent_tools.get_request_status``
    (Task 11) so that comparison is not re-implemented a third time in the
    API layer -- which ``tests/api/test_api_layering.py`` treats as exactly
    the "business logic leaking into src/api/" its Global Constraints forbid.
    A row not currently in ``pending_owner_confirmation``, or with an
    unusable ``created_at``, is never "expired" by this predicate -- only a
    live, still-pending row can be.
    """
    if request.status != "pending_owner_confirmation":
        return False
    try:
        created_at = datetime.fromisoformat(request.created_at.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return False
    if created_at.tzinfo is None:
        return False
    return _utc_now() > created_at + timedelta(minutes=AGENT_CONFIRMATION_TIMEOUT_MINUTES)


def _sanitize_reason(reason: str) -> str:
    """Strip control characters, then whitespace; validate length LAST.

    Order matters: a reason padded with control characters or whitespace to
    clear the length floor must fail validation on its post-sanitization
    length, not its raw one.
    """
    if not isinstance(reason, str):
        raise PolicyViolation("reason must be a string")
    cleaned = "".join(ch for ch in reason if ch.isprintable() or ch in "\n ")
    cleaned = cleaned.strip()
    if not (_REASON_MIN_LENGTH <= len(cleaned) <= _REASON_MAX_LENGTH):
        raise PolicyViolation(
            f"reason must be between {_REASON_MIN_LENGTH} and {_REASON_MAX_LENGTH} characters after trimming"
        )
    return cleaned


#: Providers that can never back an AGENT session credential, even though
#: they are real providers elsewhere on the platform. See
#: :func:`_validate_provider_for_account`.
AGENT_EXCLUDED_PROVIDERS = frozenset({"github"})


def _validate_provider_for_account(provider: str, account: dict) -> None:
    """Fail closed when the caller's ``provider`` disagrees with the account.

    ``provider`` is caller-chosen and reaches every downstream check
    (``evaluate_request``, the audit trail, the frozen facts) unverified
    against the account it names. Without this, a deny rule scoped
    ``providers: ["aws"]`` is bypassed by requesting the SAME ``account_id``
    under ``provider="tencent"`` -- the ruleset evaluates a provider the
    account was never actually reachable through, and account/get_account's
    own ``cloud_provider`` field is simply ignored.

    Mirrors ``src.services.revocation.validate_account_role_catalog``'s own
    two checks (unsupported provider; account/request provider mismatch)
    rather than importing that function directly -- it additionally demands
    a non-empty ``available_roles`` catalog, a legacy-role-picker concept
    agent_session rows have no use for.
    """
    if provider not in SUPPORTED_CLOUD_PROVIDERS:
        raise PolicyViolation(f"unsupported cloud provider: {provider!r}")
    # GITHUB IS A SUPPORTED PROVIDER NAME BUT NEVER AN AGENT-SESSION ONE.
    # The GitHub JIT design's scope section excludes "agent credentials"
    # outright: there is no GitHub session credential to mint, and an agent
    # grant row naming github would be an entitlement nothing can execute or
    # revoke. This check is SEPARATE from the mismatch check below on purpose
    # -- a github account row whose own ``cloud_provider`` says "github"
    # satisfies that one, so the mismatch check alone would let it through
    # the moment github joined SUPPORTED_CLOUD_PROVIDERS.
    if provider in AGENT_EXCLUDED_PROVIDERS:
        raise PolicyViolation(f"provider {provider!r} does not support agent session credentials")
    if account.get("cloud_provider") != provider:
        raise PolicyViolation(
            f"account {account.get('account_id')!r} belongs to provider "
            f"{account.get('cloud_provider')!r}, not {provider!r}"
        )


def _resolve_duration(scopes: list[str], duration_hours: int | None) -> int:
    max_allowed = min(SCOPES[scope_id].max_duration_hours for scope_id in scopes)
    if duration_hours is None:
        return max_allowed
    if not isinstance(duration_hours, int) or isinstance(duration_hours, bool):
        raise PolicyViolation("duration_hours must be an integer")
    if not (1 <= duration_hours <= max_allowed):
        raise PolicyViolation(f"duration_hours must be between 1 and {max_allowed} for the requested scopes")
    return duration_hours


def _evaluate_scopes(email: str, provider: str, account_id: str, scopes: list[str]) -> bool:
    """Run every scope through the ruleset. Returns True iff any scope needs admin approval.

    Fails CLOSED on an unrecognized decision action -- an evaluator that ever
    returns something other than allow/deny/require_approval must not be
    silently treated as a pass-through allow.
    """
    needs_admin = False
    for scope_id in scopes:
        decision = evaluate_request(email, provider, account_id, permission=scope_id, agent_initiated=True)
        if decision.action == "deny":
            raise PolicyViolation(f"scope {scope_id!r} is denied by policy (rule={decision.rule_id})")
        if decision.action == "require_approval":
            needs_admin = True
        elif decision.action != "allow":
            raise PolicyViolation(f"scope {scope_id!r}: unrecognized policy decision {decision.action!r}")
    return needs_admin


def _find_dedupe_candidate(
    *,
    user_email: str,
    provider: str,
    account_id: str,
    sorted_scopes: list[str],
    resource_selector: dict,
    duration_hours: int | None,
) -> AccessRequest | None:
    """This caller's already-``approved`` agent_session request for the exact
    same provider/account/scopes/selector, with enough remaining lifetime --
    or None. See the brief's spec D2 ruling for the exact-equality contract.
    """
    email = user_email.strip().casefold() if isinstance(user_email, str) else ""
    if not email:
        return None

    min_remaining = timedelta(seconds=_DEDUPE_MIN_REMAINING_SECONDS)
    if duration_hours is not None:
        min_remaining = max(min_remaining, timedelta(hours=duration_hours))
    now = _utc_now()

    start_key = None
    for _ in range(_DEDUPE_SCAN_MAX_PAGES):
        page, start_key = dynamo_service.query_requests_by_status(
            "approved",
            limit=_DEDUPE_SCAN_PAGE_SIZE,
            start_key=start_key,
        )
        for candidate in page:
            if candidate.grant_kind != "agent_session":
                continue
            if (candidate.user_email or "").strip().casefold() != email:
                continue
            if candidate.cloud_provider != provider or candidate.account_id != account_id:
                continue
            if sorted(candidate.requested_scopes or []) != sorted_scopes:
                continue
            if (candidate.resource_selector or {}) != (resource_selector or {}):
                continue
            expires_at = candidate.expires_at
            if not expires_at:
                continue
            try:
                expiry = datetime.fromisoformat(expires_at)
            except ValueError:
                continue
            if expiry - now < min_remaining:
                continue
            # Never reuse a row whose frozen facts no longer hash to their
            # own digest -- a tampered/corrupted approved row must not be
            # handed back to the caller as if it were still trustworthy.
            # Skip it (not return None outright) so a LATER candidate on this
            # or a subsequent page still gets a chance to match; fall through
            # to a fresh create_agent_request when none does. Vending
            # (Task 18) actually mints a credential off a dedupe hit's
            # compiled session policy -- this digest check is what keeps that
            # credential trustworthy at the moment it is reused, not just at
            # the moment it was created.
            if not _digest_matches(candidate):
                logger.warning(
                    "Skipping a dedupe candidate with a facts-digest mismatch (request_id=%s)",
                    candidate.request_id,
                )
                continue
            # Task 18 hardening: a pre-flip row (vending_generation="none",
            # D14 -- never migrates) can never actually be vended, so reusing
            # it would hand the caller a request_id that get_agent_session_
            # credentials can only ever refuse with not_vendable_generation.
            # And a candidate whose grant has since been tombstoned (revoked
            # out from under it after it was written, e.g. by an SCIM
            # deprovision sweep or a manual revoke) must never be handed back
            # as if it were still live -- src.core.vending.vend would refuse
            # it too, but that refusal should never be reachable via a fresh
            # dedupe hit in the first place.
            if candidate.vending_generation != "v1":
                logger.warning(
                    "Skipping a dedupe candidate that is not vendable (request_id=%s, vending_generation=%r)",
                    candidate.request_id,
                    candidate.vending_generation,
                )
                continue
            if tombstones_service.is_grant_tombstoned(candidate.request_id):
                logger.warning(
                    "Skipping a tombstoned dedupe candidate (request_id=%s)",
                    candidate.request_id,
                )
                continue
            return candidate
        if start_key is None:
            return None
    logger.warning(
        "Agent dedupe scan stopped after %d pages of approved requests (user_email=%s)",
        _DEDUPE_SCAN_MAX_PAGES,
        email,
    )
    return None


def _self_heal_stale_slot(user_email: str) -> bool:
    """A losing ``claim_agent_dm_slot`` calls this to decide whether the
    current holder is stale enough to time out and free the slot for retry.

    Handles the gap Task 8's scheduler leaves open: if the scheduled
    ``agent-confirm-timeout-{request_id}`` entry failed to CREATE (see
    ``create_agent_request``'s fail-open comment) and the owner never
    clicks, nothing else ever calls ``timeout_owner_confirmation`` for that
    row -- the slot would otherwise be held forever, permanently blocking
    every future request from this owner. This is the self-heal: a stale
    holder is timed out here, on the very next claim attempt, using the SAME
    ``timeout_owner_confirmation`` transition the scheduler would have
    driven (never a direct slot delete) so the timed-out request still lands
    in ``owner_confirmation_timeout``. Unlike the scheduler path (which routes
    through ``src.app_revoke`` -> ``src.handlers.agent_confirmation.
    render_owner_confirmation_timeout`` to ``chat_update`` the owner's DM),
    NOTHING here re-renders that DM -- this call only flips the row's status
    and releases the slot. The stale DM itself is left showing live buttons
    until the owner eventually clicks it (at which point ``owner_decision``'s
    own logical-expiry check re-renders it) or some other caller re-renders
    it independently. This is a real, currently-accepted gap, not an
    oversight this docstring is glossing over.

    Returns ``True`` iff the slot was freed by THIS call (the caller should
    retry the claim once); ``False`` when the holder is not stale (a
    genuinely live pending confirmation) or the slot was already resolved by
    someone else (nothing left for this call to do -- the caller's retry
    will simply succeed or fail on its own).
    """
    slot = dynamo_service.get_agent_dm_slot(user_email)
    if slot is None:
        # Already released by a concurrent winner -- nothing to heal.
        return False
    held_by = slot.get("held_by")
    if not isinstance(held_by, str) or not held_by:
        return False

    holder = dynamo_service.get_access_request(held_by, consistent=True)
    if holder is not None and holder.status != "pending_owner_confirmation":
        # The confirmation is already over but its release never happened.
        # The delete is conditional on the slot still naming this request.
        dynamo_service.release_agent_dm_slot(user_email, held_by)
        return True
    if holder is None:
        # The holder's own request row is missing. This is ambiguous on its
        # own: claim_agent_dm_slot's PutItem and create_agent_request's later
        # save_access_request are two SEPARATE writes with real work
        # (facts-building, policy evaluation) happening between them, so a
        # SECOND, concurrent create for the SAME owner that loses the slot
        # race can observe the winner's row as "missing" simply because it
        # has not been persisted YET -- not because it was ever orphaned. Age
        # -gate on the slot's own claimed_at (always written fresh by
        # claim_agent_dm_slot) before treating this as genuinely orphaned:
        # too young means "a create is plausibly still in flight", so refuse
        # to touch the slot and let the existing PolicyViolation stand,
        # exactly as if the holder were a live, non-stale row.
        slot_claimed_at = slot.get("claimed_at")
        try:
            slot_age_reference = datetime.fromisoformat((slot_claimed_at or "").replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            slot_age_reference = None
        if slot_age_reference is None or slot_age_reference.tzinfo is None:
            # No usable claimed_at to judge in-flight-ness against -- refuse
            # to guess, same posture as the unusable-timestamp case below.
            return False
        if _utc_now() <= slot_age_reference + timedelta(seconds=AGENT_SLOT_ORPHAN_GRACE_SECONDS):
            return False  # Still within the claim-to-persist grace window.
        # Past the grace window with still no request row -- genuinely
        # orphaned (the winner crashed/errored between claim and persist).
        # There is no request to route through timeout_owner_confirmation,
        # so this is the one case that deletes the slot directly, still
        # conditioned on held_by so a concurrent winner's fresh claim can
        # never be clobbered.
        return dynamo_service.delete_agent_dm_slot_if_orphaned(user_email, held_by)

    try:
        claimed_at = datetime.fromisoformat(holder.created_at.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        # Malformed/non-string created_at on the holder row (e.g. a stray
        # Decimal) -- fall back to the slot's own claimed_at, which
        # claim_agent_dm_slot always writes fresh at claim time and is
        # therefore never malformed the same way a migrated/hand-edited
        # request row's created_at could be.
        claimed_at = None
    if claimed_at is None or claimed_at.tzinfo is None:
        try:
            claimed_at = datetime.fromisoformat((slot.get("claimed_at") or "").replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            claimed_at = None
    if claimed_at is None or claimed_at.tzinfo is None:
        # Neither timestamp is usable -- refuse to guess at staleness.
        return False

    if _utc_now() <= claimed_at + timedelta(minutes=AGENT_CONFIRMATION_TIMEOUT_MINUTES):
        return False  # Genuinely live holder -- not stale.

    return timeout_owner_confirmation(held_by)


def _retry_after_seconds(user_email: str, since: datetime, window: timedelta, count: int, limit: int) -> int:
    """Seconds until the row whose expiry brings ``count`` back under
    ``limit`` ages out of ``window``. Only called on the refusal path (one
    extra walk, paid only when someone is actually over a cap).

    This is NOT the single oldest counted row -- it is the
    ``(count - limit + 1)``-th oldest. At ``count == limit`` (the boundary:
    the request that just tipped the caller over) that is the 1st-oldest,
    same as the single-oldest answer; but once ``count`` has climbed past
    ``limit`` (e.g. a caller who kept retrying after being refused), the
    row that must age out to bring the count back to ``limit`` is later
    than the very oldest one. Using the oldest row unconditionally would
    under-report how long the caller must actually wait.

    Falls back to the full window (rounded up) if that row's timestamp is
    missing/unparseable or the walk can no longer find it -- a safe, if
    slightly pessimistic, answer rather than a crash on a malformed row.
    """
    nth = max(count - limit + 1, 1)
    target_iso = dynamo_service.nth_oldest_agent_request_created_at_since(user_email, since.isoformat(), nth)
    try:
        target = datetime.fromisoformat((target_iso or "").replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        target = None
    if target is None or target.tzinfo is None:
        return int(window.total_seconds())
    remaining = (target + window) - _utc_now()
    return max(int(remaining.total_seconds()), 1)


def _enforce_rolling_limits(user_email: str) -> None:
    """Task 12: refuse a new agent request once ``user_email`` has hit either
    the per-hour or per-day rolling cap. Must run AFTER dedupe (a reuse never
    creates a row, so it must never count or be blocked) and BEFORE the
    DM-slot claim (this is what actually bounds owner-confirmation DM
    volume). Checks the hour window first -- it is the tighter, more likely
    cap, so a caller pinned at both limits sees the more specific message.

    **Fail-open, but never silently.** The underlying walk
    (``dynamo_service.count_agent_requests_since``) is page-capped and can
    truncate before proving a window's count complete. Blocking a request on
    an unprovable count would be worse than the rate limit's own purpose --
    an outage in the counting path must not become an outage in agent
    access -- so a truncated window is treated as "cannot enforce this
    window" and the request proceeds for it. But that must be OBSERVABLE,
    not a log line nobody reads: a truncated window emits
    ``agent.request.rate_limit_degraded`` (audited) and logs at error,
    then this loop CONTINUES to the next window rather than returning --
    a degraded hour check must never suppress the day check.
    """
    now = _utc_now()
    for limit, window, label in (
        (AGENT_REQUESTS_PER_HOUR, timedelta(hours=1), "hour"),
        (AGENT_REQUESTS_PER_DAY, timedelta(hours=24), "day"),
    ):
        since = now - window
        count, truncated = dynamo_service.count_agent_requests_since(user_email, since.isoformat())
        if truncated:
            logger.error(
                "Rolling agent-request limit check truncated for window=%s "
                "(user_email=%s) -- failing open for this window",
                label,
                user_email,
            )
            audit.emit(
                "agent.request.rate_limit_degraded",
                user_email,
                "user",
                details={
                    "window": label,
                    "page_cap": dynamo_service.AGENT_REQUEST_COUNT_MAX_PAGES,
                    "agent_initiated": True,
                },
            )
            continue
        if count < limit:
            continue
        retry_after_seconds = _retry_after_seconds(user_email, since, window, count, limit)
        audit.emit(
            "agent.request.rate_limited",
            user_email,
            "user",
            details={
                "window": label,
                "limit": limit,
                "count": count,
                "retry_after_seconds": retry_after_seconds,
                "agent_initiated": True,
            },
        )
        retry_after_minutes = max(retry_after_seconds // 60, 1)
        raise PolicyViolation(
            f"agent request limit reached ({limit}/{label}): retry in "
            f"~{retry_after_minutes} minutes (retry_after_seconds={retry_after_seconds})"
        )


def create_agent_request(
    *,
    user_email: str,
    slack_user_id: str,
    provider: str,
    account_id: str,
    scopes: list[str],
    reason: str,
    selectors: dict | None = None,
    duration_hours: int | None = None,
) -> AccessRequest:
    reason = _sanitize_reason(reason)

    if not scopes:
        raise PolicyViolation("at least one scope must be requested")

    account = get_account(account_id)
    if account is None:
        raise PolicyViolation(f"unknown account: {account_id!r}")
    _validate_provider_for_account(provider, account)
    require_provider_enabled(provider, OP_AGENT_REQUEST)

    # Every requested scope must belong to the SAME provider the caller
    # named. compile_session_policy's own mixed-provider guard only proves
    # the scopes agree with EACH OTHER, not with `provider` -- so
    # provider="aws" + scopes=["cos-read"] (all-tencent, internally
    # consistent) would otherwise sail through both that guard and
    # _validate_provider_for_account (which only checks provider against the
    # ACCOUNT) and freeze a CAM/RAM document onto a nominally-AWS grant row.
    # That is a real consent-incoherence hole: the owner's confirmation DM
    # shows "Provider: aws" while the frozen facts describe Tencent actions
    # on Tencent resources. Scopes unknown to the catalog are skipped here
    # (not raised) -- compile_session_policy below is the single place that
    # owns the "unknown scope" error message; this guard only ever compares
    # KNOWN scopes' providers against the caller's claim.
    scope_families = {SCOPES[s].provider for s in scopes if s in SCOPES}
    entry = get_provider(provider)
    if scope_families and scope_families != {entry.family}:
        raise PolicyViolation(
            f"scopes {sorted(scopes)} belong to family {sorted(scope_families)}, not {entry.family!r} "
            f"(requested provider {provider!r})"
        )

    # compile_session_policy enforces every catalog rule (scope caps, unknown
    # scopes, mandatory/malformed selectors, the 2048-byte STS size guard) and
    # raises PolicyViolation with a teaching message. That message must reach
    # the caller VERBATIM -- never swallowed or rewrapped here.
    compiled_policy = compile_session_policy(scopes, selectors, provider=provider)

    duration = _resolve_duration(scopes, duration_hours)
    needs_admin = _evaluate_scopes(user_email, provider, account_id, scopes)

    sorted_scopes = sorted(scopes)
    resource_selector = selectors or {}

    dedupe_hit = _find_dedupe_candidate(
        user_email=user_email,
        provider=provider,
        account_id=account_id,
        sorted_scopes=sorted_scopes,
        resource_selector=resource_selector,
        duration_hours=duration_hours,
    )
    if dedupe_hit is not None:
        audit.emit(
            "agent.request.deduped",
            user_email,
            "user",
            provider=provider,
            request_id=dedupe_hit.request_id,
            details={"account_id": account_id, "scopes": sorted_scopes, "agent_initiated": True},
        )
        return dedupe_hit

    _enforce_rolling_limits(user_email)

    request_id = f"agent-{uuid.uuid4()}"
    if not dynamo_service.claim_agent_dm_slot(user_email, request_id):
        if not _self_heal_stale_slot(user_email):
            raise PolicyViolation("owner already has a pending agent confirmation")
        if not dynamo_service.claim_agent_dm_slot(user_email, request_id):
            raise PolicyViolation("owner already has a pending agent confirmation")

    try:
        now = _utc_now()
        expires_at = (now + timedelta(hours=duration)).isoformat()
        shown_descriptions = [SCOPES[scope_id].description for scope_id in sorted_scopes]
        definition_hashes = {scope_id: definition_sha256(scope_id) for scope_id in sorted_scopes}
        credential_ttl_class = "write" if any(SCOPES[scope_id].ttl_class == "write" for scope_id in scopes) else "read"

        facts_json, facts_sha256 = build_request_facts(
            request_id=request_id,
            owner_subject=user_email,
            owner_slack_user_id=slack_user_id,
            provider=provider,
            account_id=account_id,
            scopes=scopes,
            selectors=resource_selector,
            shown_descriptions=shown_descriptions,
            compiled_session_policy=compiled_policy,
            catalog_version=CATALOG_VERSION,
            definition_hashes=definition_hashes,
            grant_expiry=expires_at,
            credential_ttl_class=credential_ttl_class,
            vending_generation="v1",
        )

        request = AccessRequest(
            request_id=request_id,
            user_email=user_email,
            slack_user_id=slack_user_id,
            account_id=account_id,
            cloud_provider=provider,
            # AccessRequest.from_item reads item["permission"] with a bare
            # subscript, not .get() -- a row missing this key raises KeyError
            # on hydration, which would silently break every dedupe/list
            # walk that pages through query_requests_by_status (including
            # this module's own _find_dedupe_candidate). An agent_session
            # row has no single legacy "permission" (it may carry several
            # scopes), so this is a stable, human-readable projection of the
            # scope list, not a semantically meaningful single role name.
            # Nothing reads it back for agent rows -- the authoritative
            # scope list is requested_scopes.
            permission=",".join(sorted_scopes),
            justification=reason,
            # A snapshot of whether admin approval was needed AT CREATE TIME,
            # so Task 7's DM can tell the owner "an admin will also need to
            # sign off" without re-evaluating the ruleset itself. This is
            # advisory only -- owner_decision below re-evaluates fresh at
            # click time and is what actually gates the transition, since the
            # ruleset can change in the window between create and click and
            # the gating decision must never trust a stale snapshot.
            admin_decision_status=("required" if needs_admin else None),
            status="pending_owner_confirmation",
            created_at=now.isoformat(),
            grant_kind="agent_session",
            vending_generation="v1",
            requested_scopes=sorted_scopes,
            resource_selector=resource_selector,
            request_facts_json=facts_json,
            request_facts_sha256=facts_sha256,
            credential_ttl_class=credential_ttl_class,
            expires_at=expires_at,
            requested_duration_hours=duration,
            source="mcp",
        )
        dynamo_service.save_access_request(request)
    except Exception:
        # The slot must never wedge the owner forever: nothing schedules a
        # timeout for a request that failed before it was even persisted
        # (Task 8's scheduler only fires for a row that made it to
        # pending_owner_confirmation), so a failure between claim and save
        # must release synchronously or the owner is stuck until an operator
        # intervenes by hand.
        dynamo_service.release_agent_dm_slot(user_email, request_id)
        raise

    # Task 8: schedule the owner-confirmation timeout. Deliberately OUTSIDE
    # the try/except above -- that block's except releases the DM slot and
    # re-raises, which is correct for a failure BEFORE the row is persisted
    # but would be wrong here: the row already exists in
    # pending_owner_confirmation, and a scheduling failure must not strand
    # the slot or fail an otherwise-successful request. If this raises, log
    # and continue -- owner_decision's logical-expiry check (below) still
    # protects the owner even with no scheduled entry, just without the
    # proactive re-render a fired schedule would trigger.
    try:
        create_one_shot_schedule(
            name=f"agent-confirm-timeout-{request_id}",
            delay_seconds=AGENT_CONFIRMATION_TIMEOUT_MINUTES * 60,
            target_arn=os.environ.get("REVOKE_LAMBDA_ARN", ""),
            scheduler_role_arn=os.environ.get("SCHEDULER_ROLE_ARN", ""),
            payload={"action": "agent_confirmation_timeout", "request_id": request_id},
            caller="agent-confirmation-timeout",
        )
    except Exception as error:
        logger.error(
            "Could not schedule the owner-confirmation timeout for request_id=%s "
            "(exception_class=%s); logical expiry in owner_decision still protects "
            "the owner",
            request_id,
            type(error).__name__,
        )

    audit.emit(
        "agent.request.created",
        user_email,
        "user",
        provider=provider,
        request_id=request_id,
        details={
            "account_id": account_id,
            "scopes": sorted_scopes,
            "needs_admin": needs_admin,
            "agent_initiated": True,
        },
    )
    return request


def _digest_matches(request: AccessRequest) -> bool:
    return (
        bool(request.request_facts_json)
        and bool(request.request_facts_sha256)
        and (sha256_hex(request.request_facts_json) == request.request_facts_sha256)
    )


def _require_agent_request(request_id: str) -> AccessRequest:
    request = dynamo_service.get_access_request(request_id, consistent=True)
    if request is None or request.grant_kind != "agent_session":
        raise NotFound(f"no agent_session request found for {request_id!r}")
    return request


def owner_decision(request_id: str, actor_slack_id: str, approve: bool) -> AccessRequest:
    request = _require_agent_request(request_id)

    if request.slack_user_id != actor_slack_id:
        raise NotAuthorized("only the request owner may confirm or deny this request")

    # Task 8 logical expiry: a click that arrives after the confirmation
    # window has elapsed must never be processed as a normal decision, even
    # if the scheduled timeout entry never fired (or was never scheduled at
    # all -- see create_agent_request's fail-open comment). Self-materialize
    # the SAME transition the scheduler would have driven, then raise
    # InvalidState so the caller (Task 7's Slack adapter) re-renders the
    # terminal state exactly like it already does for any other InvalidState.
    #
    # Deliberately only guards a row still sitting in
    # pending_owner_confirmation -- a row already in some OTHER status falls
    # straight through to the existing replay/conflict logic below
    # unchanged, admin_decision has no equivalent check at all (the admin
    # window is not time-boxed in Phase 1).
    if request.status == "pending_owner_confirmation":
        if is_owner_confirmation_expired(request):
            timed_out = timeout_owner_confirmation(request_id)
            if timed_out:
                raise InvalidState(
                    f"request {request_id!r} confirmation window has expired",
                    current_status="owner_confirmation_timeout",
                )
            # Lost the race to something else (the scheduler's own fire, or
            # a concurrent click) -- re-read and fall through to the normal
            # status handling below, which raises/replays correctly off
            # whatever the row's current status actually is now.
            request = _require_agent_request(request_id)

    # Idempotent replay: the row already left pending_owner_confirmation. A
    # repeat click of the SAME outcome returns the current row unchanged; a
    # click of the OPPOSITE outcome is a genuine conflict. CRITICAL: replay
    # applies ONLY to a status that is an actual outcome of THIS transition
    # (approved / denied / pending_admin_approval) -- any other status
    # (owner_confirmation_timeout, expired, revoked, or a row still sitting
    # in pending_owner_confirmation because of a bug elsewhere) is not a
    # replay of this decision at all, and must raise rather than silently
    # report success on an untransitioned row.
    _OWNER_OUTCOME_STATUSES = ("approved", "denied", "pending_admin_approval")
    if request.status != "pending_owner_confirmation":
        if request.status == "owner_confirmation_timeout":
            dynamo_service.release_agent_dm_slot(request.user_email, request_id)
        if request.status not in _OWNER_OUTCOME_STATUSES:
            raise InvalidState(
                f"request {request_id!r} is {request.status!r}, not an owner-decidable state",
                current_status=request.status,
            )
        already_approved = request.status in ("approved", "pending_admin_approval")
        if approve == already_approved:
            return request
        raise PolicyViolation(f"request {request_id!r} was already decided (status={request.status!r})")

    if not _digest_matches(request):
        raise PolicyViolation("request facts digest mismatch -- refusing to act on a tampered request")

    now = _utc_now().isoformat()
    if not approve:
        # Routed through the SAME agent-decision helper as approval (not the
        # generic transition_request_status) so a denied row still records
        # WHO denied it -- owner_confirmed_by/_at and owner_confirmation_status
        # are the only durable evidence of that once the audit log ages out of
        # whatever retention window a reader is looking at.
        ok = dynamo_service.transition_agent_owner_decision(
            request_id,
            expected_status="pending_owner_confirmation",
            next_status="denied",
            owner_confirmed_by=actor_slack_id,
            owner_confirmed_at=now,
            resolved=True,
        )
        if not ok:
            return owner_decision(request_id, actor_slack_id, approve)
        dynamo_service.release_agent_dm_slot(request.user_email, request_id)
        request = dynamo_service.get_access_request(request_id, consistent=True)
        audit.emit(
            "agent.owner.denied",
            actor_slack_id,
            "user",
            provider=request.cloud_provider,
            request_id=request_id,
            details={"agent_initiated": True},
        )
        return request

    require_provider_enabled(request.cloud_provider, OP_AGENT_APPROVE)

    try:
        needs_admin = _evaluate_scopes(
            request.user_email,
            request.cloud_provider,
            request.account_id,
            request.requested_scopes or [],
        )
    except PolicyViolation as violation:
        # The ruleset can change in the window between create and click.
        # Re-evaluation denying here must NEVER leave the row pending with
        # the slot still held -- that is an unwedgeable button: the owner
        # can never resolve it and the slot blocks every future request from
        # this owner forever. Deny cleanly instead, exactly like an explicit
        # owner deny, so the row always leaves pending_owner_confirmation on
        # this path.
        ok = dynamo_service.transition_agent_owner_decision(
            request_id,
            expected_status="pending_owner_confirmation",
            next_status="denied",
            owner_confirmed_by=actor_slack_id,
            owner_confirmed_at=now,
            resolved=True,
            denial_reason=f"rule changed since request: {violation}",
        )
        if not ok:
            return owner_decision(request_id, actor_slack_id, approve)
        dynamo_service.release_agent_dm_slot(request.user_email, request_id)
        request = dynamo_service.get_access_request(request_id, consistent=True)
        audit.emit(
            "agent.owner.denied",
            actor_slack_id,
            "user",
            provider=request.cloud_provider,
            request_id=request_id,
            details={"agent_initiated": True, "reason": "rule_changed_since_request"},
        )
        return request

    next_status = "pending_admin_approval" if needs_admin else "approved"

    ok = dynamo_service.transition_agent_owner_decision(
        request_id,
        expected_status="pending_owner_confirmation",
        next_status=next_status,
        owner_confirmed_by=actor_slack_id,
        owner_confirmed_at=now,
        resolved=not needs_admin,
    )
    if not ok:
        return owner_decision(request_id, actor_slack_id, approve)

    dynamo_service.release_agent_dm_slot(request.user_email, request_id)
    request = dynamo_service.get_access_request(request_id, consistent=True)
    audit.emit(
        "agent.owner.approved",
        actor_slack_id,
        "user",
        provider=request.cloud_provider,
        request_id=request_id,
        details={"needs_admin": needs_admin, "agent_initiated": True},
    )
    return request


def admin_decision(request_id: str, actor_slack_id: str, approve: bool) -> AccessRequest:
    request = _require_agent_request(request_id)

    if actor_slack_id not in get_admin_users():
        raise NotAuthorized("only an administrator may decide this request")

    # Same replay-safety rule as owner_decision above: a status that is not
    # an actual outcome of THIS transition (e.g. a row still sitting in
    # pending_owner_confirmation because the owner never confirmed) must
    # raise, not be silently treated as a matching replay.
    _ADMIN_OUTCOME_STATUSES = ("approved", "denied")
    if request.status != "pending_admin_approval":
        if request.status not in _ADMIN_OUTCOME_STATUSES:
            raise InvalidState(
                f"request {request_id!r} is {request.status!r}, not an admin-decidable state",
                current_status=request.status,
            )
        already_approved = request.status == "approved"
        if approve == already_approved:
            return request
        raise PolicyViolation(f"request {request_id!r} was already decided (status={request.status!r})")

    if not _digest_matches(request):
        raise PolicyViolation("request facts digest mismatch -- refusing to act on a tampered request")

    now = _utc_now().isoformat()
    next_status = "approved" if approve else "denied"
    denial_reason = None
    if approve:
        require_provider_enabled(request.cloud_provider, OP_AGENT_APPROVE)
        # The rules can change while the request waits for an administrator. A
        # deny closes the request, as it does at owner confirmation. Rules that
        # cannot be read decide nothing: the request stays pending.
        try:
            _evaluate_scopes(
                request.user_email,
                request.cloud_provider,
                request.account_id,
                request.requested_scopes or [],
            )
        except PolicyViolation as violation:
            next_status = "denied"
            denial_reason = f"rule changed since request: {violation}"
        except Exception as error:
            logger.error(
                "Could not read the access rules at administrator approval (request_id=%s, exception_class=%s)",
                request_id,
                type(error).__name__,
            )
            raise Transient(
                "The access rules could not be read, so nothing was decided. Try again.",
                reason_code="rules_unreadable",
            ) from error
    ok = dynamo_service.transition_agent_admin_decision(
        request_id,
        expected_status="pending_admin_approval",
        next_status=next_status,
        admin_approver_id=actor_slack_id,
        admin_decided_at=now,
        denial_reason=denial_reason,
    )
    if not ok:
        return admin_decision(request_id, actor_slack_id, approve)

    request = dynamo_service.get_access_request(request_id, consistent=True)
    details = {"agent_initiated": True}
    if denial_reason is not None:
        details["reason"] = "rule_changed_since_request"
    audit.emit(
        f"agent.admin.{next_status}",
        actor_slack_id,
        "user",
        provider=request.cloud_provider,
        request_id=request_id,
        details=details,
    )
    return request


def timeout_owner_confirmation(request_id: str) -> bool:
    """Transition ``pending_owner_confirmation`` -> ``owner_confirmation_timeout``.

    False when the owner's click already won the race -- the caller (Task 8's
    scheduler) treats that as a no-op, not an error. Releases the DM slot on
    either outcome the row actually terminals through here: a genuine timeout
    releases directly, and a row found already timed out releases again, in
    case the earlier release failed. A lost race to the owner's click releases
    nothing because owner_decision releases on its own transition.
    """
    request = dynamo_service.get_access_request(request_id, consistent=True)
    if request is None or request.grant_kind != "agent_session":
        return False

    ok = dynamo_service.transition_request_status(
        request_id,
        expected_statuses=("pending_owner_confirmation",),
        status="owner_confirmation_timeout",
        resolved=True,
    )
    if not ok:
        current = dynamo_service.get_access_request(request_id, consistent=True)
        if current is not None and current.status == "owner_confirmation_timeout":
            dynamo_service.release_agent_dm_slot(current.user_email, request_id)
        return False

    # Before the release: if that fails, a later call finds the row already
    # timed out and emits nothing.
    audit.emit(
        "agent.request.timeout",
        audit.SYSTEM_ACTOR,
        "system",
        provider=request.cloud_provider,
        request_id=request_id,
        details={"agent_initiated": True},
    )
    dynamo_service.release_agent_dm_slot(request.user_email, request_id)
    return True
