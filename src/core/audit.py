"""Append-only audit emission.

Every lifecycle transition and every sync run emits exactly one row here.
Emission is ALWAYS non-fatal: a failure logs a warning and returns None. An
audit write must never break the access lifecycle (Global Constraints).
"""

import logging
import uuid
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional

from src.services.dynamo import put_audit_event, query_audit_events_for_date

logger = logging.getLogger(__name__)

ACTIONS: frozenset[str] = frozenset(
    {
        "request.created",
        "request.create_failed",
        "request.approved",
        "request.approve_failed",
        "request.auto_approved",
        "request.denied",
        "request.deny_failed",
        "grant.created",
        "grant.revoked",
        "grant.revoke_failed",
        "grant.expired",
        # A scheduled or sweep expiry that could not remove access (LIFE-9). ACTIONS is a CLOSED
        # allowlist and emit() silently drops anything absent from it, so without this entry the
        # failure would be audited nowhere while a mocked-emit test stays green.
        "grant.expire_failed",
        "sync.completed",
        "sync.failed",
        # Manual console trigger (src/core/account_sync.py); the cooldown reads it.
        "sync.requested",
        # Phase 5 (MCP + scoped API keys): src/api/key_store.py. ACTIONS is a
        # CLOSED allowlist and emit() silently drops anything absent from it, so
        # these must be here or key lifecycle events are audited nowhere.
        "api_key.created",
        "api_key.revoked",
        # Phase 5 Task 8: PUT /v1/config/auto-approve (src/api/routers/config.py).
        # Same closed-allowlist hazard as above -- absent here, the admin toggle
        # would be silently un-audited in production while a mocked-emit test
        # still passes.
        "config.auto_approve_changed",
        "config.identity_changed",
        # Phase 6 (SCIM + eligibility policy): src/api/scim/*, src/core/policies.py.
        # ACTIONS is a CLOSED allowlist and emit() silently drops anything absent
        # from it, so every SCIM mutation and policy mutation must be listed here
        # or its audit row vanishes with all tests still green.
        "scim.user_provisioned",
        "scim.user_updated",
        "scim.user_deactivated",
        "scim.user_deleted",
        "scim.group_created",
        "scim.group_updated",
        "scim.group_member_added",
        "scim.group_member_removed",
        "scim.group_deleted",
        "scim.token_created",
        "scim.token_revoked",
        "policy.created",
        "policy.updated",
        "policy.deleted",
        "request.eligibility_denied",
        # Approval workflows: src/api/routers/workflows.py. ACTIONS is a CLOSED
        # allowlist and emit() silently DROPS anything absent from it, so an
        # unlisted action vanishes in production while a mocked-emit test stays
        # green. A workflow row auto-approves access without human review --
        # the least acceptable mutation on the platform to have unaudited.
        "workflow.created",
        "workflow.updated",
        "workflow.deleted",
        # Duplicate-request guard (core.requests.pending_request_for_account,
        # emitted from BOTH enforcement sites -- create_request for api/web/mcp
        # and submission_delivery._resolve_submission_snapshot for Slack).
        # Same closed-allowlist hazard as its neighbours: absent here, every
        # refusal is un-audited in production and a mocked-emit test still
        # passes.
        "request.duplicate_refused",
        "request.replaced",
        # Account-block re-check at approval time (core.approvals.approve).
        # A request already pending when an admin blocks its account must not be
        # granted; without this entry that refusal would be audited nowhere,
        # since ACTIONS is closed and emit() logs-and-returns on an unknown
        # action rather than raising.
        "request.approve_blocked",
        # PUT /v1/rules (src/api/routers/rules.py): the ordered access ruleset
        # replaces /v1/policies and the posture routes. Same closed-allowlist
        # hazard as "policy.*" above -- absent here, every ruleset replacement
        # is audited nowhere in production while a mocked-emit test stays
        # green. "policy.*" is NOT removed from this set: existing audit rows
        # already carry those action names and ACTIONS also gates what a
        # historical-read query may filter on.
        "ruleset.updated",
        # Task 12 (console roles): PUT /v1/console-roles. Closed allowlist; absent here the
        # change is audited nowhere in production.
        "console_roles.updated",
        # Task 6 (agent_session state machine): src/core/agent_grants.py. Same
        # closed-allowlist hazard as every block above -- absent here, every
        # agent-initiated request's create/dedupe/owner/admin/timeout event is
        # silently dropped in production while a mocked-emit test stays green.
        # An agent_session grant is machine-initiated and unattended end to
        # end, which makes its audit trail the ONLY record a human ever sees
        # of what it asked for and who let it through.
        "agent.request.created",
        "agent.request.create_failed",
        "agent.request.deduped",
        "agent.owner.approved",
        "agent.owner.denied",
        "agent.admin.approved",
        "agent.admin.denied",
        "agent.request.timeout",
        # Task 12 (rolling per-user request limits): src/core/agent_grants.py.
        # Same closed-allowlist hazard as every entry above -- a rejection
        # emitted only via a mocked test would otherwise vanish from
        # production while the test stayed green.
        "agent.request.rate_limited",
        # Task 12 code-review follow-up: the rolling-limit walk in
        # src/services/dynamo.py bounds itself with a page cap and fails
        # OPEN (never blocks a request) when that cap is hit before a
        # status partition is exhausted -- correct for a rate limit's
        # availability, but fail-open must never be SILENT fail-open. This
        # is the observability half of that: emitted whenever a rolling
        # window's count could not be proven complete. Same closed-allowlist
        # hazard as every entry above.
        "agent.request.rate_limit_degraded",
        # AWS sandbox leases (src/core/sandbox/leases.py and the lifecycle that
        # follows it). Same closed-allowlist hazard as every entry above: emit()
        # drops an action absent from this set, so an unregistered lease
        # transition would leave no audit row while a mocked-emit test stayed
        # green. A lease hands out standing admin-level access to a pool account.
        "sandbox.lease_requested",
        "sandbox.lease_refused",
        "sandbox.lease_activated",
        "sandbox.lease_extension_requested",
        "sandbox.lease_extended",
        "sandbox.lease_extend_failed",
        "sandbox.lease_frozen",
        "sandbox.lease_unfrozen",
        "sandbox.lease_ended",
        "sandbox.lease_failed",
        "sandbox.grants_swept",
        # A pool row ended without a provider call because a current-lease row owns the same assignment
        # (core.grants.retire_without_provider). Not "grant.revoked": nothing was removed at the provider.
        "sandbox.grant_retired_local",
        # A pool row stuck ``processing`` past the 30-minute in-flight window, closed by convergence
        # (core.sandbox.accounts.fail_stale_processing_row). The row has no failure-code field, so this audit
        # entry carries ``sandbox_stale_processing``.
        "sandbox.stale_processing_failed",
        # An operator resolved a lease whose provisioning outcome was unknown or duplicated
        # (core.sandbox.lifecycle.operator_resolve): ended it as failed, or chose the ISB lease to adopt.
        "sandbox.lease_operator_resolved",
    }
)

ACTOR_TYPES: frozenset[str] = frozenset({"user", "system", "api_key", "scim", "oauth_user"})

SYSTEM_ACTOR: str = "system"

#: The OAuth session family behind the request currently being served, or "".
#:
#: A ContextVar rather than a parameter on ``emit`` and the eight core
#: functions that call it, for the reason ``src/api/principal.py``'s module
#: docstring already gives for the principal itself: the value is a property of
#: the REQUEST, not of any business operation, and every Slack, scheduler and
#: reconciliation caller would otherwise gain a parameter that is empty for
#: them forever. ``src/api/auth.py::PrincipalMiddleware.dispatch`` sets it and
#: resets it in the same ``finally`` that already guards ``current_principal``
#: -- an unreset var would stamp one user's session onto the next request that
#: reuses the worker.
current_session_id: ContextVar[str] = ContextVar("current_session_id", default="")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _coerce(value):
    """Make a details payload DynamoDB-safe without ever raising.

    DynamoDB rejects float; unknown objects have no serialization. Both become
    strings rather than failing the write (and thus losing the audit row).
    """
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (str, int, Decimal)):
        return value
    if isinstance(value, float):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _coerce(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_coerce(v) for v in value]
    return str(value)


def emit(
    action: str,
    actor: str,
    actor_type: str,
    *,
    provider: Optional[str] = None,
    request_id: Optional[str] = None,
    details: Optional[dict] = None,
) -> Optional[str]:
    """Append one audit event. Returns the event_id, or None if nothing was written.

    NEVER raises. Callers may ignore the return value entirely.
    """
    try:
        if action not in ACTIONS:
            logger.warning("Refusing to audit unknown action (action=%s)", action)
            return None
        if actor_type not in ACTOR_TYPES:
            logger.warning("Refusing to audit unknown actor_type (actor_type=%s)", actor_type)
            return None
        if not isinstance(actor, str) or not actor.strip():
            logger.warning("Refusing to audit event with empty actor (action=%s)", action)
            return None

        event_id = str(uuid.uuid4())
        event_time = _utc_now().isoformat()
        item = {
            "date": event_time[:10],
            # Composite sort key: two events at the same instant in the same
            # partition would otherwise overwrite each other.
            "timestamp": f"{event_time}#{event_id}",
            "event_id": event_id,
            "event_time": event_time,
            "actor": actor.strip(),
            "actor_type": actor_type,
            "action": action,
        }
        if provider:
            item["provider"] = provider
        if request_id:
            item["request_id"] = request_id
        # Conditional exactly like provider/request_id above: ABSENT means
        # absent. Writing an empty string on every Slack and system row would
        # be noise in the table and a false "has a session" signal to the
        # console's audit filters.
        session_id = current_session_id.get()
        if session_id:
            item["session_id"] = session_id
        if details:
            item["details"] = _coerce(details)

        put_audit_event(item)
        return event_id
    except Exception as error:
        logger.warning(
            "Audit emission failed, continuing (action=%s exception_class=%s)",
            action,
            type(error).__name__,
        )
        return None


#: Every provisioning action the IdP can drive. ``latest_scim_push_at`` treats
#: any of these as evidence that a push arrived. Derived from ``ACTIONS`` by
#: prefix so a SCIM action added later is included automatically -- a
#: hand-copied list would silently stop counting the newest event type.
SCIM_PUSH_ACTIONS: frozenset[str] = frozenset(action for action in ACTIONS if action.startswith("scim.")) - {
    "scim.token_created",
    "scim.token_revoked",
}

#: How many UTC days back :func:`latest_scim_push_at` will look. BOUNDED
#: deliberately: the audit table partitions by date, so each day costs one
#: Query, and this runs on a Settings page load. Fourteen days is long enough
#: that "the IdP has gone quiet" is visible and short enough that the panel
#: costs at most fourteen keyed reads -- usually one, since the loop stops at
#: the first day holding a push.
SCIM_PUSH_LOOKBACK_DAYS: int = 14


def latest_scim_push_at(*, lookback_days: int = SCIM_PUSH_LOOKBACK_DAYS) -> Optional[str]:
    """The timestamp of the most recent inbound SCIM provisioning event.

    **Derived from the AUDIT LOG, not from a per-request write, deliberately.**
    Task 5 skipped ``touch_last_used`` for SCIM tokens so the provisioning hot
    path -- which the IdP drives on every user and group change -- never pays a
    DynamoDB write purely for telemetry. The audit rows those mutations already
    emit carry the same information, so this reads them instead of adding a
    write nobody's correctness depends on.

    Token lifecycle actions (``scim.token_created``/``scim.token_revoked``) are
    excluded: those are OUR admin minting a credential, not the IdP pushing
    directory state. Counting them would make a freshly minted token look like
    a healthy, actively-syncing connector.

    Walks backward one UTC date at a time and stops at the FIRST day holding a
    push, so the common case (the IdP synced today) is a single Query. Returns
    ``None`` when nothing is found inside the window -- which the Settings UI
    renders as "no push seen", never as an error. NEVER raises: a health panel
    must not 500 because one partition read failed.
    """
    today = _utc_now().date()
    for offset in range(max(int(lookback_days), 1)):
        day = (today - timedelta(days=offset)).isoformat()
        try:
            events, _ = query_audit_events_for_date(day, limit=100)
        except Exception as error:
            logger.warning(
                "Could not read the audit partition for the SCIM health panel (date=%s exception_class=%s)",
                day,
                type(error).__name__,
            )
            return None
        pushes = [
            event.get("event_time")
            for event in events
            if isinstance(event, dict) and event.get("action") in SCIM_PUSH_ACTIONS
        ]
        pushes = [value for value in pushes if isinstance(value, str) and value]
        if pushes:
            # The partition is returned ascending, but a max() does not depend
            # on that holding -- ISO-8601 UTC strings sort lexicographically.
            return max(pushes)
    return None
