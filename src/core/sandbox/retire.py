"""End one access row on a sandbox pool account (Plan 2 Task 5a, spec G3/H2).

``retire_request`` is the ONLY thing that removes a pool row's access, and it runs only inside the account's
message group: the work-queue consumer (5b) or the inline fallback while the queue is disabled. That is what
makes "is this assignment still needed?" and "delete it" one atomic decision, with no second writer.

Two leases can name one (principal, permission set) assignment. Deleting it for the old lease's row would
remove the new holder's access, so a row whose pair a CURRENT-lease row still owns is retired locally (no
provider call), and only an unowned pair is deleted at the provider. The shared assignment is never revoked
while someone owns it.

A queued retire that meets a row whose grant is still being made (IN_FLIGHT) is never acked and forgotten
(ruling R5-12): it writes a durable marker on the row and returns ``deferred``. Convergence (5b) retries every
marked row (``ownership.rows_with_retire_marker`` + :func:`retire_marked_row`) until the row has settled, and
the terminal write removes the marker. The queue payload carries who asked and why (ruling R5-13), and
:func:`retire_from_payload` is what the consumer calls.

Imports ``core.grants`` for both executors and never imports ``work.py`` (ruling R5-1; ``work_hook`` carries
the one name core needs). It is the in-group executor: it never enqueues.
"""

import logging
from datetime import UTC, datetime

from src.core.audit import ACTOR_TYPES
from src.core.errors import InvalidState, NotFound
from src.core.grant_coverage import find_covering_grant
from src.core.grants import retire_without_provider, revoke_now
from src.core.sandbox_gate import is_sandbox_pool_account
from src.core.sandbox.ownership import IN_FLIGHT, SETTLED, owns_assignment, pool_rows_for_account
from src.core.sandbox.work_hook import RETIRE_ACTION, retire_payload  # noqa: F401 -- RETIRE_ACTION is what 5b dispatches on
from src.services import sandbox_lease_store
from src.services.dynamo import get_access_request, mark_retire_requested

logger = logging.getLogger(__name__)

RETIRE_ACTOR = "sandbox-sweep"
RETIRE_SOURCE = "sandbox"
RETIRE_ACTOR_TYPE = "system"
# Human phrases: they go into the grantee's one "access ended" DM.
OWNED_REASON = "the sandbox access you now hold under a newer lease replaces it"
CLOSED_REASON = "the sandbox lease ended or changed"


def _pair(row) -> tuple[str, str] | None:
    principal, permission = row.provider_principal_id, row.provider_permission_id
    if isinstance(principal, str) and principal and isinstance(permission, str) and permission:
        return principal, permission
    return None


def _pair_is_owned_by_another_row(row, lease: dict | None, now: datetime) -> bool:
    pair = _pair(row)
    if pair is None or lease is None:
        return False
    for other in pool_rows_for_account(row.account_id):
        if other.request_id == row.request_id or _pair(other) != pair:
            continue
        # The locator is an eventually consistent index: only a consistent re-read may protect a pair.
        confirmed = get_access_request(other.request_id, consistent=True)
        if confirmed is not None and _pair(confirmed) == pair and owns_assignment(confirmed, lease, now):
            return True
    return False


def _covered_by_a_later_row(row, lease: dict | None, final_status: str) -> bool:
    """Plan 1's covering-grant check for the expiry of a row on a NORMAL account (ruling R5-21).

    On a normal account two rows can share one (principal, permission set) assignment, and an expiry must not
    delete an assignment a still-valid later row covers: the same ``find_covering_grant`` Plan 1's scheduled
    expiry runs, FAIL CLOSED here (a read error raises: nothing is deleted, the marker stays, the next pass
    retries). Only an EXPIRY asks: an explicit revoke deletes regardless, as in Plan 1. A row whose account has
    a current lease is the ownership rule's business, and a pool account without a lease owns nothing, so
    neither consults coverage (the pool read is the one ``Transient`` can come from).
    """
    if final_status != "expired" or lease is not None:
        return False
    if is_sandbox_pool_account(row.account_id):
        return False
    return (
        find_covering_grant(
            request_id=row.request_id,
            user_email=row.user_email,
            account_id=row.account_id,
            permission=row.permission,
            cloud_provider=row.cloud_provider,
            expires_at=row.expires_at,
            provider_principal_id=row.provider_principal_id,
            provider_permission_id=row.provider_permission_id,
        )
        is not None
    )


def retire_request(
    request_id: str,
    *,
    client,
    now: datetime | None = None,
    actor: str = RETIRE_ACTOR,
    actor_type: str = RETIRE_ACTOR_TYPE,
    source: str = RETIRE_SOURCE,
    reason: str | None = None,
    final_status: str = "revoked",
) -> str:
    """Retire one access row.

    Returns ``not_found``, ``deferred``, ``terminal``, ``retired_local`` or ``revoked`` (``expired`` rows
    report ``revoked``/``retired_local`` too: the outcome names what was done, ``final_status`` names the row).
    ``actor``, ``actor_type``, ``source``, ``reason`` and ``final_status`` are the attribution the queue
    payload carries; the defaults are the convergence sweep's.

    Runs only in the ``account#<id>`` group. A read error (the lease, the index) or a provider failure
    RAISES, so the message is retried and nothing is half-done: the row only changes after the provider has
    confirmed (or when no provider call is due).

    ``deferred``: the row's grant is still being made, so nothing is deleted. The request is written to the
    row as a durable marker (the first request wins) and the message is acked: the grant worker's lease
    check refuses the assign, and convergence retries the row every pass until it has settled.

    A crash between the provider delete and the row write is retried by the next pass: revoking a missing
    assignment succeeds, and if a current-lease row owned the pair, 5b's recreate step restores it.
    """
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    for _ in range(3):
        row = get_access_request(request_id, consistent=True)
        if row is None:
            return "not_found"
        # In-flight first: ``grant_pending`` is also an "active" status elsewhere, but here it owns nothing
        # yet and may be completing right now.
        if row.status not in IN_FLIGHT:
            break
        marked = mark_retire_requested(
            request_id,
            expected_statuses=tuple(sorted(IN_FLIGHT)),
            requested_at=moment.isoformat(),
            requested_by=actor,
            actor_type=actor_type,
            reason=reason,
            source=source,
            final_status=final_status,
        )
        if marked:
            logger.info("Deferred the retirement of an in-flight sandbox grant (request_id=%s)", request_id)
            return "deferred"
        # The condition failed: the row left the in-flight statuses between the read and the write.
    else:
        raise RuntimeError(f"request {request_id} kept changing while its retire marker was written")
    if row.status not in SETTLED:
        return "terminal"

    lease = sandbox_lease_store.current_lease_for_account(row.account_id)
    try:
        if _pair_is_owned_by_another_row(row, lease, moment) or _covered_by_a_later_row(row, lease, final_status):
            retire_without_provider(
                request_id,
                actor=actor,
                source=source,
                client=client,
                reason=reason or OWNED_REASON,
                actor_type=actor_type,
                final_status=final_status,
            )
            return "retired_local"
        revoke_now(
            request_id,
            actor,
            source,
            client=client,
            reason=reason or CLOSED_REASON,
            actor_type=actor_type,
            final_status=final_status,
        )
        return "revoked"
    except (NotFound, InvalidState):
        # Closed under us by an expiry or another revoke: the end state already holds.
        return "terminal"


def retire_from_payload(payload: dict, *, client, now: datetime | None = None) -> str:
    """Run a ``sandbox_retire_request`` message (5b's consumer calls this).

    Validates the attribution the producer wrote: an unknown ``source``, ``final_status`` or ``actor_type``
    raises ``ValueError`` (never defaulted: the consumer writes them into the audit row and the grantee's DM),
    which the consumer treats as a poison message.
    """
    if not isinstance(payload, dict):
        raise ValueError("a retire message needs a payload object")
    fields = retire_payload(
        payload.get("request_id"),
        actor=payload.get("actor"),
        actor_type=payload.get("actor_type"),
        source=payload.get("source"),
        reason=payload.get("reason"),
        final_status=payload.get("final_status"),
    )
    if fields["actor_type"] not in ACTOR_TYPES:
        raise ValueError(f"unknown actor type {fields['actor_type']!r}")
    request_id = fields.pop("request_id")
    return retire_request(request_id, client=client, now=now, **fields)


def retire_marked_row(request_id: str, *, client, now: datetime | None = None) -> str:
    """Retry a row carrying a retire marker with the attribution it was marked with (5b's convergence).

    ``no_marker`` when the row has none (already finished, or never marked); otherwise
    :func:`retire_request`'s outcome. A corrupt marker raises ``ValueError``.
    """
    row = get_access_request(request_id, consistent=True)
    if row is None:
        return "not_found"
    if not row.retire_requested_at:
        return "no_marker"
    fields = retire_payload(
        request_id,
        actor=row.retire_requested_by,
        actor_type=row.retire_actor_type,
        source=row.retire_source,
        reason=row.retire_reason,
        final_status=row.retire_final_status,
    )
    if fields["actor_type"] not in ACTOR_TYPES:
        raise ValueError(f"unknown actor type {fields['actor_type']!r}")
    fields.pop("request_id")
    return retire_request(request_id, client=client, now=now, **fields)
