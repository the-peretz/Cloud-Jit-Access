"""The seam between core and the sandbox work queue (Plan 2 Task 5a, ruling R5-1).

``core.grants``, ``core.approvals`` and ``core.grant_coverage`` sit in the import closure of Lambdas that
never execute a revoke or a finalize (``slack_boundary``, ``grant_worker``, ``agent_vend``). If core imported
``work.py`` (even function-locally: the closure pins walk those too) every one of them would become an
enqueue site without the queue env or the SendMessage grant. So core never imports ``work.py``. The
entrypoints that really enqueue, ``app.py``, ``api/handler.py`` and ``app_revoke.py``, call
``work_hook.register(work.enqueue)`` when they load, and core reads the function from here.

NOTHING registered means a pool-row removal cannot be queued, and the only answer that cannot create a second
writer on the account is to refuse: :func:`enqueue_retire_request` raises ``RuntimeError``. There is NO inline
fallback for that case. The inline path exists only for a registered enqueuer that reports the queue DISABLED
(``QueueDisabled``), which is the pre-flip state of every function that can reach a pool row.

Stdlib, ``src.core.errors`` and ``src.core.sources`` only, and it never imports ``work.py``: ``work.py`` imports the names it
shares with core from here, so ``QueueDisabled`` is one class on both sides of the seam.
"""

from collections.abc import Callable

from src.core.errors import CoreError
from src.core.sources import REVOKE_ONLY_SOURCES, SOURCES

#: The queue message that ends one access row on a pool account (see ``core.sandbox.retire``).
RETIRE_ACTION = "sandbox_retire_request"

#: The message group of every operation on one pool account. ``work.ACCOUNT_GROUP_PREFIX`` is this value.
ACCOUNT_GROUP_PREFIX = "account#"
#: The message group of lease work until the lease has an account (``work.LEASE_GROUP_PREFIX`` is this value).
LEASE_GROUP_PREFIX = "lease#"

#: Account convergence (Task 5b): payload ``{"account_id"}``, group ``account#<id>``.
CONVERGE_ACCOUNT_ACTION = "sandbox_converge_account"
#: Retry of a row carrying a durable retire marker (Task 5b): payload ``{"request_id"}``, group ``account#<id>``.
RETIRE_MARKED_ACTION = "sandbox_retire_marked_row"
#: Lease work (Tasks 5b/5c): payload ``{"lease_id", ...}``, routed by :func:`group_for_lease`.
CONVERGE_LEASE_ACTION = "sandbox_converge_lease"
OPERATOR_RESOLVE_ACTION = "sandbox_operator_resolve"

#: How a queued retire ends the row: ``revoked`` (a person or the sweep asked) or ``expired`` (its schedule fired).
FINAL_STATUSES = frozenset({"revoked", "expired"})

_enqueuer: Callable | None = None
_enabled: Callable[[], bool] | None = None
_forwarder: Callable | None = None


class QueueDisabled(CoreError):
    """The work queue is switched off: the caller must take the inline path.

    Deliberately not :class:`~src.core.errors.Transient`: retrying cannot help, and a caller that treated it
    as a retryable failure would loop on a disabled queue instead of falling back.
    """

    code = "sandbox_work_queue_disabled"


def register(enqueue_fn: Callable | None, enabled_fn: Callable[[], bool] | None = None) -> None:
    """Install (or, with None, clear) the function core enqueues sandbox work through.

    ``enabled_fn`` answers "is the producer switch on?" without sending anything (``work.queue_enabled``).
    It lets a caller decide BEFORE it reads the accounts table or writes a row whether the queue path or
    Plan 1's inline path applies. Omitted, the queue is assumed enabled (the enqueuer itself still says
    ``QueueDisabled`` when it is not).
    """
    global _enqueuer, _enabled
    _enqueuer = enqueue_fn
    _enabled = enabled_fn


def registered() -> tuple[Callable | None, Callable[[], bool] | None]:
    """The installed ``(enqueue_fn, enabled_fn)``, for tests that must restore the hook: ``register(*registered())``."""
    return _enqueuer, _enabled


def queue_enabled() -> bool:
    """Whether a pool-row removal must take the queue path.

    False only when an enqueuer is registered and its switch is off: then every caller runs Plan 1's inline
    behaviour and reads nothing extra. With NOTHING registered this answers True on purpose: that function
    cannot enqueue, and a pool row must then be refused (``enqueue_retire_request`` raises) rather than
    deleted inline behind the queue's back.
    """
    if _enqueuer is None:
        return True
    return True if _enabled is None else bool(_enabled())


def enqueuer() -> Callable | None:
    return _enqueuer


def register_forwarder(forward_fn: Callable | None) -> None:
    """Install (or, with None, clear) ``work.forward_if_assigned`` for the consumer (``core.sandbox.dispatch``).

    A separate slot, not part of :func:`register`: ``registered()`` stays a two-tuple that test fixtures restore
    from. Only the entrypoint that consumes the queue registers it (``app_revoke``); dispatch must not import
    ``work.py`` (ruling R5-1).
    """
    global _forwarder
    _forwarder = forward_fn


def forwarder() -> Callable | None:
    return _forwarder


def group_for_lease(lease: dict) -> str:
    """The message group a piece of work for ``lease`` belongs to (H1).

    ``account#<account_id>`` as soon as the lease has an account (``account_id`` is write-once), else
    ``lease#<lease_id>``. Pass a lease read with strong consistency: a stale read that still shows no
    ``account_id`` routes to ``lease#<id>``, which is safe because the consumer forwards on arrival
    (``work.forward_if_assigned``). Lives here, not in ``work.py``, so ``core.sandbox.leases`` can route
    without reaching the module whose env reads pin the enqueue sites (``work.group_for_lease`` is this).
    """
    account_id = lease.get("account_id")
    if account_id:
        return f"{ACCOUNT_GROUP_PREFIX}{account_id}"
    lease_id = lease.get("lease_id")
    if not lease_id:
        raise ValueError("a lease with neither account_id nor lease_id has no message group")
    return f"{LEASE_GROUP_PREFIX}{lease_id}"


def retire_payload(
    request_id: str,
    *,
    actor: str,
    actor_type: str,
    source: str,
    reason: str | None,
    final_status: str,
) -> dict:
    """The queue payload of a retire, with its attribution (ruling R5-13).

    ``source`` is validated against ``SOURCES | REVOKE_ONLY_SOURCES`` and ``final_status`` against
    :data:`FINAL_STATUSES`: an unknown value is refused (``ValueError``), never defaulted, because the
    consumer writes both into the audit row and the grantee's DM. Plain str/None values only.
    """
    for name, value in (("request_id", request_id), ("actor", actor), ("actor_type", actor_type)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty string")
    if source not in SOURCES and source not in REVOKE_ONLY_SOURCES:
        raise ValueError(f"unknown revoke source {source!r}")
    if final_status not in FINAL_STATUSES:
        raise ValueError(f"unknown final status {final_status!r}")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("reason must be a string or None")
    return {
        "request_id": request_id,
        "actor": actor,
        "actor_type": actor_type,
        "source": source,
        "reason": reason,
        "final_status": final_status,
    }


def schedule_fence(payload: dict) -> tuple[str, str] | None:
    """The ``(schedule_name, expires_at)`` a queued scheduled expiry fired for, or None when it carries none."""
    name, expires_at = payload.get("schedule_name"), payload.get("expires_at")
    if isinstance(name, str) and name and isinstance(expires_at, str) and expires_at:
        return name, expires_at
    return None


def enqueue_retire_request(
    request_id: str,
    account_id: str,
    *,
    actor: str,
    actor_type: str,
    source: str,
    reason: str | None,
    final_status: str,
    schedule_name: str | None = None,
    expires_at: str | None = None,
) -> bool:
    """Queue ``sandbox_retire_request`` on the account's group. For PRODUCERS.

    True: queued, the row is the consumer's now. False: the queue is disabled, run the inline path.
    ``Transient`` (an SQS failure) and ``RuntimeError`` (nothing registered) propagate: the caller must not
    fall back to an inline delete, which would be a second writer. ``ValueError`` for an unknown source or
    final status (see :func:`retire_payload`), before anything is sent.

    ``schedule_name`` and ``expires_at`` (both or neither) are the schedule identity a scheduled expiry fired for.
    The consumer compares them with the re-read row and acks an event whose schedule was superseded without
    retiring anything: a stale first-attempt event must not end a row that was re-capped or extended since.
    """
    payload = retire_payload(
        request_id, actor=actor, actor_type=actor_type, source=source, reason=reason, final_status=final_status
    )
    if (schedule_name is None) != (expires_at is None):
        raise ValueError("schedule_name and expires_at must be given together")
    if schedule_name is not None:
        if not isinstance(schedule_name, str) or not schedule_name or not isinstance(expires_at, str) or not expires_at:
            raise ValueError("schedule_name and expires_at must be non-empty strings")
        payload["schedule_name"] = schedule_name
        payload["expires_at"] = expires_at
    enqueue = _enqueuer
    if enqueue is None:
        raise RuntimeError("no sandbox work enqueuer registered")
    try:
        enqueue(RETIRE_ACTION, payload, group=f"{ACCOUNT_GROUP_PREFIX}{account_id}")
    except QueueDisabled:
        return False
    return True
