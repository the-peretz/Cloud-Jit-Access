"""AWS sandbox pool: the 15-minute convergence pass (the ``sandbox_idle_check`` action in the revoke Lambda).

A pool account is leased through the sandbox lane, never through an ordinary grant. Anything the bot
granted on one is therefore stale, and any Identity Center assignment that is not on the keep list
(ISB's own admin/manager/doorway assignments) is a stray.

:func:`run_convergence` is a DISPATCHER while the work queue is enabled (Plan 2 Task 5b): it only enqueues, one
``sandbox_converge_account`` per confirmed pool account, one ``sandbox_converge_lease`` per open or
notice-pending lease, and one ``sandbox_retire_marked_row`` per row carrying a durable retire marker, each in the
group that owns the work (``account#<id>`` or ``group_for_lease``). The single writer per account is the queue
consumer (``core.sandbox.accounts.converge_account``). While the queue is DISABLED (the default, and every
rollback), it runs Plan 1's inline pass below unchanged: grants for every account, then budgeted and rotated
assignment convergence, and lease work is skipped.

``sandbox_pool_root_ou_id`` gates only the OU listing in the account sync. The ``sandbox-pool`` tag
lookup classifies every unchecked row from the first sync whether or not the key is set (it needs
``organizations:ListTagsForResource`` from the first deploy). Cleanup of rows already marked
``sandbox_pool`` never depends on the key, so deleting it cannot strand an account.

Report mode (the default) deletes nothing. Enforce mode deletes only assignments outside
``sandbox_keep_permission_set_arns`` (plain ARNs, or ``{permission_set_arn, principal_type,
principal_id}`` objects) and refuses outright when that list is empty or malformed: deleting ISB's own
assignments would trip its drift detection and quarantine the account.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import UTC, datetime

from src.core.errors import InvalidState, NotFound, Transient
from src.core.grants import list_active_grants, revoke_now
from src.core.sandbox import ownership, work_hook
from src.core.sandbox.work_hook import (
    ACCOUNT_GROUP_PREFIX,
    CONVERGE_ACCOUNT_ACTION,
    CONVERGE_LEASE_ACTION,
    RETIRE_MARKED_ACTION,
    QueueDisabled,
)
from src.services import sandbox_lease_store
from src.services.dynamo import get_accounts_by_provider, get_config_value
from src.services.isb_client import CORRELATION_PREFIX, IsbClient, IsbError
from src.services.ops_notify import notify_operators
from src.services.providers import get_provider

logger = logging.getLogger(__name__)

SWEEP_ACTOR = "sandbox-sweep"
SWEEP_SOURCE = "sandbox"
SWEEP_ACTOR_TYPE = "system"
# Human phrases: core.grants.revoke_now puts the reason in the grantee's one "access ended" DM.
IDLE_REASON = "the sandbox isn't leased"

# Literal keys, same as services/sync.py.
ROOT_OU_KEY = "sandbox_pool_root_ou_id"
KEEP_ARNS_KEY = "sandbox_keep_permission_set_arns"
MODE_KEY = "sandbox_idle_check_mode"

# Of the revoke Lambda's 300 s timeout. The next 15-minute pass retries whatever this one left.
WAIT_BUDGET_SECONDS = 240

# The marker walk runs every pass: at most this many marked rows are enqueued, from at most this many index pages
# per status partition. The start partition rotates with the pass (like Plan 1 rotates accounts), so rows that
# stay marked in an early partition (a non-pool expiry waiting on a sibling, a coverage read that keeps failing)
# cannot hold every slot forever and starve the later partitions. Only an in-flight POOL row is guaranteed to be
# closed by the 30-minute rule; the rotation is what bounds the rest.
MARKED_ROWS_PER_PASS = 100
MARKED_WALK_MAX_PAGES = 50


def sweep_account_grants(account_id: str, *, client, reason: str) -> dict:
    """Revoke every active grant on exactly ``account_id``. Never sends a DM of its own.

    ``list_active_grants`` filters by substring, so each item is re-checked for an exact match. The
    walk ends on a None cursor and nothing else: a short or empty page proves nothing.

    Calls the in-group executor ``revoke_now``, never the surface entry ``revoke``: that one enqueues for a
    pool row, so a sweep that used it would only ever enqueue and a closed account would keep its grants.
    """
    result = {"revoked": 0, "skipped": 0, "failed": 0}
    start_key = None
    while True:
        grants, start_key = list_active_grants(provider="aws", account_id=account_id, limit=100, start_key=start_key)
        for grant in grants:
            if grant.account_id != account_id:
                continue
            try:
                revoke_now(
                    grant.request_id,
                    SWEEP_ACTOR,
                    SWEEP_SOURCE,
                    client=client,
                    reason=reason,
                    actor_type=SWEEP_ACTOR_TYPE,
                )
            except (NotFound, InvalidState):
                result["skipped"] += 1
            except Exception as error:
                result["failed"] += 1
                logger.error(
                    "Sandbox sweep revoke failed (account_id=%s, request_id=%s, exception_class=%s)",
                    account_id,
                    grant.request_id,
                    type(error).__name__,
                )
                notify_operators(
                    client,
                    reason="sandbox_sweep_failed",
                    detail=f"account {account_id}, request {grant.request_id}",
                )
            else:
                result["revoked"] += 1
        if start_key is None:
            return result


def _alert(client, reason: str, detail: str) -> None:
    notify_operators(client, reason=reason, detail=detail)


# A permission-set ARN, any partition. A bare name such as "ISB-AdminAccess" is NOT one: it would match nothing
# and enforce mode would then delete the very assignments the list exists to protect.
PERMISSION_SET_ARN = re.compile(r"^arn:aws[a-z-]*:sso:::permissionSet/ssoins-[0-9a-f]+/ps-[0-9a-f]+$")

# One convergence pass runs every 15 minutes; the start account rotates with this bucket.
PASS_SECONDS = 900


def current_pass_index() -> int:
    return int(time.time() // PASS_SECONDS)


class KeepList:
    """What the idle check must never delete.

    ``sandbox_keep_permission_set_arns`` holds plain ARN strings (any principal on that set is kept,
    e.g. the doorway set, which is assigned to each lease holder) and/or objects
    ``{"permission_set_arn", "principal_type", "principal_id"}`` (kept only when all three match,
    e.g. the ISB admin and manager sets, pinned to ISB's own groups).
    A set listed in both forms is kept for any principal: the plain form wins.
    """

    def __init__(self, configured):
        self.plain: set[str] = set()
        self.exact: set[tuple[str, str, str]] = set()
        # A malformed entry would silently widen what counts as stray, so it blocks enforce mode.
        self.invalid = 0
        if not isinstance(configured, list):
            self.invalid = 1 if configured is not None else 0
            return
        for entry in configured:
            if isinstance(entry, str) and PERMISSION_SET_ARN.fullmatch(entry):
                self.plain.add(entry)
            elif (
                isinstance(entry, dict)
                and isinstance(entry.get("permission_set_arn"), str)
                and PERMISSION_SET_ARN.fullmatch(entry["permission_set_arn"])
                and entry.get("principal_type") in ("USER", "GROUP")
                and isinstance(entry.get("principal_id"), str)
                and entry["principal_id"]
            ):
                self.exact.add((entry["permission_set_arn"], entry["principal_type"], entry["principal_id"]))
            else:
                self.invalid += 1

    @property
    def empty(self) -> bool:
        return not self.plain and not self.exact

    def keeps(self, assignment: dict) -> bool:
        arn = assignment["permission_set_arn"]
        return arn in self.plain or (arn, assignment["principal_type"], assignment["principal_id"]) in self.exact


def _converge_account(provider, account_id: str, *, enforce: bool, mode: str, keep, client, deadline, clock, counts):
    """Report or remove strays on one account. Returns "clean", "stray", "failed" or "budget"."""
    try:
        assignments = provider.list_account_assignments_all(account_id)
        strays = [a for a in assignments if not keep.keeps(a)]
        if not strays:
            return "clean"
        counts["stray_found"] += len(strays)
        _alert(
            client,
            "sandbox_stray_assignment",
            f"account {account_id}: {len(strays)} stray assignment(s), mode {mode}",
        )
        if not enforce:
            return "stray"

        problems = 0
        pending = []
        for stray in strays:
            if clock() >= deadline:
                return "budget"
            response = provider.delete_account_assignment_raw(
                account_id, stray["permission_set_arn"], stray["principal_type"], stray["principal_id"]
            )
            if not response.get("success"):
                problems += 1
            elif response.get("request_id"):
                pending.append(response["request_id"])
            else:
                counts["stray_deleted"] += 1
        for request_id in pending:
            if clock() >= deadline:
                return "budget"
            if provider.wait_assignment_deletion(request_id, deadline=deadline, clock=clock):
                counts["stray_deleted"] += 1
            elif clock() >= deadline:
                return "budget"
            else:
                problems += 1

        remaining = [a for a in provider.list_account_assignments_all(account_id) if not keep.keeps(a)]
        if problems or remaining:
            _alert(
                client,
                "sandbox_sweep_failed",
                f"account {account_id}: {problems} deletion(s) failed or timed out, "
                f"{len(remaining)} stray assignment(s) remain",
            )
            return "failed"
        return "clean"
    except Exception as error:
        logger.error("Sandbox convergence failed (account_id=%s, exception_class=%s)", account_id, type(error).__name__)
        _alert(client, "sandbox_sweep_failed", f"account {account_id}: convergence failed ({type(error).__name__})")
        return "failed"


def _confirm_pool(provider, account_id: str, root_ou_set: bool, ou_members: list) -> bool:
    """Re-confirm LIVE that ``account_id`` is a pool account before anything destructive.

    The stored flag can be a fail-closed leftover of a failed tag lookup, and acting on it would
    revoke access on a real account. Confirmed by the pool tag, or by membership of the ISB OU when
    the root OU key is set. A lookup error confirms nothing. ``ou_members`` caches the OU listing for
    the pass (None after a failed listing).
    """
    try:
        if provider.account_has_pool_tag(account_id):
            return True
    except Exception as error:
        logger.error(
            "Sandbox pool tag confirmation failed (account_id=%s, exception_class=%s)", account_id, type(error).__name__
        )
    if not root_ou_set:
        return False
    if not ou_members:
        try:
            ou_members.append(frozenset(provider.list_pool_account_ids(get_config_value(ROOT_OU_KEY))))
        except Exception as error:
            logger.error("Sandbox OU confirmation failed (exception_class=%s)", type(error).__name__)
            ou_members.append(None)
    return ou_members[0] is not None and account_id in ou_members[0]


def _lease_ids_to_converge() -> list[str]:
    """Every lease the status index lists as open, plus every lease with an undelivered notice (terminal ones
    included). Each locator is paged to a ``None`` cursor: a short or empty page proves nothing. Ids only: the
    index is eventually consistent, and every lease is re-read before it is routed."""
    ids: set[str] = set()
    for status in sorted(sandbox_lease_store.OPEN_STATUSES):
        start_key = None
        while True:
            page, start_key = sandbox_lease_store.leases_by_status(status, start_key=start_key)
            ids.update(lease["lease_id"] for lease in page if lease.get("lease_id"))
            if start_key is None:
                break
    start_key = None
    while True:
        page, start_key = sandbox_lease_store.leases_with_pending_notices(start_key=start_key)
        ids.update(lease["lease_id"] for lease in page if lease.get("lease_id"))
        if start_key is None:
            break
    return sorted(ids)


def flag_isb_unconfigured(client, error: IsbError, moment: datetime) -> None:
    """The ISB client cannot be built: mark the lane (``request_lease`` reads it) and alert ops once an hour across
    every lease. Never raises: the caller leaves its work for the next pass either way."""
    try:
        first = sandbox_lease_store.note_isb_unavailable(now=moment)
    except Exception as failure:  # noqa: BLE001 -- a marker that cannot be written must not hide the alert
        logger.error("Could not record the ISB availability marker (exception_class=%s)", type(failure).__name__)
        first = True
    if first and client is not None:
        try:
            _alert(
                client,
                "sandbox_isb_unconfigured",
                f"The ISB client is not usable (code={error.code}, detail={error.detail!r}). Check "
                "isb_api_url, isb_m2m_role_arn, isb_lease_template_id, that the SSM ExternalId parameter is set "
                "(not the REPLACE_ME placeholder) and that the ISB role can be assumed. New sandbox requests are "
                "refused until it works again.",
            )
        except Exception as failure:  # noqa: BLE001
            logger.error("Could not alert about the ISB client (exception_class=%s)", type(failure).__name__)


def _terminal_leases_by_id() -> dict[str, dict]:
    """Every ended or failed lease, from the status index (a locator only: the caller re-reads before routing)."""
    found: dict[str, dict] = {}
    for status in sorted(sandbox_lease_store.TERMINAL_STATUSES):
        start_key = None
        while True:
            page, start_key = sandbox_lease_store.leases_by_status(status, start_key=start_key)
            found.update({lease["lease_id"]: lease for lease in page if lease.get("lease_id")})
            if start_key is None:
                break
    return found


def _late_orphan_lease_ids(isb, client=None) -> list[str]:
    """Terminal bot leases for which ISB holds a tagged lease the bot has not recorded (R5-7, F5).

    ISB is listed ONCE for the whole pass (the correlation tag is in each lease's comments), never once per lease.
    A list failure, or an ISB that is not configured, only logs: late discoveries are a safety net, and the next
    pass looks again.
    """
    if isb is None:
        # The pass runs every 15 minutes whether or not any lease exists, so it is what keeps the ISB-availability
        # marker fresh while the client cannot be built; a successful listing below is what ends it.
        try:
            isb = IsbClient.from_config()
        except IsbError as error:
            logger.error("Could not build the ISB client for late orphans (code=%s)", error.code)
            flag_isb_unconfigured(client, error, datetime.now(UTC))
            return []
        except Exception as error:
            logger.error("Could not build the ISB client for late orphans (exception_class=%s)", type(error).__name__)
            return []
    try:
        listed = isb.list_leases()
    except Exception as error:
        logger.error("Could not list ISB leases for late orphans (exception_class=%s)", type(error).__name__)
        return []
    # A listing that came back proves the credentials (a client that merely BUILT proves nothing): end the refusal.
    try:
        sandbox_lease_store.clear_isb_unavailable()
    except Exception as error:
        logger.warning("Could not clear the ISB availability marker (exception_class=%s)", type(error).__name__)
    tagged: dict[str, list[str]] = {}
    for item in listed:
        tag = item.get("correlation") or ""
        if tag.startswith(CORRELATION_PREFIX):
            tagged.setdefault(tag[len(CORRELATION_PREFIX) :], []).append(item["isb_lease_id"])
    if not tagged:
        return []
    terminal = _terminal_leases_by_id()
    late = []
    for lease_id, isb_lease_ids in sorted(tagged.items()):
        lease = terminal.get(lease_id)
        if lease is None:
            continue
        known = set(lease.get("orphan_isb_lease_ids") or []) | {lease.get("isb_lease_id")}
        if any(isb_lease_id not in known for isb_lease_id in isb_lease_ids):
            late.append(lease_id)
    return late


def _enqueue_pass(client, pool_ids: list[str], counts: dict, pass_index: int | None = None, isb=None) -> None:
    """The dispatcher: enqueue only. Raises ``QueueDisabled`` when the queue switch turns out to be off.

    One failing message never stops the others (``Transient`` from SQS, or one unreadable lease): the count is
    alerted once at the end and the next pass retries every unit of work, because the work is derived from
    durable state, never from this pass having delivered it.
    """
    enqueue = work_hook.enqueuer()
    if enqueue is None:
        # Fail closed: nothing registered means no way to queue, and the inline pass is not a fallback for that.
        raise RuntimeError("no sandbox work enqueuer registered")
    enqueued = {"accounts": 0, "leases": 0, "marked_rows": 0}
    failed = 0

    def send(action: str, payload: dict, group: str, kind: str) -> None:
        nonlocal failed
        try:
            enqueue(action, payload, group=group)
        except Transient:
            failed += 1
            return
        enqueued[kind] += 1

    for account_id in pool_ids:
        send(CONVERGE_ACCOUNT_ACTION, {"account_id": account_id}, f"{ACCOUNT_GROUP_PREFIX}{account_id}", "accounts")

    routed: set[str] = set()
    for lease_id in _lease_ids_to_converge():
        try:
            lease = sandbox_lease_store.get_lease(lease_id)
            if lease is None:
                continue
            group = work_hook.group_for_lease(lease)
        except Exception as error:
            failed += 1
            logger.error(
                "Sandbox lease routing failed (lease_id=%s, exception_class=%s)", lease_id, type(error).__name__
            )
            continue
        send(CONVERGE_LEASE_ACTION, {"lease_id": lease_id}, group, "leases")
        routed.add(lease_id)

    # Late orphans (R5-7): a terminal lease whose ISB side gained a tagged lease is converged once more, in the
    # group that owns it, which alerts and records the orphan.
    for lease_id in _late_orphan_lease_ids(isb, client):
        if lease_id in routed:
            continue
        try:
            lease = sandbox_lease_store.get_lease(lease_id)
            group = work_hook.group_for_lease(lease) if lease is not None else None
        except Exception as error:
            failed += 1
            logger.error(
                "Sandbox lease routing failed (lease_id=%s, exception_class=%s)", lease_id, type(error).__name__
            )
            continue
        if group is not None:
            send(CONVERGE_LEASE_ACTION, {"lease_id": lease_id}, group, "leases")

    # Marked rows are not pool-filtered: a marked normal-account expiry is retried too.
    rotate = current_pass_index() if pass_index is None else pass_index
    for row in ownership.rows_with_retire_marker(
        limit=MARKED_ROWS_PER_PASS, max_pages=MARKED_WALK_MAX_PAGES, rotate=rotate
    ):
        if row.account_id:
            send(
                RETIRE_MARKED_ACTION,
                {"request_id": row.request_id},
                f"{ACCOUNT_GROUP_PREFIX}{row.account_id}",
                "marked_rows",
            )

    counts["enqueued"] = enqueued
    if failed:
        _alert(
            client,
            "sandbox_check_incomplete",
            f"{failed} sandbox work message(s) could not be enqueued this pass; the next pass retries them",
        )


def _alert_pending_markers(client) -> None:
    """The queue is disabled, so nothing retries a retire marker (R5-24): count them and say so, once per pass.

    Reads only the access-requests marker index (bounded), never the accounts table (R5-18/R5-22). A count that
    cannot be read is logged and skipped: it must never fail the inline pass it is attached to.
    """
    try:
        pending = ownership.rows_with_retire_marker(limit=MARKED_ROWS_PER_PASS, max_pages=MARKED_WALK_MAX_PAGES)
    except Exception as error:
        logger.error("Could not count sandbox retire markers (exception_class=%s)", type(error).__name__)
        return
    if pending:
        capped = "+" if len(pending) >= MARKED_ROWS_PER_PASS else ""
        _alert(
            client,
            "sandbox_marked_rows_pending",
            f"{len(pending)}{capped} request(s) carry a sandbox retire marker and the work queue is disabled; "
            "nothing is retrying them. Re-enable the queue.",
        )


def _dispatch_without_accounts(client, counts: dict, pass_index: int | None = None, isb=None) -> dict:
    """The lease and marked-row work of a pass that has no confirmed pool account to dispatch (inert, or the AWS
    provider is unavailable): the queue path still enqueues it, the disabled path has nothing more to do."""
    if work_hook.queue_enabled():
        try:
            _enqueue_pass(client, [], counts, pass_index, isb)
        except QueueDisabled:
            _alert_pending_markers(client)
    else:
        _alert_pending_markers(client)
    return counts


def run_convergence(
    *,
    client,
    clock=time.monotonic,
    wait_budget_seconds: float = WAIT_BUDGET_SECONDS,
    pass_index: int | None = None,
    isb=None,
) -> dict:
    """One convergence pass over every account marked ``sandbox_pool``.

    Inert (zeros, no provider call) only when ``sandbox_pool_root_ou_id`` is unset AND no row is marked.
    Destructive steps (revoking grants, deleting assignments) run only on rows that are both marked and
    ``pool_checked`` AND re-confirmed live; every other marked row is skipped with one alert per pass.

    With the work queue enabled this only ENQUEUES (see the module docstring); the first ``QueueDisabled``
    switches the whole pass to Plan 1's inline path below, and lease work is then skipped with an ERROR log.
    ``accounts`` counts the confirmed accounts, not the ones converged: the per-account outcome is the
    ``clean=`` log line. The time budget is charged from the start of the pass but only ever stops the
    convergence loop; revoking the bot's own grants is never cut short.
    """
    # The budget covers the whole pass, grant sweep included: it is sized against the Lambda timeout.
    deadline = clock() + wait_budget_seconds
    mode = "enforce" if get_config_value(MODE_KEY) == "enforce" else "report"
    counts = {"accounts": 0, "grants_revoked": 0, "stray_found": 0, "stray_deleted": 0, "mode": mode}
    marked = [row for row in get_accounts_by_provider("aws") if row.get("sandbox_pool") is True]
    root_ou_set = bool(get_config_value(ROOT_OU_KEY))
    if not root_ou_set and not marked:
        return _dispatch_without_accounts(client, counts, pass_index, isb)

    if not root_ou_set:
        _alert(client, "sandbox_check_incomplete", "root OU unset; converging known pool accounts only")
    keep = KeepList(get_config_value(KEEP_ARNS_KEY))
    if mode == "enforce" and (keep.empty or keep.invalid):
        detail = "keep list invalid; enforce refused" if keep.invalid else "keep list empty; enforce refused"
        _alert(client, "sandbox_check_incomplete", detail)
        mode = counts["mode"] = "report"
    enforce = mode == "enforce"

    skipped = sorted({str(row["account_id"]) for row in marked if row.get("pool_checked") is not True})
    pool_ids = sorted({str(row["account_id"]) for row in marked if row.get("pool_checked") is True})
    if pool_ids:
        try:
            provider = get_provider("aws")
        except Exception as error:
            logger.error("Sandbox convergence has no AWS provider (exception_class=%s)", type(error).__name__)
            _alert(client, "sandbox_check_incomplete", "convergence skipped: AWS provider unavailable")
            return _dispatch_without_accounts(client, counts, pass_index, isb)
        ou_members: list = []
        confirmed = []
        for account_id in pool_ids:
            if _confirm_pool(provider, account_id, root_ou_set, ou_members):
                confirmed.append(account_id)
            else:
                skipped.append(account_id)
        pool_ids = confirmed
    if skipped:
        _alert(
            client,
            "sandbox_check_incomplete",
            f"{len(skipped)} flagged account(s) skipped, pool classification not confirmed "
            f"(first: {', '.join(sorted(skipped)[:5])})",
        )
    counts["accounts"] = len(pool_ids)

    if work_hook.queue_enabled():
        try:
            _enqueue_pass(client, pool_ids, counts, pass_index, isb)
            return counts
        except QueueDisabled:
            pass
    logger.error("Sandbox lease and marked-row work is skipped: the work queue is disabled; running the inline pass")
    _alert_pending_markers(client)

    # Grants first, for every account, so a long wait on one account cannot delay revoking the rest.
    for account_id in pool_ids:
        try:
            swept = sweep_account_grants(account_id, client=client, reason=IDLE_REASON)
        except Exception as error:
            logger.error(
                "Sandbox grant sweep failed (account_id=%s, exception_class=%s)", account_id, type(error).__name__
            )
            _alert(client, "sandbox_sweep_failed", f"account {account_id}: grant sweep failed")
            continue
        counts["grants_revoked"] += swept["revoked"]

    # Rotate the starting account each pass so one stuck account cannot always spend the budget first.
    # Grants above were swept for every account regardless of this order.
    if pool_ids:
        offset = (current_pass_index() if pass_index is None else pass_index) % len(pool_ids)
        pool_ids = pool_ids[offset:] + pool_ids[:offset]
    not_converged = []
    for index, account_id in enumerate(pool_ids):
        if clock() >= deadline:
            not_converged = pool_ids[index:]
            break
        outcome = _converge_account(
            provider,
            account_id,
            enforce=enforce,
            mode=mode,
            keep=keep,
            client=client,
            deadline=deadline,
            clock=clock,
            counts=counts,
        )
        if outcome == "budget":
            not_converged = pool_ids[index:]
            break
        logger.info("Sandbox convergence (account_id=%s clean=%s why=%s)", account_id, outcome == "clean", outcome)
    for account_id in not_converged:
        logger.info("Sandbox convergence (account_id=%s clean=False why=budget)", account_id)
    if not_converged:
        _alert(
            client,
            "sandbox_check_incomplete",
            f"convergence time budget spent; {len(not_converged)} account(s) not converged this pass "
            f"(first: {', '.join(not_converged[:3])})",
        )
    return counts
