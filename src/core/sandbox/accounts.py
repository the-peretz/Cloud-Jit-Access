"""Make one sandbox pool account's Identity Center state match its lease (Plan 2 Task 5b; spec R3/R4, F2, G3, H2).

:func:`converge_account` is the ONLY code that does that, and it runs only inside the account's message group
(``account#<id>``): the work-queue consumer, ``activate`` (5c, inline inside its own account-group message) or the
queue-disabled inline pass in ``sandbox_sweep`` (Plan 1's behaviour, unchanged, which does not call this).
Everything else only enqueues.

The target is recomputed from the lease the account pointer names (a consistent read), never from an event:

* **open** only when that lease is ``active`` with a future ``expires_at``;
* **closed** otherwise: ``activating``, ``frozen``, terminal, or no lease at all.

Closed, the bot's own grants are revoked (each grantee gets one DM), the role catalog is emptied, and every
assignment that is not on the keep list is stray. Open, the role catalog is the pool roles and an assignment is
valid when it is on the keep list or a request of the CURRENT lease owns it (``ownership.owns_assignment``, the
only copy of that rule); everything else is stray, including a pool-role USER assignment left by an earlier lease.
Requests of an older lease are ended through ``retire_request``, which retires a row locally when a current-lease
row owns the same pair, and an expired row is retired, never kept, never recreated. A settled, owned row whose
assignment is missing gets it recreated with its snapshot ids; the row itself is never written, so its expiry and
its revocation schedule are exactly what they were (recovery never mints a new duration).

Every row is re-read with a consistent read immediately before a destructive or restorative call: the GSI that
locates rows is eventually consistent and only ever LOCATES candidates. The assignment listing is taken BEFORE the
rows are located, so a grant whose assignment is already visible has its row visible too (a grant that races this
pass and loses is recreated by the next one: the row is settled and owned). Deleting is gated by the enforcement
switch (``sandbox_idle_check_mode``, or the ``enforce`` argument); revoking the bot's own grants, retiring rows
and recreating owned access are not, exactly as in Plan 1 where the grant sweep ignored the mode.

A row stuck IN FLIGHT for more than 30 minutes owns nothing (R5-5): its pair is stray, and once that pair is gone
from the provider a ``processing`` row is moved ``processing -> failed`` (conditionally, once) with one audit entry
and one ops alert. In report mode nothing is closed while its access is still live.
"""

import logging
import time
from datetime import UTC, datetime, timedelta

from src.core import audit
from src.core.audit import SYSTEM_ACTOR
from src.core.sandbox import ownership
from src.core.sandbox.ownership import IN_FLIGHT, IN_FLIGHT_WINDOW, SETTLED, lease_is_open, owns_assignment
from src.core.sandbox.retire import retire_marked_row, retire_request
from src.services import sandbox_lease_store
from src.services.dynamo import (
    claim_row_alert,
    close_account_available_roles,
    get_access_request,
    get_account,
    get_config_value,
    set_pool_account_available_roles,
    transition_processing_request,
)
from src.services.ops_notify import notify_operators
from src.services.providers import get_provider
from src.services.sandbox_sweep import (
    IDLE_REASON,
    KEEP_ARNS_KEY,
    MODE_KEY,
    ROOT_OU_KEY,
    WAIT_BUDGET_SECONDS,
    KeepList,
    _confirm_pool,
    sweep_account_grants,
)
from src.services.sync import pool_roles_catalog

logger = logging.getLogger(__name__)

STALE_PROCESSING_CODE = "sandbox_stale_processing"
# A human phrase: it goes into the grantee's one "access ended" DM.
EXPIRED_REASON = "its approved time ended"
#: The same bound ``ownership.owns_assignment`` uses for a start time in the future (clock skew).
_START_SKEW = timedelta(minutes=1)


def _alert(client, reason: str, detail: str) -> None:
    notify_operators(client, reason=reason, detail=detail)


def _alert_row_once_an_hour(client, row, kind: str, reason: str, detail: str, now: datetime) -> None:
    """Alert about a row at most once per hour (the pass runs every 15 minutes). A claim that cannot be written
    alerts anyway: failing loud beats failing silent."""
    try:
        first = claim_row_alert(row.request_id, kind=kind, now=now)
    except Exception as error:
        logger.error("Could not record a stale-row alert claim (exception_class=%s)", type(error).__name__)
        first = True
    if first:
        _alert(client, reason, detail)


def _pair(row) -> tuple[str, str] | None:
    principal, permission = row.provider_principal_id, row.provider_permission_id
    if isinstance(principal, str) and principal and isinstance(permission, str) and permission:
        return principal, permission
    return None


def is_stale_in_flight(row, now: datetime) -> bool:
    """An in-flight row that no longer owns anything: no usable start time, or one older than the window."""
    started = ownership.parse_instant(row.grant_started_at)
    return started is None or not (now - IN_FLIGHT_WINDOW <= started <= now + _START_SKEW)


def fail_stale_processing_row(row, *, client, assignment_kept: bool = False) -> bool:
    """Close a ``processing`` row past the in-flight window: ``processing -> failed`` once (R5-5).

    Fenced on the row's own ``processing_attempt_id`` and on the status still being ``processing``, so a grant
    that completes first wins and nothing is closed twice. True only when THIS call made the transition: the
    audit entry and the one ops alert are written then and never again, so a row neither re-alerts every pass
    nor stays stuck. A grant that completes after the row was failed is refused by the grant gate and the
    post-assign recheck. ``assignment_kept`` says the pair stays on the account because another current request
    owns it; the alert then does not claim anything was removed.
    """
    if row.status != "processing" or not row.processing_attempt_id:
        return False
    if not transition_processing_request(row.request_id, attempt_id=row.processing_attempt_id, status="failed"):
        return False
    audit.emit(
        "sandbox.stale_processing_failed",
        SYSTEM_ACTOR,
        "system",
        provider=row.cloud_provider,
        request_id=row.request_id,
        details={
            "account_id": row.account_id,
            "error_code": STALE_PROCESSING_CODE,
            "grant_started_at": row.grant_started_at,
        },
    )
    _alert(
        client,
        "sandbox_check_incomplete",
        f"request {row.request_id} on sandbox pool account {row.account_id} was still processing after "
        f"{int(IN_FLIGHT_WINDOW.total_seconds() // 60)} minutes ({STALE_PROCESSING_CODE}) and was closed as failed. "
        + (
            "Its assignment was left in place because another current request owns the same one."
            if assignment_kept
            else "It owns no assignment on the account now (any it had was removed)."
        ),
    )
    return True


def _open_roles(account_id: str) -> bool:
    roles = pool_roles_catalog()
    row = get_account(account_id, consistent=True)
    if row is None:
        logger.warning("Sandbox account has no catalog row; roles not written (account_id=%s)", account_id)
        return False
    set_pool_account_available_roles(account_id, roles)
    return row.get("available_roles") != roles


def _close_roles(account_id: str) -> bool:
    row = get_account(account_id, consistent=True)
    close_account_available_roles(account_id)
    return bool(row and row.get("available_roles"))


class _Pass:
    """The state of one convergence pass over one account."""

    def __init__(self, account_id, *, client, provider, keep, enforce, lease, is_open, moment, deadline):
        self.account_id = account_id
        self.client = client
        self.provider = provider
        self.keep = keep
        self.enforce = enforce
        self.lease = lease
        self.is_open = is_open
        self.moment = moment
        self.deadline = deadline
        self.problems = 0
        self.rows_ended = 0
        self.recreated = 0

    # --- ownership, always from consistent reads ---------------------------------------------------

    def owner_of(self, assignment: dict, located) -> str | None:
        """The request id of a current-lease row that owns this assignment, or None. Re-reads each candidate."""
        if not self.is_open or assignment["principal_type"] != "USER":
            return None
        pair = (assignment["principal_id"], assignment["permission_set_arn"])
        for row in located:
            # A located row whose provider ids the index has not caught up with yet is a candidate too: the
            # ids are persisted before the assign, so a live assignment may already be its.
            if _pair(row) not in (pair, None):
                continue
            confirmed = get_access_request(row.request_id, consistent=True)
            if (
                confirmed is not None
                and _pair(confirmed) == pair
                and owns_assignment(confirmed, self.lease, self.moment)
            ):
                return confirmed.request_id
        return None

    def classify(self, listing: list[dict], located) -> list[dict]:
        return [a for a in listing if not self.keep.keeps(a) and self.owner_of(a, located) is None]

    # --- rows ----------------------------------------------------------------------------------------

    def retire_marked_rows(self, located_rows) -> int:
        """Both targets, first: end every settled row that already carries a retire marker, with the attribution it
        was marked with (R5-13): a fired schedule ends ``expired``, an admin or SCIM revoke keeps its actor. Without
        this the close would rewrite it as the sweep's own revoke, and a scheduled expiry racing the close is the
        normal case (Task 2 clamps a grant to the lease end)."""
        ended = 0
        for located in located_rows:
            if located.status not in SETTLED or not located.retire_requested_at:
                continue
            outcome = self._retire(
                located.request_id,
                lambda request_id: retire_marked_row(request_id, client=self.client, now=self.moment),
            )
            ended += 1 if outcome in ("revoked", "retired_local") else 0
        return ended

    def _retire(self, request_id: str, run) -> str | None:
        """Run one row's retire; a failure is alerted and counted, never stops the pass (the next pass retries)."""
        try:
            return run(request_id)
        except Exception as error:
            self.problems += 1
            logger.error(
                "Sandbox row retire failed (account_id=%s, request_id=%s, exception_class=%s)",
                self.account_id,
                request_id,
                type(error).__name__,
            )
            _alert(self.client, "sandbox_sweep_failed", f"account {self.account_id}, request {request_id}")
            return None

    def retire_stale_and_expired_rows(self, located_rows) -> int:
        """Open target: end settled rows of an older lease, and settled current-lease rows past their expiry."""
        ended = 0
        for located in located_rows:
            if located.status not in SETTLED:
                continue
            row = get_access_request(located.request_id, consistent=True)
            if row is None or row.status not in SETTLED:
                continue
            if row.retire_requested_at:
                continue  # marked: retire_marked_rows owns it (with its attribution) and already tried
            if row.sandbox_lease_id != self.lease["lease_id"]:
                kwargs = {}
            else:
                deadline = ownership.parse_instant(row.expires_at)
                if deadline is not None and deadline > self.moment:
                    continue
                kwargs = {"final_status": "expired", "reason": EXPIRED_REASON}
            outcome = self._retire(
                row.request_id,
                lambda request_id, kwargs=kwargs: retire_request(
                    request_id, client=self.client, now=self.moment, **kwargs
                ),
            )
            if outcome in ("revoked", "retired_local"):
                ended += 1
        return ended

    def recreate_missing(self, listing: list[dict], located) -> int:
        """Restore the assignment of every settled, owned row whose pair is missing. Never writes the row."""
        present = {(a["principal_id"], a["permission_set_arn"]) for a in listing if a["principal_type"] == "USER"}
        recreated = 0
        for candidate in located:
            if candidate.status not in SETTLED or _pair(candidate) is None or _pair(candidate) in present:
                continue
            row = get_access_request(candidate.request_id, consistent=True)
            if (
                row is None
                or row.status not in SETTLED
                or row.retire_requested_at  # being ended: the marked-row retry owns it
                or _pair(row) is None
                or _pair(row) in present
                or not owns_assignment(row, self.lease, self.moment)
            ):
                continue
            principal, permission_id = _pair(row)
            try:
                result = self.provider.assign_role(
                    row.user_email,
                    self.account_id,
                    row.permission,
                    provider_principal_id=principal,
                    provider_permission_id=permission_id,
                )
                ok = isinstance(result, dict) and result.get("success") is True
            except Exception as error:
                ok = False
                logger.error(
                    "Sandbox recreate failed (account_id=%s, request_id=%s, exception_class=%s)",
                    self.account_id,
                    row.request_id,
                    type(error).__name__,
                )
            if ok:
                recreated += 1
                present.add((principal, permission_id))
            else:
                self.problems += 1
                _alert(self.client, "sandbox_sweep_failed", f"account {self.account_id}, request {row.request_id}")
        return recreated

    # --- strays --------------------------------------------------------------------------------------

    def delete_strays(self, strays: list[dict], located) -> tuple[int, bool]:
        """Delete, wait for completion. Returns (deleted, budget_spent). Re-reads ownership before each delete."""
        deleted = 0
        pending: list[str] = []
        for stray in strays:
            if time.monotonic() >= self.deadline:
                return deleted, True
            if self.owner_of(stray, located) is not None:
                continue  # a row came to own it since the listing
            response = self.provider.delete_account_assignment_raw(
                self.account_id, stray["permission_set_arn"], stray["principal_type"], stray["principal_id"]
            )
            if not response.get("success"):
                self.problems += 1
            elif response.get("request_id"):
                pending.append(response["request_id"])
            else:
                deleted += 1
        for request_id in pending:
            if time.monotonic() >= self.deadline:
                return deleted, True
            if self.provider.wait_assignment_deletion(request_id, deadline=self.deadline, clock=time.monotonic):
                deleted += 1
            elif time.monotonic() >= self.deadline:
                return deleted, True
            else:
                self.problems += 1
        return deleted, False

    def _owned_by_another(self, row, pair: tuple[str, str], located) -> bool:
        others = [other for other in located if other.request_id != row.request_id]
        assignment = {"principal_type": "USER", "principal_id": pair[0], "permission_set_arn": pair[1]}
        return self.owner_of(assignment, others) is not None

    def close_stale_in_flight_rows(self, final_listing: list[dict], located) -> None:
        """R5-5 and the ledger hand-off: an in-flight row past the window owns nothing."""
        live_pairs = {
            (a["principal_id"], a["permission_set_arn"]) for a in final_listing if a["principal_type"] == "USER"
        }
        for candidate in located:
            if candidate.status not in IN_FLIGHT:
                continue
            row = get_access_request(candidate.request_id, consistent=True)
            if row is None or row.status not in IN_FLIGHT or not is_stale_in_flight(row, self.moment):
                continue
            if row.status != "processing":
                self.problems += 1
                _alert_row_once_an_hour(
                    self.client,
                    row,
                    "stale_in_flight",
                    "sandbox_sweep_failed",
                    f"request {row.request_id} on account {self.account_id}: stale {row.status} row owns nothing "
                    "and was left as it is",
                    self.moment,
                )
                continue
            if not self.enforce:
                _alert_row_once_an_hour(
                    self.client,
                    row,
                    "stale_processing",
                    "sandbox_check_incomplete",
                    f"request {row.request_id} on account {self.account_id} has been processing past the "
                    "in-flight window; report mode closes nothing",
                    self.moment,
                )
                continue
            pair = _pair(row)
            kept = pair is not None and pair in live_pairs
            if kept and not self._owned_by_another(row, pair, located):
                continue  # its assignment is still live (a failed delete): never fail a row with live access
            fail_stale_processing_row(row, client=self.client, assignment_kept=kept)


def converge_account(account_id: str, *, client, enforce: bool | None = None, now: datetime | None = None) -> dict:
    """Converge one pool account to its lease. Runs only in the ``account#<account_id>`` group.

    Returns ``{"mode", "clean", "grants_revoked", "stray_found", "stray_deleted", "roles_changed"}``;
    ``clean`` is True only when nothing is left that should not be there. An unconfirmed account gets one
    ``sandbox_check_incomplete`` alert and no destructive call. ``enforce=None`` follows
    ``sandbox_idle_check_mode``; ``activate`` passes True. Exceptions propagate (the consumer alerts and acks;
    the next pass retries); only per-item failures are alerted and counted here.
    """
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    wants_enforce = (get_config_value(MODE_KEY) == "enforce") if enforce is None else bool(enforce)
    result = {
        "mode": "enforce" if wants_enforce else "report",
        "clean": False,
        "grants_revoked": 0,
        "stray_found": 0,
        "stray_deleted": 0,
        "roles_changed": False,
    }
    keep = KeepList(get_config_value(KEEP_ARNS_KEY))
    if wants_enforce and (keep.empty or keep.invalid):
        # Not alerted per account: the dispatcher alerts once per pass (sandbox_sweep.run_convergence).
        logger.error(
            "Sandbox keep list %s; enforce refused for this account (account_id=%s)",
            "invalid" if keep.invalid else "empty",
            account_id,
        )
        wants_enforce = False
        result["mode"] = "report"

    provider = get_provider("aws")
    if not _confirm_pool(provider, account_id, bool(get_config_value(ROOT_OU_KEY)), []):
        _alert(
            client,
            "sandbox_check_incomplete",
            f"account {account_id}: pool classification not confirmed; convergence skipped",
        )
        return result

    lease = sandbox_lease_store.current_lease_for_account(account_id)
    is_open = lease_is_open(lease, moment)
    state = _Pass(
        account_id,
        client=client,
        provider=provider,
        keep=keep,
        enforce=wants_enforce,
        lease=lease,
        is_open=is_open,
        moment=moment,
        deadline=time.monotonic() + WAIT_BUDGET_SECONDS,
    )

    # List first, then locate the rows ONCE (the locator walks every SETTLED and IN_FLIGHT partition): an
    # assignment already visible has its row visible too. The located rows are only candidates; every decision
    # below re-reads a row consistently.
    listing = provider.list_account_assignments_all(account_id)
    located = ownership.pool_rows_for_account(account_id)

    if is_open:
        result["roles_changed"] = _open_roles(account_id)
        state.rows_ended = state.retire_marked_rows(located) + state.retire_stale_and_expired_rows(located)
    else:
        result["roles_changed"] = _close_roles(account_id)
        state.rows_ended = state.retire_marked_rows(located)
        swept = sweep_account_grants(account_id, client=client, reason=IDLE_REASON)
        result["grants_revoked"] = swept["revoked"]
        state.problems += swept["failed"]
    if state.rows_ended or result["grants_revoked"]:
        # Rows were retired (assignments revoked at the provider): judge the strays on what it holds NOW. A grant
        # is not serialised into this group, so one can land during the retire phase: re-LOCATE after the new
        # listing (list first, then locate), or its new assignment would have no candidate row and look stray.
        listing = provider.list_account_assignments_all(account_id)
        located = ownership.pool_rows_for_account(account_id)

    if is_open:
        state.recreated = state.recreate_missing(listing, located)

    strays = state.classify(listing, located)
    result["stray_found"] = len(strays)
    budget_spent = False
    if strays:
        _alert(
            client,
            "sandbox_stray_assignment",
            f"account {account_id}: {len(strays)} stray assignment(s), mode {result['mode']}",
        )
        if wants_enforce:
            result["stray_deleted"], budget_spent = state.delete_strays(strays, located)

    final_listing = provider.list_account_assignments_all(account_id) if wants_enforce and strays else listing
    remaining = state.classify(final_listing, located)
    state.close_stale_in_flight_rows(final_listing, located)

    if wants_enforce and strays and (state.problems or remaining or budget_spent):
        _alert(
            client,
            "sandbox_sweep_failed",
            f"account {account_id}: {state.problems} deletion(s) failed or timed out, "
            f"{len(remaining)} stray assignment(s) remain",
        )
    if budget_spent:
        _alert(client, "sandbox_check_incomplete", f"account {account_id}: time budget spent; convergence incomplete")

    result["grants_revoked"] += state.rows_ended
    result["clean"] = not remaining and not state.problems and not budget_spent
    if result["grants_revoked"] or result["stray_deleted"] or state.recreated:
        audit.emit(
            "sandbox.grants_swept",
            SYSTEM_ACTOR,
            "system",
            provider="aws",
            details={
                "account_id": account_id,
                "mode": result["mode"],
                "target": "open" if is_open else "closed",
                "revoked": result["grants_revoked"],
                "stray_found": result["stray_found"],
                "stray_deleted": result["stray_deleted"],
                "recreated": state.recreated,
            },
        )
    logger.info(
        "Sandbox account converged (account_id=%s target=%s mode=%s clean=%s)",
        account_id,
        "open" if is_open else "closed",
        result["mode"],
        result["clean"],
    )
    return result
