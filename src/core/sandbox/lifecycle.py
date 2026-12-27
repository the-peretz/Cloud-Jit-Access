"""The AWS sandbox lease lifecycle (Plan 2 Task 5c; spec R2, R6, R7, F3, F5, G1-G3, H1, ruling 24).

These functions run ONLY inside a message group of the sandbox work queue: ``lease#<id>`` while a lease has no
account, ``account#<id>`` after (``work_hook.group_for_lease``), handed to them by ``dispatch.LEASE_HANDLERS``.
Nothing here is called from an api route, and nothing here is flag-gated: ``sandbox.leases`` gates only the
ACCEPTANCE of new requests and extensions (R11), so accepted work, convergence and notices keep running when it is
off.

* :func:`provision` posts to ISB at most once. ``RequestLease`` is not idempotent, so every ambiguous outcome is
  resolved by correlation (the ``cab-lease:<id>`` tag), never by posting again.
* :func:`converge_lease` is the ONLY place a lease's status changes after ``provisioning``. It reads the lease
  (consistent) and ISB (``GetLease`` is authoritative), then applies the reconcile table with conditional
  ``claim``/``finish`` calls that name exactly the status that was read, so a lost condition means stop and a
  stale observation can never commit. In a ``lease#`` group it only finds ISB's lease, hands the account over
  (the write-once ``account_id`` is the LAST state change a lease group ever makes) and ends leases that never got
  one. In an ``account#`` group it runs the whole table, activates inline and converges the account.
* :func:`activate` opens an account for a lease, exclusively (the account group is the single writer), only after
  the account was cleaned while still closed and no Identity Center deletion is still in flight on it.
* :func:`operator_resolve` is the only way out of an unknown or duplicated provisioning outcome (F5).

ISB ``unavailable`` (a failed ``from_config`` included) is logged and changes nothing: it never raises, because a
redelivery would hold the account group for 1800 s, and the next pass re-enqueues the lease anyway.
"""

import json
import logging
import re
import time
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta

from src.core import audit
from src.core.audit import SYSTEM_ACTOR
from src.core.sandbox import accounts, leases, notices, work_hook
from src.core.sandbox.ownership import parse_instant
from src.core.sandbox.work_hook import ACCOUNT_GROUP_PREFIX, CONVERGE_LEASE_ACTION, LEASE_GROUP_PREFIX
from src.services import sandbox_lease_store as store
from src.services.dynamo import get_account, get_config_value
from src.services.isb_client import CORRELATION_PREFIX, IsbClient, IsbError
from src.services.ops_notify import notify_operators
from src.services.providers import get_provider
from src.services.sandbox_sweep import KEEP_ARNS_KEY, KeepList, flag_isb_unconfigured

logger = logging.getLogger(__name__)

#: Zero ISB leases carry the tag this long after the POST: the outcome is unknown and ops is told (F5).
PROVISIONING_UNKNOWN_AFTER = timedelta(minutes=30)
#: A lease still ``requested`` this long after it was created has lost its provision message (R6).
REQUEUE_AFTER = timedelta(minutes=2)
#: A pending extension is retried at most this often, and at most this many times (R7).
EXTENSION_RETRY_AFTER = timedelta(minutes=2)
MAX_EXTENSION_ATTEMPTS = 3
#: Activation stops before its open pass when the closed pass plus the drain used more than this much of the
#: revoke Lambda's 300 s: the lease stays ``activating`` (access closed) and the next pass retries (R5-28).
ACTIVATION_BUDGET_SECONDS = 150
#: Activation waits this long, polling this often, for Identity Center deletions still running on the account (G2).
DRAIN_POLL_SECONDS = 5
DRAIN_WAIT_SECONDS = 60
#: Organizations tag values are at most 256 characters.
_TAG_VALUE_MAX = 256

_sleep = time.sleep
_monotonic = time.monotonic

#: ISB's ``LeaseId``: base64url, no padding (leases.smithy ``@pattern("^[A-Za-z0-9_-]+$")``).
_ISB_LEASE_ID = re.compile(r"[A-Za-z0-9_-]+")
OPERATOR_OUTCOMES = frozenset({"failed", "adopt"})


# --- small helpers -----------------------------------------------------------------------------------------


def _moment(now: datetime | None) -> datetime:
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    return (now or datetime.now(UTC)).astimezone(UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _alert(client, reason: str, detail: str) -> bool:
    return notify_operators(client, reason=reason, detail=detail)


def _audit(action: str, lease: dict, *, actor: str = SYSTEM_ACTOR, actor_type: str = "system", **details) -> None:
    audit.emit(
        action,
        actor,
        actor_type,
        provider="aws",
        details={"lease_id": lease["lease_id"], "account_id": lease.get("account_id"), **details},
    )


def _isb_client(isb, *, client=None, moment: datetime | None = None):
    """The injected client, else ``IsbClient.from_config()``; None when ISB is not available.

    A failed build is flagged (marker + one hourly ops alert) before it is logged and returned as None: the lease
    stays where it is and the next pass tries again. A build that succeeds proves nothing (a wrong ExternalId builds fine): the marker is cleared only once the
    credentials are proven (``_credentials_ready``).
    """
    if isb is not None:
        return isb
    moment = moment or _moment(None)
    try:
        built = IsbClient.from_config()
    except IsbError as error:
        logger.error("ISB is not available; sandbox lease work is left for the next pass (code=%s)", error.code)
        flag_isb_unconfigured(client, error, moment)
        return None
    return built


def _correlation(lease_id: str) -> str:
    return f"{CORRELATION_PREFIX}{lease_id}"


def _alert_once_an_hour(
    client, lease_id: str, kind: str, reason: str, detail: str, moment: datetime, *, window: timedelta | None = None
) -> None:
    """Alert, at most once per lease, per kind, per hour (the pass runs every 15 minutes), or per ``window``. A
    claim that cannot be written alerts anyway: failing loud beats failing silent."""
    try:
        first = store.claim_alert(lease_id, kind, now=moment, **({"window": window} if window else {}))
    except Exception as error:  # noqa: BLE001
        logger.error("Could not record a lease alert claim (exception_class=%s)", type(error).__name__)
        first = True
    if first:
        _alert(client, reason, detail)


def _report_isb_error(error: IsbError, lease: dict, client, moment: datetime, *, listing: bool = False) -> None:
    """An ISB read failed: ``unknown_status`` and ``not_found`` are alerted (they never fix themselves, so once an
    hour), anything else (``unavailable``, a refusal) is only logged. Nothing is changed in any case.

    ``listing`` says the read was a listing, not this lease's own ``GetLease``: one unmapped status anywhere in ISB
    fails the whole listing, so the alert must not blame the lease it happened to be reading for (M8)."""
    lease_id = lease["lease_id"]
    if error.code == "unknown_status":
        subject = "an ISB lease in the listing" if listing else f"the ISB lease of {lease_id}"
        _alert_once_an_hour(
            client,
            lease_id,
            "unknown_status",
            "sandbox_unknown_isb_status",
            f"lease {lease_id}: {subject} has the status {error.detail!r}, which the bot does not know. "
            "The lease was left untouched and is retried every pass.",
            moment,
        )
    elif error.code == "not_found":
        _alert_once_an_hour(
            client,
            lease_id,
            "isb_not_found",
            "sandbox_check_incomplete",
            f"lease {lease_id}: ISB has no lease with the stored id {lease.get('isb_lease_id')}. "
            "The lease was left untouched; check ISB.",
            moment,
        )
    else:
        logger.warning("ISB read failed; lease left for the next pass (lease_id=%s, code=%s)", lease_id, error.code)


# --- provision (R6) ----------------------------------------------------------------------------------------


def _template_id(client, lease_id: str, moment: datetime) -> str | None:
    try:
        template = get_config_value("isb_lease_template_id")
    except Exception as error:  # noqa: BLE001 -- unreadable config is "not configured": claim nothing, say so
        logger.error("Could not read isb_lease_template_id (exception_class=%s)", type(error).__name__)
        template = None
    if not isinstance(template, str) or not template.strip():
        _alert_once_an_hour(
            client,
            lease_id,
            "template_missing",
            "sandbox_check_incomplete",
            "isb_lease_template_id is not configured, so no sandbox lease can be requested from ISB.",
            moment,
        )
        return None
    return template.strip()


def _fail_provisioning(lease_id: str, end_reason: str, *, client, moment: datetime) -> bool:
    """A definite refusal: ``finish(provisioning -> failed)``, audit, and the notices right after it."""
    if not store.finish(lease_id, from_statuses={"provisioning"}, to_status="failed", end_reason=end_reason):
        return False
    fresh = store.get_lease(lease_id)
    _audit("sandbox.lease_failed", fresh, end_reason=end_reason)
    notices.evaluate(fresh, client=client, now=moment)
    return True


def _credentials_ready(lease: dict, isb, client, moment: datetime) -> bool:
    """Fetch the ISB credentials BEFORE the claim and the POST (gap review A G-2).

    A failure here means nothing can have been sent, so the lease stays ``requested`` and the next pass posts: the
    ``requested -> provisioning`` claim means "the POST may have landed" and hands the lease to the operator-only
    recovery path, which a transient STS failure must never trigger. A blip is only logged; one that has outlasted
    ``PROVISIONING_UNKNOWN_AFTER`` since the request is a configuration fault (a wrong ExternalId), flagged exactly
    like an unbuildable client: an hourly ops alert, and new requests refused.
    """
    try:
        isb.ensure_credentials()
    except IsbError as error:
        logger.warning(
            "ISB credentials could not be obtained; nothing was claimed or sent (lease_id=%s, code=%s)",
            lease["lease_id"],
            error.code,
        )
        created = parse_instant(lease.get("created_at"))
        if created is not None and moment - created > PROVISIONING_UNKNOWN_AFTER:
            flag_isb_unconfigured(client, error, moment)
        return False
    try:
        store.clear_isb_unavailable()  # the credentials are proven: the refusal of new requests ends
    except Exception as failure:  # noqa: BLE001 -- the marker lapses on its own
        logger.warning("Could not clear the ISB availability marker (exception_class=%s)", type(failure).__name__)
    return True


def provision(lease_id: str, *, client, isb=None, now: datetime | None = None) -> None:
    """Fetch the ISB credentials, claim ``requested -> provisioning`` and post to ISB exactly once (R6).

    Runs only from the ``lease#<id>`` group. Losing the claim is a duplicate delivery: return. A definite refusal
    fails the lease; every ambiguous outcome (``unavailable``, ``unknown_status``, a crash) leaves it
    ``provisioning`` and NEVER posts again: convergence links the lease by correlation, and ISB's one lease per
    user refuses a second POST server-side anyway.
    """
    moment = _moment(now)
    isb = _isb_client(isb, client=client, moment=moment)
    if isb is None:
        return  # nothing claimed: the next pass re-enqueues the still-requested lease
    lease = store.get_lease(lease_id)
    if lease is None:
        logger.warning("Provision for a lease that does not exist (lease_id=%s)", lease_id)
        return
    template = _template_id(client, lease_id, moment)
    if template is None:
        return
    if not _credentials_ready(lease, isb, client, moment):
        return  # nothing claimed, nothing sent: the next pass tries again
    claimed = store.claim(
        lease_id,
        from_statuses={"requested"},
        to_status="provisioning",
        set_fields={"provision_attempt_id": str(uuid.uuid4()), "provision_attempted_at": _iso(moment)},
    )
    if not claimed:
        return  # a duplicate delivery
    try:
        isb_lease = isb.request_lease(
            user_email=lease["holder_email"], template_id=template, correlation=_correlation(lease_id)
        )
    except IsbError as error:
        if error.code == "pool_empty":
            _fail_provisioning(lease_id, "pool_empty", client=client, moment=moment)
        elif error.code == "rejected":
            _fail_provisioning(lease_id, "provisioning_failed", client=client, moment=moment)
        else:
            logger.warning(
                "ISB provision outcome is ambiguous; the lease stays provisioning (lease_id=%s, code=%s)",
                lease_id,
                error.code,
            )
        return
    store.set_fields(
        lease_id, {"isb_lease_id": isb_lease["isb_lease_id"]}, condition="attribute_not_exists(isb_lease_id)"
    )
    converge_lease(lease_id, group=f"{LEASE_GROUP_PREFIX}{lease_id}", client=client, isb=isb, now=moment)


# --- converge_lease ----------------------------------------------------------------------------------------


def _requeue_provision(lease: dict, moment: datetime) -> None:
    """A lease still ``requested`` after 2 minutes lost its provision message: send it again.

    Best effort: the producer switch may read off on a ``live`` alias that predates the flip, and SQS may fail.
    Either way the lease is still ``requested`` and the next pass re-derives the work from it.
    """
    created = parse_instant(lease.get("created_at"))
    if created is None or moment - created <= REQUEUE_AFTER:
        return
    enqueue = work_hook.enqueuer()
    if enqueue is None:
        logger.error(
            "No sandbox work enqueuer is registered; provision not re-enqueued (lease_id=%s)", lease["lease_id"]
        )
        return
    try:
        enqueue(leases.PROVISION_ACTION, {"lease_id": lease["lease_id"]}, group=work_hook.group_for_lease(lease))
    except Exception as error:  # noqa: BLE001 -- QueueDisabled, Transient: the next pass retries
        logger.warning(
            "Could not re-enqueue provision (lease_id=%s, exception_class=%s)", lease["lease_id"], type(error).__name__
        )


def _record_candidates(lease: dict, matches: list, client, moment: datetime) -> None:
    """Several ISB leases carry this lease's tag: adopt none. The ids go on the lease and the ``ops_orphan``
    notice lists them; the operator picks one (``operator_resolve``) and ends the others in ISB."""
    candidates = sorted(match["isb_lease_id"] for match in matches)
    if lease.get("orphan_candidates") != candidates:
        store.set_fields(lease["lease_id"], {"orphan_candidates": candidates})
    notices.evaluate(store.get_lease(lease["lease_id"]), client=client, now=moment)


def _note_unknown_outcome(lease: dict, client, moment: datetime) -> None:
    """Zero ISB leases carry the tag, or the correlation listing cannot be read. Over 30 minutes after the POST that
    is an unknown outcome: the lease is NOT failed or released (ISB may still create it); ops is told once and only
    an operator releases it."""
    attempted = parse_instant(lease.get("provision_attempted_at"))
    if attempted is None or moment - attempted <= PROVISIONING_UNKNOWN_AFTER:
        return
    if not lease.get("outcome_unknown_at"):
        store.set_fields(
            lease["lease_id"],
            {"outcome_unknown_at": _iso(moment)},
            condition="attribute_not_exists(outcome_unknown_at)",
        )
    notices.evaluate(store.get_lease(lease["lease_id"]), client=client, now=moment)


def _read_isb_lease(lease: dict, isb, client, moment: datetime):
    """ISB's lease for this bot lease, or None when there is nothing to act on this pass.

    A known id is read with ``GetLease``. Otherwise the lease is looked up by its correlation tag, never by
    time or user alone: one match is linked, SEVERAL are adopted by nobody, none is an outcome not yet known.
    """
    lease_id = lease["lease_id"]
    try:
        if lease.get("isb_lease_id"):
            return isb.get_lease(lease["isb_lease_id"])
        matches = isb.find_by_correlation(user_email=lease["holder_email"], correlation=_correlation(lease_id))
        if len(matches) == 1:
            linked = matches[0]["isb_lease_id"]
            if not store.set_fields(
                lease_id,
                {"isb_lease_id": linked, "orphan_candidates": None},
                condition="attribute_not_exists(isb_lease_id)",
            ):
                return None
            lease["isb_lease_id"] = linked
            return isb.get_lease(linked)  # the listing is not authoritative; GetLease is
    except IsbError as error:
        listing = not lease.get("isb_lease_id")
        _report_isb_error(error, lease, client, moment, listing=listing)
        if listing:
            # A listing that keeps failing must not leave an ambiguous POST silent for ever (gap review A G-1):
            # it runs the same outcome-unknown clock as an empty listing.
            _note_unknown_outcome(lease, client, moment)
        return None
    if matches:
        _record_candidates(lease, matches, client, moment)
    else:
        _note_unknown_outcome(lease, client, moment)
    return None


def _end(lease: dict, isb_lease: dict, *, client, moment: datetime) -> bool:
    """ISB says the lease ended: ``finish`` it. ``provisioning_failed`` is a failed lease, anything else ended."""
    reason = isb_lease["end_reason"]
    if not reason:
        logger.warning(
            "ISB status has no end_reason mapping; the lease ends as admin (lease_id=%s, isb_status=%s)",
            lease["lease_id"],
            isb_lease["isb_status"],
        )
        reason = "admin"
    if reason == "provisioning_failed":
        status, reason = "failed", "provisioning_failed"
    else:
        status = "ended"
    if not store.finish(lease["lease_id"], from_statuses={lease["status"]}, to_status=status, end_reason=reason):
        return False
    _audit(
        "sandbox.lease_failed" if status == "failed" else "sandbox.lease_ended",
        lease,
        end_reason=reason,
        isb_status=isb_lease["isb_status"],
    )
    return True


def _hand_off(lease: dict, isb_lease: dict) -> None:
    """ISB named an account and the lease has none: write the (write-once) ``account_id``, the LAST state change a
    lease group makes, then forward the work to ``account#<id>`` through the consumer's ungated forwarder (a record
    in hand proves the queue is live; the producer switch can still read off on this alias)."""
    lease_id = lease["lease_id"]
    if not store.set_fields(
        lease_id,
        {"account_id": isb_lease["account_id"], "isb_lease_id": isb_lease["isb_lease_id"]},
        condition="attribute_not_exists(account_id)",
    ):
        return
    fresh = store.get_lease(lease_id)
    record = {
        "attributes": {"MessageGroupId": f"{LEASE_GROUP_PREFIX}{lease_id}"},
        "body": json.dumps({"action": CONVERGE_LEASE_ACTION, "payload": {"lease_id": lease_id}}),
    }
    try:
        forward = work_hook.forwarder()
        if forward is None:
            raise RuntimeError("no sandbox work forwarder is registered")
        forward(record, fresh)
    except Exception as error:  # noqa: BLE001 -- the next pass routes the lease by its account
        logger.error(
            "Could not forward a handed-off lease to its account group; the next pass will "
            "(lease_id=%s, exception_class=%s)",
            lease_id,
            type(error).__name__,
        )


def _converge_in_lease_group(lease: dict, *, client, isb, moment: datetime) -> None:
    """The stages of a lease that has no account yet (H1): link ISB's lease, hand the account over, end a lease
    that never got one."""
    status = lease["status"]
    if status == "requested":
        _requeue_provision(lease, moment)
        return
    if status != "provisioning":
        logger.error("A lease without an account is %s; nothing to do (lease_id=%s)", status, lease["lease_id"])
        return
    isb = _isb_client(isb, client=client, moment=moment)
    if isb is None:
        return
    isb_lease = _read_isb_lease(lease, isb, client, moment)
    if isb_lease is None:
        return
    if isb_lease["account_id"]:
        _hand_off(lease, isb_lease)
        return  # no further writes: account_id was the last state change this group makes
    if isb_lease["status_class"] == "ended":
        _end(lease, isb_lease, client=client, moment=moment)
    notices.evaluate(store.get_lease(lease["lease_id"]), client=client, now=moment)


# --- the reconcile table (account group) ------------------------------------------------------------------


def _refuse(
    client,
    lease: dict,
    why: str,
    moment: datetime,
    *,
    reason: str = "sandbox_activation_refused",
    kind: str = "activation_refused",
    what: str = "was not opened",
) -> None:
    _alert_once_an_hour(
        client,
        lease["lease_id"],
        kind,
        reason,
        f"lease {lease['lease_id']} on account {lease.get('account_id')} {what}: {why}",
        moment,
    )


def _point(lease: dict, client, moment: datetime, *, freezing: bool = False) -> bool:
    """Make the account pointer name this lease (idempotent; a compare-and-swap on ``generation``). False, and
    an alert, when the previous lease is still open or the pointer moved since it was read. A refused freeze
    mirror has its own reason (``sandbox_freeze_refused``), not the activation one."""
    account_id, lease_id = lease["account_id"], lease["lease_id"]
    pointer = store.get_account_pointer(account_id)
    expected = pointer.get("generation") if pointer else None
    if store.point_account(account_id, lease_id, expected_generation=expected):
        return True
    why = "the previous lease on the account is still open, or the account pointer moved"
    if freezing:
        _refuse(
            client,
            lease,
            why,
            moment,
            reason="sandbox_freeze_refused",
            kind="freeze_refused",
            what="was not mirrored as frozen",
        )
    else:
        _refuse(client, lease, why, moment)
    return False


def _freeze(lease: dict, *, client, moment: datetime) -> None:
    """ISB froze the lease. A lease that never opened is mirrored straight to ``frozen``: the pointer names it
    (so the account is closed and converged) and nothing else happens: no roles, no ready notice."""
    status = lease["status"]
    if status in ("provisioning", "activating") and not _point(lease, client, moment, freezing=True):
        return
    freeze_count = int(lease.get("freeze_count") or 0) + 1  # a later freeze is a new state change to notify
    if store.claim(
        lease["lease_id"],
        from_statuses={status},
        to_status="frozen",
        set_fields={"frozen_at": _iso(moment), "freeze_count": freeze_count},
    ):
        _audit("sandbox.lease_frozen", lease, from_status=status)


def _unfreeze(lease: dict, *, client, moment: datetime) -> None:
    """ISB says active (``GetLease`` is authoritative) for a frozen lease that WAS active before: a real unfreeze.

    The pointer must name the lease or the gate would refuse it forever (a lease mirrored ``provisioning ->
    frozen`` is pointed already; the check is idempotent). No Identity Center deletion may still be running on the
    account (the freeze's own closed pass can leave some in flight): not drained means the lease stays frozen and
    the next pass retries. The claim is fenced on ``started_at``: a lease that never opened can only open through
    ``activate`` (R5-29).
    """
    if not _point(lease, client, moment):
        return
    if not _drained(get_provider("aws"), lease["account_id"]):
        return
    if store.claim(
        lease["lease_id"],
        from_statuses={"frozen"},
        to_status="active",
        set_fields={"frozen_at": None},
        extra_condition="attribute_exists(#xsa)",
        names={"#xsa": "started_at"},
    ):
        _audit("sandbox.lease_unfrozen", lease)


def _never_activated(lease: dict) -> bool:
    """A lease that never reached ``active`` has no ``started_at`` (the activation claim writes it). One that ISB
    froze while it was still ``provisioning`` or ``activating`` was mirrored to ``frozen`` WITHOUT its account
    ever being cleaned and drained, so it may only open through ``activate``, never through a plain unfreeze."""
    return not lease.get("started_at")


def _mark_activation_audited(lease_id: str, moment: datetime) -> None:
    """Fence the activation audit and tags: set once, after the audit (at least once, like notices)."""
    store.set_fields(
        lease_id, {"activation_audited_at": _iso(moment)}, condition="attribute_not_exists(activation_audited_at)"
    )


def _backfill_activation(lease: dict, moment: datetime) -> None:
    """An ``active`` lease without ``activation_audited_at`` lost its audit and lane tags: a process died after
    ``claim(activating -> active)`` and ``activate`` skips an active lease from then on. Write them here, once."""
    try:
        provider = get_provider("aws")
    except Exception as error:  # noqa: BLE001 -- the tags are best effort; the audit is not
        provider = None
        logger.warning("No AWS provider for the activation backfill (exception_class=%s)", type(error).__name__)
    if provider is not None:
        _tag_lane_keys(provider, lease)
    _audit("sandbox.lease_activated", lease, expires_at=lease.get("expires_at"), backfilled=True)
    _mark_activation_audited(lease["lease_id"], moment)


def _apply_table(lease: dict, isb_lease: dict, *, client, isb, moment: datetime) -> str:
    """The bot-status by ISB-class table. Every transition is one conditional call naming the status that was
    read: a lost condition means stop. Returns ``"activated"`` when ``activate`` ran to the end."""
    status, klass = lease["status"], isb_lease["status_class"]
    if klass == "ended":
        _end(lease, isb_lease, client=client, moment=moment)
    elif klass == "active":
        if status in ("provisioning", "activating") or (status == "frozen" and _never_activated(lease)):
            return activate(lease["lease_id"], client=client, isb=isb, now=moment)
        if status == "active" and not lease.get("activation_audited_at"):
            _backfill_activation(lease, moment)
        if status == "frozen":
            _unfreeze(lease, client=client, moment=moment)
    elif klass == "frozen":
        if status in ("provisioning", "activating", "active"):
            _freeze(lease, client=client, moment=moment)
    return status  # "pending": nothing to do


def _record_spend(lease: dict, isb_lease: dict, moment: datetime) -> None:
    cost = isb_lease["total_cost_usd"]
    if cost is not None:
        store.set_fields(lease["lease_id"], {"last_spend_usd": cost, "last_spend_at": _iso(moment)})


# --- extension (R7) ----------------------------------------------------------------------------------------

_EXT_NAMES = {"#xe": "extension", "#xs": "status", "#xa": "attempts"}


def _whole_seconds(moment: datetime) -> datetime:
    return moment.replace(microsecond=0)


def _fail_extension(lease: dict, why: str) -> None:
    if store.set_fields(
        lease["lease_id"],
        {"extension.status": "failed"},
        condition="#xe.#xs = :xp",
        values={":xp": "pending"},
        names={"#xe": "extension", "#xs": "status"},
    ):
        _audit("sandbox.lease_extend_failed", lease, why=why)


#: Once per lease, for good: the alert for an unauthorized extension PATCH is not repeated by later passes.
_ONCE_PER_LEASE = timedelta(days=3650)


def _extension_unauthorized(lease: dict, attempts: int, *, client, moment: datetime) -> None:
    """ISB refused the CREDENTIAL, not the new date: the holder's only extension must not be burnt by it. The
    attempt just counted is taken back (so the three-attempt cap never runs out on it), the extension stays
    pending for the next pass, and ops is told once for the lease."""
    lease_id = lease["lease_id"]
    store.set_fields(
        lease_id,
        {"extension.attempts": attempts},
        condition="#xe.#xa = :xn AND #xe.#xs = :xp",
        values={":xn": attempts + 1, ":xp": "pending"},
        names=_EXT_NAMES,
    )
    _alert_once_an_hour(
        client,
        lease_id,
        "isb_unauthorized",
        "sandbox_isb_unauthorized",
        f"lease {lease_id}: ISB answered 401/403 to the extension request, so the extension was NOT refused and "
        "stays pending (retried every pass, not counted). Check the machine identity's ISB group mapping and the "
        "ExternalId; the holder's one extension is intact.",
        moment,
        window=_ONCE_PER_LEASE,
    )


def _converge_extension(lease: dict, isb_lease: dict | None, *, isb, client=None, moment: datetime) -> None:
    """A pending extension is confirmed only when ISB itself reports the new expiry; an accepted PATCH whose
    answer was lost is therefore confirmed by the next pass, which reads ISB BEFORE it ever patches again."""
    extension = lease.get("extension")
    if not isinstance(extension, dict) or extension.get("status") != "pending":
        return
    lease_id = lease["lease_id"]
    if lease["status"] != "active":
        store.set_fields(
            lease_id,
            {"extension.status": "cancelled"},
            condition="#xe.#xs = :xp",
            values={":xp": "pending"},
            names={"#xe": "extension", "#xs": "status"},
        )
        return
    target = parse_instant(extension.get("target_expires_at"))
    if target is None or isb_lease is None or isb is None:
        if target is None:
            logger.error("A pending extension has no usable target (lease_id=%s)", lease_id)
        return
    reported = parse_instant(isb_lease["expires_at"])
    if reported is not None and _whole_seconds(reported) == _whole_seconds(target):
        if store.claim(
            lease_id,
            from_statuses={"active"},
            to_status="active",
            set_fields={"extension.status": "confirmed", "expires_at": _iso(target)},
            extra_condition="#xe.#xs = :xp",
            values={":xp": "pending"},
            names={"#xe": "extension", "#xs": "status"},
        ):
            _audit("sandbox.lease_extended", lease, expires_at=_iso(target))
        return
    attempts = int(extension.get("attempts") or 0)
    if attempts >= MAX_EXTENSION_ATTEMPTS:
        _fail_extension(lease, "ISB never reported the new expiry after three attempts")
        return
    last = parse_instant(extension.get("last_attempt_at"))
    if last is not None and moment - last <= EXTENSION_RETRY_AFTER:
        return
    # Bump first, conditionally on the attempt count that was read, so a repeated delivery cannot double-send.
    if not store.claim(
        lease_id,
        from_statuses={"active"},
        to_status="active",
        set_fields={"extension.attempts": attempts + 1, "extension.last_attempt_at": _iso(moment)},
        extra_condition="#xe.#xa = :xa AND #xe.#xs = :xp",
        values={":xa": attempts, ":xp": "pending"},
        names=_EXT_NAMES,
    ):
        return
    try:
        isb.update_expiration(isb_lease_id=lease["isb_lease_id"], expires_at=target)
    except IsbError as error:
        if error.code in ("rejected", "not_found"):
            _fail_extension(lease, f"ISB refused the new expiry ({error.code})")
        elif error.code == "unauthorized":
            _extension_unauthorized(lease, attempts, client=client, moment=moment)
        else:
            logger.warning("ISB extension outcome is ambiguous; the next pass reads ISB first (lease_id=%s)", lease_id)


# --- the end of a lease, and orphans --------------------------------------------------------------------


def _tag_value(value) -> str:
    """``value`` as an Organizations tag value: Organizations accepts letters, separators and numbers (Unicode
    L*, Z*, N*) and ``_ . : / = + - @`` only (``^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$``), at most 256 characters, and
    rejects a whole ``TagResource`` call over one bad value. Anything else becomes ``-`` ("R&D" -> "R-D"). Python's
    ``re`` has no ``\\p{...}``, hence the category check."""
    cleaned = "".join(ch if unicodedata.category(ch)[0] in "LZN" or ch in "_.:/=+-@" else "-" for ch in str(value))
    return cleaned[:_TAG_VALUE_MAX]


def _tag_lane_keys(provider, lease: dict) -> None:
    """Best-effort Organizations tags [V9]: ALL four lane keys, overwritten on every lease, and ``sandbox-jira``
    removed when this lease has none. Never ``sandbox-pool`` (that tag is how an account is known to be pool).

    Each key is tagged on its own, so one value Organizations still refuses can never drop the other three (a
    wrong ``sandbox-holder`` or ``sandbox-lease-id`` left from the previous lease mis-attributes the spend); a
    failure logs a WARNING that names the key. Tagging runs after the account opens and never blocks a lease."""
    values = {
        "sandbox-team": lease.get("team"),
        "sandbox-holder": lease.get("holder_email"),
        "sandbox-lease-id": lease.get("lease_id"),
        "sandbox-jira": lease.get("jira_ref"),
    }
    tags = {key: _tag_value(value) for key, value in values.items() if value}
    account_id = lease["account_id"]
    for key, value in tags.items():
        try:
            provider.tag_account(account_id, {key: value})
        except Exception as error:  # noqa: BLE001 -- best effort: a tag never blocks a lease
            logger.warning(
                "Could not tag the sandbox account (account_id=%s, key=%s, exception_class=%s)",
                account_id,
                key,
                type(error).__name__,
            )
    if "sandbox-jira" not in tags:
        try:
            provider.untag_account(account_id, ["sandbox-jira"])
        except Exception as error:  # noqa: BLE001 -- best effort
            logger.warning(
                "Could not remove the Jira tag (account_id=%s, exception_class=%s)", account_id, type(error).__name__
            )


def _tag_back_to_pool(lease: dict) -> None:
    """At the end of a lease: ``sandbox-holder`` -> ``pool``, best effort, and ONLY while the account pointer
    still names this lease. A replay for an old lease must never overwrite the next holder's tags."""
    account_id = lease["account_id"]
    try:
        pointer = store.get_account_pointer(account_id)
        if not pointer or pointer.get("current_lease_id") != lease["lease_id"]:
            return
        get_provider("aws").tag_account(account_id, {"sandbox-holder": "pool"})
    except Exception as error:  # noqa: BLE001 -- best effort
        logger.warning(
            "Could not tag the sandbox account back to the pool (account_id=%s, exception_class=%s)",
            account_id,
            type(error).__name__,
        )


def _late_discoveries(lease: dict, isb, client) -> None:
    """A terminal lease: ISB leases tagged for it other than its own are orphans (a late or duplicate POST).
    Each is alerted ONCE (recorded in ``orphan_isb_lease_ids`` only after the alert was delivered); the account
    stays closed because the pointer never names an orphan, so one can only cost money until an admin ends it."""
    isb = _isb_client(isb, client=client)
    if isb is None:
        return
    tag = _correlation(lease["lease_id"])
    try:
        # By tag alone, like the dispatcher that enqueued this: a lease of ANOTHER user that carries the tag is
        # suspicious in itself, so it is alerted once and recorded rather than re-enqueued forever (R5-30).
        found = [item for item in isb.list_leases() if item["correlation"] == tag]
    except IsbError as error:
        logger.warning("Could not look for late ISB leases (lease_id=%s, code=%s)", lease["lease_id"], error.code)
        return
    own = lease.get("isb_lease_id")
    known = set(lease.get("orphan_isb_lease_ids") or [])
    delivered = set()
    for orphan in sorted(found, key=lambda item: item["isb_lease_id"]):
        isb_lease_id = orphan["isb_lease_id"]
        if isb_lease_id == own or isb_lease_id in known:
            continue
        foreign = orphan["user_email"] != lease["holder_email"]
        whose = (
            f", yet it belongs to another user ({orphan['user_email']}), which is suspicious"
            if foreign
            else f" (holder {lease['holder_email']})"
        )
        if _alert(
            client,
            "sandbox_lease_orphan",
            f"late ISB lease {isb_lease_id} ({orphan['isb_status']}, account {orphan['account_id']}) carries the tag of "
            f"closed lease {lease['lease_id']}{whose}. Its account stays closed; end the lease in ISB.",
        ):
            delivered.add(isb_lease_id)
    if delivered:
        store.set_fields(lease["lease_id"], {"orphan_isb_lease_ids": sorted(known | delivered)})


#: ``activate`` outcomes reached after its closed ``converge_account`` pass already ran in this invocation.
_CONVERGED_BY_ACTIVATE = frozenset({"activated", "not_clean", "draining", "slow", "late_claim_lost"})


def _converge_in_account_group(lease: dict, *, client, isb, moment: datetime) -> None:
    lease_id, account_id = lease["lease_id"], lease["account_id"]
    isb_lease, converged = None, False
    if lease["status"] not in store.TERMINAL_STATUSES:
        isb = _isb_client(isb, client=client, moment=moment)
        if isb is None:
            return
        isb_lease = _read_isb_lease(lease, isb, client, moment)
        if isb_lease is None:
            return
        _record_spend(lease, isb_lease, moment)
        outcome = _apply_table(lease, isb_lease, client=client, isb=isb, moment=moment)
        # Past its claim, activate ran a closed pass (and, when it opened, the open pass): that is this
        # invocation's convergence. A second pass here would start a fresh 240 s budget inside the 300 s timeout.
        converged = outcome in _CONVERGED_BY_ACTIVATE

    lease = store.get_lease(lease_id)
    _converge_extension(lease, isb_lease, isb=isb, client=client, moment=moment)
    terminal = lease["status"] in store.TERMINAL_STATUSES
    pointed = (store.get_account_pointer(account_id) or {}).get("current_lease_id") == lease_id
    if not converged and (pointed or not terminal):
        accounts.converge_account(account_id, client=client, now=moment)
    notices.evaluate(store.get_lease(lease_id), client=client, now=moment)
    if terminal:
        _tag_back_to_pool(lease)
        _late_discoveries(lease, isb, client)


# --- activate (R2, G2) ----------------------------------------------------------------------------------


def _drained(provider, account_id: str) -> bool:
    """No Identity Center deletion is still running on the account: polled every 5 s for up to 60 s. A failed
    call counts as "not drained": activation proves the account is clean or it does not open."""
    waited = 0
    while True:
        try:
            pending = provider.in_progress_deletions_for_account(account_id)
        except Exception as error:  # noqa: BLE001 -- unreadable means unproven
            logger.error(
                "Could not list in-progress deletions (account_id=%s, exception_class=%s)",
                account_id,
                type(error).__name__,
            )
            return False
        if not pending:
            return True
        if waited >= DRAIN_WAIT_SECONDS:
            logger.warning(
                "Deletions are still running on the account; activation waits for the next pass (account_id=%s)",
                account_id,
            )
            return False
        _sleep(DRAIN_POLL_SECONDS)
        waited += DRAIN_POLL_SECONDS


def activate(lease_id: str, *, client, isb=None, now: datetime | None = None) -> str:
    """Open the account for the lease. Only called inline from ``converge_lease`` in an ``account#`` group.

    Returns ``"activated"`` when the lease is ``active`` and the account converged open; any other string says why
    it stopped (the lease then stays ``provisioning`` or ``activating`` and the next pass retries). A ``frozen``
    lease that never had a ``started_at`` (mirrored frozen before it opened) starts here too, so it passes every
    step below before it can be ``active``.
    """
    moment = _moment(now)
    lease = store.get_lease(lease_id)
    opening = lease is not None and (
        lease["status"] in ("provisioning", "activating")
        or (lease["status"] == "frozen" and _never_activated(lease))  # mirrored frozen before it ever opened
    )
    if not opening or not lease.get("account_id"):
        return "skipped"
    isb = _isb_client(isb, client=client, moment=moment)
    if isb is None:
        return "isb_unavailable"
    try:
        isb_lease = isb.get_lease(lease["isb_lease_id"])
    except IsbError as error:
        _report_isb_error(error, lease, client, moment)
        return "isb_unreadable"
    if isb_lease["status_class"] != "active":
        return "isb_not_active"
    account_id = lease["account_id"]
    keep = KeepList(get_config_value(KEEP_ARNS_KEY))
    if keep.empty or keep.invalid:
        _refuse(client, lease, "the keep list is empty or invalid, so the account cannot be cleaned safely", moment)
        return "keep_list"
    expires_at = parse_instant(isb_lease["expires_at"])
    if expires_at is None:
        _refuse(client, lease, "ISB reports no usable expiry for the lease", moment)
        return "no_expiry"

    if not store.claim(
        lease_id,
        from_statuses={"provisioning", "activating", "frozen"},
        to_status="activating",
        set_fields={"activation_started_at": _iso(moment), "frozen_at": None},
        extra_condition="attribute_not_exists(#xsa)",  # a lease that was ever active never re-enters activation
        names={"#xsa": "started_at"},
    ):
        return "lost_claim"
    if not _point(lease, client, moment):
        return "pointer"
    # The account is not active yet, so the target is closed: stray assignments go, the roles stay empty.
    started = _monotonic()
    if not accounts.converge_account(account_id, client=client, enforce=True, now=moment)["clean"]:
        return "not_clean"
    provider = get_provider("aws")
    if not _drained(provider, account_id):
        # Counted so a drain that never clears (an unreadable list call included) reaches ops (notice
        # ``ops_activation_stuck``, after three passes); a pass that fails any other way does not count.
        store.set_fields(lease_id, {"activation_stuck_passes": int(lease.get("activation_stuck_passes") or 0) + 1})
        return "draining"
    if _monotonic() - started > ACTIVATION_BUDGET_SECONDS:
        logger.warning(
            "Activation used its time budget before the open pass; the next pass retries (lease_id=%s)", lease_id
        )
        return "slow"
    account = get_account(account_id, consistent=True) or {}
    fields = {"started_at": _iso(moment), "expires_at": _iso(expires_at)}
    if account.get("account_name"):
        fields["account_name"] = account["account_name"]
    if not store.claim(lease_id, from_statuses={"activating"}, to_status="active", set_fields=fields):
        return "late_claim_lost"
    accounts.converge_account(account_id, client=client, now=moment)  # open: applies the roles
    active = store.get_lease(lease_id)
    _tag_lane_keys(provider, active)
    _audit("sandbox.lease_activated", active, expires_at=_iso(expires_at))
    _mark_activation_audited(lease_id, moment)
    return "activated"


# --- operator resolve (F5) --------------------------------------------------------------------------


def operator_resolve_payload(event: dict) -> dict:
    """The validated ``{"lease_id", "outcome", "operator"[, "isb_lease_id"]}`` of an operator command; ``ValueError``
    otherwise. ``operator`` is who is resolving it: the audit rows name them (the invoke itself carries no identity;
    CloudTrail has the caller's, this is the person's own account of who they are).

    One validator for the direct-invoke producer and the queue consumer, so a payload the producer would refuse
    can never be accepted by the consumer either.
    """
    lease_id, outcome, operator = event.get("lease_id"), event.get("outcome"), event.get("operator")
    if not isinstance(lease_id, str) or not lease_id.strip():
        raise ValueError("lease_id must be a non-empty string")
    if outcome not in OPERATOR_OUTCOMES:
        raise ValueError(f"outcome must be one of {sorted(OPERATOR_OUTCOMES)}")
    if not isinstance(operator, str) or not operator.strip() or len(operator) > 200:
        raise ValueError("operator must name the person resolving the lease")
    payload = {"lease_id": lease_id, "outcome": outcome, "operator": operator.strip()}
    isb_lease_id = event.get("isb_lease_id")
    if outcome == "adopt":
        if not isinstance(isb_lease_id, str) or not _ISB_LEASE_ID.fullmatch(isb_lease_id):
            raise ValueError("adopt needs the isb_lease_id to adopt")
        payload["isb_lease_id"] = isb_lease_id
    elif isb_lease_id is not None:
        raise ValueError("isb_lease_id only goes with outcome adopt")
    return payload


def _operator_audit(lease: dict, operator: str, outcome: str, applied: bool, isb_lease_id: str | None) -> None:
    _audit(
        "sandbox.lease_operator_resolved",
        lease,
        actor=operator,
        actor_type="user",
        outcome=outcome,
        applied=applied,
        isb_lease_id=isb_lease_id,
    )


def operator_resolve(
    lease_id: str,
    *,
    outcome: str,
    operator: str,
    isb_lease_id: str | None = None,
    client,
    isb=None,
    now: datetime | None = None,
) -> None:
    """Resolve a lease whose provisioning outcome is unknown or duplicated (F5). Runs from ``group_for_lease``.

    ``failed``: a fenced ``finish(provisioning -> failed, provisioning_failed)``, the only way to release an unknown
    attempt. ``adopt``: link the chosen ISB lease (only a provisioning lease that has none, and only a lease that
    carries THIS lease's tag for THIS holder: a typo never adopts a stranger's lease), then converge.
    """
    moment = _moment(now)
    payload = operator_resolve_payload(
        {"lease_id": lease_id, "outcome": outcome, "operator": operator, "isb_lease_id": isb_lease_id}
    )
    operator = payload["operator"]
    lease = store.get_lease(lease_id)
    if lease is None:
        logger.warning("Operator resolve for a lease that does not exist (lease_id=%s)", lease_id)
        return
    if outcome == "failed":
        applied = store.finish(
            lease_id, from_statuses={"provisioning"}, to_status="failed", end_reason="provisioning_failed"
        )
        fresh = store.get_lease(lease_id)
        if applied:
            _audit(
                "sandbox.lease_failed",
                fresh,
                actor=operator,
                actor_type="user",
                end_reason="provisioning_failed",
                resolved_by="operator",
            )
        _operator_audit(fresh, operator, outcome, applied, None)
        if applied:
            notices.evaluate(fresh, client=client, now=moment)
        return

    isb = _isb_client(isb, client=client)
    if isb is None:
        return
    try:
        candidate = isb.get_lease(payload["isb_lease_id"])
    except IsbError as error:
        logger.warning("Operator adopt could not read the ISB lease (lease_id=%s, code=%s)", lease_id, error.code)
        if error.code in ("not_found", "rejected"):
            _operator_audit(lease, operator, outcome, False, payload["isb_lease_id"])
        return
    tagged = candidate["correlation"] == _correlation(lease_id) and candidate["user_email"] == lease["holder_email"]
    applied = tagged and store.set_fields(
        lease_id,
        {"isb_lease_id": candidate["isb_lease_id"], "orphan_candidates": None},
        condition="attribute_not_exists(isb_lease_id) AND #xs = :xp",
        names={"#xs": "status"},
        values={":xp": "provisioning"},
    )
    if not tagged:
        logger.error("Operator adopt refused: the ISB lease does not carry this lease's tag (lease_id=%s)", lease_id)
    _operator_audit(lease, operator, outcome, bool(applied), payload["isb_lease_id"])
    if applied:
        converge_lease(lease_id, group=f"{LEASE_GROUP_PREFIX}{lease_id}", client=client, isb=isb, now=moment)


def converge_lease(lease_id: str, *, group: str, client, isb=None, now: datetime | None = None) -> None:
    """Converge one lease with ISB. ``group`` is the message group the work was delivered on (H1)."""
    moment = _moment(now)
    lease = store.get_lease(lease_id)
    if lease is None:
        logger.warning("Convergence for a lease that does not exist (lease_id=%s)", lease_id)
        return
    in_account_group = group.startswith(ACCOUNT_GROUP_PREFIX)
    if not in_account_group and not group.startswith(LEASE_GROUP_PREFIX):
        logger.error("converge_lease was handed an unknown message group (lease_id=%s, group=%s)", lease_id, group)
        return
    if in_account_group:
        if lease.get("account_id") != group[len(ACCOUNT_GROUP_PREFIX) :]:
            logger.error("A lease message is in the wrong account group (lease_id=%s, group=%s)", lease_id, group)
            return
        _converge_in_account_group(lease, client=client, isb=isb, moment=moment)
        return
    if lease.get("account_id"):
        # The consumer forwards a lease-group message for an assigned lease on arrival; a lease group never
        # does account work.
        logger.error("A lease with an account reached a lease group; ignored (lease_id=%s)", lease_id)
        return
    if lease["status"] in store.TERMINAL_STATUSES:
        notices.evaluate(lease, client=client, now=moment)
        _late_discoveries(lease, isb, client)
        return
    _converge_in_lease_group(lease, client=client, isb=isb, moment=moment)
