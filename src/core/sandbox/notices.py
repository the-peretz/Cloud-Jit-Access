"""Lease notices (Plan 2 Task 5c; spec F3, R11, ruling 12, ruling 20).

:func:`evaluate` is the ONLY sender. It is called at the end of every ``converge_lease`` pass (and right after a
terminal transition), so a notice whose event never arrived, or whose sender died, is recovered by the next pass:
the lease's own state decides what is due, never an event. Delivery is AT LEAST ONCE: Slack has no deduplication
key, so exactly-once is not claimed.

Each notice has an entry in the lease's ``notices`` map (``claim_notice`` / ``mark_notice_sent``). A claim expires
after 10 minutes, so a sender that died after claiming is retried by a later pass; a ``sent`` notice is never
claimed again. Holder and ops notices are separate entries (``ready`` and ``ops_frozen`` are different names), so
one failing destination never blocks or repeats the other. A send never raises; a failed send leaves the notice
claimed, and after ``MAX_NOTICE_ATTEMPTS`` failed attempts it is ``abandoned`` (never claimed again) with one ops
alert, so a destination that can never receive it (an admin who left, a deactivated holder) is not retried every
pass for as long as the lease exists. An ops notice that reached SOME destinations is ``sent`` (re-posting would
repeat it to those that worked) with one alert saying so. The lease carries ``pending_notice`` from the first
claim (or from ``finish``) until every currently due notice is settled (``sent`` or ``abandoned``), which is what
the pending-notice index finds.

The holder's Slack id is resolved from the email at SEND time (ruling 20). The console link is
``<console_base_url>/sandbox`` and is simply omitted when that key is unset or not an ``https://`` URL.
"""

import hashlib
import logging
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from src.core.errors import PolicyViolation
from src.core.sandbox.ownership import parse_instant
from src.core.slack_identity import resolve_slack_user_id
from src.services import sandbox_lease_store
from src.services.dynamo import get_config_value
from src.services.ops_notify import notify_operators_delivery

logger = logging.getLogger(__name__)

#: The ``ending`` notice is due once the lease has this long or less to run.
ENDING_WITHIN = timedelta(hours=72)
DEFAULT_NOTICE_USD = 200
DEFAULT_FREEZE_USD = 400
#: Passes an activation may spend waiting on an undrained account before ops is told once (M6).
ACTIVATION_STUCK_PASSES = 3
#: A notice that failed this many attempts is abandoned (one attempt per 15-minute pass: about 90 minutes).
MAX_NOTICE_ATTEMPTS = 6
#: What an ops sender returns when only SOME destinations received the notice (truthy: it counts as sent).
_PARTIAL = "partial"
#: ``end_reason`` values of a failed lease that also page ops.
OPS_FAILURE_REASONS = frozenset({"pool_empty", "provisioning_failed"})


def _number_config(key: str, default: int | float) -> int | float:
    """A positive number from config; a missing, unreadable or garbage value is the default (display only)."""
    try:
        raw = get_config_value(key)
    except Exception as error:  # noqa: BLE001 -- a display value must never stop a notice
        logger.error("Could not read a sandbox notice term (key=%s exception_class=%s)", key, type(error).__name__)
        return default
    if isinstance(raw, Decimal):
        raw = int(raw) if raw == raw.to_integral_value() else float(raw)
    if isinstance(raw, bool) or not isinstance(raw, int | float) or raw <= 0:
        return default
    return raw


def _usd(value: int | float) -> str:
    return f"${value:,.0f}" if float(value) == int(value) else f"${value:,.2f}"


def _spend(lease: dict) -> float | None:
    raw = lease.get("last_spend_usd")
    if isinstance(raw, bool) or not isinstance(raw, int | float | Decimal):
        return None
    return float(raw)


def _extension(lease: dict) -> dict | None:
    extension = lease.get("extension")
    return extension if isinstance(extension, dict) else None


def _date(value) -> str:
    moment = parse_instant(value)
    return moment.strftime("%Y-%m-%d") if moment else "an unknown date"


def _link() -> str:
    """``" <url|Open My sandbox>"`` or ``""``: no link without a usable ``console_base_url``."""
    try:
        base = get_config_value("console_base_url")
    except Exception as error:  # noqa: BLE001 -- the link is a convenience
        logger.error("Could not read console_base_url (exception_class=%s)", type(error).__name__)
        return ""
    if not isinstance(base, str) or not base.strip().lower().startswith("https://"):
        return ""
    return f" <{base.strip().rstrip('/')}/sandbox|Open My sandbox>"


def _account(lease: dict) -> str:
    return str(lease.get("account_name") or lease.get("account_id") or "your sandbox account")


# --- what is due --------------------------------------------------------------------------------------------


def _freeze_epoch(lease: dict) -> int:
    count = lease.get("freeze_count")
    return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 1


def _candidates_epoch(lease: dict) -> str:
    candidates = lease.get("orphan_candidates")
    if isinstance(candidates, list) and len(candidates) >= 2:
        return hashlib.sha256("\n".join(sorted(str(c) for c in candidates)).encode()).hexdigest()[:10]
    return "unknown"


def due_notices(lease: dict, now: datetime) -> list[tuple[str, str]]:
    """The notices the lease's CURRENT state calls for, in send order, as ``(name, kind)``.

    ``kind`` picks the sender; ``name`` is the key in the lease's ``notices`` map. A name is one-shot, and the
    names that describe a repeatable state carry an epoch so a NEW state change notifies again (M4): ``frozen`` and
    ``ops_frozen`` the freeze count, ``ending`` the expiry (an extension moves it), ``ops_orphan`` a hash of the
    candidate set (so a changed set, which is what an operator needs to adopt one, reaches ops).
    """
    status = lease.get("status")
    due: list[tuple[str, str]] = []

    def add(kind: str, epoch=None) -> None:
        due.append((kind if epoch is None else f"{kind}-{epoch}", kind))

    if status == "active":
        add("ready")
        spend = _spend(lease)
        if spend is not None and spend >= _number_config("sandbox_notice_usd", DEFAULT_NOTICE_USD):
            add("spend")
        expires_at = parse_instant(lease.get("expires_at"))
        if expires_at is not None and expires_at - now <= ENDING_WITHIN:
            add("ending", int(expires_at.timestamp()))
    extension = _extension(lease)
    if extension is not None and extension.get("status") == "failed":
        add("extend_failed")
    if status == "frozen":
        add("frozen", _freeze_epoch(lease))
        add("ops_frozen", _freeze_epoch(lease))
    if status == "ended":
        add("ended")
    if status == "failed":
        add("failed")
        if lease.get("end_reason") in OPS_FAILURE_REASONS:
            add("ops_failed")
    passes = lease.get("activation_stuck_passes")
    if status == "activating" and isinstance(passes, int | Decimal) and passes >= ACTIVATION_STUCK_PASSES:
        add("ops_activation_stuck")
    if status == "provisioning" and _orphan_detail(lease) is not None:
        add("ops_orphan", _candidates_epoch(lease))
    return due


def _orphan_detail(lease: dict) -> str | None:
    """Why ops must look at a ``provisioning`` lease, or None. Several correlated ISB leases (adopt none) or an
    outcome still unknown after 30 minutes with no ISB lease linked."""
    candidates = lease.get("orphan_candidates")
    if isinstance(candidates, list) and len(candidates) >= 2:
        listed = ", ".join(str(candidate) for candidate in candidates)
        return (
            f"lease {lease.get('lease_id')} (holder {lease.get('holder_email')}): {len(candidates)} ISB leases carry "
            f"its cab-lease tag ({listed}); none was adopted. Choose one with sandbox_operator_resolve_enqueue "
            "(outcome adopt) and end the others in ISB."
        )
    if lease.get("outcome_unknown_at") and not lease.get("isb_lease_id"):
        return (
            f"lease {lease.get('lease_id')} (holder {lease.get('holder_email')}): provisioning outcome unknown since "
            f"{lease.get('outcome_unknown_at')}; no ISB lease was found carrying cab-lease:{lease.get('lease_id')} "
            "(the lookup found none, or ISB's lease list could not be read, so check ISB yourself). It stays "
            "provisioning and holds the holder's reservation until you resolve it (sandbox_operator_resolve_enqueue, "
            "outcome failed) or ISB's lease appears."
        )
    return None


# --- sends --------------------------------------------------------------------------------------------------


def _dm_holder(lease: dict, client, text: str) -> bool:
    email = lease.get("holder_email")
    try:
        user_id = resolve_slack_user_id(email, client=client)
    except PolicyViolation:
        # The holder has no usable Slack account: nothing can ever be delivered, so it is neither retried every
        # pass nor left pending. The console still shows the state.
        logger.warning("Sandbox notice dropped: the holder has no Slack account (lease_id=%s)", lease.get("lease_id"))
        return True
    except ValueError:
        # An email the resolver cannot use never becomes usable: tell ops once (the notice is then cleared as
        # delivered) instead of retrying it every 10 minutes forever (M5).
        _ops(
            client,
            "sandbox_notice_undeliverable",
            f"lease {lease.get('lease_id')} has no usable holder email, so its sandbox notices cannot be sent to a person.",
        )
        return True
    except Exception as error:  # noqa: BLE001 -- a send never raises
        logger.warning(
            "Sandbox notice could not resolve the holder's Slack id (lease_id=%s, exception_class=%s)",
            lease.get("lease_id"),
            type(error).__name__,
        )
        return False
    try:
        client.chat_postMessage(channel=user_id, text=text)
    except Exception as error:  # noqa: BLE001 -- a send never raises
        logger.warning(
            "Sandbox notice DM failed (lease_id=%s, exception_class=%s)", lease.get("lease_id"), type(error).__name__
        )
        return False
    return True


def _ops(client, reason: str, detail: str):
    """True when every ops destination received it, ``_PARTIAL`` when only some did, False when none did."""
    try:
        delivered, total = notify_operators_delivery(client, reason=reason, detail=detail)
    except Exception as error:  # noqa: BLE001 -- a send never raises
        logger.error("Sandbox ops notice failed (reason=%s, exception_class=%s)", reason, type(error).__name__)
        return False
    if total > 0 and delivered == total:
        return True
    return _PARTIAL if delivered > 0 else False


def _send_ready(lease, client, now) -> bool:
    return _dm_holder(
        lease,
        client,
        f"Your sandbox {_account(lease)} is ready until {_date(lease.get('expires_at'))}. "
        f"Request access to it from My sandbox.{_link()}",
    )


def _actual_or_threshold(lease: dict) -> int | float:
    """What the sandbox has spent, as of the last convergence pass; the notice threshold when that is unknown (the
    notice is due at the threshold, but by the time it is sent the spend may be well past it)."""
    spend = _spend(lease)
    return spend if spend is not None else _number_config("sandbox_notice_usd", DEFAULT_NOTICE_USD)


def _send_spend(lease, client, now) -> bool:
    return _dm_holder(
        lease,
        client,
        f"Your sandbox has spent about {_usd(_actual_or_threshold(lease))}. "
        f"It freezes at {_usd(_number_config('sandbox_freeze_usd', DEFAULT_FREEZE_USD))}.{_link()}",
    )


def _send_ending(lease, client, now) -> bool:
    text = f"Your sandbox is wiped on {_date(lease.get('expires_at'))}."
    if _extension(lease) is None:
        text += " You can Extend it once from My sandbox."
    return _dm_holder(lease, client, text + _link())


def _send_extend_failed(lease, client, now) -> bool:
    return _dm_holder(
        lease,
        client,
        "We couldn't extend your sandbox. It still ends on "
        f"{_date(lease.get('expires_at'))}. Ask IT if you need more time.{_link()}",
    )


def _send_frozen(lease, client, now) -> bool:
    return _dm_holder(
        lease,
        client,
        "Your sandbox froze at its spend limit. Access is removed, and its resources stay until an admin acts "
        f"or the lease ends.{_link()}",
    )


def _send_ops_frozen(lease, client, now) -> bool:
    spend = _spend(lease)
    return _ops(
        client,
        "sandbox_lease_frozen",
        f"account {lease.get('account_id')}, holder {lease.get('holder_email')}, team {lease.get('team')}, "
        f"spend {spend if spend is not None else 'unknown'} USD, ends {_date(lease.get('expires_at'))} "
        f"(lease {lease.get('lease_id')})",
    )


def _send_ended(lease, client, now) -> bool:
    return _dm_holder(lease, client, f"Your sandbox has ended and is being wiped. Access is removed.{_link()}")


def _send_failed(lease, client, now) -> bool:
    return _dm_holder(
        lease,
        client,
        "We couldn't provide a sandbox right now. Try again later, or ask IT if it keeps happening.",
    )


def _send_ops_failed(lease, client, now) -> bool:
    return _ops(
        client,
        "sandbox_provisioning_failed",
        f"lease {lease.get('lease_id')} ended {lease.get('end_reason')}: possible orphan ISB lease; "
        f"check ISB for {lease.get('holder_email')}",
    )


def _send_ops_activation_stuck(lease, client, now) -> bool:
    return _ops(
        client,
        "sandbox_activation_refused",
        f"lease {lease.get('lease_id')} on account {lease.get('account_id')} is stuck activating: Identity Center "
        f"deletions are still running on the account or could not be listed for {lease.get('activation_stuck_passes')} "
        "passes. The account stays closed. If the list call is denied, apply sso:ListAccountAssignmentDeletionStatus "
        "to the org role (docs/aws-management-account-role.md).",
    )


def _send_ops_orphan(lease, client, now) -> bool:
    detail = _orphan_detail(lease)
    return detail is not None and _ops(client, "sandbox_lease_orphan", detail)


_SENDERS = {
    "ready": _send_ready,
    "spend": _send_spend,
    "ending": _send_ending,
    "extend_failed": _send_extend_failed,
    "frozen": _send_frozen,
    "ops_frozen": _send_ops_frozen,
    "ended": _send_ended,
    "failed": _send_failed,
    "ops_failed": _send_ops_failed,
    "ops_orphan": _send_ops_orphan,
    "ops_activation_stuck": _send_ops_activation_stuck,
}


def _alert_undeliverable(client, lease: dict, name: str, why: str) -> None:
    _ops(
        client,
        "sandbox_notice_undeliverable",
        f"lease {lease['lease_id']}: the {name!r} notice {why}. It will not be sent again.",
    )


def evaluate(lease: dict, *, client, now: datetime | None = None) -> None:
    """Send every due, unsent notice of ``lease`` and clear ``pending_notice`` once all of them are settled.

    ``lease`` should be a fresh (consistent) read; the store's conditional claim is what makes a stale one safe.
    Store errors propagate (the consumer classifies them); a SEND failure never does.
    """
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    lease_id = lease["lease_id"]
    due = due_notices(lease, moment)
    recorded = lease.get("notices") or {}
    for name, kind in due:
        entry = recorded.get(name) or {}
        if entry.get("state") in sandbox_lease_store.SETTLED_NOTICE_STATES:
            continue
        if not sandbox_lease_store.claim_notice(lease_id, name, now=moment):
            continue  # settled meanwhile, or another sender holds a fresh claim
        sent = _SENDERS[kind](lease, client, moment)
        if sent:
            try:
                sandbox_lease_store.mark_notice_sent(lease_id, name)
            except sandbox_lease_store.NoticeNotClaimed:
                logger.error(
                    "A sent sandbox notice was not marked: its claim vanished (lease_id=%s, %s)", lease_id, name
                )
            if sent == _PARTIAL:
                _alert_undeliverable(client, lease, name, "reached only some of the operator destinations")
        elif int(entry.get("attempts") or 0) + 1 >= MAX_NOTICE_ATTEMPTS:  # claim_notice counted this attempt
            try:
                sandbox_lease_store.mark_notice_abandoned(lease_id, name)
            except sandbox_lease_store.NoticeNotClaimed:
                logger.error(
                    "An abandoned sandbox notice was not marked: its claim vanished (lease_id=%s, %s)", lease_id, name
                )
            else:
                _alert_undeliverable(
                    client, lease, name, f"could not be delivered after {MAX_NOTICE_ATTEMPTS} attempts"
                )
    sandbox_lease_store.clear_pending_notice_if_all_sent(lease_id, {name for name, _ in due})
