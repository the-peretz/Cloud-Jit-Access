"""Once-per-incident operator alerts, shared by the sweep and the revoke worker."""

from __future__ import annotations

import logging
from datetime import datetime

from botocore.exceptions import ClientError

from src.github_jit.entitlement_store import EntitlementStore, EntitlementStoreError

# The sweep's logger name: these events are documented under its token.
logger = logging.getLogger("src.github_jit.reconcile")


def _incident_key(entitlement_key: str, grant_id: str | None, reason: str) -> str:
    """The identity of an ONGOING incident.

    All three parts, and each earns its place. Dropping ``reason`` would let
    an overdue expiry silence a later hand-off failure on the same grant --
    two different operator actions. Dropping ``grant_id`` would let one
    overdue grant silence a second on the same entitlement, which is the
    over-broad key the tests pin against. ``entitlement_key`` is already the
    partition, and is included so the value is self-describing in a log line.
    """
    return f"{entitlement_key}|{grant_id or '-'}|{reason}"


def _undeliver(entitlement_store: EntitlementStore, entitlement_key: str, incident_key: str) -> None:
    """Return a claimed incident to UNDELIVERED after a failed delivery.

    Best-effort by design: if this write also fails there is nothing further
    to try, and the incident stays marked delivered. That degrades to the
    OLD behaviour (one lost page for an incident whose notification channel
    was down at exactly the wrong moment) rather than to a crash inside the
    sweep, which would abandon every remaining due item in the pass.
    """
    try:
        entitlement_store.reopen_incident_for_delivery(entitlement_key, incident_key=incident_key)
    except Exception:  # see the docstring: nothing further to try
        logger.exception(
            "github_jit.reconcile.incident_rollback_failed entitlement_key=%s incident_key=%s",
            entitlement_key,
            incident_key,
        )


def _deduplicated(alert, *, entitlement_store: EntitlementStore, now: datetime):
    """Wrap ``alert`` so an ONGOING incident pages once, not every five
    minutes (spec section 7: "deduplicate ongoing incidents").

    FAILS OPEN, DELIBERATELY. If the incident row cannot be written, the
    alert is delivered rather than dropped: a duplicate page is an
    annoyance, a silently swallowed one is the failure mode this whole
    module exists to prevent.

    RETURNS ``bool`` (final wave, group C, I2/ruling T22b-R2): ``True`` when
    the page is DURABLY accounted for -- either this call's own delivery
    succeeded, or the incident was already open and still being worked
    (``first`` is ``False``, so nothing needed sending). ``False`` only when
    THIS call attempted delivery and it raised -- the claim was rolled back
    to UNDELIVERED (``_undeliver``) so a later attempt on the SAME incident
    key will see ``first=True`` again and retry.

    A caller that also commits a TERMINAL state transition for the same
    operation (``_handle_abandoned_grant``'s ABANDONED_BEFORE_CALL branch)
    MUST alert first and check this return value before committing: once
    that transition lands, the operation leaves every due index and no
    later sweep pass ever calls this alert again for it, so a swallowed
    delivery failure at that point would be lost forever, not merely
    retried next sweep -- exactly the gap this return value exists to let a
    caller refuse to create.
    """

    def _alert(**fields) -> bool:
        entitlement_key = fields.get("entitlement_key")
        reason = fields.get("reason")
        incident_key = _incident_key(entitlement_key, fields.get("grant_id"), reason)
        try:
            first = entitlement_store.claim_incident_notification(
                entitlement_key,
                incident_key=incident_key,
                reason=reason,
                now=now,
            )
        except (EntitlementStoreError, ClientError) as error:
            logger.error(
                "github_jit.reconcile.incident_write_failed entitlement_key=%s reason=%s error=%s",
                entitlement_key,
                reason,
                type(error).__name__,
            )
            first = True
        if first:
            # DELIVERY IS RECORDED BY THE CLAIM ABOVE, and a raising delivery
            # is deliberately NOT swallowed into "delivered": the claim marks
            # ``notified_at``, so a crash here would strand the page. The
            # rollback below returns the incident to UNDELIVERED so the next
            # sweep retries it, which is what makes a Slack outage recoverable
            # rather than a permanently lost alert.
            try:
                alert(**fields)
            except Exception:
                logger.exception(
                    "github_jit.reconcile.incident_delivery_failed entitlement_key=%s reason=%s",
                    entitlement_key,
                    reason,
                )
                _undeliver(entitlement_store, entitlement_key, incident_key)
                return False
            return True
        # STILL OPEN, AND STILL BEING WORKED. Logged at INFO under its own
        # event name so an operator can see the incident persisting without
        # it re-paging -- silence in the log would be indistinguishable from
        # the sweep having stopped looking. Already durably accounted for
        # (either a prior call delivered it, or a prior call's own
        # in-progress claim is what "not first" means here), so this is
        # ``True``, not a failure.
        logger.info(
            "github_jit.reconcile.incident_still_open entitlement_key=%s reason=%s",
            entitlement_key,
            reason,
        )
        return True

    return _alert
