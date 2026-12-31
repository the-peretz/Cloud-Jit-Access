"""Operator notifications: a generic line to the ops channel, detail to admin DMs.

Extracted from ``grant_reconciliation`` so the GitHub JIT worker Lambdas can
post the same way the cloud lanes do WITHOUT importing the cloud provider
SDKs -- their Terraform env pins are derived from their import closure, and a
provider import here would demand credentials a revoke worker must never hold.
Keep this module free of any ``src.services`` import other than ``dynamo``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from src.services.dynamo import get_config_value

logger = logging.getLogger(__name__)

OPS_ALERT_UNDELIVERED_EVENT = "cloud_access.ops_alert.undelivered"
OPS_ALERT_PARTIAL_EVENT = "cloud_access.ops_alert.partial"
DETAIL_NO_ADMIN = "detail_no_admin"
ADMIN_HEALTH_KEY = "ops_admin_health"
# An inactive-admin record older than this is a stale signal (the 6-hourly walk is not running); skip nobody.
INACTIVE_ADMIN_MAX_AGE = timedelta(days=3)

OPERATOR_MESSAGES = {
    "continuous_hold_report_incomplete": (
        "Weekly access report: the read hit its page cap, so the report is incomplete. Chains may be missing."
    ),
    "continuous_hold_report": (
        "Weekly access report: some access has been renewed back to back for more than 7 days. The admin DM lists it."
    ),
    "ops_admin_list_stale": (
        "Some configured bot admins are deactivated or unknown in Slack, or removed in the identity provider. "
        "Ops alerts skip deactivated admins; update admin_users and admin_emails. The admin DM has the list."
    ),
    "end_handler_failed": (
        "A cloud lane's end-of-access bookkeeping failed after the removal succeeded. "
        "Access is removed; check the request row and the ops log."
    ),
    "sandbox_sweep_failed": (
        "Revoking a grant on an AWS sandbox pool account failed. "
        "Someone may still hold access to an account that is not leased; check the ops log."
    ),
    "sandbox_check_incomplete": (
        "An AWS sandbox safety check could not finish or was skipped (configuration, classification or time budget). "
        "Pool accounts may not have been cleaned this pass; see the admin DM for the cause."
    ),
    "sandbox_stray_assignment": (
        "An Identity Center assignment the bot did not grant was found on an AWS sandbox pool account."
    ),
    "sandbox_marked_rows_pending": (
        "Sandbox retire markers are outstanding while the sandbox work queue is disabled, so nothing is retrying them. "
        "Re-enable the queue (never disable it while markers are outstanding); the admin DM has the count."
    ),
    "sandbox_work_failed": (
        "A sandbox work message failed and was acked after alerting, not redelivered. "
        "The admin DM says whether the next convergence pass retries it or it was not retried."
    ),
    # The lease lifecycle (Plan 2 Task 5c). Each channel line names no holder, account or lease: the admin DM
    # (``detail``) carries them.
    "sandbox_lease_frozen": (
        "An AWS sandbox froze at its spend limit. Access is removed, but its resources keep running until an admin "
        "ends the lease or it expires. The admin DM has the account, holder, team, spend and end date."
    ),
    "sandbox_provisioning_failed": (
        "An AWS sandbox could not be provided (the pool is empty or ISB refused the lease): "
        "possible orphan ISB lease; check ISB for the holder named in the admin DM."
    ),
    "sandbox_unknown_isb_status": (
        "ISB reported a lease status the bot does not recognise. The lease was left untouched and is retried "
        "every pass; the admin DM names the lease and the status."
    ),
    "sandbox_lease_orphan": (
        "An ISB lease tagged for a sandbox request needs an operator: several leases carry the same tag, "
        "the outcome of a lease request is unknown, or a late lease appeared for a closed request. "
        "The admin DM names them; resolve with sandbox_operator_resolve_enqueue or end the extras in ISB."
    ),
    "sandbox_activation_refused": (
        "An AWS sandbox was not activated: the keep list is empty or invalid, the account pointer moved, "
        "the previous lease still owns the account, or Identity Center deletions are still running (or cannot be "
        "listed) on it. The lease stays closed; the admin DM says which."
    ),
    "sandbox_freeze_refused": (
        "ISB froze an AWS sandbox lease that was not open yet, and the bot could not mirror it as frozen: the "
        "previous lease still owns the account, or the account pointer moved. It is retried every pass; "
        "the admin DM names the lease and the account."
    ),
    "sandbox_isb_unconfigured": (
        "The AWS sandbox lane cannot use its ISB client (configuration missing, the SSM ExternalId unset or "
        "unreadable, or the ISB role cannot be assumed). New sandbox requests are refused and queued work waits; "
        "the admin DM names the cause."
    ),
    "sandbox_notice_undeliverable": (
        "An AWS sandbox notice could not be delivered (to the holder, or to every operator destination) and will "
        "not be retried. The admin DM names the lease and the notice; check admin_users and ops_channel."
    ),
    "sandbox_isb_unauthorized": (
        "ISB refused the bot's credential (401/403) on an AWS sandbox lease change. The lease was not changed and "
        "the holder's request stays pending; check the ISB machine identity's group mapping and ExternalId. "
        "The admin DM names the lease."
    ),
    # The ISB event consumer (Plan 2 Task 6). The channel line names no account or event type: the admin DM
    # (``detail``) carries both.
    "sandbox_account_needs_admin": (
        "ISB reported that an AWS sandbox pool account needs an administrator (a failed cleanup, a quarantine "
        "or detected drift). The admin DM names the account and the event."
    ),
    "provider_disabled_uncertain_grant": (
        "A disabled cloud provider refused a retried grant whose earlier attempt may have granted access. "
        "Its safety schedule is kept; operator review is required."
    ),
    "provider_disabled_grant_refused": (
        "A cloud grant was refused because its provider is disabled. Nothing was granted."
    ),
    "enqueue_failed": ("Automated cloud grant reconciliation could not be started. Operator action is required."),
    # Lane alerts. ``{provider}`` / ``{a_provider}`` / ``{lane_short}`` are the lane's catalog display name (with
    # its article, and its short name) from ``notify_operators(provider=...)``; "cloud lane" when none is named. Each channel line names no user: the admin DM
    # (``detail``) carries the request id.
    "lane_grant_pending": (
        "{a_provider} grant is still unconfirmed after automated checks. It keeps being re-ensured and its "
        "expiry schedule is kept. Operator review is required."
    ),
    "lane_no_expiry": (
        "{a_provider} request reached reconciliation with no expiry, so no add was sent. Operator review is required."
    ),
    "lane_adoption_refused": (
        "{a_provider} request stuck in processing lacks the safety metadata "
        "reconciliation needs and was not adopted. Operator review is required."
    ),
    "lane_followup_skipped": (
        "{a_provider} follow-up remove was skipped because it could not prove nobody else holds the membership. "
        "Check the group membership; the admin DM has the request id."
    ),
    "lane_followup_failed": (
        "{a_provider} follow-up remove could not be scheduled or failed, and it is not retried. "
        "Check the group membership; the admin DM has the request id."
    ),
    "lane_second_pass_failed": (
        "The {provider} de-provision second pass could not be scheduled for an offboarded user. "
        "Check the user's {provider} requests and revoke any that are still live."
    ),
    "lane_second_pass_incomplete": (
        "The {provider} de-provision second pass could not read every live request, so one may be unrevoked. "
        "Check the offboarded user's {provider} requests."
    ),
    "lane_revoke_identity_unresolved": (
        "{a_provider} revoke could not resolve the user's identity and was not sent. "
        "Operator review is required; the admin DM has the request id."
    ),
    "lane_email_unverified": (
        "{a_provider} grant was made for a user whose {lane_short} work email is not verified, so console sign-in will "
        "fail until it is verified. The admin DM has the request id."
    ),
    "add_refused_assignment_name_taken": (
        "{a_provider} grant was refused because an earlier account with the same name still holds that role "
        "on the subscription. Remove the old assignment by hand; the admin DM has the request id."
    ),
    "add_refused_binding_edited": (
        "{a_provider} grant was refused by the lane and the request was failed. "
        "Check the access binding; the admin DM has the request id."
    ),
    "add_refused_baseline_too_large": (
        "{a_provider} grant was refused by the lane and the request was failed. "
        "Check the access binding; the admin DM has the request id."
    ),
    # Google Cloud end-of-grant checks (services/gcp_end.py). Named without the ``lane_`` prefix: an existing pin owns
    # every ``lane_*`` key. Alert-only, nothing is removed. Each channel line names no user, project or entry: the admin
    # DM (``detail``) carries the project id, the request id and the entries.
    "binding_changed": (
        "{a_provider} grant ended, but the access binding the bot removed was not the one it added "
        "(a different role, member or expiry). Check the project's access list; the admin DM has the details."
    ),
    "binding_duplicated": (
        "{a_provider} grant ended and more than one access binding carried the bot's request title. "
        "Check the project's access list; the admin DM has the details."
    ),
    "binding_missing": (
        "{a_provider} grant's access binding was already gone when the bot went to remove it. "
        "Check the project's access list; the admin DM has the details."
    ),
    "member_differs": (
        "{a_provider} grant was made, but the member the lane stored on the access binding is not the one the bot "
        "sent. Check the project's access binding; the admin DM has the request id and both members."
    ),
    "access_list_changed": (
        "A project's access list changed, by someone other than the bot, while a {provider} elevated grant was active. "
        "The bot changes nothing: review it. The admin DM has the project, the request id and the entries."
    ),
    # Lane drift report (lane-neutral). The channel line names no user or group: the admin DM carries the lane and
    # each (scope, group, user, direction).
    "lane_drift_found": (
        "A cloud lane's group membership does not match the bot's grants (a member with no grant, or a grant with no "
        "member). The bot never repairs this: investigate and remove or add the user by hand; the admin DM has the details."
    ),
    "lane_drift_resolved": (
        "A cloud lane membership mismatch reported earlier is no longer seen. The admin DM has the details."
    ),
    "lane_drift_not_running": (
        "A cloud lane's drift report has not completed several runs in a row, so membership drift is not being "
        "checked. Check the lane and its group configuration."
    ),
    "threshold": ("A cloud access assignment is still pending after automated checks. Operator review is required."),
    "cancel_failed": (
        "A cloud grant ended definitively, but its safety schedule could not be "
        "confirmed cancelled. Operator review is required."
    ),
    # Phase 6 Task 12. notify_operators raises ValueError for a reason it has
    # no message for, so the de-provision worker's alert would be dead in
    # production without this entry -- and green in tests, since every
    # failure-path test there patches the notifier. The message names no user:
    # it may be posted to a shared ops channel, and the audit log is the record
    # of who was de-provisioned.
    "scim_deprovision_failed": (
        "Automated de-provisioning could not revoke every cloud grant for a "
        "user removed in the identity provider. Operator action is required."
    ),
    "final_write_unavailable": (
        "A cloud access assignment could not be recorded because the database kept refusing the write. "
        "The access may be live. Operator action is required."
    ),
    # Issue #46. src/app_revoke.py's scheduled expiry posts this when the
    # provider delete is declined or raises: the row stays `approved` past its
    # expiry; retries are bounded when revoke.expiry_retry is on. The channel line names no request, user
    # or account; the admin DM (``detail``) carries them and the remediation.
    "scheduled_expiry_revoke_failed": (
        "A scheduled cloud access expiry could not remove the assignment at the provider. "
        "Access may still be live past its approved expiry. Operator action is required."
    ),
    # Task 7 (expiry backstop). src/app_revoke.py's scheduled expiry posts this when it could not read or write
    # the request row and returned 500 without raising. The channel line names no request, user or account; the
    # admin DM (``detail``) carries the request id and the remediation.
    "scheduled_expiry_status_write_failed": (
        "A scheduled cloud access expiry could not update its request record. "
        "Access may still be live past its approved expiry. Operator action is required."
    ),
    # Task 4 (revoke expiry hardening). The sweep's per-tick violation line pages
    # through this reason; the channel line names no request, user or account.
    "grant_invariant_violation": (
        "Automated checks found cloud access rows whose expiry state is inconsistent. Operator review is required."
    ),
    # GitHub JIT. The channel line names no repository or grant; the admin DM
    # carries them (numeric ids are not secrets in this system).
    "github_revoke_gave_up": (
        "A GitHub repository revocation could not complete and needs an operator. Managed access may still be live."
    ),
    "github_reconcile_sweep": (
        "The GitHub reconciliation sweep found an overdue or lost item. Operator review is required."
    ),
    # Task 22a. Reconcile's pending pass and the decision-flow handlers. Each
    # channel line names no repository or requester -- only the admin DM
    # detail may carry identifiers.
    "github_approval_post_failed": ("A GitHub approval prompt could not be posted or confirmed and needs an operator."),
    # NO SLACK EMITTER IN THIS RELEASE, BY DESIGN. A refused SUBMIT (the
    # `github_config_blocked` reason directly below) writes no
    # PENDING/EVIDENCE row -- there is nothing durable for the reconcile
    # sweep to see, and the ack path's 2.5s budget forbids an extra Slack
    # call on that hot path. This entry exists so `notify_operators` has a
    # message ready the day a caller needs one; today's reliable path is
    # Task 24's metric filter on the `github_jit.submission.config_blocked`
    # log line (global.md), not this key. Do not read the absence of a call
    # site as dead code.
    "github_config_blocked": (
        "A GitHub request was blocked by an unreadable or misconfigured policy input. Operator review is required."
    ),
    "github_dispatch_failed": (
        "A GitHub authorization dispatch failed and needs an operator. Managed access may still be pending."
    ),
    "github_grant_unresolved": (
        "A GitHub grant could not be confirmed and needs an operator. Managed access may still be pending."
    ),
    "github_grant_refused": (
        "A GitHub grant was refused by the platform and needs an operator. The request was not fulfilled."
    ),
    # Task 22b fix round 1 (Important 5). The pending pass's own
    # head-of-line starvation alert: two consecutive capped passes with the
    # SAME oldest due row, unmoved, mean a poisoned row is wedged at the
    # front of the queue and nothing behind it is being re-driven any faster
    # than it was before -- distinct from an ordinary large (but healthy,
    # draining) backlog, which this message must not be confused with.
    "github_pending_pass_starved": (
        "The GitHub pending-request sweep is stuck behind one request and is not making progress. "
        "Operator review is required."
    ),
}


class _Delivery(NamedTuple):
    delivered: int
    total: int
    complete: bool
    cause: str | None


def _slack_error_code(error: Exception) -> str | None:
    return getattr(getattr(error, "response", None), "get", lambda _k: None)("error")


def _admin_is_reachable(destination: str, inactive: frozenset[str] = frozenset()) -> bool:
    """Whether an admin destination can receive a DM: not in the recorded inactive set. Pure; the set comes from the
    6-hourly Slack walk (see ``_inactive_admin_ids``), never a live call. An inactive admin is dropped from the carrier
    set, so a detail alert with no other reachable admin falls under ``detail_no_admin`` rather than an endless
    re-send. When EVERY admin is recorded inactive the caller re-adds them (never leave detail alerts with nobody);
    if all of those DMs then fail it also finishes as ``detail_no_admin``, and if any succeeds it is a normal delivery."""
    return destination not in inactive


def _inactive_admin_ids(now: datetime) -> frozenset[str]:
    """Admin ids the last sync recorded as inactive, or empty when the record is missing, malformed or too old."""
    try:
        doc = get_config_value(ADMIN_HEALTH_KEY)
        if not isinstance(doc, dict):
            return frozenset()
        checked_at = datetime.fromisoformat(doc["checked_at"])
        if checked_at.tzinfo is None or checked_at.utcoffset() is None:
            return frozenset()
        if not timedelta(0) <= now - checked_at <= INACTIVE_ADMIN_MAX_AGE:
            return frozenset()
        ids = doc["inactive_user_ids"]
        if not isinstance(ids, list):
            return frozenset()
        return frozenset(item for item in ids if isinstance(item, str))
    except Exception:
        return frozenset()


def _finish(
    delivered: int, total: int, carrier_ok: bool, cause: str | None = None, *, no_admin_detail: bool = False
) -> _Delivery:
    if not carrier_ok:
        if cause is None:
            if total == 0:
                cause = "no_destination"
            elif delivered == 0:
                cause = "all_failed"
            else:
                cause = "detail_undelivered"
        logger.error("%s cause=%s delivered=%d total=%d", OPS_ALERT_UNDELIVERED_EVENT, cause, delivered, total)
    else:
        if 0 < delivered < total and not no_admin_detail:
            logger.warning("%s delivered=%d total=%d", OPS_ALERT_PARTIAL_EVENT, delivered, total)
        if no_admin_detail:
            # The detail reached no human because no reachable admin exists. Counted delivered (a re-send cannot
            # fix a configuration gap), but the loss is made visible, once.
            logger.warning(
                "%s cause=%s delivered=%d total=%d", OPS_ALERT_UNDELIVERED_EVENT, DETAIL_NO_ADMIN, delivered, total
            )
        cause = None
    return _Delivery(delivered, total, carrier_ok, cause)


def _deliver(client, text: str, *, admin_text: str | None = None) -> _Delivery:
    """Post ``text`` to every operator destination and log the fixed delivery tokens.

    ``admin_text``, when given, is sent to admin DMs INSTEAD of ``text``. The
    ops_channel may be shared, so identifying detail belongs only in the
    individual DMs -- the channel keeps the generic message and the audit log
    remains the full record.

    ``complete`` is True when at least one CARRIER (a destination that received the full message) got it: every
    admin DM, plus the channel when no separate ``admin_text`` exists or when there is no admin destination at all.
    """
    try:
        ops_channel = get_config_value("ops_channel")
        admin_users = get_config_value("admin_users")
    except Exception as error:
        logger.error(
            "Could not load reconciliation notification configuration (exception_class=%s)",
            type(error).__name__,
        )
        return _finish(0, 0, False, "config_unreadable")
    channel_destinations = []
    if isinstance(ops_channel, str) and ops_channel.strip():
        channel_destinations.append(ops_channel.strip())
    admin_destinations = []
    if isinstance(admin_users, list):
        admin_destinations.extend(item.strip() for item in admin_users if isinstance(item, str) and item.strip())
    # An admin who is also configured as the ops_channel must not be messaged
    # twice; the channel entry wins and keeps the generic text.
    seen = set(channel_destinations)
    admin_destinations = [d for d in dict.fromkeys(admin_destinations) if d not in seen]
    inactive = _inactive_admin_ids(datetime.now(timezone.utc))
    # Never remove the last admin: a wrong signal must not leave detail alerts with nobody.
    guard_readded = bool(admin_destinations) and inactive.issuperset(admin_destinations)
    if guard_readded:
        inactive = frozenset()
    skipped = len([d for d in admin_destinations if d in inactive])
    if skipped:
        logger.info("ops_alert.skipped_inactive count=%d", skipped)
    admin_destinations = [d for d in admin_destinations if _admin_is_reachable(d, inactive)]
    channel_carries = admin_text is None or not admin_destinations
    no_admin_detail = admin_text is not None and not admin_destinations
    # (destination, text, is_carrier)
    destinations = [(d, text, channel_carries) for d in channel_destinations]
    destinations += [(d, admin_text or text, True) for d in admin_destinations]
    if not destinations:
        logger.error("No valid reconciliation notification destination is configured")
        return _finish(0, 0, False)

    delivered = 0
    carrier_ok = False
    for destination, destination_text, is_carrier in destinations:
        try:
            client.chat_postMessage(channel=destination, text=destination_text)
        except Exception as error:
            logger.error(
                "Could not notify reconciliation operators (exception_class=%s error=%s)",
                type(error).__name__,
                _slack_error_code(error),
            )
        else:
            delivered += 1
            carrier_ok = carrier_ok or is_carrier
    if guard_readded and admin_text is not None and not carrier_ok and delivered > 0:
        # Every admin is recorded inactive and the re-added admins' DMs all failed: no reachable admin exists, the
        # same configuration gap as ``detail_no_admin``. Counting it undelivered would re-send and page every pass.
        no_admin_detail = True
        carrier_ok = True
    return _finish(delivered, len(destinations), carrier_ok, no_admin_detail=no_admin_detail)


def _deliver_ops(client, text: str, *, admin_text: str | None = None) -> tuple[int, int]:
    """``(delivered, total)`` destinations reached; ``(0, 0)`` when nothing is configured or the configuration
    cannot be read. See ``_deliver``."""
    d = _deliver(client, text, admin_text=admin_text)
    return d.delivered, d.total


def _notify_ops(client, text: str, *, admin_text: str | None = None) -> bool:
    """True when at least one carrier received the complete message (see ``_deliver``)."""
    return _deliver(client, text, admin_text=admin_text).complete


def post_ops_text(client, text: str) -> bool:
    """Send ``text`` verbatim to every operator destination. Never raises."""
    try:
        return _notify_ops(client, text)
    except Exception as error:
        logger.error("Operator text notification failed (exception_class=%s)", type(error).__name__)
        return False


def _canned_message(reason: str, lane_names: Mapping[str, str] | None) -> str:
    try:
        message = OPERATOR_MESSAGES[reason]
    except KeyError as error:
        raise ValueError("unsupported reconciliation notification reason") from error
    if "{" in message:
        # Lane messages carry ``{provider}`` / ``{a_provider}`` / ``{lane_short}``; the caller supplies the names
        # (``core.lanes.lane_alert_names``) so this module imports no lane code. Without them: "cloud lane".
        names = lane_names or {"provider": "cloud lane", "a_provider": "A cloud lane", "lane_short": "cloud lane"}
        for key, value in names.items():
            message = message.replace("{" + key + "}", value)
    return message


def notify_operators(
    client, *, reason: str, detail: str | None = None, lane_names: Mapping[str, str] | None = None
) -> bool:
    """True when at least one carrier received the complete message (see ``_deliver``).

    ``detail``, when given, replaces the canned message for admin DMs only. ``lane_names`` fills the placeholders of a lane
    message (see ``core.lanes.lane_alert_names``).

    Callers depend on the notify-before-mark ordering this function anchors
    (see ``grant_reconciliation._manual_review``).
    """
    message = _canned_message(reason, lane_names)
    admin_message = detail.strip() if isinstance(detail, str) and detail.strip() else None
    return _notify_ops(client, message, admin_text=admin_message)


def notify_operators_delivery(
    client, *, reason: str, detail: str | None = None, lane_names: Mapping[str, str] | None = None
) -> tuple[int, int]:
    """``notify_operators`` for a caller that must know HOW MANY destinations were reached, ``(delivered, total)``.

    ``notify_operators``'s boolean is True when at least one carrier received the complete message, so a caller
    that needs per-destination counts (to avoid re-posting to those that worked) uses this instead.
    """
    message = _canned_message(reason, lane_names)
    admin_message = detail.strip() if isinstance(detail, str) and detail.strip() else None
    return _deliver_ops(client, message, admin_text=admin_message)


def alert_unrecorded_grant(client, request_id: str) -> None:
    """A final grant write gave up: the access may be live while the row does not say so. Never raises."""
    try:
        notify_operators(
            client,
            reason="final_write_unavailable",
            detail=f"Request {request_id} could not be recorded as granted. The access may be live: check it.",
        )
    except Exception as error:
        logger.error("Could not alert operators (exception_class=%s)", type(error).__name__)
