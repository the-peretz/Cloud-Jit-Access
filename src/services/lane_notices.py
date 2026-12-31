"""Controller-side notices for definite lane refusals. Never log user information or identifiers."""

import logging
from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid5

from src.core import provider_catalog
from src.core.lanes import lane_alert_names, lane_display_name
from src.services.dynamo import claim_row_alert

logger = logging.getLogger(__name__)

#: Refusal code -> ops-alert reason. The reasons carry no ``lane_`` prefix because ``test_lane_alert_copy`` pins every
#: ``lane_*`` OPERATOR_MESSAGES key to Oracle's copy.
_OPS_REASONS = {
    "lane_assignment_name_taken": "add_refused_assignment_name_taken",
    "lane_binding_edited": "add_refused_binding_edited",
    "lane_baseline_too_large": "add_refused_baseline_too_large",
}


REQUESTER_REFUSAL_TEXT: dict[str, str] = {
    "lane_user_not_found": (
        "You have no account in the Azure tenant {tenant}, so {role} on subscription {subscription} was not "
        "granted. Your account there must have the same name as your work email, on that tenant's own domain. "
        "Ask IT if you need one."
    ),
    "lane_user_not_member": (
        "Your account in the Azure tenant {tenant} is not a member account, so {role} on subscription "
        "{subscription} was not granted."
    ),
    "lane_user_disabled": (
        "Your account in the Azure tenant {tenant} is disabled, so {role} on subscription {subscription} was "
        "not granted."
    ),
    "lane_user_email_mismatch": (
        "The account with your name in the Azure tenant {tenant} does not list your work email, so {role} on "
        "subscription {subscription} was not granted. Ask IT to add your work email to your own account there."
    ),
    "lane_assignment_exists": (
        "An existing role assignment conflicts with your request for {role} on subscription {subscription} "
        "in {tenant}. The bot did not grant access. Ask the access team to review the assignment."
    ),
    "lane_subscription_refused": (
        "The bot could not verify that {subscription} is an enabled subscription in the Azure tenant {tenant}, "
        "so nothing was granted."
    ),
    "lane_assignment_name_taken": (
        "An earlier account with your name in the Azure tenant {tenant} still holds {role} on subscription "
        "{subscription}, so nothing was granted. Ask the access team to remove the old assignment."
    ),
}


def requester_refusal_text(request, error_code: str) -> str | None:
    """Plain text shared by the request record and requester DM."""
    template = REQUESTER_REFUSAL_TEXT.get(error_code)
    if not template:
        return None
    try:
        entry = provider_catalog.get(request.cloud_provider)
    except provider_catalog.UnknownProvider:
        return None
    if entry.family != "azure":
        return None
    return template.format(tenant=entry.group_label, role=request.permission, subscription=request.account_id)


def notify_add_refusal(request, error_code: str, *, client) -> None:
    try:
        text = requester_refusal_text(request, error_code)
        if text and request.slack_user_id:
            from src.services.notifications import send_lane_refusal_notice

            message_id = uuid5(NAMESPACE_URL, f"cloud-access-lane-refusal:{request.request_id}:{error_code}")
            send_lane_refusal_notice(
                client, slack_user_id=request.slack_user_id, client_msg_id=str(message_id), text=text
            )
    except Exception as error:
        logger.error("Could not send the requester refusal notice (exception_class=%s)", type(error).__name__)

    try:
        if error_code == "lane_user_not_found":
            from src.services.providers.base import _notify_user_not_found

            _notify_user_not_found(request.user_email, lane_display_name(request.cloud_provider))
            return
        reason = _OPS_REASONS.get(error_code)
        if reason is None:
            return
        from src.services.ops_notify import notify_operators

        notify_operators(
            client,
            reason=reason,
            detail=f"Request {request.request_id} was refused by the lane ({error_code}).",
            lane_names=lane_alert_names(request.cloud_provider),
        )
    except Exception as error:
        logger.error("Could not send the add-refusal notice (exception_class=%s)", type(error).__name__)


def notify_member_differs(request, stored_member, *, client) -> None:
    """Spec 5.3: tell ops once when the member the lane stored is not the one the bot sent.

    The admin DM names both members and the project; the channel line names no one. A no-op for a lane that reports no
    member, so a row of any other provider is never touched. Never raises.
    """
    try:
        sent = getattr(request, "provider_principal_id", None)
        if not isinstance(stored_member, str) or not stored_member or not isinstance(sent, str) or not sent:
            return
        if stored_member.lower() == sent.lower():
            return
        try:
            first = claim_row_alert(
                request.request_id, kind="lane_member_differs", now=datetime.now(timezone.utc), window=None
            )
        except Exception as error:
            logger.error("Could not record the member-differs alert (exception_class=%s)", type(error).__name__)
            first = True
        if not first:
            return
        from src.services.ops_notify import notify_operators

        notify_operators(
            client,
            reason="member_differs",
            detail=(
                f"Request {request.request_id} on {request.account_id}: the bot sent member {sent}, but the lane "
                f"stored {stored_member}. Check the project's access binding; the bot changes nothing."
            ),
            lane_names=lane_alert_names(request.cloud_provider),
        )
    except Exception as error:
        logger.error("Could not send the member-differs notice (exception_class=%s)", type(error).__name__)
