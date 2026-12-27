"""Controller-side notices for a lane's definite add refusal (never called inside the grant worker, which has no
Slack path). The requester sees the failed state as on every other cloud; this tells the admins and, for the two
refusals that need a human, the operators. Never raises, never logs the user, the member or ids."""

import logging
from datetime import datetime, timezone

from src.core.lanes import lane_alert_names, lane_display_name
from src.services.dynamo import claim_row_alert

logger = logging.getLogger(__name__)

#: Refusal code -> ops-alert reason. The reasons carry no ``lane_`` prefix because ``test_lane_alert_copy`` pins every
#: ``lane_*`` OPERATOR_MESSAGES key to Oracle's copy. The other refusals send nothing beyond the failed state.
_OPS_REASONS = {
    "lane_binding_edited": "add_refused_binding_edited",
    "lane_baseline_too_large": "add_refused_baseline_too_large",
}


def notify_add_refusal(request, error_code: str, *, client) -> None:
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
