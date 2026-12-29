"""Slack profile-email lookup for access-request submissions.

Leaf module (stdlib only) so callers outside submission delivery can resolve a
requester's email without importing the delivery graph.
"""

import logging

# Keep the original logger name so existing log queries and caplog filters match.
logger = logging.getLogger("src.services.submission_delivery")

# How many times to attempt the Slack profile-email lookup before giving up on
# this invocation. A transient empty/failed response is common and usually
# resolves on retry, so we retry in-process first, then leave the request
# retryable for the redrive path.
SUBMISSION_EMAIL_LOOKUP_ATTEMPTS = 3


def _resolve_requester_email(
    client,
    slack_user_id: str,
    *,
    attempts: int = SUBMISSION_EMAIL_LOOKUP_ATTEMPTS,
    reraise: bool = False,
) -> str | None:
    """Return the requester's Slack profile email, retrying transient misses.

    Returns the trimmed email on success, or None if every attempt produced a
    response without a usable email (caller decides transient vs terminal).

    ``reraise=True`` lets a failed ``users_info`` call propagate instead of
    being folded into the same ``None`` as "the profile has no email": the
    time-boxed submit path must tell a transient Slack failure (retry) from a
    genuinely unresolvable identity (an operator problem).
    """
    for attempt in range(attempts):
        try:
            user_info = client.users_info(user=slack_user_id)
        except Exception:
            if reraise:
                raise
            logger.warning(
                "Slack users_info lookup failed (attempt=%d/%d)",
                attempt + 1,
                attempts,
                exc_info=True,
            )
            continue
        # client.users_info(...) normally returns a slack_sdk.web.SlackResponse,
        # which is NOT a dict but exposes the payload via a `.data` dict
        # attribute. Normalize to that dict first so the extraction below
        # works for both the real SlackResponse and plain-dict test doubles.
        payload = (
            user_info.data if hasattr(user_info, "data") and isinstance(getattr(user_info, "data"), dict) else user_info
        )
        email = (
            payload.get("user", {}).get("profile", {}).get("email")
            if isinstance(payload, dict)
            and isinstance(payload.get("user"), dict)
            and isinstance(payload["user"].get("profile"), dict)
            else None
        )
        if isinstance(email, str) and email.strip():
            return email.strip()
        logger.warning(
            "Slack profile email missing in users_info response (attempt=%d/%d)",
            attempt + 1,
            attempts,
        )
    return None
