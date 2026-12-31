"""Email -> Slack user ID resolution with a DynamoDB cache.

Requests that do not originate in Slack (web, API, MCP) identify their requester
by email, but ``AccessRequest`` requires a ``slack_user_id``: it is in
``_SUBMISSION_IMMUTABLE_FIELDS`` and ``_delivery_destinations`` asserts
``requester_target == slack_user_id`` (submission_delivery.py:440-442). This
module is that seam. It must be called BEFORE any durable write, so an
unresolvable requester costs nothing and leaves the idempotency token reusable.

Terminal vs transient matters: a requester with no Slack account will never
succeed (PolicyViolation -> 422), while a rate-limited or unreachable Slack will
(Transient -> 503, safe to retry with the same Idempotency-Key).
"""

import logging

from src.config import get_table_name
from src.core.errors import PolicyViolation, Transient
from src.core.slack_lookup_errors import TERMINAL_LOOKUP_ERRORS
from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry
from src.services.dynamo import (
    get_cached_slack_user_id,
    put_cached_slack_user_id,
    sync_users,
)
from src.services.slack_profile_email import _resolve_requester_email

logger = logging.getLogger(__name__)

# Mirrors submission_delivery.SUBMISSION_EMAIL_LOOKUP_ATTEMPTS: retry a flaky
# Slack in-process before giving the caller a retryable error.
SLACK_LOOKUP_ATTEMPTS = 3

# Total seconds one users.list walk may sleep on 429s. The walk runs in the revoke
# Lambda's sync, which has its own run budget that counts this time.
SLACK_WALK_RATELIMIT_BUDGET_SECONDS = 30.0

# Slack error codes that will never succeed on retry for this email.
_TERMINAL_LOOKUP_ERRORS = TERMINAL_LOOKUP_ERRORS

_NO_SLACK_ACCOUNT_MESSAGE = "requester has no Slack account"


def _require_email(email) -> str:
    if not isinstance(email, str) or not email.strip():
        raise ValueError("email must be a non-empty string")
    return email.strip()


def _to_payload_dict(response):
    """Normalize a slack_sdk response to its underlying payload dict.

    slack_sdk's WebClient methods return a ``SlackResponse``, which is NOT a
    dict (``isinstance(resp, dict)`` is False) but exposes the real payload
    dict at ``.data``. Plain dict literals (as used in tests) pass through
    unchanged. Normalize FIRST, before any isinstance/dict-shaped access —
    checking isinstance(response, dict) before this step would silently
    treat every real Slack response as unusable.
    """
    data = getattr(response, "data", None)
    return data if isinstance(data, dict) else response


def _slack_error_code(exc) -> str | None:
    response = getattr(exc, "response", None)
    payload = _to_payload_dict(response)
    if isinstance(payload, dict):
        code = payload.get("error")
        return code if isinstance(code, str) else None
    try:
        code = payload["error"]
    except Exception:
        return None
    return code if isinstance(code, str) else None


def _usable_user_id(response) -> str | None:
    """Extract a DM-able user ID from a users_lookupByEmail response."""
    payload = _to_payload_dict(response)
    if not isinstance(payload, dict):
        return None
    user = payload.get("user")
    if not isinstance(user, dict):
        return None
    if user.get("deleted") or user.get("is_bot"):
        return None
    user_id = user.get("id")
    return user_id.strip() if isinstance(user_id, str) and user_id.strip() else None


def _carries(client, slack_user_id: str, email: str) -> bool:
    """Whether the account's profile address is ``email``. Raises Transient when it cannot be read."""
    address = _resolve_requester_email(client, slack_user_id)
    if not address:
        raise Transient("Slack profile address is unavailable", reason_code="slack_lookup_failed")
    return address.casefold() == email.casefold()


def resolve_slack_user_id(
    email: str, *, client, use_cache: bool = True, require_profile_address: bool = False
) -> str:
    """Return the Slack user ID for ``email``, caching lookups.

    ``use_cache=False`` asks Slack even when a match is stored, and replaces the stored one.
    ``require_profile_address=True`` returns only an account whose profile carries ``email``: a stored match
    that no longer does is looked up again, and a lasting difference is a PolicyViolation.

    Raises:
        ValueError: ``email`` is not a usable string.
        PolicyViolation: the email has no usable Slack account (terminal, 422).
        Transient: Slack could not be reached or answered (retryable, 503).
    """
    email = _require_email(email)

    if require_profile_address:
        slack_user_id = resolve_slack_user_id(email, client=client, use_cache=use_cache)
        if _carries(client, slack_user_id, email):
            return slack_user_id
        slack_user_id = resolve_slack_user_id(email, client=client, use_cache=False)
        if _carries(client, slack_user_id, email):
            return slack_user_id
        raise PolicyViolation("the Slack account found for this address does not use it")

    try:
        cached = get_cached_slack_user_id(email) if use_cache else None
    except Exception:
        # A broken cache must degrade to a live lookup, never fail the request.
        logger.warning("Slack user cache read failed for %s", email, exc_info=True)
        cached = None
    if cached:
        return cached

    last_error_code = None
    for attempt in range(SLACK_LOOKUP_ATTEMPTS):
        try:
            response = client.users_lookupByEmail(email=email)
        except Exception as exc:
            code = _slack_error_code(exc)
            if code in _TERMINAL_LOOKUP_ERRORS:
                logger.info("Slack has no account for %s (%s)", email, code)
                raise PolicyViolation(_NO_SLACK_ACCOUNT_MESSAGE) from exc
            last_error_code = code or exc.__class__.__name__
            logger.warning(
                "Slack users_lookupByEmail failed for %s (attempt=%d/%d, error=%s)",
                email,
                attempt + 1,
                SLACK_LOOKUP_ATTEMPTS,
                last_error_code,
                exc_info=True,
            )
            continue

        user_id = _usable_user_id(response)
        if user_id is None:
            # A well-formed response describing a deleted/bot/unusable account is
            # terminal — retrying returns the same answer.
            logger.info("Slack account for %s is not DM-able", email)
            raise PolicyViolation(_NO_SLACK_ACCOUNT_MESSAGE)

        try:
            put_cached_slack_user_id(email, user_id)
        except Exception:
            logger.warning("Slack user cache write failed for %s", email, exc_info=True)
        return user_id

    raise Transient(
        f"Slack user lookup failed for {email} ({last_error_code})",
        reason_code="slack_lookup_failed",
    )


def walk_slack_members(client) -> list[dict]:
    """Every ``users.list`` member (deleted accounts and bots included), following pagination.

    A Slack 429 is waited out within ``SLACK_WALK_RATELIMIT_BUDGET_SECONDS`` for the
    whole walk; a walk that stays limited raises, so the caller writes nothing.
    """
    budget = RateLimitBudget(SLACK_WALK_RATELIMIT_BUDGET_SECONDS)
    members: list[dict] = []
    cursor = None
    while True:
        kwargs = {"limit": 200}
        if cursor:
            kwargs["cursor"] = cursor
        response = call_with_ratelimit_retry(lambda: client.users_list(**kwargs), budget=budget)
        payload = _to_payload_dict(response)
        page = payload.get("members") if isinstance(payload, dict) else None
        members.extend(member for member in page or [] if isinstance(member, dict))
        metadata = payload.get("response_metadata") if isinstance(payload, dict) else None
        cursor = metadata.get("next_cursor") if isinstance(metadata, dict) else None
        if not cursor:
            break
    return members


def refresh_slack_user_cache(client, *, members: list[dict] | None = None) -> dict:
    """Repopulate the cache from a full users.list walk.

    Called by the daily sync job. Delegates to ``dynamo.sync_users``, whose
    empty-fetch guard and delete-absent semantics are exactly right here.
    ``members`` is a walk the caller already did; the walk runs only when it is None.
    Returns ``{"upserted": int, "deleted": int}``.
    """
    if members is None:
        members = walk_slack_members(client)
    users = []
    for member in members:
        if member.get("deleted") or member.get("is_bot"):
            continue
        profile = member.get("profile")
        email = profile.get("email") if isinstance(profile, dict) else None
        user_id = member.get("id")
        if not (isinstance(email, str) and email.strip()):
            continue
        if not (isinstance(user_id, str) and user_id.strip()):
            continue
        users.append({"email": email.strip().lower(), "user_id": user_id.strip()})

    return sync_users(get_table_name("slack_users"), users)
