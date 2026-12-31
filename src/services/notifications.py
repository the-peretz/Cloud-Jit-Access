import logging
import re
import unicodedata
import uuid
from urllib.parse import quote
from datetime import datetime

from src.models.request import AccessRequest, chosen_duration_hours
from src.core.provider_catalog import UnknownProvider, get as get_catalog_entry
from src.core.provider_registry import all_providers, registered_ids

logger = logging.getLogger(__name__)

SLACK_USER_ID_PATTERN = re.compile(r"[UW][A-Z0-9]{8,31}")

SLACK_SECTION_TEXT_LIMIT = 3000
SLACK_SECTION_FIELD_TEXT_LIMIT = 2000
SLACK_TOP_LEVEL_TEXT_LIMIT = 4000
# A denied result has at most four dynamic components; 4 x 700 plus its
# fixed copy remains below the 3,000-character section limit.
RESULT_DYNAMIC_TEXT_BUDGET = 700
REQUESTER_ID_TEXT_BUDGET = 256
# Six approval fallback components at this budget plus labels remain < 4,000.
FALLBACK_COMPONENT_TEXT_BUDGET = 600
TRUNCATION_SUFFIX = "…"

_MRKDWN_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}

# Requester copy for lane-backed providers, keyed by the catalog entry's ``lane`` value. A lane with no entry gets
# no propagation line and no unverified-email line (never another lane's text).
_LANE_PROPAGATION_LINES = {
    "azure": "Azure access can take a few minutes to start working.",
    "oci": "Oracle access can take about 2 minutes to start working.",
    "gcp": "Google Cloud access can take a few minutes to start working.",
}
# Where the requester signs in to use the grant, by lane. ``{account_id}`` is the project id.
_LANE_CONSOLE_LINKS = {"gcp": "https://console.cloud.google.com/home/dashboard?project={account_id}"}
_LANE_UNVERIFIED_EMAIL_LINES = {
    "oci": "Your Oracle work email is not verified yet, so console sign-in will fail until IT verifies it."
}

PROVIDER_DISPLAY_NAMES = {entry.id: entry.display_name for entry in all_providers()}


def _lane_of(cloud_provider: str) -> str | None:
    try:
        return get_catalog_entry(cloud_provider).lane
    except UnknownProvider:
        return None


def format_provider_name(cloud_provider: str) -> str:
    """Human-readable provider display name. Falls back to title-casing for unknown providers."""
    return PROVIDER_DISPLAY_NAMES.get(cloud_provider, cloud_provider.title())


def escape_mrkdwn_text(text: str, max_length: int = None) -> str:
    """Escape Slack control characters and optionally bound the encoded output."""
    escaped = "".join(_MRKDWN_ESCAPES.get(char, char) for char in text)
    if max_length is None or len(escaped) <= max_length:
        return escaped
    if max_length <= len(TRUNCATION_SUFFIX):
        return TRUNCATION_SUFFIX[:max_length]

    content_budget = max_length - len(TRUNCATION_SUFFIX)
    pieces = []
    encoded_length = 0
    for char in text:
        token = _MRKDWN_ESCAPES.get(char, char)
        if encoded_length + len(token) > content_budget:
            break
        pieces.append(token)
        encoded_length += len(token)
    return "".join(pieces) + TRUNCATION_SUFFIX


def _truncate_plain_text(text: str, max_length: int) -> str:
    if len(text) <= max_length:
        return text
    return text[: max_length - len(TRUNCATION_SUFFIX)] + TRUNCATION_SUFFIX


def _format_expiry(expires_at: str) -> str:
    """Render an ISO-8601 expiry as Slack's ``<!date^...>`` manual parsing
    string, so the requester sees it in their own timezone.

    This is a local, deliberately minimal re-implementation of
    ``src/services/revocation.py::_parse_timestamp`` rather than an import of
    it: this module's only production import today is ``AccessRequest`` (pure
    stdlib + models), while ``revocation.py`` pulls in ``src.services.scheduler``
    and transitively ``boto3``. Reusing the private helper across modules would
    drag AWS SDK imports into a pure Slack-formatting module for one string.

    On any parse failure (unparseable, or missing tzinfo) this returns the
    same escaped-and-bounded rendering the caller used before this token
    existed -- callers must never see a broken ``<!date^None^...>`` token,
    and the fallback must not skip the mrkdwn escaping every other dynamic
    field on this DM gets (``expires_at`` is caller-controlled data, same as
    ``denial_reason``).
    """
    safe_raw = escape_mrkdwn_text(expires_at, RESULT_DYNAMIC_TEXT_BUDGET)
    try:
        timestamp = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return safe_raw
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return safe_raw
    epoch = int(timestamp.timestamp())
    return f"<!date^{epoch}^{{date_short_pretty}} at {{time}}|{safe_raw}>"


def _normalize_plain_summary(text: str) -> str:
    control_safe = "".join(
        " " if char.isspace() or unicodedata.category(char).startswith("C") else char for char in text
    )
    return " ".join(control_safe.split())


def _bounded_mrkdwn_value(prefix: str, text: str, limit: int, suffix: str = "") -> str:
    value_budget = limit - len(prefix) - len(suffix)
    return f"{prefix}{escape_mrkdwn_text(text, value_budget)}{suffix}"


def format_account_label(account_name: str, account_id: str = None, cloud_provider: str = None) -> str:
    """Account display text. Appends the account number for supported providers."""
    if cloud_provider in registered_ids() and account_id:
        return f"{account_name} ({account_id})"
    return account_name


def resolve_account_name(account: dict, account_id: str) -> str:
    """account["account_name"] when it is a non-empty string, else account_id.

    Falls back on missing/None/empty/whitespace-only values and on account
    being falsy (e.g. None), not just on a missing key.
    """
    name = account.get("account_name") if account else None
    return name if isinstance(name, str) and name.strip() else account_id


def _format_slack_user_reference(slack_user_id: str) -> str:
    if SLACK_USER_ID_PATTERN.fullmatch(slack_user_id):
        return f"<@{slack_user_id}>"
    return escape_mrkdwn_text(slack_user_id, REQUESTER_ID_TEXT_BUDGET)


def format_duration_hours(hours) -> str:
    """ "4 hours" / "1 hour", or "" for an absent or unusable value.

    Returning "" rather than raising is deliberate: a message builder must
    never be the thing that fails a grant notification, and an absent duration
    is the ordinary legacy case, not an error.
    """
    if not isinstance(hours, int) or isinstance(hours, bool) or hours < 1:
        return ""
    return f"{hours} hour" if hours == 1 else f"{hours} hours"


def _read_account(account_id: str) -> dict | None:
    from src.services.dynamo import get_account

    return get_account(account_id)


def format_grant_duration(request: AccessRequest) -> str:
    """How long approving this request grants access for, for an approver to read."""
    text = _role_grant_duration(request)
    if not getattr(request, "sandbox_lease_id", None):
        return text
    if text == "No time limit":
        return "Until the sandbox lease ends"
    return f"{text}. Access also ends when the sandbox lease ends"


def _role_grant_duration(request: AccessRequest) -> str:
    from src.services.revocation import effective_duration_hours, validate_role_policy

    chosen = None
    try:
        chosen = chosen_duration_hours(request)
        role = validate_role_policy(_read_account(request.account_id), request.cloud_provider, request.permission)
        if role["time_limited"] is False:
            return "No time limit"
        hours = format_duration_hours(effective_duration_hours(request, role, request.permission))
        return hours if chosen is not None else f"Role maximum ({hours})"
    except Exception as error:
        # A message builder must never be the thing that fails a notification.
        logger.warning("Could not work out the grant duration (exception_class=%s)", type(error).__name__)
        requested = format_duration_hours(chosen)
        return f"{requested} or the role maximum, if lower" if requested else "Role maximum"


_SOURCE_LABELS = {"mcp": "MCP", "web": "UI", "slack": "Slack", "api": "API", "scim": "SCIM", "sandbox": "Sandbox"}


def _source_label(value) -> str:
    # Absent/blank is the historical `source or "slack"` coercion (see
    # src/core/sources.py). An unrecognised value is shown as stored: a
    # notification must never be the thing that fails on a surprising row.
    text = str(value).strip() if value is not None else ""
    if not text:
        return _SOURCE_LABELS["slack"]
    return _SOURCE_LABELS.get(text, text)


def format_request_source(request: AccessRequest) -> str:
    """Where the request came from, for an approver to read.

    DISPLAY ONLY. ``origin_source`` is audit-only (see AccessRequest): it is
    shown here so an approver can see a re-request descends from, say, an MCP
    request, and must never feed an approval or replace decision.
    """
    label = _source_label(request.source)
    origin = request.origin_source
    if origin is None or not str(origin).strip():
        return label
    origin_label = _source_label(origin)
    if origin_label == label:
        return label
    return f"{label} (re-request of {origin_label})"


def _build_request_summary_blocks(
    request: AccessRequest,
    account_name: str,
    account_id: str = None,
    *,
    header: str = "Access Request",
) -> list:
    label = format_account_label(account_name, account_id, request.cloud_provider)
    requester = _format_slack_user_reference(request.slack_user_id)
    requester_prefix = f"*Requester:*\n{requester} ("
    requester_text = _bounded_mrkdwn_value(
        requester_prefix,
        request.user_email,
        SLACK_SECTION_FIELD_TEXT_LIMIT,
        suffix=")",
    )
    provider_text = _bounded_mrkdwn_value(
        "*System:*\n",
        format_provider_name(request.cloud_provider),
        SLACK_SECTION_FIELD_TEXT_LIMIT,
    )
    account_text = _bounded_mrkdwn_value(
        "*Account:*\n",
        label,
        SLACK_SECTION_FIELD_TEXT_LIMIT,
    )
    permission_text = _bounded_mrkdwn_value(
        "*Permission:*\n",
        request.permission,
        SLACK_SECTION_FIELD_TEXT_LIMIT,
    )
    source_text = _bounded_mrkdwn_value(
        "*Source:*\n",
        format_request_source(request),
        SLACK_SECTION_FIELD_TEXT_LIMIT,
    )
    duration_text = _bounded_mrkdwn_value(
        "*Duration:*\n",
        format_grant_duration(request),
        SLACK_SECTION_FIELD_TEXT_LIMIT,
    )
    normalized_justification = _normalize_plain_summary(request.justification)
    justification_text = _truncate_plain_text(
        f"Justification: {normalized_justification}",
        SLACK_SECTION_TEXT_LIMIT,
    )
    return [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": requester_text, "verbatim": True},
                {"type": "mrkdwn", "text": provider_text, "verbatim": True},
                {"type": "mrkdwn", "text": account_text, "verbatim": True},
                {"type": "mrkdwn", "text": permission_text, "verbatim": True},
                {"type": "mrkdwn", "text": source_text, "verbatim": True},
                {"type": "mrkdwn", "text": duration_text, "verbatim": True},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "plain_text",
                "text": justification_text,
                "emoji": False,
            },
        },
    ]


_ENGINE_INCOMPLETE_HEAD = (
    "*Auto-approve could not complete this grant.* This request was approved automatically but the grant did "
    "not finish, so it is not waiting on a policy decision. "
)
#: Keyed by ``approvals.ENGINE_INCOMPLETE_STATES``; each tail states what
#: Approve really does (``dynamo.claim_request_processing``).
ENGINE_INCOMPLETE_NOTICES = {
    "processing": _ENGINE_INCOMPLETE_HEAD
    + "Approve retries the grant once its 10 minute processing hold has ended; until then Approve only "
    "refreshes this message.",
    "failed_retry_now": _ENGINE_INCOMPLETE_HEAD + "Approve retries the grant now.",
    "failed_schedule_kept": _ENGINE_INCOMPLETE_HEAD
    + "Its expiry schedule was kept, so Approve cannot retry it; deny it or have the requester submit a new request.",
}


def build_approval_blocks(
    request: AccessRequest, account_name: str, account_id: str = None, *, engine_incomplete: str | None = None
) -> list:
    notice_text = ENGINE_INCOMPLETE_NOTICES.get(engine_incomplete)
    notice = [{"type": "context", "elements": [{"type": "mrkdwn", "text": notice_text}]}] if notice_text else []
    return _build_request_summary_blocks(request, account_name, account_id) + notice + _approval_action_blocks(request)


def _approval_action_blocks(request: AccessRequest) -> list:
    return [
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve"},
                    "style": "primary",
                    "action_id": "approve_request",
                    "value": request.request_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": "deny_request",
                    "value": request.request_id,
                },
            ],
        },
    ]


def build_auto_approved_blocks(
    request: AccessRequest, account_name: str, account_id: str = None, *, workflow_name: str = None
) -> list:
    """Buttonless informational blocks posted to the approval channel for audit.

    This notice is posted BEFORE the grant executes, so there is no expires_at
    to show yet -- it renders the DECIDED DURATION instead. The requester's
    result DM, which runs after scheduling, is where the exact expiry appears.

    A capped request shows BOTH numbers ("granted for 4 hours (requested 12)"):
    an approver skimming the channel must be able to see that the platform
    SHORTENED the grant, which a notice showing only the granted figure hides.

    ``workflow_name``, when given, names the rule that decided this -- an
    absent name (the default) renders byte-identical to the pre-workflows copy.
    """
    via = ""
    if isinstance(workflow_name, str) and workflow_name.strip():
        via = f" via workflow *{escape_mrkdwn_text(workflow_name.strip(), RESULT_DYNAMIC_TEXT_BUDGET)}*"
    granted = format_duration_hours(request.approved_duration_hours)
    if not granted:
        detail = f"✅ Auto-approved automatically{via}. Access has been granted."
    else:
        requested = request.requested_duration_hours
        if (
            isinstance(requested, int)
            and not isinstance(requested, bool)
            and requested > (request.approved_duration_hours or 0)
        ):
            detail = f"✅ Auto-approved automatically{via} — granted for {granted} (requested {requested})."
        else:
            detail = f"✅ Auto-approved automatically{via} — granted for {granted}."
    return _build_request_summary_blocks(
        request,
        account_name,
        account_id,
        header="Access Request — Auto-Approved",
    ) + [
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": detail}],
        },
    ]


def build_request_result_blocks(
    status: str,
    account_name: str,
    permission: str,
    cloud_provider: str,
    account_id: str = None,
    denial_reason: str = None,
    expires_at: str = None,
    verified: bool = None,
    email_unverified: bool = False,
) -> list:
    label = format_account_label(account_name, account_id, cloud_provider)
    safe_permission = escape_mrkdwn_text(permission, RESULT_DYNAMIC_TEXT_BUDGET)
    safe_label = escape_mrkdwn_text(label, RESULT_DYNAMIC_TEXT_BUDGET)
    safe_provider = escape_mrkdwn_text(format_provider_name(cloud_provider), RESULT_DYNAMIC_TEXT_BUDGET)
    if status == "approved":
        header = "Access Request Approved"
        detail = f"Your request for *{safe_permission}* on *{safe_label}* ({safe_provider}) has been *approved* and access has been granted."
        # Only on the approved branch: a denied request has no grant to expire,
        # so a caller passing expires_at with status="denied" renders nothing
        # rather than a user-visible lie.
        # Only True claims verification. None means the check did not run or
        # could not run -- absence of proof must never render as proof.
        if verified is True:
            detail += "\n*Verified:* the assignment is listed on the account in AWS."
        lane = _lane_of(cloud_provider)
        if lane is not None:
            if lane in _LANE_PROPAGATION_LINES:
                detail += f"\n{_LANE_PROPAGATION_LINES[lane]}"
            if lane in _LANE_CONSOLE_LINKS and account_id:
                detail += f"\n<{_LANE_CONSOLE_LINKS[lane].format(account_id=quote(str(account_id), safe=''))}|Open the console>"
            if email_unverified and lane in _LANE_UNVERIFIED_EMAIL_LINES:
                detail += f"\n{_LANE_UNVERIFIED_EMAIL_LINES[lane]}"
        if isinstance(expires_at, str) and expires_at.strip():
            # _format_expiry assembles the <!date^...> token itself, escaping
            # only its human-readable fallback text -- escape_mrkdwn_text must
            # NOT wrap the whole result, or it would escape the token's own
            # angle brackets and Slack would render it as literal text instead
            # of expanding it.
            detail += f"\n*Expires:* {_format_expiry(expires_at.strip())}"
    else:
        header = "Access Request Denied"
        detail = f"Your request for *{safe_permission}* on *{safe_label}* ({safe_provider}) has been *denied*."
        if denial_reason:
            detail += f"\n*Reason:* {escape_mrkdwn_text(denial_reason, RESULT_DYNAMIC_TEXT_BUDGET)}"
    return [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        {"type": "section", "text": {"type": "mrkdwn", "text": detail, "verbatim": True}},
    ]


_SLACK_USER_ID_RE = re.compile(r"[UW][A-Z0-9]{2,}")


def format_actor_for_slack(actor: str) -> str:
    """``<@id>`` for a Slack user id, otherwise the actor text unchanged.

    Web, API and MCP revokes pass an email (or a service name); ``<@email>`` is
    not a mention and would show up literally. This does NOT escape: callers
    that render into mrkdwn must escape the non-mention case themselves.
    """
    actor = str(actor)
    if _SLACK_USER_ID_RE.fullmatch(actor):
        return f"<@{actor}>"
    return actor


def build_access_ended_blocks(
    request_id: str, role_name: str, account_label: str, reason: str | None, revoked_by: str | None = None
) -> list:
    safe_role_name = escape_mrkdwn_text(role_name, RESULT_DYNAMIC_TEXT_BUDGET)
    safe_account_label = escape_mrkdwn_text(account_label, RESULT_DYNAMIC_TEXT_BUDGET)
    if revoked_by is None:
        safe_reason = escape_mrkdwn_text(reason, RESULT_DYNAMIC_TEXT_BUDGET)
    else:
        # The one deliberate mention bracket: emitted only when the whole value is a
        # Slack user id. Anything else, and the admin-typed reason, is escaped.
        actor = str(revoked_by)
        if _SLACK_USER_ID_RE.fullmatch(actor):
            safe_actor = f"<@{actor}>"
        else:
            safe_actor = escape_mrkdwn_text(actor, RESULT_DYNAMIC_TEXT_BUDGET)
        safe_reason = f"revoked by {safe_actor}"
        if reason:
            safe_reason = f"{safe_reason}: {escape_mrkdwn_text(reason, RESULT_DYNAMIC_TEXT_BUDGET)}"
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"Your *{safe_role_name}* access to *{safe_account_label}* has ended — {safe_reason}.",
                "verbatim": True,
            },
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Request again"},
                    "action_id": "re_request_access",
                    "value": request_id,
                }
            ],
        },
    ]


def _build_approval_message(
    request: AccessRequest,
    account_name: str,
    account_id: str = None,
    *,
    engine_incomplete: str | None = None,
) -> dict:
    blocks = build_approval_blocks(request, account_name, account_id, engine_incomplete=engine_incomplete)
    label = format_account_label(account_name, account_id, request.cloud_provider)
    requester_id = _truncate_plain_text(request.slack_user_id, FALLBACK_COMPONENT_TEXT_BUDGET)
    email = _truncate_plain_text(request.user_email, FALLBACK_COMPONENT_TEXT_BUDGET)
    provider = _truncate_plain_text(format_provider_name(request.cloud_provider), FALLBACK_COMPONENT_TEXT_BUDGET)
    fallback_label = _truncate_plain_text(label, FALLBACK_COMPONENT_TEXT_BUDGET)
    permission = _truncate_plain_text(request.permission, FALLBACK_COMPONENT_TEXT_BUDGET)
    justification = _truncate_plain_text(
        _normalize_plain_summary(request.justification),
        FALLBACK_COMPONENT_TEXT_BUDGET,
    )
    source = _truncate_plain_text(format_request_source(request), FALLBACK_COMPONENT_TEXT_BUDGET)
    text = (
        f"Access request{' (auto-approve incomplete)' if engine_incomplete in ENGINE_INCOMPLETE_NOTICES else ''} | "
        f"Requester: {requester_id} ({email}) | "
        f"Provider: {provider} | Account: {fallback_label} | "
        f"Permission: {permission} | Justification: {justification} | "
        f"Source: {source}"
    )
    text = _truncate_plain_text(text, SLACK_TOP_LEVEL_TEXT_LIMIT)
    return {
        "text": text,
        "blocks": blocks,
        "mrkdwn": False,
        "unfurl_links": False,
        "unfurl_media": False,
    }


def send_approval_request_to_channel(
    client,
    request: AccessRequest,
    account_name: str,
    channel_id: str,
    *,
    client_msg_id: str,
    account_id: str = None,
):
    """Post the button-carrying approval message and RETURN Slack's response.

    The response is returned (rather than dropped, as it was before) so the
    delivery seam can persist the message's ``ts``: the headless reconciliation
    worker needs it to re-render this message when the grant finally resolves.
    """
    message = _build_approval_message(request, account_name, account_id)
    return client.chat_postMessage(
        channel=channel_id,
        client_msg_id=client_msg_id,
        **message,
    )


def send_auto_approved_notice(
    client,
    request: AccessRequest,
    account_name: str,
    channel_id: str,
    *,
    client_msg_id: str,
    account_id: str = None,
    workflow_name: str = None,
):
    blocks = build_auto_approved_blocks(request, account_name, account_id, workflow_name=workflow_name)
    label = format_account_label(account_name, account_id, request.cloud_provider)
    requester_id = _truncate_plain_text(request.slack_user_id, FALLBACK_COMPONENT_TEXT_BUDGET)
    email = _truncate_plain_text(request.user_email, FALLBACK_COMPONENT_TEXT_BUDGET)
    provider = _truncate_plain_text(format_provider_name(request.cloud_provider), FALLBACK_COMPONENT_TEXT_BUDGET)
    fallback_label = _truncate_plain_text(label, FALLBACK_COMPONENT_TEXT_BUDGET)
    permission = _truncate_plain_text(request.permission, FALLBACK_COMPONENT_TEXT_BUDGET)
    source = _truncate_plain_text(format_request_source(request), FALLBACK_COMPONENT_TEXT_BUDGET)
    text = _truncate_plain_text(
        (
            f"Auto-approved access | Requester: {requester_id} ({email}) | "
            f"Provider: {provider} | Account: {fallback_label} | "
            f"Permission: {permission} | Source: {source}"
        ),
        SLACK_TOP_LEVEL_TEXT_LIMIT,
    )
    return client.chat_postMessage(
        channel=channel_id,
        client_msg_id=client_msg_id,
        text=text,
        blocks=blocks,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


def _response_payload(response):
    """A ``chat_postMessage`` response as a dict, or None.

    The real client returns a ``SlackResponse``, which is not a dict but
    exposes the payload through a ``.data`` dict.
    """
    payload = response.data if hasattr(response, "data") and isinstance(response.data, dict) else response
    return payload if isinstance(payload, dict) else None


def response_ts(response) -> str | None:
    """The ``ts`` of a ``chat_postMessage`` response, or None."""
    payload = _response_payload(response)
    if payload is None:
        return None
    ts = payload.get("ts")
    return ts if isinstance(ts, str) and ts.strip() else None


def response_channel(response, fallback: str) -> str:
    """The conversation id Slack posted into, else ``fallback``.

    A DM is posted to a ``U...`` user id but lives in a ``D...`` conversation,
    and ``chat.update`` needs the conversation id.
    """
    payload = _response_payload(response)
    channel = payload.get("channel") if payload is not None else None
    return channel if isinstance(channel, str) and channel.strip() else fallback


def _fallback_client_msg_id(request_id: str, target: str) -> str:
    """Deterministic per (request, target), so a Lambda retry cannot double-post."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cloud-access-fallback-message:{request_id}:{target}"))


def send_approval_request(
    client,
    request: AccessRequest,
    account_name: str,
    channel_id: str,
    admin_user_ids: list,
    account_id: str = None,
    *,
    notice_ts: str = None,
    engine_incomplete: str | None = None,
) -> list:
    """Post (or, given ``notice_ts``, convert in place) the Approve/Deny message.

    Returns ``[{"channel", "ts"}]`` for every copy that now carries buttons. Each
    Slack call is made once; a failed ``chat.update`` of the notice falls back
    to ONE new channel post (the notice may have been deleted), never a retry.
    """
    message = _build_approval_message(request, account_name, account_id, engine_incomplete=engine_incomplete)
    refs = []
    channel_ref = None
    if notice_ts:
        try:
            client.chat_update(channel=channel_id, ts=notice_ts, text=message["text"], blocks=message["blocks"])
            channel_ref = {"channel": channel_id, "ts": notice_ts}
        except Exception as error:
            logger.warning(
                "Could not convert the auto-approved notice in place (exception_class=%s)",
                type(error).__name__,
            )
    if channel_ref is None:
        channel_ref = _post_approval_copy(client, request, channel_id, "channel", message)
    if channel_ref:
        refs.append(channel_ref)
    for admin_id in admin_user_ids:
        dm_ref = _post_approval_copy(client, request, admin_id, "dm", message)
        if dm_ref:
            refs.append(dm_ref)
    return refs


def _post_approval_copy(client, request: AccessRequest, target: str, kind: str, message: dict) -> dict | None:
    """Post one copy exactly once; a failure is logged and skipped so the others still go out."""
    try:
        response = client.chat_postMessage(
            channel=target,
            client_msg_id=_fallback_client_msg_id(request.request_id, target),
            **message,
        )
    except Exception as error:
        logger.warning(
            "Could not post the approval message copy (request_id=%s, target_kind=%s, exception_class=%s)",
            request.request_id,
            kind,
            type(error).__name__,
        )
        return None
    ts = response_ts(response)
    return {"channel": response_channel(response, target), "ts": ts} if ts else None


def send_submission_confirmation(
    client,
    *,
    slack_user_id: str,
    client_msg_id: str,
    auto_approved: bool = False,
):
    """The requester's FIRST message for their own request.

    ``auto_approved`` must reflect a decision already known at send time
    (submission_delivery.py resolves and durably stores submission_message_kind
    before this destination is ever reached) -- never a guess. Default False
    keeps the historical manual-approval copy byte-identical for every
    existing caller.

    The auto-approved copy is deliberately hedged ("qualifies for... and is
    being provisioned", "if it can't be completed automatically, an admin
    will follow up") rather than an unconditional "approved": this message is
    sent BEFORE core.approvals.auto_approve() actually runs (it fires from
    submission delivery, upstream of the grant engine), and that gate can
    still decline -- a sync provider failure, the approve-time eligibility
    recheck refusing, or an exception falling back to the manual
    Approve/Deny message to admins. An unconditional "approved" would be
    false on any of those paths, and none of them get a corrected requester
    DM today (the reconcile loop's own `failed` branch also notifies ops and
    re-renders the approval-channel message, but sends no requester DM
    either) -- fixing that is out of scope here.
    """
    if auto_approved:
        text = (
            "Your access request qualifies for automatic approval and is being "
            "provisioned now. You'll get another message here once access is "
            "ready; if it can't be completed automatically, an admin will "
            "follow up."
        )
    else:
        text = "Your access request has been submitted for approval."
    client.chat_postMessage(
        channel=slack_user_id,
        text=text,
        client_msg_id=client_msg_id,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


#: The historical shared rejection copy: all three codes once rendered it.
#: ``policy_validation_failed`` now has its own copy, while
#: ``delivery_config_invalid`` still renders the default. The transient
#: ``profile_email_unavailable`` path never reaches the DM. Kept verbatim so
#: every existing caller's message stays byte-for-byte identical.
_DEFAULT_REJECTION_COPY = (
    "Could not submit this request because the account access policy is "
    "unavailable or does not allow the selected permission. Please contact "
    "an administrator."
)

#: reason_code -> copy. Deliberately names no group: enumerating the groups
#: that WOULD have worked discloses org structure to an unprivileged caller,
#: and this text can be rendered where others can read it.
_REJECTION_COPY: dict[str, str] = {
    "requester_address_mismatch": (
        "Could not submit this request: the Slack account found for the signed-in address does not use that "
        "address. Please contact an administrator."
    ),
    # Its OWN copy, deliberately not the default: the selected permission may
    # be stale for this account, or the account may not be configured. The
    # shared policy-flavored default obscures both actionable causes.
    "policy_validation_failed": (
        "Could not submit this request: the selected permission isn't available on this account, "
        "or the account isn't set up correctly. Open the form again and choose from the "
        "permissions it lists, or contact an administrator."
    ),
    "eligibility_denied": (
        "You are not eligible to request this permission on this account. "
        "Please contact an administrator if you believe you should have access."
    ),
    # Its OWN copy, deliberately not the default: the requester's problem is a
    # request they already filed, which is both actionable and nothing to do
    # with policy. Letting this fall through to _DEFAULT_REJECTION_COPY would
    # repeat the exact confusion documented above, where three unrelated codes
    # all render policy-flavoured text.
    "duplicate_request": (
        "You already have an open request for this account that is waiting to be approved or denied, "
        "or is being granted right now. Wait for it to finish before asking again."
    ),
    # An identical request filed within two minutes of one that was approved or
    # is being granted: the same click twice, not an extension.
    "recent_identical_grant": (
        "You already requested this permission on this account a moment ago, so you already have this access "
        "or it is being granted right now. It was not submitted twice. If you need to extend it, ask again "
        "in a couple of minutes."
    ),
}


def send_submission_rejection(
    client,
    *,
    slack_user_id: str,
    client_msg_id: str,
    reason_code: str = None,
):
    """DM the requester that the submission was refused.

    ``reason_code`` selects the copy and nothing else -- it never reaches the
    Slack call. Unknown/absent codes fall back to ``_DEFAULT_REJECTION_COPY``,
    which keeps the message byte-for-byte identical for every existing caller.
    """
    client.chat_postMessage(
        channel=slack_user_id,
        text=_REJECTION_COPY.get(reason_code, _DEFAULT_REJECTION_COPY),
        client_msg_id=client_msg_id,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


def send_request_superseded(client, *, slack_user_id: str, blocking_request_id: str, client_msg_id: str):
    client.chat_postMessage(
        channel=slack_user_id,
        text=(
            "This request was closed without granting anything: request "
            f"{blocking_request_id} for the same access is already being granted. "
            "You'll get a message from that request when access is ready."
        ),
        client_msg_id=client_msg_id,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )


def send_lane_refusal_notice(client, *, slack_user_id: str, client_msg_id: str, text: str) -> None:
    client.chat_postMessage(
        channel=slack_user_id,
        text=escape_mrkdwn_text(text),
        client_msg_id=client_msg_id,
        mrkdwn=True,
        unfurl_links=False,
        unfurl_media=False,
    )


def send_request_replaced(
    client,
    *,
    slack_user_id: str,
    client_msg_id: str,
    old_request_id: str,
    old_role: str,
    new_request_id: str,
    new_role: str,
):
    """Tell the requester their new request replaced their earlier pending one.

    Names BOTH roles and BOTH ids: the duplicate guard is per account, so the
    withdrawn ask may have been for a different role (threat model T1.4/M5).
    Never "denied" (M6) -- they withdrew it themselves by asking again.
    """
    budget = RESULT_DYNAMIC_TEXT_BUDGET
    text = (
        f"Your new request for *{escape_mrkdwn_text(new_role, budget)}* "
        f"(request `{escape_mrkdwn_text(new_request_id, budget)}`) replaced your earlier request for "
        f"*{escape_mrkdwn_text(old_role, budget)}* (request `{escape_mrkdwn_text(old_request_id, budget)}`), "
        "which was still waiting for approval. Nothing was granted by the earlier request."
    )
    client.chat_postMessage(
        channel=slack_user_id,
        text=text,
        client_msg_id=client_msg_id,
        mrkdwn=True,
        unfurl_links=False,
        unfurl_media=False,
    )


def render_superseded_notice(client, *, channel_id: str, message_ts: str, blocking_request_id: str):
    safe = escape_mrkdwn_text(blocking_request_id, RESULT_DYNAMIC_TEXT_BUDGET)
    text = f"*Closed as a duplicate* of request `{safe}`, which is granting the same access."
    client.chat_update(
        channel=channel_id,
        ts=message_ts,
        text="Closed as a duplicate",
        blocks=[{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
    )


def send_request_result(client, slack_user_id: str, **kwargs):
    blocks = build_request_result_blocks(**kwargs)
    label = format_account_label(
        kwargs["account_name"],
        kwargs.get("account_id"),
        kwargs["cloud_provider"],
    )
    status = _truncate_plain_text(kwargs["status"], FALLBACK_COMPONENT_TEXT_BUDGET)
    permission = _truncate_plain_text(kwargs["permission"], FALLBACK_COMPONENT_TEXT_BUDGET)
    label = _truncate_plain_text(label, FALLBACK_COMPONENT_TEXT_BUDGET)
    text = _truncate_plain_text(
        f"Access request {status}: {permission} on {label}",
        SLACK_TOP_LEVEL_TEXT_LIMIT,
    )
    client.chat_postMessage(
        channel=slack_user_id,
        text=text,
        blocks=blocks,
        mrkdwn=False,
        unfurl_links=False,
        unfurl_media=False,
    )
