import logging
import uuid

from src.core import requests as core_requests
from src.core.errors import PolicyViolation, ProviderDisabled, Transient
from src.core.sandbox_gate import display_message, refusal_reason
from src.handlers.actions import maybe_auto_approve
from src.handlers.modals import _build_provisional_submission, _post_manual_approval_fallback
from src.services.dynamo import create_or_get_submission_request, get_access_request, get_account
from src.services.notifications import format_account_label, resolve_account_name
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog
from src.services.submission_delivery import process_submission_request

logger = logging.getLogger(__name__)

RE_REQUEST_JUSTIFICATION_PREFIX = "Re-request: "


def _prefixed_justification(original_justification: str) -> str:
    """Prepend the re-request prefix, without compounding it across re-request chains."""
    if isinstance(original_justification, str) and original_justification.startswith(RE_REQUEST_JUSTIFICATION_PREFIX):
        return original_justification
    return f"{RE_REQUEST_JUSTIFICATION_PREFIX}{original_justification}"


#: The authority mints every intent id as ``gh_<hex>`` (see
#: ``authority.create_request``). A general request id is a uuid4, which
#: cannot collide with this prefix.
GITHUB_INTENT_PREFIX = "gh_"


def _is_github_intent(request_id) -> bool:
    return isinstance(request_id, str) and request_id.startswith(GITHUB_INTENT_PREFIX)


def ack_re_request(ack):
    ack()


def _dm(client, user_id: str, text: str) -> None:
    client.chat_postMessage(channel=user_id, text=text)


#: Sent when a ``gh_``-prefixed value reaches this handler. The general
#: Lambda must never create authority state (design section 3: public
#: handlers cannot write authorization/baseline/expiry/lease/revocation/
#: identity-mapping state, and ``github_jit.tf`` pins the authority table's
#: writers to exactly two private roles -- not this one). No GitHub renderer
#: emits a re-request button today (see ``tests/security/test_slack_rendering.py``),
#: so this door is reachable only under compromise -- but it must still fail
#: closed rather than crash, and it must not misdirect the requester to a
#: route that doesn't exist.
GITHUB_RE_REQUEST_REFUSAL = (
    "GitHub access can't be re-requested from this button. To ask again, run `/cloudaccess request` "
    "(or click *Request access* on the app's Home tab), choose GitHub and pick the repository."
)


def handle_re_request_lazy(body, client, _deps=None):
    user_id = body["user"]["id"]
    action = body["actions"][0]
    original_id = action["value"]
    action_ts = action.get("action_ts", "")

    # THE GITHUB DOOR. The general Lambda never creates authority state, so a
    # GitHub re-request click is refused unconditionally here -- no
    # `default_deps()`, no env read, no table read. The re-request route for
    # GitHub access is the picker (boundary intake): `/cloudaccess request`
    # (or *Request access* on the Home tab), choose GitHub, pick the
    # repository again. Routed by the intent id's own prefix rather than by
    # a stored provider field, because
    # the general ``get_access_request`` read below is against a table a
    # GitHub request was never written to: it would return None and the
    # requester would be told the request "can no longer be re-requested",
    # which is misleading about why.
    if _is_github_intent(original_id):
        # WARNING, not INFO: this is a fail-closed refusal on a security
        # boundary (design section 3), reachable only under compromise --
        # not routine traffic to be filtered out by default log levels. The
        # clicker's own Slack user id is safe to log: it comes from the
        # SIGNED body, never from caller-controlled content. The raw
        # ``gh_...`` value is NEVER logged, not even truncated -- under the
        # only threat model that reaches this branch, that value is
        # attacker-influenced.
        logger.warning("github_jit.re_request.refused_on_general clicker=%s", user_id)
        _dm(client, user_id, GITHUB_RE_REQUEST_REFUSAL)
        return

    original = get_access_request(original_id, consistent=True)
    if original is None:
        _dm(client, user_id, "This request can no longer be re-requested.")
        return
    if original.slack_user_id != user_id:
        _dm(client, user_id, "Only the original requester can re-request this access.")
        return

    account = get_account(original.account_id, consistent=True)
    account_name = resolve_account_name(account, original.account_id)
    account_label = format_account_label(account_name, original.account_id, original.cloud_provider)
    try:
        catalog = validate_account_role_catalog(account, original.cloud_provider)
    except RoleCatalogValidationError:
        catalog = []
    if not any(role.get("name") == original.permission for role in catalog):
        _dm(
            client,
            user_id,
            f"*{original.permission}* on *{account_label}* is no longer available to request.",
        )
        return

    # FROZEN: this identity string builds request IDs that already exist in
    # DynamoDB. It deliberately does NOT flow through
    # core.requests.build_idempotency_identity -- re-deriving it would change
    # every re-request ID and break idempotency against stored records.
    identity = f"re_request:{user_id}:{original_id}:{action_ts}"
    fields = {
        "request_id": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
        "submission_identity": identity,
        "slack_user_id": user_id,
        "cloud_provider": original.cloud_provider,
        "account_id": original.account_id,
        "permission": original.permission,
        "justification": _prefixed_justification(original.justification),
    }
    expected = _build_provisional_submission(fields)
    try:
        core_requests.begin_submission(
            request_id=fields["request_id"],
            submission_identity=fields["submission_identity"],
            slack_user_id=fields["slack_user_id"],
            provider=fields["cloud_provider"],
            account_id=fields["account_id"],
            role=fields["permission"],
            justification=fields["justification"],
            source="slack",
            # The ROOT origin, not merely the parent's: once this fix beds in
            # every re-request stores source="slack", so reading only
            # ``original.source`` would collapse to "slack" from the second hop
            # onward and lose the very fact this field exists to keep. Preferring
            # the parent's own origin_source walks the chain back to the first
            # non-re-request submission (the Sep 7 MCP original, in the case
            # below) however long it grows.
            #
            # Audit-only; no decision path reads it. ``or None`` keeps a legacy
            # ancestor that stored no source from inventing one.
            origin_source=original.origin_source or original.source or None,
            _persist=create_or_get_submission_request,
        )
    except ProviderDisabled as error:
        _dm(client, user_id, str(error))
        return
    except PolicyViolation as error:
        logger.warning(
            "Re-request refused request_id=%s exception_class=%s reason=%s",
            fields["request_id"],
            type(error).__name__,
            refusal_reason(error),
        )
        _dm(client, user_id, display_message(error))
        return
    except Transient as error:
        logger.warning(
            "Re-request refused, gate unavailable request_id=%s exception_class=%s reason_code=%s",
            fields["request_id"],
            type(error).__name__,
            error.reason_code,
        )
        _dm(client, user_id, "We couldn't submit your re-request just now. Please try again in a moment.")
        return
    processed = core_requests.resume_submission(
        client,
        expected.request_id,
        expected=expected,
        _process=process_submission_request,
    )
    if processed is None:
        raise RuntimeError("provisional re-request submission is missing")
    core_requests.route_approval(
        client,
        processed,
        _auto_approve=maybe_auto_approve,
        _post_fallback=_post_manual_approval_fallback,
    )
    if processed.submission_message_kind != "rejection":
        _dm(
            client,
            user_id,
            f"Your re-request for *{original.permission}* on *{account_label}* was submitted.",
        )
