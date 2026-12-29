"""Slack adapters for access-request submission.

Parsing of the signed Slack payload stays here; everything downstream of it --
building the provisional record, the durable create-or-reconcile, resuming
delivery, and routing to the approval path -- lives in ``src.core.requests``.

The collaborators below are passed INTO core rather than resolved by core, so
this module's namespace stays the single place a Slack-side dependency is
swapped (in production and in tests alike).
"""

import json
import logging
from botocore.exceptions import BotoCoreError, ClientError
from slack_sdk.errors import SlackApiError
from src.core import requests as core_requests
from src.core.config import configured_permission_names
from src.core.provider_catalog import GROUP_OPTION_PREFIX, ProviderEntry, group_members
from src.core.provider_registry import enabled_providers
from src.core.errors import PolicyViolation, ProviderDisabled, Transient
from src.core.sandbox_gate import display_message, refusal_reason, require_sandbox_access_allowed
from src.core.provider_gate import is_provider_enabled
from src.core.flags import is_enabled
from src.core.policies import eligible_permissions
from src.core.requestable import account_role_names, requestable_permissions
from src.models.request import AccessRequest
from src.services.dynamo import (
    create_or_get_submission_request,
    default_resource_override,
    get_account,
    get_config_value,
    get_interaction_dynamodb,
)
from src.services.revocation import (
    RoleCatalogValidationError,
    validate_requested_duration,
    validate_role_policy,
)
from src.services.submission_delivery import (
    derive_submission_identity,
    process_submission_request,
)
from src.handlers import github_jit
from src.handlers.interaction_budget import GatedResource, InteractionBudgetExhausted, bounded_config_reader
from src.security.deadline import DEADLINE_CONTEXT_KEY, Deadline, attempt_fits, deadline_from_context
from src.handlers.actions import maybe_auto_approve
from src.services.notifications import format_provider_name, send_approval_request

logger = logging.getLogger(__name__)


#: Placeholder callback_id -- never submitted (no ``submit`` block), so it
#: has no listener and needs no collision-avoidance with a real modal's id.
_PLACEHOLDER_CALLBACK_ID = "request_access_loading_modal"
_ERROR_CALLBACK_ID = "request_access_error_modal"
PERMISSION_BLOCK_PREFIX = "permission_block:"
#: Slack rejects a static_select with more options than this.
SLACK_SELECT_MAX_OPTIONS = 100
_ACCOUNT_PICKER_PLACEHOLDER = "Pick an account to see the permissions you can request."
_NOT_ELIGIBLE_TEXT = "You're not eligible for any permission on this account. Contact an administrator if you believe you should have access."


def build_loading_modal() -> dict:
    """A lightweight modal opened IMMEDIATELY to spend a fresh ``trigger_id``.

    Slack's own docs prescribe exactly this pattern for a modal whose real
    content needs more than the ``trigger_id``'s ~3 second validity window to
    assemble (see ``docs.slack.dev/surfaces/modals`` -- "loading state"):
    open a placeholder via ``views.open`` first, then replace it with the
    real content via ``views.update`` once it's ready. No ``submit`` block --
    this view is never submitted, only replaced or closed.
    """
    return {
        "type": "modal",
        "callback_id": _PLACEHOLDER_CALLBACK_ID,
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "Loading..."},
            }
        ],
    }


def build_error_modal(text: str) -> dict:
    """An error view to replace an already-open placeholder via ``views.update``.

    Used by both the App Home and ``/cloudaccess`` request-access paths for
    the two cases where ``build_request_access_modal`` cannot produce a real
    view (an unreadable config, or a genuinely empty provider vocabulary):
    the placeholder is already open by the time either is discovered, so the
    user-facing wording moves into this modal instead of leaving a "Loading..."
    spinner stuck on screen.
    """
    return {
        "type": "modal",
        "callback_id": _ERROR_CALLBACK_ID,
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "close": {"type": "plain_text", "text": "Close"},
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": text},
            }
        ],
    }


def update_or_log_benign(client, *, view_id: str, view: dict, hash: str | None = None) -> None:
    """Update a modal view, tolerating a closed view or stale update hash.

    A ``not_found`` error (the ``view_id`` no longer resolves to an open
    view -- Slack's ``views.update`` doc page names this the error for a
    ``view_id``/``external_id`` that "doesn't exist") means the user closed
    the placeholder before the real view was ready. A ``hash_conflict``
    means a newer account-pick update won the race. Both are benign: log at
    WARNING, not ERROR, and move on. Any OTHER
    ``SlackApiError`` (or non-Slack exception) is a genuine failure and is
    re-raised for the caller's own except-block to log as today.
    """
    try:
        kwargs = {"view_id": view_id, "view": view}
        if hash is not None:
            kwargs["hash"] = hash
        client.views_update(**kwargs)
    except SlackApiError as error:
        response = getattr(error, "response", None)
        # ``response`` is a ``SlackResponse`` in production (dict-like via
        # ``__getitem__``/``.get`` but NOT a ``dict`` subclass) and a plain
        # dict in tests -- ``.get`` is the common surface both support.
        error_code = response.get("error") if response is not None and hasattr(response, "get") else None
        if error_code in {"not_found", "hash_conflict"}:
            logger.warning(
                "Ignoring benign views.update conflict (error=%s, view_id=%s)",
                error_code,
                view_id,
            )
            return
        raise


#: The duration picker's fixed options. "default" means "use the role's own
#: duration_hours", which is the shipped behavior and the initial selection.
_DURATION_CHOICES = (1, 2, 4, 8, 12, 24)
_DURATION_OPTIONS = [
    {"text": {"type": "plain_text", "text": "Role default"}, "value": "default"},
] + [
    {
        "text": {
            "type": "plain_text",
            "text": f"{hours} hour" if hours == 1 else f"{hours} hours",
        },
        "value": str(hours),
    }
    for hours in _DURATION_CHOICES
]


def _extract_permission_names(config_value) -> set[str]:
    if isinstance(config_value, dict):
        return {name for name in config_value.keys() if name}
    if isinstance(config_value, list):
        return {item["name"] for item in config_value if item.get("name")}
    return set()


def _get_configured_permissions(cloud_provider: str, read_config=None) -> set[str]:
    from src.core.provider_registry import UnknownProvider, get, permission_config_key

    read = read_config or get_config_value
    try:
        config_key = permission_config_key(get(cloud_provider))
    except UnknownProvider:
        config_key = None
    if config_key:
        config_map = read(config_key) or {}
        provider_names = _extract_permission_names(config_map)
        if provider_names:
            return provider_names

    permissions = read("available_permissions") or []
    return _extract_permission_names(permissions)


def _get_provider_permissions(cloud_provider: str, email: str | None = None, read_config=None) -> list:
    """Load provider permission options for Slack modal rendering.

    ``email`` is optional and, when given, filters out permissions the
    requester is not eligible for under an active policy -- UX/defense-in-depth
    only. ``handle_details_submission_lazy``'s ``check_eligibility`` call is
    what actually refuses a hand-crafted submit for a hidden permission;
    nothing here is, or should be treated as, the boundary.

    ``email=None`` here means "the modal-open email LOOKUP failed" (see
    ``_resolve_modal_requester_email``'s fail-OPEN docstring) and this
    function deliberately does NOT call ``eligible_permissions`` in that case
    -- it returns the full, UNFILTERED list. That is different from an
    unresolvable requester the lookup DID succeed in identifying (handled
    inside ``eligible_permissions`` itself, fail-closed): a lookup failure is
    an infrastructure problem, not evidence about who is asking, so it must
    not be treated as if it denied them.

    If filtering would leave ZERO options, this falls back to the unfiltered
    list rather than rendering a ``static_select`` with an empty ``options``
    array (Slack rejects that). This is still UX-only: a requester who is
    genuinely eligible for nothing on this provider sees every permission in
    the dropdown, exactly as before this phase, and the submit-time
    ``check_eligibility`` call refuses whichever one they pick.
    """
    permissions = sorted(_get_configured_permissions(cloud_provider, read_config))
    if email is not None:
        filtered = eligible_permissions(email, cloud_provider, None, permissions)
        if filtered:
            permissions = filtered
    return [{"text": {"type": "plain_text", "text": name}, "value": name} for name in permissions]


def _resolve_modal_requester_email(client, body: dict) -> str | None:
    """The requester's email for modal-open or account-pick filtering, or ``None`` on ANY failure.

    **Fails OPEN, deliberately, and only here.** Unlike the submission path's
    ``_resolve_requester_email`` (which retries and whose failure leaves a
    request ``initializing`` for redrive), this is a single best-effort Slack
    call. The legacy modal-open caller has an ack budget; the account-pick
    lazy listener does not. A filter failure must never lock a
    legitimate requester out of a picker -- the submit-time
    ``check_eligibility`` call still refuses anything they may not have -- so
    any failure here (a missing ``user`` key, a Slack error, a malformed
    response) falls back to the UNFILTERED list rather than denying by
    omission. This is the one deliberate fail-*open* in the phase. Callers
    MUST treat this function's ``None`` as "skip filtering entirely" and never
    forward it into ``eligible_permissions`` (which treats ``None`` as a
    resolved-but-unidentifiable requester and fails CLOSED) -- see
    ``_get_provider_permissions``.
    """
    slack_user_id = body.get("user", {}).get("id") if isinstance(body.get("user"), dict) else None
    if not isinstance(slack_user_id, str) or not slack_user_id:
        return None
    try:
        user_info = client.users_info(user=slack_user_id)
    except Exception:
        logger.warning("Slack users_info lookup failed for modal filtering", exc_info=True)
        return None
    payload = (
        user_info.data if hasattr(user_info, "data") and isinstance(getattr(user_info, "data"), dict) else user_info
    )
    if not isinstance(payload, dict):
        return None
    user = payload.get("user")
    if not isinstance(user, dict):
        return None
    profile = user.get("profile")
    if not isinstance(profile, dict):
        return None
    email = profile.get("email")
    return email.strip() if isinstance(email, str) and email.strip() else None


def build_details_modal(cloud_provider: str, permission_blocks: list[dict], *, account_dispatch: bool) -> dict:
    """Build the details view shared by modal open and account-pick rebuilds."""
    account_block = {
        "type": "input",
        "block_id": "account_block",
        "label": {"type": "plain_text", "text": "Account"},
        "element": {
            "type": "external_select",
            "action_id": "account_select",
            "placeholder": {"type": "plain_text", "text": "Search accounts..."},
            "min_query_length": 0,
        },
    }
    if account_dispatch:
        account_block["dispatch_action"] = True
    return {
        "type": "modal",
        "callback_id": "details_submit_modal",
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "submit": {"type": "plain_text", "text": "Submit"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "private_metadata": json.dumps({"cloud_provider": cloud_provider}),
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*System:* {format_provider_name(cloud_provider)}"},
            },
            account_block,
            *permission_blocks,
            {
                # OPTIONAL, and that matters: Slack rejects a submission
                # with an unfilled REQUIRED input before our code runs at
                # all, so a required block here would make a duration
                # mandatory for every requester. "Role default" is the
                # initial option, which keeps the legacy behavior one
                # untouched click away.
                #
                # The offered hours are a FIXED set rather than the role's
                # real ladder, and that is deliberate. The ladder belongs to
                # the permission, which is chosen after the modal renders,
                # and nothing re-renders on that pick: the legacy form does
                # not even know the account yet, and the account-scoped form
                # refreshes only the permission list when an account is
                # picked (per-role durations are a non-goal). The server
                # re-validates against the actual role catalog and returns
                # an in-modal field error naming the true maximum.
                "type": "input",
                "block_id": "duration_block",
                "optional": True,
                "label": {"type": "plain_text", "text": "Duration"},
                "element": {
                    "type": "static_select",
                    "action_id": "duration_select",
                    "initial_option": _DURATION_OPTIONS[0],
                    "options": _DURATION_OPTIONS,
                },
            },
            {
                "type": "input",
                "block_id": "justification_block",
                "label": {"type": "plain_text", "text": "Justification"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "justification_input",
                    "multiline": True,
                    "placeholder": {"type": "plain_text", "text": "Why do you need this access?"},
                },
            },
        ],
    }


def _permission_input(options: list[dict], block_id: str = "permission_block", *, external: bool = False) -> dict:
    if external:
        element = {
            "type": "external_select",
            "action_id": "permission_select",
            "min_query_length": 0,
            "placeholder": {"type": "plain_text", "text": "Type to search roles"},
        }
    else:
        element = {"type": "static_select", "action_id": "permission_select", "options": options}
    return {
        "type": "input",
        "block_id": block_id,
        "label": {"type": "plain_text", "text": "Permission"},
        "element": element,
    }


def ack_account_select(ack) -> None:
    ack()


def handle_account_select_lazy(body, client, **kwargs) -> None:
    view = body.get("view") if isinstance(body, dict) else None
    metadata_raw = view.get("private_metadata") if isinstance(view, dict) else None
    try:
        metadata = json.loads(metadata_raw) if isinstance(metadata_raw, str) else {}
    except (TypeError, ValueError):
        metadata = {}
    cloud_provider = metadata.get("cloud_provider") if isinstance(metadata, dict) else None
    if not isinstance(cloud_provider, str) or not cloud_provider:
        logger.warning("Account picker action has invalid provider metadata")
        return
    if github_jit.routes_to_authority(cloud_provider):
        logger.warning("Ignoring account picker action for GitHub provider")
        return
    actions = body.get("actions") if isinstance(body, dict) else None
    selected = actions[0].get("selected_option") if isinstance(actions, list) and actions else None
    account_id = selected.get("value") if isinstance(selected, dict) else None
    view_id, view_hash = view.get("id"), view.get("hash")
    if not all(isinstance(v, str) and v for v in (account_id, view_id)):
        logger.warning("Account picker action is missing account or view id")
        return
    email = _resolve_modal_requester_email(client, body)
    names = (
        requestable_permissions(email, cloud_provider, account_id)
        if email is not None
        else account_role_names(cloud_provider, account_id)
    )
    if names:
        external = len(names) > SLACK_SELECT_MAX_OPTIONS
        permission_blocks = [
            _permission_input(
                [] if external else [{"text": {"type": "plain_text", "text": name}, "value": name} for name in names],
                f"{PERMISSION_BLOCK_PREFIX}{account_id}",
                external=external,
            )
        ]
    else:
        permission_blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": _NOT_ELIGIBLE_TEXT}}]
    rebuilt = build_details_modal(cloud_provider, permission_blocks, account_dispatch=True)
    try:
        update_or_log_benign(client, view_id=view_id, view=rebuilt, hash=view_hash)
    except SlackApiError as error:
        response = getattr(error, "response", None)
        error_code = response.get("error") if response is not None and hasattr(response, "get") else None
        logger.error("Account picker view update failed (error=%s, view_id=%s)", error_code, view_id)


def handle_permission_options(ack, body, client, context=None) -> None:
    """Type-ahead for the account-scoped permission picker above 100 roles.

    Everything runs before the ack, inside Slack's 3 s options window. The
    email lookup is UX filtering only (``None`` is the existing fail-open
    unfiltered list); submit-time ``check_eligibility`` is the boundary.
    """
    try:
        options = _permission_options(body, client, context)
    except Exception as error:
        logger.warning("permission_options_failed exception_class=%s", type(error).__name__)
        options = []
    ack(options=options)


def _permission_options(body, client, context) -> list[dict]:
    view = body.get("view") if isinstance(body, dict) else None
    metadata_raw = view.get("private_metadata") if isinstance(view, dict) else None
    try:
        metadata = json.loads(metadata_raw) if isinstance(metadata_raw, str) else {}
    except (TypeError, ValueError):
        metadata = {}
    cloud_provider = metadata.get("cloud_provider") if isinstance(metadata, dict) else None
    block_id = body.get("block_id")
    if not isinstance(cloud_provider, str) or not cloud_provider or github_jit.routes_to_authority(cloud_provider):
        return []
    if not isinstance(block_id, str) or not block_id.startswith(PERMISSION_BLOCK_PREFIX):
        return []
    account_id = block_id[len(PERMISSION_BLOCK_PREFIX) :]
    if not account_id:
        return []
    deadline = deadline_from_context(context) or Deadline.start()
    email = _resolve_modal_requester_email(client, body) if attempt_fits(deadline) else None
    if deadline.remaining() <= 0:
        logger.warning("permission_options_budget_exhausted provider=%s", cloud_provider)
        return []
    # Every read below runs on the bounded client and stops once the budget cannot
    # fit another call; both helpers turn that into an empty list, never a timeout.
    with default_resource_override(GatedResource(deadline)):
        names = (
            requestable_permissions(email, cloud_provider, account_id)
            if email is not None
            else account_role_names(cloud_provider, account_id)
        )
    query = body.get("value", "")
    query = query.casefold() if isinstance(query, str) else ""
    matched = [name for name in names if query in name.casefold()][:SLACK_SELECT_MAX_OPTIONS]
    # Slack caps option text at 75 characters; the value stays exact.
    return [{"text": {"type": "plain_text", "text": name[:75]}, "value": name} for name in matched]


PROVIDER_GROUP_CALLBACK_ID = "provider_group_select_modal"
PROVIDER_GROUP_BLOCK_ID = "provider_group_block"
PROVIDER_GROUP_ACTION_ID = "provider_group_select"


def build_provider_group_modal(group_value: str, members: list[ProviderEntry]) -> dict:
    options = [{"text": {"type": "plain_text", "text": entry.group_label}, "value": entry.id} for entry in members]
    element = {"type": "static_select", "action_id": PROVIDER_GROUP_ACTION_ID, "options": options}
    if len(options) == 1:
        element["initial_option"] = options[0]
    return {
        "type": "modal",
        "callback_id": PROVIDER_GROUP_CALLBACK_ID,
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "submit": {"type": "plain_text", "text": "Next"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "private_metadata": json.dumps({"group": group_value}),
        "blocks": [
            {
                "type": "input",
                "block_id": PROVIDER_GROUP_BLOCK_ID,
                "label": {"type": "plain_text", "text": "Tenant"},
                "element": element,
            }
        ],
    }


def handle_system_select_submission(ack, body, client, context=None, **kwargs):
    # ``**kwargs``, NOT ``_deps=None``. Bolt inspects a listener's signature
    # and REFUSES to invoke it if a parameter is not one it can inject
    # ("_deps is not a valid argument"), so the modal never opened in
    # production. A var-keyword parameter is accepted, and tests can still
    # pass _deps= explicitly.
    _deps = kwargs.get("_deps")
    values = body["view"]["state"]["values"]
    cloud_provider = values["system_block"]["system_select"]["selected_option"]["value"]

    # THE GITHUB BRANCH. Placed before the account/permission lookups because
    # neither applies: GitHub's target is a repository (from the published
    # catalog, not the accounts table) and its roles are the five built-in
    # repository roles, not a configured permission vocabulary. Routing here
    # is also what keeps a github selection out of ``build_provisional`` --
    # the details modal this renders has no ``account_block``, so the general
    # submit parser cannot read one. See ``src.handlers.github_jit``.
    if github_jit.routes_to_authority(cloud_provider):
        _ack_github_details_modal(ack, body, _deps=_deps)
        return

    if cloud_provider.startswith(GROUP_OPTION_PREFIX):
        members = group_members(enabled_providers(), cloud_provider)
        if not members:
            ack(response_action="errors", errors={"system_block": "That cloud provider is no longer available."})
            return
        ack(response_action="update", view=build_provider_group_modal(cloud_provider, list(members)))
        return

    _ack_details_for_provider(ack, body, client, cloud_provider, context, error_block="system_block")


def handle_provider_group_submission(ack, body, client, context=None, **kwargs):
    view = body["view"]
    try:
        group = json.loads(view["private_metadata"])["group"]
        selection = view["state"]["values"][PROVIDER_GROUP_BLOCK_ID][PROVIDER_GROUP_ACTION_ID]
        chosen = selection["selected_option"]["value"]
    except (KeyError, TypeError, ValueError):
        group = chosen = None

    deadline = deadline_from_context(context) or Deadline.start()
    members = group_members(enabled_providers(), group) if isinstance(group, str) else ()
    if any(entry.id == chosen for entry in members):
        try:
            names = configured_permission_names(
                chosen, fail_soft=False, read_config=bounded_config_reader(deadline, read=get_config_value)
            )
        except Exception as exc:
            logger.warning("Tenant permission lookup failed (provider=%s, error=%s)", chosen, type(exc).__name__)
            ack(response_action="errors", errors={PROVIDER_GROUP_BLOCK_ID: _NEXT_RETRY_TEXT})
            return
    else:
        names = set()
    if not names:
        ack(response_action="errors", errors={PROVIDER_GROUP_BLOCK_ID: "That tenant is no longer available."})
        return

    _ack_details_for_provider(
        ack, body, client, chosen, {DEADLINE_CONTEXT_KEY: deadline}, error_block=PROVIDER_GROUP_BLOCK_ID
    )


def _ack_details_for_provider(ack, body, client, cloud_provider: str, context, *, error_block: str) -> None:
    deadline = deadline_from_context(context) or Deadline.start()
    if deadline.remaining() <= 0:
        ack(response_action="errors", errors={error_block: _NEXT_RETRY_TEXT})
        return
    # The one pre-ack read with the picker on. Kill-switch refresh semantics are unchanged (R4).
    picker_enabled = is_enabled("slack.account_scoped_permission_picker")
    if picker_enabled:
        permission_blocks = [{"type": "context", "elements": [{"type": "mrkdwn", "text": _ACCOUNT_PICKER_PLACEHOLDER}]}]
    else:
        # Optional requester filtering yields to the budget: None is the existing fail-open, unfiltered list.
        requester_email = _resolve_modal_requester_email(client, body) if attempt_fits(deadline) else None
        try:
            names = _get_provider_permissions(
                cloud_provider, requester_email, read_config=bounded_config_reader(deadline, read=get_config_value)
            )
        except InteractionBudgetExhausted:
            logger.warning("Next abandoned: request budget exhausted before the permission read")
            ack(response_action="errors", errors={error_block: _NEXT_RETRY_TEXT})
            return
        if len(names) > SLACK_SELECT_MAX_OPTIONS:
            logger.warning("Truncating provider permission options (provider=%s, total=%s)", cloud_provider, len(names))
            names = names[:SLACK_SELECT_MAX_OPTIONS]
        permission_blocks = [_permission_input(names)]
    ack(
        response_action="update",
        view=build_details_modal(cloud_provider, permission_blocks, account_dispatch=picker_enabled),
    )


def _github_blocked_view(text: str) -> dict:
    return {
        "type": "modal",
        "callback_id": "github_blocked_modal",
        "title": {"type": "plain_text", "text": "GitHub Access"},
        "close": {"type": "plain_text", "text": "Close"},
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
    }


def _ack_github_details_modal(ack, body, _deps=None, *, organization_id: str | None = None) -> None:
    """Update the modal to the GitHub details screen.

    The identity is resolved HERE so the modal can render it as static text.
    A failure to resolve is shown in the modal rather than opening a form the
    requester cannot successfully submit -- design section 5 requires an
    actionable identity-resolution error, and discovering it only at submit
    would waste the whole form.

    ``private_metadata`` carries the provider, the organization id and the
    SHOWN subject, plus a boundary-issued MAC binding them to this actor and
    this view. The subject is a check, never a source: the submit handler
    re-resolves the identity and only reads the shown one to refuse a
    mismatch. A login a hand-crafted submission could substitute is exactly
    the alice/malice shape, which is why the MAC exists.

    ``organization_id`` is the organization the requester chose on the org step; ``None``
    (the one-org and flag-off flows) means the primary. The caller has already checked it
    against the configured list. It selects the identity snapshot read and is the
    organization the MAC binds.

    Without a bound minter (the general Lambda's bundle) or a ``view.id`` to
    bind to, no form is rendered: the blocked view is acked instead, so the
    requester is never handed a submit button that cannot succeed.
    """
    deps = _deps or github_jit.default_deps()
    organization_id = organization_id if organization_id is not None else deps.organization_id
    user = body.get("user") if isinstance(body.get("user"), dict) else {}
    slack_user_id = user.get("id")

    try:
        # This modal only DISPLAYS the identity; it has no use for the
        # corporate email `SlackRequesterResolution` also carries -- see that
        # class's docstring for why the Slack resolver returns both.
        identity = deps.resolve_identity(slack_user_id=slack_user_id, organization_id=organization_id).identity
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.modal.identity_unresolved reason=%s", unresolved.reason)
        ack(
            response_action="update",
            view=_github_blocked_view(
                "Your GitHub identity could not be resolved from your corporate "
                f"account (`{unresolved.reason}`). An operator needs to fix the SAML "
                "link before you can request repository access."
            ),
        )
        return

    view = body.get("view") if isinstance(body.get("view"), dict) else {}
    view_id = view.get("id")
    if deps.mint_modal_metadata is None or not isinstance(view_id, str) or not view_id:
        logger.error(
            "github_jit.modal.metadata_seam_unbound minter_bound=%s has_view_id=%s",
            deps.mint_modal_metadata is not None,
            bool(view_id),
        )
        ack(
            response_action="update",
            view=_github_blocked_view(
                "GitHub access requests could not be loaded just now. Please try again in a moment."
            ),
        )
        return

    minted = deps.mint_modal_metadata(
        organization_id=organization_id,
        shown_subject={"github_user_id": identity.github_user_id, "github_login": identity.github_login},
        actor_id=slack_user_id,
        view_id=view_id,
        issued_at=int(deps.now.timestamp()),
    )
    ack(
        response_action="update",
        view={
            "type": "modal",
            "callback_id": "details_submit_modal",
            "title": {"type": "plain_text", "text": "GitHub Access Request"},
            "submit": {"type": "plain_text", "text": "Submit"},
            "close": {"type": "plain_text", "text": "Cancel"},
            "private_metadata": json.dumps(minted),
            "blocks": github_jit.build_details_blocks(identity=identity, duration_options=_DURATION_OPTIONS),
        },
    )


def _submission_provider(body: dict) -> str | None:
    """The provider a submission names, WITHOUT parsing the rest of it.

    Separate from ``_parse_details_submission`` on purpose: that parser
    requires an ``account_block`` and a ``permission_block``, neither of which
    a GitHub submission carries, so it must not be reached for one. Reading
    only the metadata keeps the routing decision independent of every field
    the two flows disagree about.

    Returns ``None`` on any malformed body and lets the general parser produce
    its own error, rather than inventing a second error path for the same
    condition.
    """
    view = body.get("view")
    if not isinstance(view, dict):
        return None
    try:
        metadata = json.loads(view.get("private_metadata", ""))
    except (TypeError, ValueError):
        return None
    if not isinstance(metadata, dict):
        return None
    return metadata.get("cloud_provider")


def _parse_details_submission(body: dict) -> dict:
    """Parse only signed modal fields; this function performs no external I/O."""
    request_id, submission_identity = derive_submission_identity(body)
    if not isinstance(body.get("view"), dict):
        raise ValueError("Slack modal view is missing")
    view = body["view"]
    metadata = json.loads(view.get("private_metadata", ""))
    if not isinstance(metadata, dict):
        raise ValueError("Slack modal metadata is invalid")
    values = view.get("state", {}).get("values")
    if not isinstance(values, dict):
        raise ValueError("Slack modal values are missing")
    permission_block_id = "permission_block"
    if permission_block_id not in values:
        prefixed = [key for key in values if isinstance(key, str) and key.startswith(PERMISSION_BLOCK_PREFIX)]
        if len(prefixed) == 1:
            permission_block_id = prefixed[0]
    try:
        fields = {
            "request_id": request_id,
            "submission_identity": submission_identity,
            "slack_user_id": body["user"]["id"],
            "cloud_provider": metadata["cloud_provider"],
            "account_id": values["account_block"]["account_select"]["selected_option"]["value"],
            "permission": values[permission_block_id]["permission_select"]["selected_option"]["value"],
            "justification": values["justification_block"]["justification_input"]["value"],
        }
    except (KeyError, TypeError) as error:
        raise ValueError("Slack modal values are invalid") from error
    for field_name in (
        "slack_user_id",
        "cloud_provider",
        "account_id",
        "permission",
        "justification",
    ):
        value = fields[field_name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Slack modal {field_name} is invalid")
        fields[field_name] = value.strip()
    # Optional and tolerant: an untouched optional block may be absent from
    # state.values entirely, and a value we do not recognize is IGNORED rather
    # than fatal -- rejecting the whole submission over a field the requester
    # may never have touched is worse than falling back to the role default,
    # and the server-side validator is the real boundary either way.
    fields["requested_duration_hours"] = _parse_duration_selection(values)
    return fields


def _picker_state_error(body: dict) -> dict | None:
    """Return an account field error for an empty or stale scoped permission pick."""
    view = body.get("view") if isinstance(body, dict) else None
    values = view.get("state", {}).get("values") if isinstance(view, dict) else None
    if not isinstance(values, dict) or "permission_block" in values:
        return None
    prefixed = [key for key in values if isinstance(key, str) and key.startswith(PERMISSION_BLOCK_PREFIX)]
    selected_account = None
    try:
        selected_account = values["account_block"]["account_select"]["selected_option"]["value"]
    except (KeyError, TypeError):
        pass
    if not prefixed:
        blocks = view.get("blocks", []) if isinstance(view, dict) else []
        has_placeholder = any(
            element.get("text") == _ACCOUNT_PICKER_PLACEHOLDER
            for block in blocks
            if isinstance(block, dict)
            for element in block.get("elements", [])
            if isinstance(element, dict)
        )
        if has_placeholder:
            return {"account_block": "The permission list is out of date — re-select the account."}
        return {"account_block": "There's no permission you can request on this account."}
    if len(prefixed) != 1 or prefixed[0] != f"{PERMISSION_BLOCK_PREFIX}{selected_account}":
        return {"account_block": "The permission list is out of date — re-select the account."}
    return None


def _parse_duration_selection(values: dict) -> int | None:
    """The chosen duration in hours, or None for "Role default"/absent/unknown."""
    try:
        selected = values["duration_block"]["duration_select"]["selected_option"]["value"]
    except (KeyError, TypeError):
        return None
    if not isinstance(selected, str) or selected == "default":
        return None
    try:
        hours = int(selected)
    except ValueError:
        return None
    return hours if hours >= 1 else None


def _build_provisional_submission(fields: dict) -> AccessRequest:
    """Adapter over ``core.requests.build_provisional`` for parsed modal fields."""
    return core_requests.build_provisional(
        request_id=fields["request_id"],
        submission_identity=fields["submission_identity"],
        slack_user_id=fields["slack_user_id"],
        provider=fields["cloud_provider"],
        account_id=fields["account_id"],
        role=fields["permission"],
        justification=fields["justification"],
        # .get(), not [] -- this helper is shared with src.handlers.re_request,
        # whose field dict has no duration picker and never sets this key.
        # _parse_details_submission (the modal path) always sets it, so the
        # None fallback is reachable only from the re-request caller, where
        # None is exactly today's behavior.
        requested_duration_hours=fields.get("requested_duration_hours"),
    )


def _over_ask_error(fields: dict, *, dynamodb_resource=None) -> RoleCatalogValidationError | None:
    """The in-modal duration error for ``fields``, or ``None`` when there isn't one.

    Shared by the pre-ack and lazy handlers so both agree on the same
    rejection: the pre-ack handler uses it to produce the in-modal field
    error and skip the durable write; the lazy handler uses it to recognize
    that same rejection and return quietly instead of finding no provisional
    row and raising.

    A failure to READ the account (any non-``RoleCatalogValidationError``) is
    swallowed and treated as "no over-ask error found" in BOTH callers -- this
    check is a CONVENIENCE, not the boundary: ``_resolve_submission_snapshot``
    -> ``validate_role_policy`` re-validates server-side regardless, so a
    DynamoDB blip must never turn into a rejected submission. In the pre-ack
    caller that also keeps a blip inside the three-second ack budget from
    blocking a legitimate submit; in the lazy caller (no ack budget) it
    instead keeps a blip from stranding a submission the pre-ack handler
    already accepted.

    Because each caller re-runs this check independently, a read failure in
    ONE call but not the other is possible (rare, and self-healing either
    way): if the pre-ack read fails but the lazy read succeeds, the durable
    row is written but the lazy listener defers to the row's own
    ``initializing`` state and the redrive path resolves it properly through
    ``_resolve_submission_snapshot``; if the pre-ack read succeeds (rejecting,
    no row) but the lazy read fails, the lazy listener raises once and
    Lambda's retry re-reads and returns quietly once the read recovers.
    Neither direction ever grants more than was asked.
    """
    if fields["requested_duration_hours"] is None:
        return None
    account_kwargs = {} if dynamodb_resource is None else {"dynamodb_resource": dynamodb_resource}
    try:
        account = get_account(fields["account_id"], **account_kwargs)
        role_entry = validate_role_policy(account, fields["cloud_provider"], fields["permission"])
        validate_requested_duration(role_entry, fields["requested_duration_hours"])
    except RoleCatalogValidationError as error:
        return error
    except Exception:
        logger.warning(
            "Could not pre-validate the requested duration; submitting anyway",
            exc_info=True,
        )
    return None


_DETAILS_RETRY_TEXT = "We couldn't save your request just now. Please try again in a moment."
_NEXT_RETRY_TEXT = "Couldn't load the access request form in time. Please try again in a moment."


class _BudgetSpent(Exception):
    """Raised from the write wrapper when the ack budget ran out before the write."""


def _refuse_for_budget(ack, fields: dict, stage: str, block_id: str) -> None:
    """Retryable errors ack for a submission the budget could not admit. One
    structured line (ids only, no payload) so operators can match a later
    "provisional submission is missing" lazy failure to it."""
    logger.warning(
        "Details submission refused by request budget stage=%s request_id=%s",
        stage,
        fields.get("request_id"),
    )
    ack(response_action="errors", errors={block_id: _DETAILS_RETRY_TEXT})


def handle_details_submission(ack, body, _deps=None, context=None):
    """Create/reconcile the durable provisional submission before Slack ACK.

    Slack allows three seconds before this ack; core keeps the write to one
    DynamoDB call on the happy path, plus one keyed read when a duration was
    requested, to stay inside it.

    The duration check runs BEFORE that write so an over-ask costs no durable
    record and the requester gets an in-MODAL field error -- the modal is still
    open and the number can be fixed in place. A DM would arrive after the
    modal closed, and silently truncating would tell someone they got 12 hours
    when they got 8.

    The check is a CONVENIENCE, not the boundary: any failure to read the
    account (a DynamoDB blip inside the three-second budget) falls through to
    submitting, because _resolve_submission_snapshot -> validate_role_policy
    re-validates server-side regardless.
    """
    # THE GITHUB DOOR, ahead of the general parser. A github submission has no
    # account_block and would fail that parser, and more importantly a github
    # provider reaching build_provisional is refused by core.requests -- see
    # src/core/github_requests.py. The predicate normalises case and
    # whitespace, so "GitHub" routes here too.
    if github_jit.routes_to_authority(_submission_provider(body)):
        github_jit.submit(ack, body, _deps=_deps)
        return

    picker_error = _picker_state_error(body)
    if picker_error is not None:
        ack(response_action="errors", errors=picker_error)
        return
    fields = _parse_details_submission(body)
    deadline = deadline_from_context(context) or Deadline.start()
    # A requested duration needs the over-ask read before the write. Skipping it
    # would ack a request that the lazy listener then leaves unprocessed, so when
    # the budget cannot fit the read it cannot fit the write either: retry instead.
    # Over-ask pre-check and the provisional write are REQUIRED: admitted while any budget remains.
    if fields["requested_duration_hours"] is not None:
        if not deadline.has_time_left():
            _refuse_for_budget(ack, fields, "over_ask", "duration_block")
            return
        error = _over_ask_error(fields, dynamodb_resource=get_interaction_dynamodb())
        if error is not None:
            ack(response_action="errors", errors={"duration_block": str(error)})
            return
    if not deadline.has_time_left():
        _refuse_for_budget(ack, fields, "write", "account_block")
        return
    bounded = get_interaction_dynamodb()

    def persist(request):
        # begin_submission's sandbox gate read runs before this and can spend the
        # budget the check above admitted: re-admit the write exactly as above.
        if not deadline.has_time_left():
            raise _BudgetSpent()
        return create_or_get_submission_request(
            request, dynamodb_resource=bounded, may_reconcile=deadline.has_time_left
        )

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
            requested_duration_hours=fields["requested_duration_hours"],
            _persist=persist,
            _gate_dynamodb_resource=bounded,
        )
    except _BudgetSpent:
        _refuse_for_budget(ack, fields, "write", "account_block")
        return
    except ProviderDisabled as error:
        ack(response_action="errors", errors={"account_block": str(error)})
        return
    except PolicyViolation as error:
        # e.g. sandbox_not_leased: refused before anything was stored.
        logger.warning(
            "Details submission refused request_id=%s exception_class=%s reason=%s",
            fields.get("request_id"),
            type(error).__name__,
            refusal_reason(error),
        )
        ack(response_action="errors", errors={"account_block": display_message(error)})
        return
    except Transient as error:
        # The sandbox gate could not read the catalog. Nothing was stored, and the
        # same deterministic identity makes the retry converge.
        logger.warning(
            "Details submission refused, gate unavailable request_id=%s exception_class=%s reason_code=%s",
            fields.get("request_id"),
            type(error).__name__,
            error.reason_code,
        )
        ack(response_action="errors", errors={"account_block": _DETAILS_RETRY_TEXT})
        return
    except (BotoCoreError, ClientError, RuntimeError) as error:
        # Unconfirmed: the same deterministic identity makes the requester's retry converge.
        logger.warning("Details submission not confirmed (exception_class=%s)", type(error).__name__)
        ack(response_action="errors", errors={"account_block": _DETAILS_RETRY_TEXT})
        return
    ack()


def handle_details_submission_lazy(body, client, _deps=None):
    """Resume the durable provisional submission in Slack's lazy listener.

    Bolt dispatches this independently of what the pre-ack handler returned,
    so it must independently recognize a pre-ack over-ask rejection: when
    ``handle_details_submission`` returns an in-modal field error it writes NO
    durable row, and ``resume_submission`` would otherwise find nothing and
    this listener would raise -- triggering Lambda's retry against a row that
    will never exist. Re-running the same (cheap, convenience-only) check and
    returning quietly on a real match avoids that retry burst without
    weakening the retry-on-genuine-failure behavior below.

    A transient initialization failure propagates out of this listener on
    purpose: Lambda's retry is what makes the submission durable.
    """
    # The same door, in the lazy half. Bolt dispatches both independently, so
    # a guard on one is a guard on one of two -- the Task 20 defect shape.
    if github_jit.routes_to_authority(_submission_provider(body)):
        github_jit.submit_lazy(body, client, _deps=_deps)
        return

    if _picker_state_error(body) is not None:
        return
    fields = _parse_details_submission(body)
    if _over_ask_error(fields) is not None:
        return
    expected = _build_provisional_submission(fields)
    processed = core_requests.resume_submission(
        client,
        expected.request_id,
        expected=expected,
        _process=process_submission_request,
    )
    if processed is None:
        if not is_provider_enabled(fields["cloud_provider"]):
            return
        try:
            require_sandbox_access_allowed(fields["cloud_provider"], fields["account_id"])
        except PolicyViolation as error:
            # The pre-ack half refused a pool account and stored nothing; do not
            # raise into a Lambda retry for a row that will never exist.
            logger.warning(
                "Details lazy half skipped, submission was refused request_id=%s reason=%s",
                expected.request_id,
                refusal_reason(error),
            )
            return
        except Transient as error:
            # unknown: fall through and retry like any missing row
            logger.warning(
                "Details lazy half could not recheck the sandbox gate request_id=%s reason_code=%s",
                expected.request_id,
                error.reason_code,
            )
        raise RuntimeError("provisional submission is missing")

    core_requests.route_approval(
        client,
        processed,
        _auto_approve=maybe_auto_approve,
        _post_fallback=_post_manual_approval_fallback,
    )


def _post_manual_approval_fallback(client, request: AccessRequest, *, engine_incomplete: str | None = None) -> None:
    """Post the normal Approve/Deny message when auto-approve did not grant access.

    Slack-side wrapper over the core implementation; resolves
    ``send_approval_request`` from this module so the notification client stays
    swappable at the adapter boundary.
    """
    core_requests.post_manual_approval_fallback(
        client,
        request,
        _send_approval_request=send_approval_request,
        **({"engine_incomplete": engine_incomplete} if engine_incomplete else {}),
    )
