"""Durable, idempotent delivery for Slack access-request submissions."""

import json
import logging
import os
import re
import uuid
from dataclasses import replace
from decimal import Decimal

import boto3

from src.core.azure import AZURE_PROVIDERS, RULE_TIMED_ROLES
from src.core import audit
from src.core import config as core_config
from src.core.errors import PolicyViolation, Transient
from src.core.slack_identity import resolve_slack_user_id
from src.core.policies import check_eligibility, evaluate_request, user_group_ids
from src.core.risk import requires_manual_review
from src.core.workflows import EvaluationContext, evaluate, get_workflow, list_workflows
from src.models.request import AccessRequest
from src.services import notifications
from src.services.dynamo import (
    SUBMISSION_REDRIVE_DELIVERY_STATUSES,
    append_approval_message_refs,
    claim_submission_delivery,
    complete_submission_delivery,
    get_account,
    get_access_request,
    get_config_value,
    get_submission_redrive_cursor,
    initialize_submission_request,
    list_submission_requests_for_redrive,
    mark_submission_destination_delivered,
    reject_submission_request,
    release_submission_delivery,
    renew_submission_delivery,
    save_submission_redrive_cursor,
    update_approval_message_coordinates,
)
from src.services.revocation import validate_role_policy
from src.services.slack_profile_email import (  # noqa: F401  (re-exported)
    SUBMISSION_EMAIL_LOOKUP_ATTEMPTS,
    _resolve_requester_email,
)

logger = logging.getLogger(__name__)

SUBMISSION_DELIVERY_LEASE_SECONDS = 60
DELIVER_SUBMISSION_ACTION = "deliver_submission"
REDRIVE_SUBMISSIONS_ACTION = "redrive_submissions"
# Each submission can produce at most 12 Slack calls (channel + 10 admins +
# requester), keeping delivery bounded within the 30-second Lambda budget.
MAX_SUBMISSION_ADMIN_TARGETS = 10

SLACK_APPROVAL_CHANNEL_ID_PATTERN = re.compile(r"[CG][A-Z0-9]{8,31}")
SLACK_ADMIN_USER_ID_PATTERN = re.compile(r"[UW][A-Z0-9]{8,31}")

# Sources that sit ABOVE the approval ladder, as a FLOOR rather than a rung --
# see the "THE APPROVAL LADDER" comment block in _resolve_submission_snapshot
# below. "mcp" was the original member. "api" joined it as a deliberate
# operator decision (request-origin-classification feature): an api_key
# caller must never auto-approve, so it is floored to manual exactly like an
# MCP-originated request, whatever the workflow/toggle/rule rungs say.
MANUAL_APPROVAL_SOURCES = frozenset({"mcp", "api"})


class SubmissionDeliveryInProgress(RuntimeError):
    """Raised so an at-least-once caller retries after the active lease."""


class SubmissionDeliveryLeaseLost(RuntimeError):
    """Raised when another worker owns the delivery state."""


class _SubmissionInitializationRejected(ValueError):
    """A terminal, deterministic reason the submission cannot proceed."""

    def __init__(self, reason_code: str):
        super().__init__("submission initialization was rejected")
        self.reason_code = reason_code


class _SubmissionInitializationTransient(RuntimeError):
    """A retryable failure (e.g. Slack profile email temporarily unavailable).

    Raised instead of a terminal rejection so the request stays in
    ``initializing`` and the durable retry / redrive path tries again, rather
    than permanently rejecting an otherwise-valid request.
    """

    def __init__(self, reason_code: str):
        super().__init__("submission initialization hit a transient failure")
        self.reason_code = reason_code


def _validate_request_id(request_id) -> str:
    if not isinstance(request_id, str) or not request_id.strip():
        raise ValueError("request_id must be a non-empty string")
    return request_id.strip()


def _auto_approve_toggle_enabled() -> bool:
    """Read the global auto-approve toggle (mirrors actions._auto_approve_enabled)."""
    return core_config.auto_approve_enabled()


def enqueue_submission_delivery(request_id: str) -> None:
    """Queue durable delivery on the main Lambda's live alias."""
    request_id = _validate_request_id(request_id)
    function_name = os.environ.get("AWS_LAMBDA_FUNCTION_NAME")
    if not isinstance(function_name, str) or not function_name.strip():
        raise RuntimeError("Lambda function name is unavailable")
    qualifier = os.environ.get("SELF_INVOKE_QUALIFIER", "live")
    if not isinstance(qualifier, str) or not qualifier.strip():
        raise RuntimeError("Lambda self-invoke qualifier is unavailable")
    response = boto3.client("lambda").invoke(
        FunctionName=function_name.strip(),
        Qualifier=qualifier.strip(),
        InvocationType="Event",
        Payload=json.dumps(
            {
                "action": DELIVER_SUBMISSION_ACTION,
                "request_id": request_id,
            }
        ).encode("utf-8"),
    )
    if response.get("StatusCode") != 202:
        raise RuntimeError("Async submission delivery was not accepted")
    logger.info("Queued durable submission delivery")


def redrive_submission_deliveries() -> dict:
    """Queue a bounded recovery batch and fail after attempting every item."""
    queued = 0
    failures = 0
    for delivery_status in SUBMISSION_REDRIVE_DELIVERY_STATUSES:
        cursor = get_submission_redrive_cursor(delivery_status)
        requests, next_cursor = list_submission_requests_for_redrive(
            delivery_status=delivery_status,
            lease_seconds=SUBMISSION_DELIVERY_LEASE_SECONDS,
            start_key=cursor,
        )
        for request in requests:
            try:
                enqueue_submission_delivery(request.request_id)
                queued += 1
            except Exception as error:
                failures += 1
                logger.error(
                    "Could not enqueue submission redrive (partition=%s, exception_class=%s)",
                    delivery_status,
                    type(error).__name__,
                )
        save_submission_redrive_cursor(delivery_status, next_cursor)
    if failures:
        raise RuntimeError(f"Failed to enqueue {failures} submission delivery request(s)")
    return {"statusCode": 200, "result": "redriven", "queued": queued}


def _optional_slack_id(container, key: str) -> str:
    if not isinstance(container, dict):
        return ""
    value = container.get(key)
    if value is None:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Slack event identity contains an invalid identifier")
    return value


def _required_slack_id(value, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Slack event identity is missing {field_name}")
    return value


def derive_submission_identity(body: dict) -> tuple[str, str]:
    """Return a deterministic request ID and canonical signed-event identity."""
    if not isinstance(body, dict):
        raise ValueError("Slack event identity is missing")

    team_id = _optional_slack_id(body.get("team"), "id")
    enterprise_id = _optional_slack_id(body.get("enterprise"), "id")
    if not team_id and not enterprise_id:
        raise ValueError("Slack event identity is missing workspace scope")

    api_app_id = _required_slack_id(body.get("api_app_id"), "api_app_id")
    user_id = _required_slack_id(
        body.get("user", {}).get("id") if isinstance(body.get("user"), dict) else None,
        "user ID",
    )
    view_id = _required_slack_id(
        body.get("view", {}).get("id") if isinstance(body.get("view"), dict) else None,
        "view ID",
    )
    identity = json.dumps(
        [team_id, enterprise_id, api_app_id, user_id, view_id],
        separators=(",", ":"),
    )
    request_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"cloud-access-slack-view-submission:{identity}",
        )
    )
    return request_id, identity


def submission_client_msg_id(request_id: str, destination: str) -> str:
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("request_id must be a non-empty string")
    if not isinstance(destination, str) or not destination:
        raise ValueError("destination must be a non-empty string")
    return str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"cloud-access-submission-message:{request_id}:{destination}",
        )
    )


def validate_existing_submission(
    request: AccessRequest,
    *,
    submission_identity: str,
    slack_user_id: str,
    account_id: str,
    cloud_provider: str,
    permission: str,
    justification: str,
) -> None:
    expected = {
        "submission_identity": submission_identity,
        "slack_user_id": slack_user_id,
        "account_id": account_id,
        "cloud_provider": cloud_provider,
        "permission": permission,
        "justification": justification,
    }
    if any(getattr(request, field_name) != value for field_name, value in expected.items()):
        raise ValueError("existing request does not match immutable submission payload")


def normalize_submission_delivery_targets(
    approval_channel,
    admin_user_ids,
) -> tuple[str, list[str]]:
    if not isinstance(approval_channel, str):
        raise ValueError("approval channel is invalid")
    normalized_channel = approval_channel.strip()
    if not SLACK_APPROVAL_CHANNEL_ID_PATTERN.fullmatch(normalized_channel):
        raise ValueError("approval channel is invalid")

    if admin_user_ids is None:
        admin_user_ids = []
    if not isinstance(admin_user_ids, list):
        raise ValueError("administrator notification targets are invalid")

    normalized_admins = []
    seen_admins = set()
    for admin_id in admin_user_ids:
        if not isinstance(admin_id, str):
            raise ValueError("administrator notification targets are invalid")
        normalized_admin = admin_id.strip()
        if not SLACK_ADMIN_USER_ID_PATTERN.fullmatch(normalized_admin):
            raise ValueError("administrator notification targets are invalid")
        if normalized_admin in seen_admins:
            continue
        seen_admins.add(normalized_admin)
        normalized_admins.append(normalized_admin)
        if len(normalized_admins) > MAX_SUBMISSION_ADMIN_TARGETS:
            raise ValueError("too many administrator notification targets")

    return normalized_channel, normalized_admins


def _azure_workflow_values(value):
    """Restore whole numbers read from DynamoDB before the strict workflow evaluator."""
    if isinstance(value, dict):
        return {key: _azure_workflow_values(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_azure_workflow_values(item) for item in value]
    if isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value():
        return int(value)
    return value


def _workflow_decision(request: AccessRequest, requester_email: str):
    """The first matching workflow, or None -- never a raise.

    Every failure mode falls through to the next ladder rung rather than
    rejecting: a DynamoDB blip in the workflows table, or a SCIM read that
    raises, must not turn a valid access request into a denial. Falling through
    gives the request the treatment it would have had before workflows existed,
    which is a human approver -- the safe direction. This is the OPPOSITE bias
    from check_eligibility, and correct: that one decides whether someone MAY
    have access, this one decides whether a human needs to look at it.
    """
    try:
        workflows = list_workflows()
    except Exception as error:
        logger.warning(
            "Could not read approval workflows; falling through to the policy rung (exception_class=%s)",
            type(error).__name__,
        )
        return None
    if not workflows:
        return None
    try:
        group_ids = user_group_ids(requester_email)
    except Exception as error:
        logger.warning(
            "Could not resolve requester groups for workflow evaluation (exception_class=%s)",
            type(error).__name__,
        )
        group_ids = None
    try:
        if request.cloud_provider in AZURE_PROVIDERS and request.permission in RULE_TIMED_ROLES:
            workflows = _azure_workflow_values(workflows)
        return evaluate(
            workflows,
            EvaluationContext(
                requester_email=requester_email,
                group_ids=group_ids,
                provider=request.cloud_provider,
                account_id=request.account_id,
                permission=request.permission,
                requested_duration_hours=request.requested_duration_hours,
            ),
        )
    except Exception as error:
        logger.error(
            "Workflow evaluation raised; falling through (exception_class=%s)",
            type(error).__name__,
            exc_info=True,
        )
        return None


def _approved_duration(request: AccessRequest, role_entry: dict, decision) -> int | None:
    """The smallest of: what was requested, the workflow override, the role max.

    THE duration math, in one place. Every candidate is a CEILING, so the
    minimum of the present ones is the answer:

    * the request  -- a requester who asked for 2 hours must not be handed 4
      because a rule mentions 4; an override is a cap, not a grant.
    * the override -- the workflow's opinion.
    * the role max -- the catalog stays the ceiling even over a workflow typo,
      so a rule saying 48 on a role capped at 8 grants 8.

    ``None`` when no candidate exists (a permanent role, or a time-limited role
    with neither a request nor an override), which leaves
    maybe_schedule_revocation on its catalog fallback -- the legacy path,
    unchanged. A permanent role always yields None: there is no expiry to
    shorten, and writing a number would make the row claim a limit the grant
    does not have.
    """
    if role_entry.get("time_limited") is not True:
        return None
    # The role max is a CLAMP, not a standalone candidate: with neither a
    # request nor an override there is nothing to clamp, and persisting the
    # catalog default here would take the feature out of ships-dark (the
    # channel notice would switch to its "granted for N hours" copy on every
    # auto-approve, not just the ones a request or workflow actually decided)
    # while telling maybe_schedule_revocation nothing it does not already
    # derive from the catalog itself.
    asks = [
        value
        for value in (
            request.requested_duration_hours,
            getattr(decision, "duration_hours", None) if decision is not None else None,
        )
        if isinstance(value, int) and not isinstance(value, bool) and value >= 1
    ]
    if not asks:
        return None
    role_max = role_entry.get("duration_hours")
    if isinstance(role_max, int) and not isinstance(role_max, bool) and role_max >= 1:
        asks.append(role_max)
    return min(asks)


def _deciding_workflow_name(request: AccessRequest) -> str | None:
    """The name of the workflow that approved this request, for the notice.

    Read at DELIVERY time from the persisted approval_mode rather than carried
    through from the decision, because delivery is a separate, retryable
    invocation -- a redrive posting this notice must render the same
    attribution as the first attempt, not a fresh evaluation's answer.

    A deleted workflow yields None and the notice simply omits the
    attribution: an audit message must not fail to post because the rule it
    names has since been removed.
    """
    mode = request.approval_mode
    if not isinstance(mode, str) or not mode.startswith("workflow:"):
        return None
    try:
        record = get_workflow(mode.split(":", 1)[1])
    except Exception as error:
        logger.warning(
            "Could not read the deciding workflow for the notice (exception_class=%s)",
            type(error).__name__,
        )
        return None
    name = record.get("name") if isinstance(record, dict) else None
    return name if isinstance(name, str) and name.strip() else None


def _refuse_duplicate(
    request: AccessRequest,
    resolved_email: str,
    blocking: AccessRequest,
    *,
    reason: str | None = None,
) -> None:
    # "role", NOT "permission" -- request.duplicate_refused is ONE
    # audit action with TWO emitters (this Slack seam and
    # core.requests.create_request, which covers api/web/mcp), and
    # core's copy keys it as details["role"], matching the platform
    # convention every other emitter follows. Keyed as "permission"
    # here, an audit query filtering on details.role would silently
    # return only half this action's rows. The ADJACENT
    # request.eligibility_denied emitter above deliberately still
    # uses "permission": it is a different action and is internally
    # consistent across its own emitters.
    details = {
        "account_id": request.account_id,
        "role": request.permission,
        "source": request.source,
        "blocking_request_id": blocking.request_id,
    }
    # reason is set only by the recent-identical-grant rule, so today's
    # refusal audit row is byte-identical.
    if reason is not None:
        details["reason"] = reason
    audit.emit(
        "request.duplicate_refused",
        resolved_email,
        "user",
        provider=request.cloud_provider,
        request_id=request.request_id,
        details=details,
    )
    raise _SubmissionInitializationRejected(reason or "duplicate_request")


def _rematch_requester(client, request: AccessRequest, address: str) -> tuple[AccessRequest, str]:
    """Look ``address`` up in Slack again, ignoring the stored match; refuse unless the account carries it."""
    try:
        slack_user_id = resolve_slack_user_id(address, client=client, use_cache=False)
    except PolicyViolation as error:
        raise _SubmissionInitializationRejected("requester_address_mismatch") from error
    except Transient as error:
        raise _SubmissionInitializationTransient("requester_lookup_unavailable") from error
    user_email = _resolve_requester_email(client, slack_user_id)
    if not user_email:
        raise _SubmissionInitializationTransient("profile_email_unavailable")
    if user_email.strip().casefold() != address.casefold():
        raise _SubmissionInitializationRejected("requester_address_mismatch")
    return replace(request, slack_user_id=slack_user_id), user_email


def _resolve_submission_snapshot(client, request: AccessRequest) -> dict:
    account = get_account(request.account_id, consistent=True)
    try:
        if not isinstance(account, dict) or account.get("account_id") != request.account_id:
            raise ValueError("account identity does not match selection")
        # Captured for _approved_duration's role-max candidate below. NOTE:
        # maybe_schedule_revocation calls validate_role_policy AGAIN at
        # scheduling time -- that second call is NOT a redundant lookup to
        # optimize away. It is the last-line-of-defense clamp that
        # tests/services/test_revocation_approved_duration.py::TestBoundsAtTheSchedulingSeam
        # depends on: it protects against a hand-edited approved_duration_hours
        # producing an EventBridge schedule longer than the catalog permits.
        role_entry = validate_role_policy(account, request.cloud_provider, request.permission)
        account_name = account.get("account_name")
        if not isinstance(account_name, str) or not account_name.strip():
            raise ValueError("account name is missing or invalid")
    except ValueError as error:
        raise _SubmissionInitializationRejected("policy_validation_failed") from error

    user_email = _resolve_requester_email(client, request.slack_user_id)
    if not user_email:
        # A missing Slack profile email is usually a transient blip. Keep the
        # request retryable (stays "initializing", redrive picks it up) instead
        # of permanently rejecting an otherwise-valid request with a policy-
        # flavored message.
        raise _SubmissionInitializationTransient("profile_email_unavailable")

    # An API, web or MCP request names its requester by address, and the Slack account was found through a
    # stored match that may be out of date. Both must agree before anything is decided for that account.
    address = request.requester_address
    rematched = bool(address) and user_email.strip().casefold() != address.casefold()
    if rematched:
        request, user_email = _rematch_requester(client, request, address)

    # The eligibility boundary for every entry path. It MUST sit here, AFTER
    # the email is resolved and proven non-empty: this is the lazy seam's first
    # and only access to an email at all (build_provisional hardcodes
    # user_email=""), and checking earlier would hand check_eligibility an
    # empty string -- which fail-closed rules DENY -- turning a transient Slack
    # profile blip into a TERMINAL rejection of a valid request. Fail-closed in
    # the wrong direction.
    #
    # The denial itself IS terminal (_SubmissionInitializationRejected, not
    # ...Transient): the answer comes from the IdP's group membership and will
    # not change on retry, so a redrive would retry it forever.
    #
    # The audit row is emitted here rather than inside check_eligibility, which
    # is pure by design because picker filtering calls it once per candidate
    # permission on every dropdown open.
    resolved_email = user_email.strip()
    try:
        check_eligibility(
            resolved_email,
            request.cloud_provider,
            request.account_id,
            request.permission,
        )
    except PolicyViolation as error:
        audit.emit(
            "request.eligibility_denied",
            resolved_email,
            "user",
            provider=request.cloud_provider,
            request_id=request.request_id,
            details={
                "account_id": request.account_id,
                "permission": request.permission,
                "source": request.source,
            },
        )
        raise _SubmissionInitializationRejected("eligibility_denied") from error

    # The Slack path's copy of the duplicate door. create_request covers
    # api/web/mcp; without this one, every Slack modal submission bypasses the
    # guard. Same function, two sites -- the check_eligibility pattern.
    #
    # Imported HERE rather than at module scope: src.core.requests imports this
    # module at import time, so a top-level `from src.core.requests import ...`
    # is a hard circular ImportError ("partially initialized module"). A
    # deferred import breaks the cycle and still leaves
    # src.core.requests.pending_request_for_account patchable by name.
    from src.core.request_replacement import replacement_permitted
    from src.core.requests import pending_request_for_account

    # TWO exclusions, both load-bearing:
    #  * request_id -- by the time this runs, THIS request is already persisted
    #    as pending (initialize_submission_request writes the resolved
    #    user_email in the same atomic transition), so the lookup would
    #    otherwise find itself. The exclusion is passed INTO the lookup rather
    #    than compared afterwards, because the index returns NEWEST FIRST and
    #    this request is the newest matching row: comparing after the fact
    #    would see only itself and skip the guard entirely.
    #  * created_at -- a request may only lose to an OLDER one. This seam is
    #    re-entered on redrive (a transient snapshot failure leaves the row
    #    `initializing` and Lambda retries it). If the user resubmitted
    #    meanwhile, a newer row exists; without this comparison the redrive of
    #    the ORIGINAL would find the newer one and reject it permanently,
    #    turning a transient blip into a dead request. created_at is a required
    #    ISO-8601 string, so a lexicographic `<` is chronologically correct.
    duplicate = pending_request_for_account(
        resolved_email,
        request.account_id,
        exclude_request_id=request.request_id,
    )
    # The two exclusions OVERLAP for the self-refusal case, and that is worth
    # knowing before deleting either. The self-row's created_at equals
    # request.created_at, so the strict `<` alone would already stop this
    # request refusing itself -- meaning removing exclude_request_id does NOT
    # fail the test named for that job (test_finding_only_itself_is_not_a
    # _duplicate); it fails the POSITIVE tests instead, because without the
    # exclusion the newest-first walk returns this request and the older
    # blocker is never seen. Both exclusions are individually pinned, so this
    # is redundancy in the self-refusal case only, not dead code -- keep both.
    #
    # Strict `<`, not `<=`: two rows with byte-identical created_at would block
    # neither. Unreachable in practice at microsecond ISO-8601 granularity, and
    # the alternative (`<=`) is worse -- it would let a redrive lose to a row
    # written in the same microsecond and permanently kill a valid request.
    # REPLACE CLASSIFICATION (threat model M1 step 1, M11), INSIDE the
    # created_at guard: only an OLDER pending mcp/api row of this same
    # requester can be replaced, so a redrive of an older request can never
    # kill a newer one. The write itself is the final act of this function.
    # self_submitted is read off the STORED row: the seam has no actor, and the
    # stamp is the only proof an on-behalf web request cannot forge.
    replace_target = None
    if (
        duplicate is not None
        and duplicate.created_at < request.created_at
        and replacement_permitted(duplicate, new_source=request.source, new_self_submitted=request.self_submitted)
    ):
        other = pending_request_for_account(
            resolved_email,
            request.account_id,
            exclude_request_id=request.request_id,
            also_exclude=(duplicate.request_id,),
        )
        if other is not None and other.created_at < request.created_at:
            duplicate = other
        else:
            replace_target = duplicate
    if replace_target is None and duplicate is not None and duplicate.created_at < request.created_at:
        _refuse_duplicate(request, resolved_email, duplicate)

    # The recent-identical-grant rule (core.requests.recent_identical_request,
    # the same helper create_request calls). Independent of the walk above, so
    # a replaceable pending row cannot excuse it, and it runs before the
    # replacement write. A request only loses to an OLDER one (redrive rule).
    from src.core.requests import parse_created_at, recent_identical_request

    # The window is anchored on THIS request's created_at, not processing time:
    # a redrive runs minutes later (rate(5 minutes)) and would otherwise let the
    # earlier row age out of the window. Unparseable -> wall-clock fallback.
    recent = recent_identical_request(
        resolved_email,
        request.cloud_provider,
        request.account_id,
        request.permission,
        exclude_request_id=request.request_id,
        before_created_at=request.created_at,
        now=parse_created_at(request.created_at),
    )
    if recent is not None:
        _refuse_duplicate(request, resolved_email, recent, reason="recent_identical_grant")

    try:
        approval_channel, admin_users = normalize_submission_delivery_targets(
            get_config_value("approval_channel", consistent=True),
            get_config_value("admin_users", consistent=True),
        )
    except ValueError as error:
        raise _SubmissionInitializationRejected("delivery_config_invalid") from error
    # THE APPROVAL LADDER. Precedence, highest first:
    #
    #   floor 1. request.source in MANUAL_APPROVAL_SOURCES ("mcp", "api")
    #                                             -> "manual"
    #   floor 2. a matched rule != "allow"       -> "manual"
    #   floor 3. deployment risk guardrail        -> "manual"
    #   1.       a matching workflow             -> "workflow:<id>"
    #   2.       the global toggle               -> "global" / "manual"
    #   3.       nothing                         -> "manual"
    #
    # This rung runs AFTER check_eligibility above and can never widen it: a
    # requester who may not ask for this permission never reaches here at all.
    #
    # resolved_email, NOT request.user_email -- the record's field is "" on the
    # Slack path (build_provisional hardcodes it for every source), and handing
    # user_group_ids an empty string resolves to None, which would silently
    # make every group condition unmatchable.
    #
    # THE MANUAL_APPROVAL_SOURCES FLOOR and THE RULE FLOOR both sit ABOVE this
    # ladder, not as rungs on it. As a rung, either would LOSE: the precedence
    # above puts a matching workflow on top, so an auto-approve workflow would
    # silently defeat it. And the global auto_approve toggle is enabled in
    # production today, so this is live behaviour rather than a hypothetical.
    #
    # THE RULE FLOOR: a matched require_approval rule means an admin
    # explicitly demanded a human for this (account, permission, principal)
    # shape, whatever any workflow or toggle says. `action != "allow"` (rather
    # than `== "require_approval"`) also catches a deny that raced in after
    # check_eligibility passed above: it must not be auto-approved, and the
    # approval-time re-check will refuse it. A ruleset read failure inside
    # evaluate_request is NOT caught here -- it propagates out of this
    # function as the transient, retryable path (redrive), consistent with
    # fail-closed.
    #
    # `decision` is bound to None before the branch even though the floor
    # branches make _approved_duration unreachable (it runs only when
    # approval_mode != "manual"): the name must always be defined so a future
    # edit to the duration branch below cannot raise UnboundLocalError.
    decision = None
    rule_decision = evaluate_request(resolved_email, request.cloud_provider, request.account_id, request.permission)
    if (
        request.source in MANUAL_APPROVAL_SOURCES
        or rule_decision.action != "allow"
        or requires_manual_review(request.permission, request.account_id, request.requested_duration_hours)
    ):
        approval_mode = "manual"
    else:
        decision = _workflow_decision(request, resolved_email)
        if decision is not None:
            approval_mode = f"workflow:{decision.workflow_id}"
        else:
            approval_mode = "global" if _auto_approve_toggle_enabled() else "manual"

    message_kind = "approval" if approval_mode == "manual" else "auto_approved"
    snapshot = {
        "user_email": resolved_email,
        "account_name": account_name.strip(),
        "approval_channel": approval_channel,
        "admin_user_ids": admin_users,
        "message_kind": message_kind,
        "approval_mode": approval_mode,
    }
    # No approval means nothing was approved FOR any length of time -- a manual
    # request's duration is decided by the human approver's click, which reads
    # requested_duration_hours.
    if approval_mode != "manual":
        approved_hours = _approved_duration(request, role_entry, decision)
        rule_hours = getattr(rule_decision, "azure_max_hours", None)
        if isinstance(rule_hours, int) and not isinstance(rule_hours, bool) and rule_hours > 0:
            approved_hours = min(approved_hours or rule_hours, rule_hours, int(role_entry["duration_hours"]))
        if approved_hours is not None:
            snapshot["approved_duration_hours"] = approved_hours
    # M1 step 2: the replacement write is the FINAL act. Every deterministic
    # rejection above (policy_validation_failed, eligibility_denied,
    # duplicate_request, delivery_config_invalid) has passed, so a committed
    # replacement is never followed by a rejection of THIS request -- except
    # the one deliberate case below, where the write LOST to an admin whose
    # claim still blocks (admin wins; nothing was replaced). If
    # initialize_submission_request then fails transiently, the row stays
    # initializing and the redrive re-enters here, finds no blocker (the old
    # row is denied) and heals. A transport error from the write propagates
    # like any other seam read: the row stays initializing.
    if replace_target is not None:
        from src.core.request_replacement import replace_pending_request
        from src.services.approval_presenter import stored_copies_presenter

        outcome = replace_pending_request(
            blocking=replace_target,
            new_request=request,
            actor=resolved_email,
            client=client,
            presenter=stored_copies_presenter(client),
        )
        if outcome.still_blocking is not None:
            _refuse_duplicate(request, resolved_email, outcome.still_blocking)
    if rematched:
        snapshot["slack_user_id"] = request.slack_user_id
    return snapshot


def process_submission_request(
    client,
    request_id: str,
    *,
    expected: AccessRequest = None,
    owner_id: str = None,
) -> AccessRequest | None:
    """Strong-load, initialize if needed, then run the durable outbox."""
    request_id = _validate_request_id(request_id)
    request = get_access_request(request_id, consistent=True)
    if request is None:
        return None
    if expected is not None:
        validate_existing_submission(
            request,
            submission_identity=expected.submission_identity,
            slack_user_id=expected.slack_user_id,
            account_id=expected.account_id,
            cloud_provider=expected.cloud_provider,
            permission=expected.permission,
            justification=expected.justification,
        )

    if request.submission_delivery_status == "initializing":
        try:
            snapshot = _resolve_submission_snapshot(client, request)
        except _SubmissionInitializationTransient as error:
            # Leave the request "initializing" so the durable retry / redrive
            # path re-attempts it; do NOT permanently reject.
            logger.warning(
                "Submission initialization deferred for retry (reason_code=%s)",
                error.reason_code,
            )
            raise
        except _SubmissionInitializationRejected as error:
            logger.warning(
                "Submission initialization rejected (reason_code=%s)",
                error.reason_code,
            )
            request = reject_submission_request(
                request,
                reason_code=error.reason_code,
            )
        else:
            request = initialize_submission_request(request, **snapshot)

    if request.submission_delivery_status not in ("pending", "delivering", "delivered"):
        raise RuntimeError("submission outbox is not ready")
    return deliver_submission_notifications(
        client,
        request,
        owner_id=owner_id,
    )


def _delivery_destinations(
    request: AccessRequest,
) -> tuple[tuple[str, str, str], ...]:
    if request.submission_message_kind == "rejection":
        target = request.submission_requester_target
        if not isinstance(target, str) or not target or target != request.slack_user_id:
            raise ValueError("stored submission rejection target is invalid")
        return ((f"rejection:{target}", "rejection", target),)
    if request.submission_message_kind not in (None, "approval", "auto_approved"):
        raise ValueError("stored submission message kind is invalid")
    if not isinstance(request.submission_account_name, str) or not request.submission_account_name.strip():
        raise ValueError("stored submission account name is missing")
    channel, admin_user_ids = normalize_submission_delivery_targets(
        request.submission_approval_channel,
        request.submission_admin_user_ids,
    )

    auto_approved = request.submission_message_kind == "auto_approved"
    # Auto-approved requests post a single buttonless audit notice to the approval
    # channel and skip the admin DM fan-out (no human action is expected).
    destination_kind = "auto_approved" if auto_approved else "approval"
    approval_targets = (channel,) if auto_approved else (channel, *admin_user_ids)

    destinations = []
    seen_approval_targets = set()
    for target in approval_targets:
        if target in seen_approval_targets:
            continue
        seen_approval_targets.add(target)
        destinations.append((f"{destination_kind}:{target}", destination_kind, target))
    requester_target = request.submission_requester_target or request.slack_user_id
    if requester_target != request.slack_user_id:
        raise ValueError("stored submission requester target is invalid")
    destinations.append((f"requester:{requester_target}", "requester", requester_target))
    return tuple(destinations)


def _message_ts(response) -> str | None:
    """The ``ts`` of a ``chat_postMessage`` response, or None.

    Normalized the same way ``_resolve_requester_email`` normalizes
    ``users_info``: the real client returns a ``SlackResponse``, which is not a
    dict but exposes the payload through a ``.data`` dict.
    """
    return notifications.response_ts(response)


def _record_message_ref(request: AccessRequest, target: str, response, kind: str) -> None:
    """Best-effort, like _record_approval_message: the post already happened."""
    ts = _message_ts(response)
    if ts is None:
        return
    try:
        append_approval_message_refs(
            request.request_id,
            [{"channel": notifications.response_channel(response, target), "ts": ts, "kind": kind}],
        )
    except Exception as error:
        logger.warning("Could not record an approval message ref (exception_class=%s)", type(error).__name__)


def _record_approval_message(request: AccessRequest, channel: str, response) -> None:
    """Persist where the approval message landed, best-effort.

    Only the APPROVAL-CHANNEL post is recorded. The admin DM fan-out posts the
    same buttons, so recording those too would let the LAST DM's ts win and
    point the reconciliation presenter at one admin's DM instead of the channel
    everyone is watching.

    The click-time backfill deliberately has no such guard, and the asymmetry
    is only PARTLY principled. For a click on a `grant_pending` / `processing`
    request the reasoning is exact: whichever message the admin pressed is the
    one the presenter just rewrote to "pending", so it is the one worth
    advancing. But `approve_request` is also the action_id on the Retry buttons
    in the `failed`, `granted` and `finalizing` renderings, and a retry click
    there overwrites the stored coordinates too, with no pending rendering
    anywhere to justify it. Harmless when the same message is re-clicked
    (identical coordinates, idempotent write); it can point the reconciler at
    an admin DM if a DIFFERENT copy is clicked and the request later re-enters
    grant_pending. Accepted rather than fixed: distinguishing the cases needs a
    status read on the click path, which was removed on purpose (it sat inside
    the engine's pinned read sequence and cost a strongly-consistent
    round-trip on every approve). Documented here so the trade-off is visible.

    Every failure is swallowed. The Slack message is already posted by the time
    this runs; raising would abort the destination BEFORE
    ``mark_submission_destination_delivered``, releasing the lease and letting
    the redrive post the approval message a second time. A missing coordinate
    only costs the terminal re-render, which the click backfill can still
    recover.
    """
    stored_channel = request.submission_approval_channel
    # .strip() on the stored side: `channel` arrives normalized from
    # _delivery_destinations, and a stored value carrying whitespace would
    # otherwise make this capture silently no-op forever.
    if not isinstance(stored_channel, str) or channel != stored_channel.strip():
        return
    message_ts = _message_ts(response)
    if message_ts is None:
        logger.warning("Approval message response carried no timestamp to record")
        return
    try:
        update_approval_message_coordinates(
            request.request_id,
            channel_id=channel,
            message_ts=message_ts,
        )
    except Exception as error:
        logger.warning(
            "Could not record the approval message coordinates (exception_class=%s)",
            type(error).__name__,
        )


def _send_destination(
    client,
    request: AccessRequest,
    *,
    destination_key: str,
    destination_kind: str,
    channel: str,
) -> None:
    client_msg_id = submission_client_msg_id(request.request_id, destination_key)
    if destination_kind == "approval":
        response = notifications.send_approval_request_to_channel(
            client,
            request,
            account_name=request.submission_account_name,
            channel_id=channel,
            account_id=request.account_id,
            client_msg_id=client_msg_id,
        )
        _record_approval_message(request, channel, response)
        _record_message_ref(request, channel, response, "approval")
        return
    if destination_kind == "auto_approved":
        response = notifications.send_auto_approved_notice(
            client,
            request,
            account_name=request.submission_account_name,
            channel_id=channel,
            account_id=request.account_id,
            client_msg_id=client_msg_id,
            workflow_name=_deciding_workflow_name(request),
        )
        _record_message_ref(request, channel, response, "auto_approved")
        return
    if destination_kind == "rejection":
        notifications.send_submission_rejection(
            client,
            slack_user_id=channel,
            client_msg_id=client_msg_id,
            # The copy is reason-specific: an eligibility denial is actionable
            # by the user, unlike the config-flavored reasons.
            reason_code=request.submission_rejection_reason,
        )
        return
    notifications.send_submission_confirmation(
        client,
        slack_user_id=channel,
        client_msg_id=client_msg_id,
        # submission_message_kind is decided and durably stored before this
        # destination is ever reached (it drives the approval-channel/admin
        # destinations built above it), so "auto_approved" here is a known
        # fact, not a guess. Covers both the "global" toggle and a matching
        # workflow -- both set message_kind="auto_approved" the same way.
        auto_approved=request.submission_message_kind == "auto_approved",
    )


def deliver_submission_notifications(
    client,
    request: AccessRequest,
    *,
    owner_id: str = None,
    lease_seconds: int = SUBMISSION_DELIVERY_LEASE_SECONDS,
) -> AccessRequest:
    """Deliver a stored submission outbox once, resuming durable progress."""
    if request.submission_delivery_status == "delivered":
        return request
    owner_id = owner_id or str(uuid.uuid4())
    if not claim_submission_delivery(
        request.request_id,
        owner_id=owner_id,
        lease_seconds=lease_seconds,
    ):
        current = get_access_request(request.request_id, consistent=True)
        if current is not None and current.submission_delivery_status == "delivered":
            return current
        raise SubmissionDeliveryInProgress("submission delivery is already active")

    try:
        current = get_access_request(request.request_id, consistent=True)
        if (
            current is None
            or current.submission_delivery_status != "delivering"
            or current.submission_delivery_owner != owner_id
        ):
            raise SubmissionDeliveryLeaseLost("submission delivery lease was lost")

        destinations = _delivery_destinations(current)
        delivered = set(current.submission_delivered_destinations or [])
        for destination_key, destination_kind, channel in destinations:
            if destination_key in delivered:
                continue
            if not renew_submission_delivery(
                current.request_id,
                owner_id=owner_id,
            ):
                raise SubmissionDeliveryLeaseLost("submission delivery lease was lost before Slack send")
            _send_destination(
                client,
                current,
                destination_key=destination_key,
                destination_kind=destination_kind,
                channel=channel,
            )
            if not mark_submission_destination_delivered(
                current.request_id,
                owner_id=owner_id,
                destination=destination_key,
            ):
                raise SubmissionDeliveryLeaseLost("submission delivery progress owner changed")
            delivered.add(destination_key)

        required = tuple(destination[0] for destination in destinations)
        if not complete_submission_delivery(
            current.request_id,
            owner_id=owner_id,
            required_destinations=required,
        ):
            raise SubmissionDeliveryLeaseLost("submission delivery completion owner changed")
    except Exception:
        try:
            release_submission_delivery(request.request_id, owner_id=owner_id)
        except Exception:
            logger.exception(
                "Could not release failed submission delivery request_id=%s",
                request.request_id,
            )
        raise

    delivered_request = get_access_request(request.request_id, consistent=True)
    if delivered_request is None:
        raise RuntimeError("delivered submission request disappeared")
    return delivered_request


def handle_submission_delivery_event(
    event: dict,
    client,
    *,
    owner_id: str,
) -> dict:
    """Strong-load and run one durable outbox delivery invocation."""
    if not isinstance(event, dict) or event.get("action") != DELIVER_SUBMISSION_ACTION:
        raise ValueError("invalid submission delivery event")
    request_id = _validate_request_id(event.get("request_id"))
    processed = process_submission_request(
        client,
        request_id,
        owner_id=owner_id,
    )
    if processed is None:
        return {"statusCode": 200, "result": "missing"}
    return {"statusCode": 200, "result": "delivered"}
