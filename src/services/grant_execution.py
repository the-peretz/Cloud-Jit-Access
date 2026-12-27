"""Client seam for the private grant-execution worker (2026-09-01 minimal
public-exposure reduction spec, section 3.1 and rollout step 3).

Mirrors src/services/scim_deprovision.py's live-proven cross-Lambda invoke
(env-var function name, boto3 lambda.invoke, StatusCode check, raise on
failure) with two deliberate differences:

1. SYNCHRONOUS ("RequestResponse", not "Event"). The approve path needs the
   provider's answer inline: _provider_result_status parses it and drives the
   granted/grant_pending transition and the Slack/API/MCP response in the same
   invocation. An async enqueue would change the product's behavior, not just
   its plumbing.

2. RETRIES EXPLICITLY DISABLED (max_attempts=0), copying the rationale from
   src/api/mcp_agent_tools.py:94-108 verbatim in kind: botocore's default
   "standard" retry mode makes several attempts, so a retried
   RequestResponse invoke can execute the worker TWICE for what the caller
   experiences as one approve click -- and each run issues a REAL provider
   assignment. NEVER DOUBLE-MINT. A failed invoke must surface once, cleanly,
   as GrantWorkerUnavailable, never as a silent second grant.

NO Qualifier is sent on the GRANT-WORKER invoke (invoke_grant_worker below).
grant_worker has no `live` alias (grant_worker.tf) as of release-engineering
Plan 3 Task 6 -- naming a qualifier that does not exist is an invoke failure,
not a fallback.

THE REVOKE INVOKE IS DIFFERENT as of Plan 3 Task 7 fix round 1
(_invoke_revoke_worker, further down this module): revoke DOES now have a
`live` alias (lambda.tf's aws_lambda_alias.revoke_live), and that invoke
sends Qualifier=REVOKE_INVOKE_QUALIFIER ("live") explicitly -- see that
constant's own comment for why the value is not folded into
REVOKE_LAMBDA_NAME itself. Do not generalise "no qualifier" from this
docstring to the revoke path; it was true before Task 7 and is not true now.

THE FLAG IS THE SAFE DEFAULT. grant_worker_enabled() is False whenever
GRANT_WORKER_FUNCTION_NAME is unset or blank, and every execute_* helper then
calls the provider directly -- byte-identical to the behavior before this
module existed. That is spec step 3's shadow/flag mechanism: the seam ships
dark, is flipped per-Lambda by adding one env var, and is rolled back by
removing it.
"""

import json
import logging
import math
import os
import threading
import time

import boto3
from botocore.config import Config as BotoConfig

from src.core.grant_worker_actions import CHECK_ACTION, GRANT_ACTION, VERIFY_ACTION
from src.core.lanes import is_lane_provider
from src.core.github_requests import GITHUB_AUTHORITY_REQUIRED, is_github_provider
from src.core.provider_catalog import get as get_provider_entry
from src.core.provider_gate import OP_GRANT_CREATE, require_provider_enabled
from src.core.sandbox_gate import NOT_LEASED_MESSAGE, SANDBOX_NOT_LEASED, require_sandbox_access_allowed
from src.core.errors import PolicyViolation
from src.security.request_budget import current_budget
from src.services import lane_end
from src.services.dynamo import stamp_sandbox_lease_id

logger = logging.getLogger(__name__)

GRANT_WORKER_FUNCTION_NAME_ENV = "GRANT_WORKER_FUNCTION_NAME"

#: The registry name of the grant seam's rollout flag (src/core/flags.py).
#: The env var terraform projects for it is FLAG_PROVIDER_GRANT_VIA_WORKER and
#: only src.core.flags.is_enabled reads it, so a kill switch can subtract this
#: seam without a deploy.
GRANT_WORKER_FLAG = "provider.grant_via_worker"

#: read_timeout a few seconds past the worker's own 30s Lambda ceiling
#: (grant_worker.tf) so a slow-but-legitimate response is never cut off
#: client-side; retries off for the never-double-mint reason in the docstring.
_INVOKE_READ_SECONDS = 35
_INVOKE_CONFIG = BotoConfig(read_timeout=_INVOKE_READ_SECONDS, retries={"max_attempts": 0})


class GrantWorkerUnavailable(RuntimeError):
    """The worker could not be reached, crashed, or returned a malformed
    envelope. Callers treat this exactly like the ambiguous provider-exception
    branch they already have -- never as a decision."""


class GrantWorkerRefused(RuntimeError):
    """The worker returned a typed refusal. ``code`` is one of the worker's
    closed error_code vocabulary."""

    def __init__(self, code: str):
        super().__init__(f"grant worker refused: {code}")
        self.code = code


class GrantWorkerBudgetExhausted(GrantWorkerUnavailable):
    """Refused BEFORE send: the caller's remaining budget cannot fit one bounded
    invoke. Nothing was sent, so the worker cannot have run; the caller keeps
    its durable state and the existing recovery path picks the grant up."""


class GrantWorkerOutcomeUncertain(GrantWorkerUnavailable):
    """Sent, but no settled answer arrived within the budget (or at all). The
    worker MAY have run, so the caller must treat it exactly like any other
    ambiguous provider outcome: retain the attempt, never issue a second grant."""


#: Time the caller budget keeps back for parsing, durable-state writes and the
#: HTTP return after the worker answers.
GRANT_RETURN_MARGIN_SECONDS = 4.0
#: Lambda client construction is not free; this is the reserve that covers it.
#: A testable initial value, not a measured guarantee.
GRANT_CONSTRUCTION_ALLOWANCE_SECONDS = 0.25
GRANT_CONNECT_TIMEOUT_SECONDS = 1.0
#: Ceiling for the read timeout: the worker's own Lambda limit plus a margin.
GRANT_READ_CEILING_SECONDS = 35.0
#: Bounded clients are cached per timeout bucket (warm connection pools, as in
#: src/services/slack_client.py). Timeouts are quantized DOWN, so a cached client
#: is never looser than the budget it was derived from.
_TIMEOUT_BUCKET_SECONDS = 0.1
_CLIENT_CACHE_MAX_ENTRIES = 64
_STREAM_CHUNK_BYTES = 64 * 1024
_client_cache: dict[tuple[float, float], object] = {}
_client_cache_lock = threading.Lock()


def grant_read_timeout(remaining_seconds: float) -> float:
    """The read timeout one grant invoke may use, given the caller's remaining
    budget. Raises GrantWorkerBudgetExhausted when no useful invoke fits."""
    read_seconds = min(
        GRANT_READ_CEILING_SECONDS,
        remaining_seconds
        - GRANT_CONSTRUCTION_ALLOWANCE_SECONDS
        - GRANT_CONNECT_TIMEOUT_SECONDS
        - GRANT_RETURN_MARGIN_SECONDS,
    )
    if read_seconds <= 0:
        raise GrantWorkerBudgetExhausted("caller budget exhausted")
    return read_seconds


#: The least read timeout worth sending a RE-ATTEMPTED create with. A worker
#: create normally answers in about a second; this leaves room for a slow one.
CREATE_RETRY_MIN_READ_SECONDS = 5.0


def create_retry_fits_after(wait_seconds: float, *, remaining: float | None = None) -> bool:
    """May the caller sleep ``wait_seconds`` and still send a full grant invoke?

    ``remaining`` defaults to the installed caller budget; no budget installed
    (a non-Lambda caller) answers True because the invoke then keeps its
    original fixed timeouts. Never raises."""
    if remaining is None:
        budget = current_budget()
        if budget is None:
            return True
        remaining = budget.remaining()
    try:
        return grant_read_timeout(remaining - wait_seconds) >= CREATE_RETRY_MIN_READ_SECONDS
    except GrantWorkerBudgetExhausted:
        return False


def _quantize_down(seconds: float) -> float:
    return math.floor(seconds / _TIMEOUT_BUCKET_SECONDS + 1e-9) * _TIMEOUT_BUCKET_SECONDS


def _bounded_lambda_client(connect_seconds: float, read_seconds: float):
    """A retry-free Lambda client for one timeout bucket, built once and reused."""
    key = (connect_seconds, read_seconds)
    with _client_cache_lock:
        client = _client_cache.get(key)
        if client is None:
            if len(_client_cache) >= _CLIENT_CACHE_MAX_ENTRIES:
                _client_cache.clear()
            client = boto3.client(
                "lambda",
                config=BotoConfig(
                    connect_timeout=connect_seconds,
                    read_timeout=read_seconds,
                    retries={"max_attempts": 0},
                ),
            )
            _client_cache[key] = client
    return client


def grant_worker_enabled() -> bool:
    """True only when the rollout flag is on AND a worker function name is
    configured.

    TWO GATES, and the name half is not redundant. lambda.tf and api_v1.tf
    both compute GRANT_WORKER_FUNCTION_NAME from the same flag, so in the
    flag-off state the name is already "" -- but a flag flipped on before the
    worker's image exists would otherwise point the seam at a Lambda running
    whatever stale image it was created with. A blank name means the direct
    provider call, the pre-seam behavior.
    """
    from src.core.flags import is_enabled

    if not is_enabled(GRANT_WORKER_FLAG):
        return False
    name = os.environ.get(GRANT_WORKER_FUNCTION_NAME_ENV)
    return isinstance(name, str) and bool(name.strip())


def invoke_grant_worker(
    action: str,
    request_id: str,
    *,
    attempt_id: str | None = None,
    operation_id: str | None = None,
    reconciliation_generation: int | None = None,
    reconciliation_owner: str | None = None,
) -> dict:
    """Invoke the worker synchronously and return its ``result`` verbatim.

    Raises GrantWorkerRefused on a typed refusal, GrantWorkerBudgetExhausted
    when the caller's budget cannot fit an invoke (nothing was sent), and
    GrantWorkerOutcomeUncertain when the request was sent but no settled answer
    arrived in time. Every other failure raises GrantWorkerUnavailable. Only the
    exception CLASS name is ever logged -- a boto3 error string can carry
    AWS-composed text.
    """
    function_name = os.environ.get(GRANT_WORKER_FUNCTION_NAME_ENV, "").strip()
    if not function_name:
        raise GrantWorkerUnavailable("grant worker function name is unavailable")

    body: dict = {"action": action, "request_id": request_id}
    if attempt_id is not None:
        body["attempt_id"] = attempt_id
    if operation_id is not None:
        body["operation_id"] = operation_id
    if reconciliation_generation is not None:
        body["reconciliation_generation"] = reconciliation_generation
    if reconciliation_owner is not None:
        body["reconciliation_owner"] = reconciliation_owner

    budget = current_budget()
    read_seconds = None
    if budget is not None:
        read_seconds = _quantize_down(grant_read_timeout(budget.remaining()))
        if read_seconds <= 0:
            _log_budget_refusal(request_id, action, "read timeout quantized to zero")
            raise GrantWorkerBudgetExhausted("caller budget exhausted")

    # Additive field: the read timeout actually configured for this invoke, so a
    # lane-aware worker never starts a cloud write after the caller gave up.
    body["deadline_ms"] = int(time.time() * 1000) + int(
        (read_seconds if read_seconds is not None else _INVOKE_READ_SECONDS) * 1000
    )

    try:
        if read_seconds is None:
            client = boto3.client("lambda", config=_INVOKE_CONFIG)
        else:
            client = _bounded_lambda_client(GRANT_CONNECT_TIMEOUT_SECONDS, read_seconds)
    except Exception as error:
        logger.error(
            "grant_execution.invoke_raised request_id=%s action=%s exception_class=%s",
            request_id,
            action,
            type(error).__name__,
        )
        raise GrantWorkerUnavailable("invoking the grant worker failed") from None

    # Construction (or a cache miss) may have spent the allowance: re-check the
    # ACTUAL remaining budget against the configured timeouts before sending.
    if budget is not None and budget.remaining() < (
        GRANT_CONNECT_TIMEOUT_SECONDS + read_seconds + GRANT_RETURN_MARGIN_SECONDS
    ):
        _log_budget_refusal(request_id, action, "budget no longer fits after client construction")
        raise GrantWorkerBudgetExhausted("caller budget no longer fits the bounded invoke")

    try:
        response = client.invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps(body).encode("utf-8"),
        )
    except Exception as error:
        logger.error(
            "grant_execution.invoke_raised request_id=%s action=%s exception_class=%s",
            request_id,
            action,
            type(error).__name__,
        )
        raise GrantWorkerOutcomeUncertain("invoking the grant worker failed") from None

    if response.get("StatusCode") != 200 or response.get("FunctionError"):
        logger.error(
            "grant_execution.invoke_failed request_id=%s action=%s status=%s function_error=%s",
            request_id,
            action,
            response.get("StatusCode"),
            response.get("FunctionError"),
        )
        raise GrantWorkerUnavailable("the grant worker did not return a usable response")

    try:
        envelope = json.loads(_read_payload(response["Payload"], budget).decode("utf-8"))
    except GrantWorkerOutcomeUncertain:
        logger.error("grant_execution.payload_budget_exhausted request_id=%s action=%s", request_id, action)
        raise
    except Exception as error:
        logger.error(
            "grant_execution.payload_unreadable request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        raise GrantWorkerOutcomeUncertain("the grant worker response was unreadable") from None

    if budget is not None and budget.remaining() <= 0.0:
        logger.error("grant_execution.answer_after_deadline request_id=%s action=%s", request_id, action)
        raise GrantWorkerOutcomeUncertain("the grant worker answered after the caller budget ended")

    if not isinstance(envelope, dict) or "ok" not in envelope:
        raise GrantWorkerUnavailable("the grant worker response envelope was malformed")
    if envelope["ok"] is not True:
        code = envelope.get("error_code")
        raise GrantWorkerRefused(code if isinstance(code, str) and code else "internal_error")
    result = envelope.get("result")
    if not isinstance(result, dict):
        raise GrantWorkerUnavailable("the grant worker returned no result dict")
    return result


def _log_budget_refusal(request_id: str, action: str, reason: str) -> None:
    logger.error(
        "grant_execution.budget_refused request_id=%s action=%s reason=%s",
        request_id,
        action,
        reason,
    )


def _read_payload(stream, budget) -> bytes:
    """The whole response body. Without a budget this is the original single
    read. With one, the body is read in bounded chunks and the shared deadline
    is checked before each one, so a trickling response cannot outlive it."""
    if budget is None:
        return stream.read()
    chunks: list[bytes] = []
    while True:
        if budget.remaining() <= 0.0:
            raise GrantWorkerOutcomeUncertain("caller budget ran out while reading the grant worker response")
        chunk = stream.read(_STREAM_CHUNK_BYTES)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _refuse_github(request, operation: str) -> None:
    """THE LAST DOOR. Refuse a github row before ANY provider call.

    Every execute_* helper below routes either to a private worker or
    straight to a provider adapter, and neither knows anything about the
    GitHub authority. ``get_provider("github")`` does raise -- but only on
    the DIRECT branch, and only after the caller has already committed to a
    provider object; the worker branch never consults the factory at all, so
    a flag-on deployment would carry a github row all the way into an
    AWS/Tencent/Alicloud worker. This guard sits ahead of the flag check so
    both branches are covered by one check rather than by two that must stay
    in agreement.

    ``ValueError`` and not ``PolicyViolation``: this module is a service
    seam below core, imports no core error type today, and its callers treat
    an exception here as an ambiguous provider condition. A boundary
    violation reaching this depth is a programming error, and ValueError is
    what the sibling ``get_provider`` raises for the same class of mistake --
    keeping one exception type for "this provider does not belong here".
    """
    if is_github_provider(getattr(request, "cloud_provider", None)):
        request_id = getattr(request, "request_id", "<unknown>")
        logger.error(
            "grant_execution.github_refused request_id=%s operation=%s",
            request_id,
            operation,
        )
        raise ValueError(
            f"{GITHUB_AUTHORITY_REQUIRED}: refusing to {operation} a GitHub request "
            f"({request_id}) through the general provider path"
        )


def _bind_to_lease(request, lease_id: str | None) -> None:
    """F2: a grant on a pool account belongs to exactly one lease.

    The conditional stamp sets the lease id or confirms it is the one already
    recorded; a different recorded lease means the lease changed between
    approval and grant, which refuses. A stamped request on an account that is
    no longer leased refuses too. A store error propagates (nothing is assigned).
    """
    stamped = getattr(request, "sandbox_lease_id", None)
    if lease_id is None:
        if stamped:
            raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
        return
    if not stamp_sandbox_lease_id(request.request_id, lease_id):
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
    request.sandbox_lease_id = lease_id


def execute_assign_role(provider, request, provider_kwargs: dict) -> dict:
    """The provider CREATE call, through the worker when enabled.

    Returns exactly what provider.assign_role returns, so the caller's
    _provider_result_status parsing is unchanged either way.

    provider_kwargs is used only on the direct path -- the worker path
    re-derives the snapshot from the durable row itself, so freshly-computed
    kwargs passed by a future caller would be discarded on the worker path.
    """
    _refuse_github(request, "assign a role for")
    require_provider_enabled(request.cloud_provider, OP_GRANT_CREATE)
    # Before the worker branch: a pool account must reach neither the worker
    # invoke nor the direct provider call. PolicyViolation/Transient propagate;
    # the callers already map both.
    lease_id = require_sandbox_access_allowed(request.cloud_provider, request.account_id)
    _bind_to_lease(request, lease_id)
    if is_lane_provider(request.cloud_provider) or grant_worker_enabled():
        return invoke_grant_worker(
            GRANT_ACTION,
            request.request_id,
            attempt_id=request.processing_attempt_id,
        )
    if get_provider_entry(request.cloud_provider).credentials == "access_key_assume_role":
        logger.error(
            "grant_execution.grant_worker_required provider=%s reason=grant_worker_required "
            "exception_class=GrantWorkerUnavailable",
            request.cloud_provider,
        )
        return {"status": "pending", "success": False, "error": None}
    return provider.assign_role(
        request.user_email,
        request.account_id,
        request.permission,
        **provider_kwargs,
    )


def execute_check_role_assignment(provider, request) -> dict:
    """The provider operation-status query, through the worker when enabled."""
    _refuse_github(request, "check a role assignment for")
    if is_lane_provider(request.cloud_provider) or grant_worker_enabled():
        return invoke_grant_worker(
            CHECK_ACTION,
            request.request_id,
            operation_id=request.provider_operation_id,
            reconciliation_generation=getattr(request, "reconciliation_generation", None),
            reconciliation_owner=getattr(request, "reconciliation_owner", None),
        )
    return provider.check_role_assignment(request.provider_operation_id)


def execute_verify_role_assignment(provider, request) -> dict | None:
    """The provider assignment-listing query, through the worker when enabled.

    Returns None for "not checked" -- which the caller must map to a None
    verification, never to False. Only False is actionable; a False here would
    demote a healthy grant into the reconciliation loop.

    Flag-on, this can raise GrantWorkerRefused/GrantWorkerUnavailable where the
    flag-off path never raises; the sole caller
    (grant_reconciliation.verify_provider_assignment) maps any exception to None.
    """
    _refuse_github(request, "verify a role assignment for")
    if is_lane_provider(request.cloud_provider) or grant_worker_enabled():
        try:
            return invoke_grant_worker(VERIFY_ACTION, request.request_id)
        except GrantWorkerRefused as refusal:
            if refusal.code == "unsupported":
                return None
            raise
    verify = getattr(provider, "verify_role_assignment", None)
    if not callable(verify):
        return None
    return verify(
        account_id=request.account_id,
        provider_principal_id=request.provider_principal_id,
        provider_permission_id=request.provider_permission_id,
    )


REVOKE_ACTION = "provider_revoke"

#: The EXISTING env var already wired to the api Lambda (api_v1.tf) and added
#: to main and revoke by the terraform task. Deliberately not a second name for
#: the same function: api_v1.tf's own comment calls this "the single most
#: failure-prone variable in this phase" precisely because nothing reports it
#: missing, and two names for one function would double that surface.
REVOKE_WORKER_FUNCTION_NAME_ENV = "REVOKE_LAMBDA_NAME"

#: The registry name of the revoke seam's rollout flag (src/core/flags.py) --
#: a SEPARATE gate from the function-name var above. Was the env var
#: PROVIDER_REVOKE_VIA_WORKER read directly here with a "1"/"true"/"yes"
#: allowlist; the env var is now FLAG_PROVIDER_REVOKE_VIA_WORKER and only
#: src.core.flags.is_enabled parses it, so a kill switch can subtract this
#: seam without a deploy. Why the flag exists at all is in
#: revoke_worker_enabled's docstring below.
REVOKE_WORKER_FLAG = "provider.revoke_via_worker"

#: Release-engineering Plan 3 Task 7 fix round 1 (review finding I0, ruling
#: P3-R20). revoke now has a `live` alias (lambda.tf's
#: aws_lambda_alias.revoke_live), but REVOKE_LAMBDA_NAME still names the BARE
#: function on both main and api -- Task 7 only repointed which resource it
#: REFERENCES, not the string's shape, because this same env var has a SECOND
#: consumer (src/services/scim_deprovision.py's enqueue_scim_deprovision)
#: that sends its own separate Qualifier=; a value of
#: "cloud-access-bot-revoke:live" plus a Qualifier="live" on THAT call is
#: rejected outright by the Lambda API. So the qualifier for THIS module's
#: invoke is supplied here, as a literal, rather than folded into the shared
#: env var -- mirroring how scim_deprovision already supplies its own
#: Qualifier= independently. NOT var.tfvars-driven and NOT read from
#: SELF_INVOKE_QUALIFIER: that variable is api-only (does not exist on main
#: at all -- this seam runs from both Lambdas), and as of Plan 3 Task 8 it is
#: set to "live" (api_v1.tf's own comment on that variable has the current
#: history), not "$LATEST" -- this literal stays independent of it regardless
#: of that variable's value, for the reason stated above.
REVOKE_INVOKE_QUALIFIER = "live"


def revoke_worker_enabled() -> bool:
    """True only when the rollout flag is on AND the revoke function name is
    configured. Unset/blank/false on either means the direct provider call --
    the pre-seam behavior.

    THE SECOND GATE IS THE WHOLE REASON THIS FLAG EXISTS. REVOKE_LAMBDA_NAME
    is ALREADY set on the api Lambda for scim_deprovision's unrelated enqueue
    (api_v1.tf), and core.grants.revoke runs on that same Lambda
    (src/api/routers/admin_actions.py) -- gating on the function name alone
    would have made this seam live in production the moment this code
    deployed, rather than dark until the flag is flipped. The function name
    only supplies the invoke target once the flag says to invoke at all.
    """
    from src.core.flags import is_enabled

    if not is_enabled(REVOKE_WORKER_FLAG):
        return False
    name = os.environ.get(REVOKE_WORKER_FUNCTION_NAME_ENV)
    return isinstance(name, str) and bool(name.strip())


def _invoke_revoke_worker(request_id: str) -> dict:
    """Synchronous provider-revoke invoke of the revoke Lambda.

    Synchronous, unlike scim_deprovision's "Event" enqueue on the same
    function: core.grants.revoke's step-3 ordering is "provider FIRST, then the
    durable write", and it must not write a revoked record unless the provider
    actually confirmed. Retries stay off for the mirror of the never-double-mint
    reason -- a double revoke is idempotent at the provider but a retried
    invoke can return the SECOND call's "already gone" as if it were the
    first's confirmation, which is a different lie.
    """
    function_name = os.environ.get(REVOKE_WORKER_FUNCTION_NAME_ENV, "").strip()
    if not function_name:
        raise GrantWorkerUnavailable("revoke function name is unavailable")
    try:
        response = boto3.client("lambda", config=_INVOKE_CONFIG).invoke(
            FunctionName=function_name,
            Qualifier=REVOKE_INVOKE_QUALIFIER,
            InvocationType="RequestResponse",
            Payload=json.dumps(
                {
                    "action": REVOKE_ACTION,
                    "request_id": request_id,
                    "deadline_ms": int(time.time() * 1000) + _INVOKE_READ_SECONDS * 1000,
                }
            ).encode("utf-8"),
        )
    except Exception as error:
        logger.error(
            "grant_execution.revoke_invoke_raised request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        raise GrantWorkerUnavailable("invoking the revoke worker failed") from None
    if response.get("StatusCode") != 200 or response.get("FunctionError"):
        raise GrantWorkerUnavailable("the revoke worker did not return a usable response")
    try:
        envelope = json.loads(response["Payload"].read().decode("utf-8"))
    except Exception:
        raise GrantWorkerUnavailable("the revoke worker response was unreadable") from None
    if not isinstance(envelope, dict):
        raise GrantWorkerUnavailable("the revoke worker response envelope was malformed")
    result = envelope.get("result")
    if not isinstance(result, dict):
        # Deliberately NOT synthesised into {"success": False}: the caller's
        # contract distinguishes "provider declined" (a decision) from "we do
        # not know" (ambiguous). Only the provider may produce the former.
        raise GrantWorkerUnavailable("the revoke worker returned no result dict")
    return result


def execute_revoke_role(
    provider,
    request,
    provider_kwargs: dict,
    *,
    in_revoke_worker: bool = False,
    deadline_ms: int | None = None,
    client=None,
) -> dict:
    """The provider DELETE call, through the revoke Lambda when enabled.

    Returns exactly what provider.revoke_role returns, so every caller's
    `result.get("success") is not True` check is unchanged either way.

    provider_kwargs is used only on the direct path -- the worker path
    (process_provider_revoke) re-derives the snapshot from the durable row
    itself via _request_snapshot_kwargs, regardless of what provider_kwargs the
    caller passed. This means the two paths can genuinely disagree: a caller
    that deliberately passes {} (see _expire_reconciled_grant) gets the
    provider's own principal resolution flag-off, but flag-on the worker will
    still populate the snapshot from the row whenever it has both ids on
    record. That is a real behavior difference introduced by the flag, not a
    bug -- callers relying on an empty snapshot's flag-off semantics should not
    assume the worker path preserves it.

    ``in_revoke_worker`` is passed True ONLY by entry points that themselves run inside the revoke Lambda
    (the SCIM de-provision sweep and the lane second pass). That Lambda has no REVOKE_LAMBDA_NAME (it cannot
    invoke itself), so for a lane provider it calls the lane directly -- it holds the lane-invoke grant. It is
    an explicit argument and is never inferred from the environment: a main/api caller with a lost
    REVOKE_LAMBDA_NAME must keep failing closed. ``deadline_ms`` is the lane's write deadline for that direct
    call; absent, a bounded default is used.
    """
    _refuse_github(request, "revoke a role for")
    if is_lane_provider(request.cloud_provider):
        # Outside the revoke Lambda never a direct provider call from here. A missing REVOKE_LAMBDA_NAME
        # (lost twice before) must fail closed, never be read as "I am the revoke Lambda": only the explicit
        # in_revoke_worker argument says that.
        if in_revoke_worker:
            return lane_end.revoke_with_bookkeeping(
                request.cloud_provider,
                request.request_id,
                lambda: provider.revoke_role(
                    request.user_email,
                    request.account_id,
                    request.permission,
                    **provider_kwargs,
                    request_id=request.request_id,
                    deadline_ms=deadline_ms
                    if deadline_ms is not None
                    else int(time.time() * 1000) + _INVOKE_READ_SECONDS * 1000,
                ),
                client=client,
            )
        if os.environ.get(REVOKE_WORKER_FUNCTION_NAME_ENV, "").strip():
            return _invoke_revoke_worker(request.request_id)
        logger.error("grant_execution.lane_revoke_unavailable provider=%s", request.cloud_provider)
        return {"success": False, "error_code": "lane_unavailable"}
    elif revoke_worker_enabled():
        return _invoke_revoke_worker(request.request_id)
    return provider.revoke_role(
        request.user_email,
        request.account_id,
        request.permission,
        **provider_kwargs,
    )
