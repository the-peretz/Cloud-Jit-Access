"""Private grant-execution worker (2026-09-01 minimal public-exposure
reduction spec, section 3.1). Invoked synchronously by the main Slack Lambda
and the API Lambda through src.services.grant_execution; nothing public-facing
reaches this handler directly and it has no resource-based policy (see
infrastructure/terraform/grant_worker.tf).

This is the ONLY principal in this stack that may issue provider CREATE calls
(assign_role) plus the two read-only assignment queries (check_role_assignment,
verify_role_assignment). Its role, not the public roles, holds the provider
secrets and the org-role assumption.

**Honest trust posture (spec section 1).** The public tier retains an
allowlisted ability to INVOKE this worker and can write the request rows this
worker reads. The revalidation below is therefore fail-closed defense in depth
against bugs, crashes and replays -- NOT containment of a fully compromised
public tier. Containment needs the deferred signed-artifact tier.

**Revalidation asymmetry.** grant_create re-derives the whole authorization
picture from the durable row (status, attempt fence, tombstone, expiry) because
it MINTS access. grant_check/grant_verify only ask the provider a read-only
question about an assignment that already exists, so they revalidate thinly
(row exists, still grant_pending, operation id matches).

**Pure provider proxy.** This worker deliberately owns NO reconciliation state.
claim_grant_reconciliation, the generation arithmetic, the requeue and the
operator alerts all stay in src/services/grant_reconciliation.py on the main
Lambda. Moving the claim in here would break generation fencing and duplicate
the redrive logic.

**Logging.** logging.basicConfig(level=INFO) alone is a no-op in Lambda:
awslambdaric pre-attaches a WARNING root handler before this module imports.
Mirrors src/app_vend.py and src/app_revoke.py's identical fix.

**Never raises, never raw exception text.** Every path returns a dict, and only
an exception's CLASS name is ever logged -- same discipline as src/app_vend.py.
"""

import logging
import os
import time
from datetime import datetime, timezone

from src.core.grant_worker_actions import (  # noqa: F401 (re-exported: callers and tests import them from here)
    CHECK_ACTION,
    GRANT_ACTION,
    PROVIDER_DISABLED_RESULT_ERROR,
    VERIFY_ACTION,
)
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.core.provider_gate import OP_GRANT_CREATE, require_provider_enabled
from src.core.errors import PolicyViolation, ProviderDisabled, Transient
from src.core.lane_contract import DEADLINE_MARGIN_SECONDS, MEMBERSHIP_CAP_SECONDS
from src.core.lanes import is_lane_provider, lane_operation_id
from src.core.sandbox_gate import SANDBOX_NOT_LEASED, require_sandbox_access_allowed
from src.services import lane_baseline, lane_hold_drill, lane_request_store
from src.services.dynamo import get_access_request
from src.services.providers import get_provider
from src.services.tombstones import is_grant_tombstoned

logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

SANDBOX_NOT_LEASED_RESULT_ERROR = SANDBOX_NOT_LEASED

#: What this entrypoint needs in order to serve traffic (design 4.5).
#: DERIVED from the import closure (tests/terraform/_env_closure.py), scan
#: prefixes core/ services/ plus the handler itself:
#: tests/terraform/test_entrypoint_manifests.py fails if the closure reads a
#: variable this tuple omits, and if terraform does not set one it declares
#: (unless it is in that test's CONSEQUENCE_A_BACKLOG). AWS_REGION /
#: AWS_LAMBDA_FUNCTION_NAME are set by the Lambda runtime; GIT_SHA is
#: image-baked (the Dockerfile's ARG GIT_SHA / ENV GIT_SHA) rather than
#: runtime-supplied, but is present in every build the same way, so it too
#: is excluded here.
#:
#: NOT declared: TOKEN_FAMILY_TOMBSTONES_TABLE. This worker imports exactly
#: one name from services/tombstones.py -- is_grant_tombstoned -- which it
#: calls; it never calls tombstone_token_family/is_token_family_tombstoned.
#: Fix round 1 corrected this comment's prior claim that pair belonged to
#: app.py: the real callers are src/api/mcp_agent_tools.py's
#: get_agent_session_credentials (is_token_family_tombstoned) and
#: src/services/scim_deprovision.py's _tombstone_token_families_for_email
#: (tombstone_token_family) -- neither is this worker's, so the table name
#: that pair resolves to is still not something this process actually
#: needs at runtime.
#:
#: SSM_TENCENT_SECRET_ID, SSM_TENCENT_SECRET_KEY, SSM_TENCENT_ZONE_ID,
#: SSM_ALICLOUD_ACCESS_KEY_ID, SSM_ALICLOUD_ACCESS_KEY_SECRET,
#: SSM_ALICLOUD_DIRECTORY_ID (fix round 3): genuinely read on the live grant
#: path -- this file's _handle_create calls
#: get_provider(request.cloud_provider).assign_role(...), and
#: services/providers/tencent.py's/alicloud.py's
#: credential helpers read these six via _get_ssm_secret. AWS needs none of
#: them (it assumes the org role instead). NOT DERIVABLE two ways at once:
#: get_provider is imported as `from src.services.providers import
#: get_provider`, which the import-closure walker cannot resolve to the
#: package's real file (services/providers/__init__.py) at all -- so the
#: whole provider package, and every module it re-exports from
#: (tencent.py, alicloud.py, aws.py), is invisible to this entrypoint's
#: derivation regardless of scan prefix; and even were it visible,
#: _get_ssm_secret's read is the same variable-argument shape as
#: SSM_SLACK_BOT_TOKEN's (see app_identity_boundary.py's manifest comment).
#: Both halves verified per-entrypoint with import_closure: this
#: entrypoint's closure really does contain no services/providers file.
#: Pinned (fix round 4 -- round 3 asserted this here but added no entries) in
#: tests/terraform/test_entrypoint_manifests.py's NOT_DERIVABLE.
#: grant_worker.tf sets all six.
MANIFEST = EntrypointManifest(
    required_env=(
        # The sandbox gate (core/sandbox_gate.py) reads the account row before
        # this entrypoint mints access. Set in this function's HCL, with a
        # GetItem grant on the accounts table.
        "ACCOUNTS_TABLE",
        "ACCESS_REQUESTS_TABLE",
        "SCIM_USERS_TABLE",
        "SCIM_GROUPS_TABLE",
        "POLICY_AUTHORITY_TABLE",
        # Required by the readiness grant probe's config GetItem.
        "CONFIG_TABLE",
        "GRANT_TOMBSTONES_TABLE",
        # Plan 4 Task 5 wired src.core.flags._killed into
        # src.core.kill_switches, which resolves get_table_name("kill_switches")
        # and Scans this table. NOTE, precisely: this entrypoint's closure
        # contains NO is_enabled caller today (verified with import_closure --
        # neither services/grant_execution.py nor security/web_github.py is
        # reachable from here), so unlike main/api/revoke/boundary the read is
        # not on a request path yet -- and this entrypoint's flags_read is empty,
        # so readiness's _flags_ok loop does not reach the seam here either. It
        # is required anyway, by design: the spec puts this table on 14 of the 16
        # functions so a kill is observable EVERYWHERE rather than only where a
        # flag happens to be read today, and Task 12's kill_switch_selftest
        # readiness field reads it on every function regardless of flags_read.
        # Already set in this function's HCL.
        "KILL_SWITCHES_TABLE",
        # Oracle Cloud de-provision markers (services/lane_request_store.py). Set in this function's HCL with a
        # ConditionCheckItem grant (a PutItem grant on revoke). Listed here because the store is reached from the
        # worker, reconciliation and SCIM de-provision paths (Tasks 7 and 10), so the derivation will find it.
        "DEPROVISION_MARKERS_TABLE",
        # Google Cloud access-list baselines (services/lane_baseline.py), written before an elevated add.
        "LANE_BASELINES_TABLE",
        "SANDBOX_LEASES_TABLE",
        "SSM_ALICLOUD_ACCESS_KEY_ID",
        "SSM_ALICLOUD_ACCESS_KEY_SECRET",
        "SSM_ALICLOUD_DIRECTORY_ID",
        "SSM_AWS_GOV_ACCESS_KEY_ID",
        "SSM_AWS_GOV_SECRET_ACCESS_KEY",
        "SSM_TENCENT_SECRET_ID",
        "SSM_TENCENT_SECRET_KEY",
        "SSM_TENCENT_ZONE_ID",
    ),
    required_protected_docs=(),
    flags_read=(
        "provider.aws_gov",
        "provider.oci",
        "provider.gcp",
        "provider.azure_primary",
        "provider.azure_dev",
        "provider.azure_research",
    ),
)

_ACTIONS = frozenset({GRANT_ACTION, CHECK_ACTION, VERIFY_ACTION})


def _bad_request(detail: str) -> dict:
    logger.error("grant_worker.bad_request %s", detail)
    return {"ok": False, "error_code": "bad_request"}


def _nonempty_str(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _snapshot_kwargs(request) -> dict:
    """The provider-identifier snapshot recorded at grant time, if COMPLETE.

    Inlined rather than imported from core.approvals/core.grants (which hold
    byte-equivalent twins of this): both of those modules import this seam's
    client (src.services.grant_execution), and that module used to import THIS one for
    its action constants -- an import cycle (they now live in src.core.grant_worker_actions). Keeping this handler free of any
    src/core/ dependency is also the shape src/app_vend.py keeps.

    A PARTIAL snapshot is dropped entirely, matching both twins: the provider
    then resolves the principal itself rather than acting on half-stale
    identifiers.
    """
    principal_id = getattr(request, "provider_principal_id", None)
    permission_id = getattr(request, "provider_permission_id", None)
    if isinstance(principal_id, str) and principal_id and isinstance(permission_id, str) and permission_id:
        return {
            "provider_principal_id": principal_id,
            "provider_permission_id": permission_id,
        }
    return {}


def _load_request(request_id: str):
    """Strongly-consistent reload. The worker never trusts the caller's copy of
    the row -- only the durable one it reads for itself."""
    return get_access_request(request_id, consistent=True)


def _expires_epoch(request) -> int | None:
    """Whole-second UTC epoch of the row's ``expires_at``; None when absent or unparseable."""
    expires_at = getattr(request, "expires_at", None)
    if not isinstance(expires_at, str) or not expires_at:
        return None
    try:
        parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return int(parsed.timestamp())


def _lane_pending(request, epoch: int, **extra) -> dict:
    """The answer to any uncertainty on a lane add: pending, with the operation id reconciliation keys on."""
    return {
        "status": "pending",
        "success": False,
        "error": None,
        "operation_id": lane_operation_id(
            request.cloud_provider,
            account_id=request.account_id,
            permission_id=request.provider_permission_id,
            principal_id=request.provider_principal_id,
            expires_epoch=epoch,
            request_id=request.request_id,
        ),
        **extra,
    }


#: How long a baseline outlives the grant's expiry before DynamoDB's TTL sweeps it.
_BASELINE_TTL_PAD_SECONDS = 7 * 86400

NOT_NEEDED, READY, PENDING, TOO_LARGE = "not_needed", "ready", "pending", "too_large"


def _lane_baseline_too_large() -> dict:
    code = "lane_baseline_too_large"
    return {"status": "failure", "success": False, "error": code, "error_code": code}


def _ensure_lane_baseline(request, provider, epoch: int, deadline_ms: int | None) -> str:
    """Read an elevated grant's access list once and keep it, before the add (spec 5.3).

    ``"not_needed"`` (an ordinary role, or a lane with no baseline), ``"ready"`` (stored, with time left for the add),
    ``"pending"`` (nothing stored or too little time: reconciliation sends the add) or ``"too_large"`` (a definite
    failure). Called only after the add-window stamp said STAMPED: anything before the stamp runs unfenced.
    """
    try:
        needs = getattr(provider, "needs_baseline", None)
        if not callable(needs) or needs(request) is not True:
            return NOT_NEEDED
        if not lane_baseline.has_baseline(request.request_id):
            entries = provider.list_entries(request.account_id, deadline_ms=deadline_ms)
            try:
                lane_baseline.save_baseline(request.request_id, entries, ttl_epoch=epoch + _BASELINE_TTL_PAD_SECONDS)
            except lane_baseline.BaselineTooLarge:
                logger.error("grant_worker.lane_baseline_too_large request_id=%s", request.request_id)
                return TOO_LARGE
            # The read took part of the budget: with too little left for the add, reconciliation sends it. A retry
            # that found the baseline already stored read nothing and goes straight to the add.
            if (
                deadline_ms is not None
                and deadline_ms - int(time.time() * 1000) < (MEMBERSHIP_CAP_SECONDS + DEADLINE_MARGIN_SECONDS) * 1000
            ):
                return PENDING
    except Exception as error:
        logger.error(
            "grant_worker.lane_baseline_failed request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return PENDING
    return READY


def _azure_worker_rule(request):
    """Use the protected document, checking only this user's named groups."""
    from src.core import policies, scim_store
    from src.security.policy_authority import RULESET_KEY, PolicyAuthorityStore

    store = PolicyAuthorityStore(
        table_name=os.environ["POLICY_AUTHORITY_TABLE"], region_name=os.environ.get("AWS_REGION")
    )
    document = store.read(RULESET_KEY)
    ruleset = document.value
    user = policies.get_scim_user_by_email(request.user_email.strip().lower())
    denied = policies.RuleDecision(action="deny", rule_id=None)
    if not user or user.get("active") is not True or not user.get("scim_id"):
        return denied, document.version
    groups = set(user.get("group_ids") or [])
    relevant = groups & policies.named_group_ids(ruleset["rules"])
    for gid in relevant:
        group = scim_store.get_group_record(gid)
        if not group or user["scim_id"] not in (group.get("member_ids") or []):
            return denied, document.version
    decision = policies.evaluate_ruleset(
        ruleset,
        email=request.user_email,
        group_ids=groups,
        live_group_ids=relevant,
        provider=request.cloud_provider,
        account_id=request.account_id,
        permission=request.permission,
    )
    return decision, document.version


def _azure_add_allowed(request, epoch: int, snapshot: dict) -> bool:
    """Recheck persisted snapshots and reused schedules before either lane add."""
    from src.core import azure

    if request.cloud_provider not in azure.AZURE_PROVIDERS:
        return True
    if not azure.role_definition_matches(request.permission, request.provider_permission_id):
        return False
    if request.permission not in azure.RULE_TIMED_ROLES:
        return True
    try:
        if not request.provider_principal_id or azure.source_email(request.user_email) != request.provider_principal_id:
            return False
        rule, version = _azure_worker_rule(request)
        if not rule.azure_max_hours or rule.action == "deny":
            return False
        if rule.action == "require_approval" and request.approval_mode != "manual":
            return False
        started = datetime.fromisoformat(request.grant_started_at.replace("Z", "+00:00"))
        if started.tzinfo is None:
            return False
        caps = [rule.azure_max_hours]
        for hours in (request.requested_duration_hours, request.approved_duration_hours):
            if hours is not None:
                if isinstance(hours, bool) or not isinstance(hours, int) or hours < 1:
                    return False
                caps.append(hours)
        if not started.timestamp() < epoch <= started.timestamp() + min(caps) * 3600:
            return False
        snapshot["azure_ruleset_version"] = version
        return True
    except Exception as error:
        logger.error("grant_worker.azure_recheck_failed exception_class=%s", type(error).__name__)
        return False


def _handle_lane_create(request, attempt_id: str, deadline_ms: int | None) -> dict:
    """Stamp the add window, then send the lane add. The stamp always precedes the invoke (spec 5.1a)."""
    snapshot = _snapshot_kwargs(request)
    epoch = _expires_epoch(request)
    if not snapshot or epoch is None or not _azure_add_allowed(request, epoch, snapshot):
        logger.error("grant_worker.create.lane_snapshot_missing request_id=%s", request.request_id)
        return {"ok": False, "error_code": "lane_snapshot_missing"}
    try:
        outcome = lane_request_store.stamp_add_window_for_create(
            request, attempt_id=attempt_id, now=datetime.now(timezone.utc)
        )
    except Exception as error:
        # An unadjudicated stamp write: no add may be sent.
        logger.error(
            "grant_worker.create.lane_stamp_failed request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "internal_error"}
    if outcome == lane_request_store.STALE:
        return {"ok": False, "error_code": "stale"}
    if outcome != lane_request_store.STAMPED:
        logger.error("grant_worker.create.lane_add_refused request_id=%s outcome=%s", request.request_id, outcome)
        return {"ok": False, "error_code": "lane_add_refused"}
    try:
        provider = get_provider(request.cloud_provider)
    except Exception as error:
        logger.error(
            "grant_worker.create.lane_provider_error request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return {"ok": True, "result": _lane_pending(request, epoch)}
    baseline = _ensure_lane_baseline(request, provider, epoch, deadline_ms)
    if baseline == TOO_LARGE:
        return {"ok": True, "result": _lane_baseline_too_large()}
    if baseline == PENDING:
        return {"ok": True, "result": _lane_pending(request, epoch)}
    try:
        result = provider.assign_role(
            request.user_email,
            request.account_id,
            request.permission,
            expires_epoch=epoch,
            deadline_ms=deadline_ms,
            request_id=request.request_id,
            **snapshot,
        )
    except Exception as error:
        logger.error(
            "grant_worker.create.lane_provider_error request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return {"ok": True, "result": _lane_pending(request, epoch)}
    return {"ok": True, "result": result}


def _handle_create(request_id: str, attempt_id: str, deadline_ms: int | None = None) -> dict:
    try:
        request = _load_request(request_id)
    except Exception as error:
        logger.error(
            "grant_worker.create.load_failed request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "internal_error"}
    if request is None:
        logger.error("grant_worker.create.not_found request_id=%s", request_id)
        return {"ok": False, "error_code": "not_found"}
    if (
        getattr(request, "status", None) != "processing"
        or getattr(request, "processing_attempt_id", None) != attempt_id
        or getattr(request, "grant_expiry_due_at", None)
    ):
        logger.error(
            "grant_worker.create.stale request_id=%s status=%s",
            request_id,
            getattr(request, "status", None),
        )
        return {"ok": False, "error_code": "stale"}
    try:
        tombstoned = is_grant_tombstoned(request_id)
    except Exception as error:
        # Fail CLOSED: an unreadable tombstone table must never be treated as
        # "no tombstone exists" on the path that mints access.
        logger.error(
            "grant_worker.create.tombstone_read_failed request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "internal_error"}
    if tombstoned:
        logger.error("grant_worker.create.tombstoned request_id=%s", request_id)
        return {"ok": False, "error_code": "tombstoned"}

    try:
        require_provider_enabled(request.cloud_provider, OP_GRANT_CREATE)
    except ProviderDisabled:
        return {
            "ok": True,
            "result": {"status": "failure", "success": False, "error": PROVIDER_DISABLED_RESULT_ERROR},
        }

    # The worker is the only principal that mints provider access, so it reads
    # the account row for itself rather than trusting the public tier's gate.
    try:
        # This worker only compares the lease; it does not cap the grant. The caller
        # (execute_assign_role) made the lease-capped revoke schedule before invoking it.
        lease_id = require_sandbox_access_allowed(request.cloud_provider, request.account_id)
        if lease_id != getattr(request, "sandbox_lease_id", None):
            # F2: the lease the request was stamped with is not the one open now
            # (changed since approval, or a pool grant that was never stamped).
            raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: lease changed since approval")
    except PolicyViolation:
        logger.error("grant_worker.create.sandbox_not_leased request_id=%s", request_id)
        return {
            "ok": True,
            "result": {"status": "failure", "success": False, "error": SANDBOX_NOT_LEASED_RESULT_ERROR},
        }
    except Transient as error:
        # Fail CLOSED, like the tombstone read above.
        logger.error(
            "grant_worker.create.sandbox_gate_unreadable request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "internal_error"}

    if is_lane_provider(request.cloud_provider):
        return _handle_lane_create(request, attempt_id, deadline_ms)

    try:
        provider = get_provider(request.cloud_provider)
        result = provider.assign_role(
            request.user_email,
            request.account_id,
            request.permission,
            **_snapshot_kwargs(request),
        )
    except Exception as error:
        logger.error(
            "grant_worker.create.provider_error request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "provider_error"}
    logger.info("grant_worker.create.done request_id=%s", request_id)
    return {"ok": True, "result": result}


def _load_pending(request_id: str, *, operation_id: str | None = None):
    """Thin revalidation for the two READ-ONLY provider queries: the row must
    still exist and still be grant_pending, and for a check the operation id
    must match. Returns (request, refusal_dict) -- exactly one is None."""
    try:
        request = _load_request(request_id)
    except Exception as error:
        logger.error(
            "grant_worker.query.load_failed request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return None, {"ok": False, "error_code": "internal_error"}
    if request is None:
        return None, {"ok": False, "error_code": "not_found"}
    if getattr(request, "status", None) != "grant_pending":
        return None, {"ok": False, "error_code": "stale"}
    if operation_id is not None and getattr(request, "provider_operation_id", None) != operation_id:
        return None, {"ok": False, "error_code": "stale"}
    return request, None


def _lane_check_pending(lane_stamp: str | None = None) -> dict:
    result = {"status": "pending", "success": False, "error": None}
    if lane_stamp is not None:
        result["lane_stamp"] = lane_stamp
    return {"ok": True, "result": result}


def _handle_lane_check(
    request,
    operation_id: str,
    *,
    reconciliation_generation,
    reconciliation_owner,
    deadline_ms: int | None,
) -> dict:
    """The lane's grant check is a fenced idempotent re-add, never a membership read.

    No ``require_provider_enabled`` here: its failure result would send a lane down reconciliation's ``failure``
    branch. A disabled provider is refused by the lane itself, which answers pending.
    """
    if not _nonempty_str(reconciliation_owner) or not isinstance(reconciliation_generation, int):
        return _bad_request("missing reconciliation fence")
    try:
        tombstoned = is_grant_tombstoned(request.request_id)
    except Exception as error:
        logger.error(
            "grant_worker.check.tombstone_read_failed request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return _lane_check_pending()
    if tombstoned:
        return _lane_check_pending("tombstoned")
    try:
        outcome = lane_request_store.stamp_add_window_for_reensure(
            request,
            reconciliation_generation=reconciliation_generation,
            reconciliation_owner=reconciliation_owner,
            operation_id=operation_id,
            now=datetime.now(timezone.utc),
        )
    except Exception as error:
        logger.error(
            "grant_worker.check.lane_stamp_failed request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return _lane_check_pending()
    if outcome != lane_request_store.STAMPED:
        return _lane_check_pending(outcome)
    snapshot = _snapshot_kwargs(request)
    epoch = _expires_epoch(request)
    if not snapshot or epoch is None or not _azure_add_allowed(request, epoch, snapshot):
        return _lane_check_pending()
    try:
        provider = get_provider(request.cloud_provider)
    except Exception as error:
        logger.error(
            "grant_worker.check.lane_provider_error request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return _lane_check_pending()
    baseline = _ensure_lane_baseline(request, provider, epoch, deadline_ms)
    if baseline == TOO_LARGE:
        return {"ok": True, "result": _lane_baseline_too_large()}
    if baseline == PENDING:
        return _lane_check_pending()
    try:
        result = provider.assign_role(
            request.user_email,
            request.account_id,
            request.permission,
            expires_epoch=epoch,
            deadline_ms=deadline_ms,
            request_id=request.request_id,
            **snapshot,
        )
    except Exception as error:
        logger.error(
            "grant_worker.check.lane_provider_error request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        return _lane_check_pending()
    return {"ok": True, "result": result}


def _handle_check(
    request_id: str,
    operation_id: str,
    reconciliation_generation=None,
    reconciliation_owner=None,
    deadline_ms: int | None = None,
) -> dict:
    request, refusal = _load_pending(request_id, operation_id=operation_id)
    if refusal is not None:
        return refusal
    if is_lane_provider(request.cloud_provider):
        return _handle_lane_check(
            request,
            operation_id,
            reconciliation_generation=reconciliation_generation,
            reconciliation_owner=reconciliation_owner,
            deadline_ms=deadline_ms,
        )
    try:
        result = get_provider(request.cloud_provider).check_role_assignment(operation_id)
    except Exception as error:
        logger.error(
            "grant_worker.check.provider_error request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "provider_error"}
    return {"ok": True, "result": result}


def _handle_verify(request_id: str) -> dict:
    request, refusal = _load_pending(request_id)
    if refusal is not None:
        return refusal
    try:
        provider = get_provider(request.cloud_provider)
    except Exception as error:
        logger.error(
            "grant_worker.verify.provider_init_failed request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "internal_error"}
    verify = getattr(provider, "verify_role_assignment", None)
    if not callable(verify):
        # Mirrors grant_reconciliation.verify_provider_assignment's own
        # "not checked" outcome: the CALLER maps this to None, which must
        # never block a grant.
        return {"ok": False, "error_code": "unsupported"}
    try:
        result = verify(
            account_id=request.account_id,
            provider_principal_id=request.provider_principal_id,
            provider_permission_id=request.provider_permission_id,
        )
    except Exception as error:
        logger.warning(
            "grant_worker.verify.provider_error request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"ok": False, "error_code": "provider_error"}
    return {"ok": True, "result": result}


def lambda_handler(event: dict, context) -> dict:
    if not isinstance(event, dict):
        return _bad_request("event is not a dict")

    action = event.get("action")
    if action == READINESS_ACTION:
        from src.services.providers.partition_probe import grant_path_probes

        return readiness(MANIFEST, informational=grant_path_probes())
    # The saturation drill's hold call: its payload has no request_id, so it is routed before the check below.
    if action == lane_hold_drill.DRILL_ACTION:
        return lane_hold_drill.process_lane_hold_drill(event, remaining_ms=context.get_remaining_time_in_millis())
    request_id = event.get("request_id")
    if action not in _ACTIONS:
        return _bad_request("unknown or missing action")
    if not _nonempty_str(request_id):
        return _bad_request("missing request_id")
    if action == GRANT_ACTION and not _nonempty_str(event.get("attempt_id")):
        return _bad_request("missing attempt_id")
    if action == CHECK_ACTION and not _nonempty_str(event.get("operation_id")):
        return _bad_request("missing operation_id")

    if action == GRANT_ACTION:
        return _handle_create(request_id, event["attempt_id"], event.get("deadline_ms"))
    if action == CHECK_ACTION:
        return _handle_check(
            request_id,
            event["operation_id"],
            event.get("reconciliation_generation"),
            event.get("reconciliation_owner"),
            event.get("deadline_ms"),
        )
    return _handle_verify(request_id)
