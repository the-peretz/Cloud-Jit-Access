import logging
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from src.models.request import AccessRequest
from src.core.provider_catalog import all_providers, get as get_provider_entry, registered_ids
from src.core.flags import is_enabled
from src.core.azure import AZURE_PROVIDERS, RULE_TIMED_ROLES, clamp_azure_role
from src.core.azure_config import azure_role_config
from src.core.gcp import clamp_gcp_role
from src.core.gcp_config import gcp_role_config
from src.core.oci import clamp_oci_role
from src.services.scheduler import create_revocation_schedule, update_revocation_schedule

logger = logging.getLogger(__name__)

#: Every provider name this platform recognises ANYWHERE. Membership means
#: "this is a real provider", NOT "this provider is valid at this call site":
#: ``github`` is deliberately refused by the agent-credential path, the MCP
#: request path, and by :func:`validate_account_role_catalog` immediately
#: below, each for its own reason. See
#: ``tests/github_jit/test_provider_surface.py``, which pins the DIRECTION of
#: every site rather than just the membership.
SUPPORTED_CLOUD_PROVIDERS = frozenset(registered_ids()) | {"github"}

#: Providers whose grants the shared AWS-style catalog/expiry machinery in
#: this module actually executes. GitHub is excluded: its grants, its role
#: catalog and its revocation all live in the dedicated GitHub workers, and
#: design section 2 states "GitHub may never use the public-handler direct
#: execution fallback". Kept as its own set rather than expressed as
#: ``SUPPORTED_CLOUD_PROVIDERS - {"github"}`` so that a fourth cloud provider
#: added later is opted IN deliberately, not by subtraction.
CATALOG_EXECUTION_PROVIDERS = frozenset(entry.id for entry in all_providers() if entry.catalog_execution)
REFUSE_PERMANENT_ROLES_FLAG = "grants.refuse_permanent_roles"


class RoleCatalogValidationError(ValueError):
    """A safe, structured account role-catalog validation failure."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _catalog_error(code: str, message: str):
    raise RoleCatalogValidationError(code, message)


def _positive_integer(value) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    return isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value() and value > 0


def validate_account_role_catalog(
    account: dict,
    cloud_provider: str,
    *,
    refuse_permanent_roles: bool | None = None,
) -> list[dict]:
    """Return a normalized role catalog or fail closed on any invalid entry.

    ``refuse_permanent_roles`` overrides the ``grants.refuse_permanent_roles``
    flag for the permanent-role refusal only: ``None`` reads the flag (only
    when a role is ``time_limited: False``), ``True``/``False`` force it.

    Refusal is per role: a permanent role is left out of the returned catalog
    and the rest stays usable. If that leaves nothing, the catalog fails with
    ``missing_roles``. oci/gcp/azure keep failing the whole catalog on a permanent role.
    """
    roles, skipped = _validate_catalog(account, cloud_provider, refuse_permanent_roles)
    if skipped and not roles:
        _catalog_error("missing_roles", "available_roles must be a non-empty list")
    return roles


def _validate_catalog(
    account: dict,
    cloud_provider: str,
    refuse_permanent_roles: bool | None,
) -> tuple[list[dict], set[str]]:
    """The validated roles plus the names of permanent roles refused (skipped)."""
    if not isinstance(account, dict):
        _catalog_error("missing_account", "account configuration is missing")
    # CATALOG_EXECUTION_PROVIDERS, not SUPPORTED_CLOUD_PROVIDERS: ``github``
    # is a supported provider name but has no ``available_roles`` catalog and
    # is never revoked through this path. Validating against the broader set
    # would let a hand-written github accounts row -- one carrying a
    # plausible available_roles list -- schedule an AWS-style revocation
    # against a repository, which the AWS revoke worker cannot perform.
    if cloud_provider not in CATALOG_EXECUTION_PROVIDERS:
        _catalog_error("unsupported_provider", "cloud provider is not supported")
    if account.get("cloud_provider") != cloud_provider:
        _catalog_error(
            "provider_mismatch",
            "account cloud provider does not match request",
        )

    roles = account.get("available_roles")
    if not isinstance(roles, list) or not roles:
        _catalog_error(
            "missing_roles",
            "available_roles must be a non-empty list",
        )

    validated_roles = []
    gcp_ids, gcp_limits = gcp_role_config() if cloud_provider == "gcp" else ({}, {})
    entry = get_provider_entry(cloud_provider)
    if entry.family == "azure":
        azure_ids, azure_limits = azure_role_config(entry)
    role_names = set()
    skipped_permanent = set()
    for role in roles:
        if not isinstance(role, dict):
            _catalog_error(
                "invalid_role_entry",
                "available_roles entries must be objects",
            )
        name = role.get("name")
        if not isinstance(name, str) or not name.strip():
            _catalog_error(
                "invalid_role_name",
                "role policy name must be a non-empty string",
            )
        if name != name.strip():
            _catalog_error(
                "invalid_role_name",
                "role policy name must not contain leading or trailing whitespace",
            )
        if name in role_names:
            _catalog_error(
                "duplicate_role_name",
                "role policy names must be unique within an account",
            )
        role_names.add(name)

        time_limited = role.get("time_limited")
        if not isinstance(time_limited, bool):
            _catalog_error(
                "invalid_time_limited",
                "role policy time_limited must be a boolean",
            )
        refuse = refuse_permanent_roles
        if time_limited is False and refuse is None:
            refuse = is_enabled(REFUSE_PERMANENT_ROLES_FLAG)
        if time_limited is False and refuse:
            if cloud_provider == "oci" or cloud_provider == "gcp" or entry.family == "azure":
                _catalog_error(
                    "permanent_role_forbidden",
                    "time_limited: false roles are not allowed for cloud providers",
                )
            skipped_permanent.add(name)
            continue

        validated_role = dict(role)
        if time_limited:
            duration_hours = role.get("duration_hours")
            if not _positive_integer(duration_hours):
                _catalog_error(
                    "invalid_duration",
                    "time-limited role policy duration_hours must be a positive integer",
                )
            validated_role["duration_hours"] = int(duration_hours)
        if cloud_provider == "oci":
            # Server-side ceiling: a hand-edited row can never exceed the flat 12h ceiling (per-role times come from workflows), and an
            # unknown role or a permanent one is not requestable.
            if not time_limited:
                _catalog_error("invalid_time_limited", "oci roles must be time limited")
            validated_role = clamp_oci_role(str(account.get("account_id")), validated_role)
            if validated_role is None:
                continue
        if cloud_provider == "gcp":
            if not time_limited:
                _catalog_error("invalid_time_limited", "gcp roles must be time limited")
            validated_role = clamp_gcp_role(validated_role, gcp_ids, gcp_limits)
            if validated_role is None:
                continue
        if entry.family == "azure":
            if not time_limited:
                _catalog_error("invalid_time_limited", "azure roles must be time limited")
            validated_role = clamp_azure_role(validated_role, azure_ids, azure_limits)
            if validated_role is None:
                continue
        validated_roles.append(validated_role)

    return validated_roles, skipped_permanent


def validate_role_policy(account: dict, cloud_provider: str, permission: str) -> dict:
    roles, skipped = _validate_catalog(account, cloud_provider, None)
    if permission in skipped:
        # Fail closed for that one role: the catalog stays usable, a request for the permanent role does not.
        _catalog_error(
            "permanent_role_forbidden",
            "time_limited: false roles are not allowed for cloud providers",
        )
    if skipped and not roles:
        _catalog_error("missing_roles", "available_roles must be a non-empty list")
    matches = [role for role in roles if role["name"] == permission]

    if len(matches) != 1:
        raise ValueError("account must contain exactly one matching role policy")
    return matches[0]


def validate_requested_duration(role_entry: dict, requested) -> int | None:
    """The requester's chosen duration, validated against the role catalog.

    ``role_entry`` is ALWAYS :func:`validate_role_policy`'s return value -- the
    catalog entry for the permission actually being requested. That is what
    makes the catalog the single ceiling: a workflow override, a Slack picker
    option and an MCP argument are all clamped by the same number, and there is
    no second place where a maximum could be configured and drift.

    ``None``/absent returns ``None``, meaning "use the role default". It is NOT
    normalized into the role's own ``duration_hours`` here, because the
    distinction survives downstream: an explicitly-asked 8 and an absent value
    schedule the same revocation but render differently in the auto-approved
    channel notice and in the request detail view.

    Raises :class:`RoleCatalogValidationError` with a ``code`` every door
    branches on:

    * ``duration_not_supported`` -- the role is not time-limited, so there is no
      expiry to shorten. Silently ignoring the number would tell the requester
      they got four hours of a grant that in fact never expires.
    * ``invalid_duration``      -- not a positive whole number.
    * ``duration_above_maximum`` -- above the catalog's ceiling. The message
      names the maximum, because every door renders it verbatim and a message
      without the number leaves the requester guessing.
    """
    if requested is None:
        return None
    if role_entry.get("time_limited") is not True:
        _catalog_error(
            "duration_not_supported",
            "this permission is not time-limited, so a duration cannot be requested",
        )
    if not _positive_integer(requested):
        _catalog_error(
            "invalid_duration",
            "requested duration must be a whole number of hours, at least 1",
        )
    maximum = int(role_entry["duration_hours"])
    hours = int(requested)
    if hours > maximum:
        _catalog_error(
            "duration_above_maximum",
            f"requested duration exceeds this permission's maximum of {maximum} hours",
        )
    return hours


def _parse_timestamp(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return None
    return timestamp.astimezone(timezone.utc)


def _revocation_deadline(request: AccessRequest, duration_hours: int, lease_end_cap: datetime | None = None):
    """When the grant's revoke schedule should fire; ``lease_end_cap`` can only bring it earlier.

    The cap is the end of the sandbox lease the grant belongs to. It is a
    parameter, not a lookup: this module is in every GitHub JIT closure and must
    not import the lease store. With a cap, a missing grant timestamp still gets
    ``now + duration`` (what the scheduler would use) so the cap always applies.
    """
    if lease_end_cap is not None and (not isinstance(lease_end_cap, datetime) or lease_end_cap.tzinfo is None):
        raise ValueError("lease_end_cap must be a timezone-aware datetime")
    deadline = _uncapped_revocation_deadline(request, duration_hours)
    if lease_end_cap is None:
        return deadline
    if deadline is None:
        deadline = datetime.now(timezone.utc) + timedelta(hours=duration_hours)
    return min(deadline, lease_end_cap.astimezone(timezone.utc))


def _uncapped_revocation_deadline(request: AccessRequest, duration_hours: int):
    grant_timestamp = _parse_timestamp(request.grant_started_at)
    if grant_timestamp is None:
        grant_timestamp = _parse_timestamp(request.granted_at)
    if grant_timestamp is None:
        grant_timestamp = _parse_timestamp(request.status_updated_at)
    if grant_timestamp is not None:
        return grant_timestamp + timedelta(hours=duration_hours)
    if request.status in ("granted", "finalizing"):
        return datetime.now(timezone.utc)
    return None


def _schedule_arguments(
    request: AccessRequest, account: dict, permission: str, lease_end_cap: datetime | None
) -> dict | None:
    """The arguments for the request's revocation schedule, or None for a permanent role.

    Shared by creating the schedule and by re-timing an existing one, so the two cannot disagree.
    """
    role_entry = validate_role_policy(account, request.cloud_provider, permission)
    if role_entry["time_limited"] is False:
        return None

    # The DECIDED duration wins over the catalog default; the catalog stays the
    # ceiling. Read off the request rather than taken as a parameter, so the two
    # call sites (core/approvals.py finalize_approval and the processing path)
    # cannot pass different values and a third added later inherits this for
    # free.
    #
    # The min() here is defense in depth, not the primary clamp: the ladder
    # (services/submission_delivery) already clamps a workflow override to the
    # role maximum. This is the LAST point before a real EventBridge schedule
    # exists, so a hand-edited row or a future writer that forgets the clamp
    # still cannot extend a grant past what the catalog permits.
    catalog_hours = int(role_entry["duration_hours"])
    if request.cloud_provider in AZURE_PROVIDERS and permission in RULE_TIMED_ROLES:
        from src.core.policies import evaluate_request

        decision = evaluate_request(request.user_email, request.cloud_provider, request.account_id, permission)
        if decision.action == "deny" or not decision.azure_max_hours:
            _catalog_error("azure_rule_required", "Azure access requires a matching rule with a duration")
        catalog_hours = min(catalog_hours, decision.azure_max_hours)
        if _positive_integer(request.requested_duration_hours):
            catalog_hours = min(catalog_hours, int(request.requested_duration_hours))
    approved = request.approved_duration_hours
    if isinstance(approved, int) and not isinstance(approved, bool) and approved >= 1:
        duration_hours = min(approved, catalog_hours)
    else:
        duration_hours = catalog_hours
    revoke_lambda_arn = os.environ.get("REVOKE_LAMBDA_ARN", "")
    scheduler_role_arn = os.environ.get("SCHEDULER_ROLE_ARN", "")
    return dict(
        request_id=request.request_id,
        account_id=request.account_id,
        user_email=request.user_email,
        role_name=permission,
        cloud_provider=request.cloud_provider,
        duration_hours=duration_hours,
        revoke_lambda_arn=revoke_lambda_arn,
        scheduler_role_arn=scheduler_role_arn,
        execute_at=_revocation_deadline(request, duration_hours, lease_end_cap),
        provider_principal_id=request.provider_principal_id,
        provider_permission_id=request.provider_permission_id,
    )


def _record_schedule(request: AccessRequest, scheduler_arn: str, expires_at: str) -> None:
    request.scheduler_arn = scheduler_arn
    request.scheduler_name = scheduler_arn.rsplit("/", 1)[-1]
    request.expires_at = expires_at


def maybe_schedule_revocation(
    request: AccessRequest, account: dict, permission: str, *, lease_end_cap: datetime | None = None
) -> None:
    """If the granted permission is time-limited, create a revocation schedule and store metadata.

    ``lease_end_cap`` (a sandbox lease's end, supplied by the caller) caps both the
    schedule time and the stored ``expires_at``.
    """
    arguments = _schedule_arguments(request, account, permission, lease_end_cap)
    if arguments is None:
        return
    _record_schedule(request, *create_revocation_schedule(**arguments))


def reschedule_revocation(
    request: AccessRequest, account: dict, permission: str, *, lease_end_cap: datetime | None = None
) -> None:
    """Re-time the request's EXISTING revocation schedule in place, and record the new expiry on ``request``.

    An update, never a cancel followed by a create: the scheduler is never left without a schedule for
    live access. Used when a reclaim finds a schedule that outlives the sandbox lease. A permanent role
    has no schedule and is left untouched.
    """
    arguments = _schedule_arguments(request, account, permission, lease_end_cap)
    if arguments is None:
        return
    _record_schedule(request, *update_revocation_schedule(**arguments))
