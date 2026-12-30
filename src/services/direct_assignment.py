"""Refuse to take over a role assignment the requester already holds outside this platform.

AWS, GovCloud, Tencent and Alicloud keep one assignment per (user, account, permission), so the expiry of a
grant that matched an existing assignment would remove that assignment. Before a request's first create call the
assignment is looked up. The row's ``direct_assignment_check`` records how far that got:

* ``required``: no create call has been made for this request, so its expiry has nothing to remove.
* ``declined``: a create call was made and definitely failed. The next attempt looks again, and the expiry
  removes as usual.
* an attempt id: that attempt passed the check and started the create. Later attempts do not look again,
  because what they would find can be this request's own assignment.

Rows without the field were approved by an earlier version and are not checked.
"""

import logging

from src.core.grant_coverage import classify_coverage, transient_identical_sibling
from src.core.provider_catalog import get as get_provider_entry
from src.services.dynamo import mark_direct_assignment_checked, release_direct_assignment_check

logger = logging.getLogger(__name__)

REQUIRED = "required"
DECLINED = "declined"
_UNCHECKED = (REQUIRED, DECLINED)
ALREADY_ASSIGNED = (
    "This role is already assigned on this account, so nothing was granted or changed. It may come from outside "
    "this platform, or from a permanent or not-yet-removed earlier grant. Ask the access team to check the "
    "existing assignment."
)
CHECK_FAILED = "Could not check for an existing assignment, so nothing was granted. Retry approval or deny."
REFUSALS = frozenset({ALREADY_ASSIGNED, CHECK_FAILED})


def applies(cloud_provider: str) -> bool:
    """The providers that keep one assignment per user, account and permission and are granted directly."""
    try:
        entry = get_provider_entry(cloud_provider)
    except Exception:
        return False
    return entry.shared_membership and entry.lane is None


def _refused(reason: str) -> dict:
    return {"status": "failure", "success": False, "error": reason}


def _may_have_granted(sibling) -> bool:
    check = getattr(sibling, "direct_assignment_check", None)
    if check is None:  # an earlier version's row, or one that has not reached the provider yet
        return sibling.status != "processing" or bool(sibling.grant_started_at)
    return check not in _UNCHECKED


def _held_by_this_platform(request, snapshot: dict) -> bool:
    """Whether another live or in-progress request accounts for the assignment. Raises when that is unknown."""
    coverage = classify_coverage(
        request_id=request.request_id,
        user_email=request.user_email,
        account_id=request.account_id,
        permission=request.permission,
        cloud_provider=request.cloud_provider,
        expires_at=None,  # any live grant counts, however soon it ends
        **snapshot,
    )
    if coverage.kind == "covered":
        return True
    if transient_identical_sibling(request, accept=_may_have_granted) is not None:
        return True
    if coverage.kind == "unknown":
        raise RuntimeError("grant coverage is unknown")
    return False


def guarded_assign(provider, request, provider_kwargs: dict) -> dict:
    """``provider.assign_role``, after the existing-assignment check when the row still requires it."""
    target = (request.user_email, request.account_id, request.permission)
    state = getattr(request, "direct_assignment_check", None)
    if state not in _UNCHECKED:
        return provider.assign_role(*target, **provider_kwargs)

    attempt_id = request.processing_attempt_id
    try:
        snapshot = dict(provider_kwargs)
        if not snapshot:
            prepared = provider.prepare_role_assignment(*target)
            if prepared.get("success") is not True:
                return prepared
            snapshot = {key: prepared[key] for key in ("provider_principal_id", "provider_permission_id")}
        exists = provider.has_direct_assignment(
            account_id=request.account_id,
            principal_id=snapshot["provider_principal_id"],
            permission_id=snapshot["provider_permission_id"],
        )
        if exists and not _held_by_this_platform(request, snapshot):
            logger.warning("direct_assignment.refused request_id=%s", request.request_id)
            return _refused(ALREADY_ASSIGNED)
        if not mark_direct_assignment_checked(request.request_id, attempt_id):
            return _refused(CHECK_FAILED)
    except Exception as error:
        logger.error(
            "direct_assignment.check_failed request_id=%s exception_class=%s",
            request.request_id,
            type(error).__name__,
        )
        # The mark may have been written before the error. No create call was made, so the state goes back.
        release_check(request.request_id, attempt_id, state=state)
        return _refused(CHECK_FAILED)
    request.direct_assignment_check = attempt_id

    result = provider.assign_role(*target, **snapshot)
    if isinstance(result, dict) and result.get("status") == "failure":
        release_check(request.request_id, attempt_id)
    return result


def release_check(request_id: str, attempt_id: str, *, state: str = DECLINED) -> None:
    """A definite failure of the attempt that passed the check created nothing: look again next time.

    A no-op when an earlier attempt passed the check. Never raises; on an error the row keeps its mark.
    """
    try:
        release_direct_assignment_check(request_id, attempt_id, state)
    except Exception as error:
        logger.warning(
            "direct_assignment.release_failed request_id=%s exception_class=%s", request_id, type(error).__name__
        )
