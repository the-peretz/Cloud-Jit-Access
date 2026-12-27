"""Plan 2 Task 2: a grant on a leased sandbox account never outlives the lease.

``services/revocation.py`` sits in every GitHub JIT closure, so it must not
import the lease store (ruling 7). The caller reads the lease end and passes it
in as a cap; the cap applies to the schedule time and, through it, ``expires_at``.
"""

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from src.models.request import AccessRequest
from src.services import revocation

ACCOUNT = {
    "account_id": "222222222222",
    "cloud_provider": "aws",
    "available_roles": [{"name": "DevAdminAccess", "time_limited": True, "duration_hours": 12}],
}


def _request(**overrides):
    fields = {
        "request_id": "req-1",
        "user_email": "u@example.com",
        "slack_user_id": "U1",
        "account_id": "222222222222",
        "cloud_provider": "aws",
        "permission": "DevAdminAccess",
        "justification": "j",
        "status": "processing",
        "created_at": datetime.now(UTC).isoformat(),
        "grant_started_at": datetime.now(UTC).isoformat(),
    }
    fields.update(overrides)
    return AccessRequest(**fields)


def test_deadline_without_a_cap_is_unchanged():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    assert revocation._revocation_deadline(request, 12) == started + timedelta(hours=12)
    assert revocation._revocation_deadline(request, 12, lease_end_cap=None) == started + timedelta(hours=12)


def test_deadline_capped_at_lease_end():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    cap = started + timedelta(hours=2)
    assert revocation._revocation_deadline(request, 12, lease_end_cap=cap) == cap


def test_a_cap_later_than_the_deadline_changes_nothing():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    assert revocation._revocation_deadline(request, 12, lease_end_cap=started + timedelta(days=9)) == (
        started + timedelta(hours=12)
    )


def test_cap_applies_when_no_grant_timestamp_exists():
    """No timestamp means the scheduler would use now + duration: still capped."""
    request = _request(grant_started_at=None, granted_at=None, status="pending")
    cap = datetime.now(UTC) + timedelta(hours=1)
    assert revocation._revocation_deadline(request, 12, lease_end_cap=cap) == cap


def test_schedule_time_and_expires_at_both_carry_the_cap():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    cap = started + timedelta(hours=3)
    with patch(
        "src.services.revocation.create_revocation_schedule",
        return_value=("arn:aws:scheduler:::schedule/g/revoke-req-1", cap.isoformat()),
    ) as create:
        revocation.maybe_schedule_revocation(request, ACCOUNT, "DevAdminAccess", lease_end_cap=cap)
    assert create.call_args.kwargs["execute_at"] == cap
    assert request.expires_at == cap.isoformat()


def test_no_cap_keeps_the_catalog_deadline_for_schedule_and_expiry():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    with patch(
        "src.services.revocation.create_revocation_schedule", return_value=("arn:x/revoke-req-1", "t")
    ) as create:
        revocation.maybe_schedule_revocation(request, ACCOUNT, "DevAdminAccess")
    assert create.call_args.kwargs["execute_at"] == started + timedelta(hours=12)


def test_revocation_module_never_imports_the_lease_store():
    """It is in every GitHub JIT closure: the cap arrives as a parameter, never a store read."""
    tree = ast.parse(Path(revocation.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(f"{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
    assert not {name for name in imported if "sandbox" in name}, imported


@pytest.mark.parametrize("bad", ["2026-10-25T00:00:00", "soon", 5])
def test_a_cap_that_is_not_an_aware_datetime_is_refused(bad):
    request = _request()
    with pytest.raises(ValueError):
        revocation._revocation_deadline(request, 12, lease_end_cap=bad)


def test_reschedule_updates_in_place_with_exactly_the_arguments_a_create_would_use():
    started = datetime.now(UTC).replace(microsecond=0)
    request = _request(grant_started_at=started.isoformat())
    cap = started + timedelta(hours=3)
    with (
        patch("src.services.revocation.create_revocation_schedule", return_value=("arn:x/revoke-req-1", "t")) as create,
        patch(
            "src.services.revocation.update_revocation_schedule",
            return_value=("arn:aws:scheduler:::schedule/g/revoke-req-1", cap.isoformat()),
        ) as update,
    ):
        revocation.maybe_schedule_revocation(
            _request(grant_started_at=started.isoformat()), ACCOUNT, "DevAdminAccess", lease_end_cap=cap
        )
        revocation.reschedule_revocation(request, ACCOUNT, "DevAdminAccess", lease_end_cap=cap)

    assert update.call_args.kwargs == create.call_args.kwargs
    assert update.call_args.kwargs["execute_at"] == cap
    create.assert_called_once()  # the reschedule never creates
    assert request.expires_at == cap.isoformat()
    assert request.scheduler_name == "revoke-req-1"


def test_reschedule_of_a_permanent_role_changes_nothing():
    request = _request(scheduler_arn="arn:x/revoke-req-1", scheduler_name="revoke-req-1", expires_at="e")
    account = {**ACCOUNT, "available_roles": [{"name": "DevAdminAccess", "time_limited": False}]}
    with patch("src.services.revocation.update_revocation_schedule") as update:
        revocation.reschedule_revocation(request, account, "DevAdminAccess", lease_end_cap=datetime.now(UTC))

    update.assert_not_called()
    assert request.expires_at == "e"
