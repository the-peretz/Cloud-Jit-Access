"""maybe_schedule_revocation prefers the DECIDED duration over the catalog's.

The duration is read off the request record rather than passed as a parameter,
which is what keeps the two call sites (core/approvals.py finalize_approval and
the processing path) structurally unable to disagree.
"""

from __future__ import annotations

from unittest.mock import patch

from src.models.request import AccessRequest
from src.services.revocation import maybe_schedule_revocation

ACCOUNT = {
    "account_id": "123456789012",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}

PERMANENT_ACCOUNT = {
    "account_id": "123456789012",
    "cloud_provider": "aws",
    "available_roles": [{"name": "Billing", "time_limited": False}],
}


def _granted(approved: int | None) -> AccessRequest:
    request = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
    )
    request.status = "granted"
    request.grant_started_at = "2026-08-16T10:00:00+00:00"
    request.approved_duration_hours = approved
    return request


def _schedule(request, account=ACCOUNT, permission="ReadOnly"):
    with patch(
        "src.services.revocation.create_revocation_schedule",
        return_value=("arn:aws:scheduler:us-east-1:1:schedule/g/s-1", "2026-08-16T14:00:00+00:00"),
    ) as create:
        maybe_schedule_revocation(request, account, permission)
    return create


class TestTheDecidedDurationWins:
    def test_an_approved_duration_of_four_schedules_four_hours(self):
        create = _schedule(_granted(4))

        assert create.call_args.kwargs["duration_hours"] == 4

    def test_an_absent_approved_duration_falls_back_to_the_catalog(self):
        """The legacy path, and every request created before this branch."""
        create = _schedule(_granted(None))

        assert create.call_args.kwargs["duration_hours"] == 8

    def test_the_deadline_is_computed_from_the_decided_duration(self):
        """Not just the scheduler argument -- execute_at is derived from the
        same number, so a 4-hour decision must not schedule an 8-hour
        deadline with a 4 written on the label."""
        create = _schedule(_granted(4))

        execute_at = create.call_args.kwargs["execute_at"]
        assert execute_at.isoformat() == "2026-08-16T14:00:00+00:00"


class TestBoundsAtTheSchedulingSeam:
    def test_an_approved_duration_above_the_catalog_maximum_is_clamped(self):
        """Defense in depth. Task 7's min() already clamps a workflow override
        to the role maximum, but this is the LAST place before a real
        EventBridge schedule is created, and a hand-edited DynamoDB row or a
        future writer that forgets the clamp must not be able to extend a
        grant beyond what the catalog permits."""
        create = _schedule(_granted(72))

        assert create.call_args.kwargs["duration_hours"] == 8

    def test_a_non_time_limited_role_still_schedules_nothing(self):
        """An approved_duration_hours on a permanent role is nonsense that
        validate_requested_duration already refuses at every door; if one ever
        reaches here it must not conjure an expiry for a grant that has none."""
        request = _granted(4)
        request.permission = "Billing"

        create = _schedule(request, account=PERMANENT_ACCOUNT, permission="Billing")

        assert create.call_count == 0


class TestCallSiteParity:
    def test_the_signature_is_unchanged(self):
        """Both call sites pass (request, account, permission) positionally.
        Sourcing the duration from the record rather than a fourth parameter
        is what makes them structurally unable to disagree -- pinned so a
        future refactor to a parameter is a deliberate, visible choice.

        The one addition is the keyword-only ``lease_end_cap`` (Plan 2 ruling 7):
        a sandbox lease's end, handed in by the caller because this module may
        not import the lease store. It is never a duration, and no call site
        passes it unless the account is leased."""
        import inspect

        parameters = list(inspect.signature(maybe_schedule_revocation).parameters)

        assert parameters == ["request", "account", "permission", "lease_end_cap"]
