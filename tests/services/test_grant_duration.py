"""A grant lasts for the smallest of the role maximum, the approved time and the requested time."""

from datetime import datetime, timedelta
from decimal import Decimal
from unittest.mock import patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest
from src.services import grant_invariants, notifications, revocation

STARTED = "2026-01-01T00:00:00+00:00"


def _request(provider="aws", permission="AdminAccess", requested=None, approved=None):
    return AccessRequest.from_item(
        {
            "request_id": "req-1",
            "user_email": "user@acme.example",
            "slack_user_id": "U12345678",
            "account_id": "111111111111",
            "cloud_provider": provider,
            "permission": permission,
            "justification": "work",
            "status": "processing",
            "created_at": STARTED,
            "requested_duration_hours": requested,
            "approved_duration_hours": approved,
            "grant_started_at": STARTED,
        }
    )


def _account(permission="AdminAccess", hours=12, time_limited=True, provider="aws"):
    role = {"name": permission, "time_limited": time_limited, "duration_hours": Decimal(hours)}
    return {"account_id": "111111111111", "cloud_provider": provider, "available_roles": [role]}


@pytest.mark.parametrize("provider", ["aws", "aws-gov", "tencent", "alicloud"])
@pytest.mark.parametrize(
    "requested,approved,expected",
    [
        (Decimal(1), None, 1),
        ("1", None, 1),
        (Decimal(4), Decimal(2), 2),
        (Decimal(2), Decimal(4), 2),
        (Decimal(48), None, 12),
        (None, None, 12),
        (Decimal(0), None, 12),
    ],
)
def test_schedule_and_expiry_use_the_smallest_time(provider, requested, approved, expected):
    request = _request(provider=provider, requested=requested, approved=approved)

    arguments = revocation._schedule_arguments(request, _account(provider=provider), "AdminAccess", None)

    assert arguments["duration_hours"] == expected
    assert arguments["execute_at"] == datetime.fromisoformat(STARTED) + timedelta(hours=expected)


def test_azure_rule_maximum_still_applies():
    request = _request(provider="azure-dev", permission="Owner", requested=Decimal(3))
    account = _account("Owner")
    rule = RuleDecision.__new__(RuleDecision)
    object.__setattr__(rule, "action", "allow")
    object.__setattr__(rule, "azure_max_hours", 2)
    with (
        patch("src.services.revocation.validate_role_policy", return_value=account["available_roles"][0]),
        patch("src.core.policies.evaluate_request", return_value=rule),
    ):
        assert revocation._schedule_arguments(request, account, "Owner", None)["duration_hours"] == 2


def test_permanent_role_has_no_schedule():
    account = _account(time_limited=False)
    assert revocation._schedule_arguments(_request(), account, "AdminAccess", None) is None


def test_sweep_event_reports_the_smallest_chosen_time():
    assert grant_invariants.expiry_event_for(_request(requested=1, approved=4))["duration_hours"] == 1
    assert grant_invariants.expiry_event_for(_request())["duration_hours"] == "N/A"


@pytest.mark.parametrize(
    "account,requested,expected",
    [
        (_account(), 1, "1 hour"),
        (_account(), 48, "12 hours"),
        (_account(), None, "Role maximum (12 hours)"),
        (_account(time_limited=False), None, "No time limit"),
        (None, 2, "2 hours or the role maximum, if lower"),
        (None, None, "Role maximum"),
    ],
)
def test_approval_message_shows_the_duration(account, requested, expected):
    with patch("src.services.notifications._read_account", return_value=account):
        message = notifications._build_approval_message(_request(requested=requested), "Production")

    fields = [field["text"] for field in message["blocks"][1]["fields"]]
    assert f"*Duration:*\n{expected}" in fields


@pytest.mark.parametrize(
    "account,expected",
    [
        (_account(), "1 hour. Access also ends when the sandbox lease ends"),
        (_account(time_limited=False), "Until the sandbox lease ends"),
    ],
)
def test_approval_message_names_the_sandbox_lease_end(account, expected):
    request = _request(requested=1)
    request.sandbox_lease_id = "lease-1"
    with patch("src.services.notifications._read_account", return_value=account):
        assert notifications.format_grant_duration(request) == expected
