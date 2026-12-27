import os
import pytest
from decimal import Decimal
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from src.models.request import AccessRequest


def _make_request(cloud_provider="tencent"):
    return AccessRequest(
        request_id="req-test",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider=cloud_provider,
        permission="AdminPermissions",
        justification="testing",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def _make_account(policy, cloud_provider="tencent"):
    return {
        "cloud_provider": cloud_provider,
        "available_roles": [policy],
    }


@pytest.mark.parametrize(
    ("account", "error"),
    [
        ({"cloud_provider": "tencent"}, "non-empty list"),
        (
            {"cloud_provider": "tencent", "available_roles": []},
            "non-empty list",
        ),
        (
            {"cloud_provider": "tencent", "available_roles": ["AdminPermissions"]},
            "entries must be objects",
        ),
        (
            _make_account({"name": " ", "time_limited": False}),
            "non-empty string",
        ),
        (
            _make_account({"name": " AdminPermissions", "time_limited": False}),
            "leading or trailing whitespace",
        ),
        (
            {
                "cloud_provider": "tencent",
                "available_roles": [
                    {"name": "AdminPermissions", "time_limited": False},
                    {"name": "AdminPermissions", "time_limited": False},
                ],
            },
            "unique",
        ),
        (
            _make_account({"name": "AdminPermissions", "time_limited": "false"}),
            "boolean",
        ),
        (
            _make_account(
                {
                    "name": "AdminPermissions",
                    "time_limited": True,
                    "duration_hours": 0,
                }
            ),
            "positive integer",
        ),
    ],
)
def test_validate_account_role_catalog_rejects_unconfigured_or_malformed_catalogs(
    account,
    error,
):
    from src.services.revocation import validate_account_role_catalog

    with pytest.raises(ValueError, match=error):
        validate_account_role_catalog(account, "tencent")


@pytest.mark.parametrize(
    ("cloud_provider", "roles"),
    [
        (
            "tencent",
            [
                {
                    "name": "AdminPermissions",
                    "time_limited": True,
                    "duration_hours": Decimal("12"),
                },
                {"name": "ReadOnly", "time_limited": False},
            ],
        ),
        (
            "alicloud",
            [
                {
                    "name": "AdminAccess",
                    "time_limited": True,
                    "duration_hours": 8,
                },
                {"name": "ReadAccess", "time_limited": False},
            ],
        ),
    ],
)
def test_validate_account_role_catalog_accepts_supported_provider_catalogs(
    cloud_provider,
    roles,
):
    from src.services.revocation import validate_account_role_catalog

    validated = validate_account_role_catalog(
        {"cloud_provider": cloud_provider, "available_roles": roles},
        cloud_provider,
    )

    assert [role["name"] for role in validated] == [role["name"] for role in roles]
    if validated[0]["time_limited"]:
        assert validated[0]["duration_hours"] == int(roles[0]["duration_hours"])


def test_validate_account_role_catalog_rejects_provider_mismatch():
    from src.services.revocation import validate_account_role_catalog

    with pytest.raises(ValueError, match="cloud provider"):
        validate_account_role_catalog(
            _make_account(
                {"name": "AdminPermissions", "time_limited": False},
                cloud_provider="alicloud",
            ),
            "tencent",
        )


def test_validate_role_policy_validates_the_entire_catalog():
    from src.services.revocation import validate_role_policy

    account = {
        "cloud_provider": "tencent",
        "available_roles": [
            {"name": "AdminPermissions", "time_limited": False},
            {"name": "ReadOnly", "time_limited": "false"},
        ],
    }

    with pytest.raises(ValueError, match="boolean"):
        validate_role_policy(account, "tencent", "AdminPermissions")


@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_time_limited(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    os.environ["REVOKE_LAMBDA_ARN"] = "arn:aws:lambda:us-east-1:123:function:revoke"
    os.environ["SCHEDULER_ROLE_ARN"] = "arn:aws:iam::123:role/scheduler"
    mock_create.return_value = ("arn:schedule", "2026-03-15T00:00:00+00:00")

    request = _make_request(cloud_provider="alicloud")
    account = _make_account(
        {"name": "AdminPermissions", "time_limited": True, "duration_hours": 12},
        cloud_provider="alicloud",
    )
    maybe_schedule_revocation(request, account, "AdminPermissions")

    mock_create.assert_called_once()
    call_kwargs = mock_create.call_args
    assert "alicloud" in str(call_kwargs)
    assert request.scheduler_arn == "arn:schedule"
    assert request.expires_at == "2026-03-15T00:00:00+00:00"


@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_passes_provider_identity_snapshot(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    mock_create.return_value = ("arn:schedule", "2026-03-15T00:00:00+00:00")
    request = _make_request()
    request.provider_principal_id = "uid-original"
    request.provider_permission_id = "rc-original"
    account = _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 12})

    maybe_schedule_revocation(request, account, "AdminPermissions")

    assert mock_create.call_args.kwargs["provider_principal_id"] == "uid-original"
    assert mock_create.call_args.kwargs["provider_permission_id"] == "rc-original"


@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_not_time_limited(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    request = _make_request()
    account = _make_account({"name": "AdminPermissions", "time_limited": False})
    maybe_schedule_revocation(request, account, "AdminPermissions")
    mock_create.assert_not_called()


@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_role_not_found(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    request = _make_request()
    account = _make_account({"name": "OtherRole", "time_limited": True, "duration_hours": 6})
    with pytest.raises(ValueError, match="exactly one matching role policy"):
        maybe_schedule_revocation(request, account, "AdminPermissions")
    mock_create.assert_not_called()


@pytest.mark.parametrize(
    "account",
    [
        {"cloud_provider": "tencent"},
        {"cloud_provider": "tencent", "available_roles": "AdminPermissions"},
        {"cloud_provider": "tencent", "available_roles": ["AdminPermissions"]},
        _make_account({"name": "", "time_limited": False}),
        {
            "cloud_provider": "tencent",
            "available_roles": [
                {"name": "AdminPermissions", "time_limited": False},
                {"name": "AdminPermissions", "time_limited": False},
            ],
        },
        _make_account({"name": "AdminPermissions", "time_limited": "false"}),
        _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 0}),
        _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": True}),
        _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 1.5}),
    ],
)
@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_rejects_malformed_role_policy(mock_create, account):
    from src.services.revocation import maybe_schedule_revocation

    with pytest.raises(ValueError):
        maybe_schedule_revocation(_make_request(), account, "AdminPermissions")

    mock_create.assert_not_called()


@patch("src.services.revocation.create_revocation_schedule")
def test_maybe_schedule_revocation_rejects_account_provider_drift(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    account = _make_account(
        {"name": "AdminPermissions", "time_limited": False},
        cloud_provider="alicloud",
    )
    with pytest.raises(ValueError, match="cloud provider"):
        maybe_schedule_revocation(_make_request("tencent"), account, "AdminPermissions")

    mock_create.assert_not_called()


@patch("src.services.revocation.create_revocation_schedule")
def test_revocation_deadline_is_anchored_to_granted_at(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    granted_at = datetime(2026, 7, 13, 8, 0, tzinfo=timezone.utc)
    request = _make_request()
    request.granted_at = granted_at.isoformat()
    account = _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 12})
    mock_create.return_value = ("arn:schedule", "2026-07-13T20:00:00+00:00")

    maybe_schedule_revocation(request, account, "AdminPermissions")

    assert mock_create.call_args.kwargs["execute_at"] == granted_at + timedelta(hours=12)


@patch("src.services.revocation.create_revocation_schedule")
def test_immediate_flow_without_granted_at_keeps_duration_based_scheduling(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    request = _make_request()
    request.status = "executed"
    assert request.granted_at is None
    account = _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 12})
    mock_create.return_value = ("arn:schedule", "2026-07-14T08:00:00+00:00")

    maybe_schedule_revocation(request, account, "AdminPermissions")

    assert mock_create.call_args.kwargs["execute_at"] is None


@patch("src.services.revocation.create_revocation_schedule")
def test_legacy_durable_request_uses_status_updated_at_as_grant_fallback(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    status_updated_at = datetime(2026, 7, 13, 8, 30, tzinfo=timezone.utc)
    request = _make_request()
    request.status = "finalizing"
    request.status_updated_at = status_updated_at.isoformat()
    account = _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 12})
    mock_create.return_value = ("arn:schedule", "2026-07-13T20:30:00+00:00")

    maybe_schedule_revocation(request, account, "AdminPermissions")

    assert mock_create.call_args.kwargs["execute_at"] == (status_updated_at + timedelta(hours=12))


@patch("src.services.revocation.create_revocation_schedule")
@pytest.mark.parametrize(
    ("granted_at", "status_updated_at"),
    [
        (None, None),
        ("not-a-timestamp", "also-not-a-timestamp"),
    ],
)
def test_legacy_durable_request_without_timestamps_uses_immediate_safe_deadline(
    mock_create,
    granted_at,
    status_updated_at,
):
    from src.services.revocation import maybe_schedule_revocation

    request = _make_request()
    request.status = "granted"
    request.granted_at = granted_at
    request.status_updated_at = status_updated_at
    account = _make_account({"name": "AdminPermissions", "time_limited": True, "duration_hours": 12})
    mock_create.return_value = ("arn:schedule", "2026-07-13T10:01:00+00:00")
    before = datetime.now(timezone.utc)

    maybe_schedule_revocation(request, account, "AdminPermissions")

    after = datetime.now(timezone.utc)
    execute_at = mock_create.call_args.kwargs["execute_at"]
    assert before <= execute_at <= after


@patch("src.services.revocation.create_revocation_schedule")
def test_dynamodb_decimal_integer_duration_is_normalized(mock_create):
    from src.services.revocation import maybe_schedule_revocation

    request = _make_request()
    account = _make_account(
        {
            "name": "AdminPermissions",
            "time_limited": True,
            "duration_hours": Decimal("12"),
        }
    )
    mock_create.return_value = ("arn:schedule", "2026-07-14T08:00:00+00:00")

    maybe_schedule_revocation(request, account, "AdminPermissions")

    assert mock_create.call_args.kwargs["duration_hours"] == 12
    assert isinstance(mock_create.call_args.kwargs["duration_hours"], int)
