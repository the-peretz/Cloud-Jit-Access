"""Regression for the 2026-09-30 double-revoke: an earlier row's scheduled
expiry must not delete the assignment a later approved row still covers.

Moto-backed with the REAL by_status GSI and the REAL fenced expiry write; only
the provider, Slack and the clock are faked. Expiries are 1 h vs 12 h apart,
not the 4 s of the incident, so a test that passes cannot be an artefact of
two near-simultaneous fires.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

import src.app_revoke as revoke_module
from src.core import grant_coverage
from src.models.request import AccessRequest
from src.services import dynamo

T0 = datetime(2026, 9, 30, 8, 0, tzinfo=timezone.utc)
EMAIL = "joel@acme.example"
ACCOUNT = "900000001003"
PERMISSION = "DevAdministratorAccess"
PRINCIPAL = "906715b2a4-principal"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1/ps-devadmin"


def _approved(request_id, *, created_at, hours, status="approved"):
    return AccessRequest(
        request_id=request_id,
        user_email=EMAIL,
        slack_user_id="U0JOEL",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission=PERMISSION,
        justification="regression",
        status=status,
        created_at=created_at.isoformat(),
        approved_duration_hours=hours,
        expires_at=(created_at + timedelta(hours=hours)).replace(microsecond=0).isoformat(),
        scheduler_arn=f"arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access/revoke-{request_id}",
        scheduler_name=f"revoke-{request_id}",
        provider_principal_id=PRINCIPAL,
        provider_permission_id=PERMISSION_SET,
    )


def _event(row):
    return {
        "request_id": row.request_id,
        "account_id": row.account_id,
        "user_email": row.user_email,
        "role_name": row.permission,
        "cloud_provider": row.cloud_provider,
        "duration_hours": row.approved_duration_hours,
        "schedule_name": row.scheduler_name,
        "expires_at": row.expires_at,
        "provider_principal_id": row.provider_principal_id,
        "provider_permission_id": row.provider_permission_id,
    }


def _stored_status(request_id):
    return dynamo.get_access_request(request_id, consistent=True).status


@pytest.fixture
def harness(moto_access_requests_table):
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    slack = MagicMock()
    with (
        patch(
            "src.core.grant_coverage.query_requests_by_status_created_after",
            dynamo.query_requests_by_status_created_after,
        ),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke._get_slack_client", return_value=slack),
        patch(
            "src.core.grants.get_account",
            return_value={"account_id": ACCOUNT, "account_name": "dev", "cloud_provider": "aws"},
        ),
        patch("src.core.audit.emit") as emit,
    ):
        yield {"table": moto_access_requests_table, "provider": provider, "slack": slack, "emit": emit}


def _seed(harness, *rows):
    for row in rows:
        harness["table"].put_item(Item=row.to_item())


def _fire(row, *, at):
    with patch.object(grant_coverage, "_utc_now", return_value=at):
        return revoke_module.lambda_handler(_event(row), {})


def _expired_details(emit, request_id):
    calls = [c for c in emit.call_args_list if c.args[0] == "grant.expired" and c.kwargs["request_id"] == request_id]
    assert len(calls) == 1
    return calls[0].kwargs["details"]


@pytest.mark.parametrize(
    "older_hours,newer_hours",
    [(1, 12), (12, 1)],
    ids=["newer-row-lasts-longer", "older-row-lasts-longer"],
)
def test_the_first_expiry_keeps_the_assignment_and_the_last_one_deletes_it(harness, older_hours, newer_hours):
    older = _approved("req-older", created_at=T0, hours=older_hours)
    newer = _approved("req-newer", created_at=T0 + timedelta(minutes=50), hours=newer_hours)
    _seed(harness, older, newer)
    first, last = sorted((older, newer), key=lambda row: row.expires_at)
    assert datetime.fromisoformat(last.expires_at) - datetime.fromisoformat(first.expires_at) >= timedelta(hours=10)

    result = _fire(first, at=datetime.fromisoformat(first.expires_at))

    harness["provider"].revoke_role.assert_not_called()
    assert result == {"statusCode": 200, "body": "covered"}
    assert _stored_status(first.request_id) == "expired"
    assert _stored_status(last.request_id) == "approved"
    details = _expired_details(harness["emit"], first.request_id)
    assert details["provider_revoke"] == "skipped_covered"
    assert details["covered_by_request_id"] == last.request_id
    harness["slack"].chat_postMessage.assert_not_called()

    result = _fire(last, at=datetime.fromisoformat(last.expires_at))

    harness["provider"].revoke_role.assert_called_once_with(
        EMAIL,
        ACCOUNT,
        PERMISSION,
        provider_principal_id=PRINCIPAL,
        provider_permission_id=PERMISSION_SET,
    )
    assert result == {"statusCode": 200, "body": "ok"}
    assert _stored_status(last.request_id) == "expired"
    assert "provider_revoke" not in _expired_details(harness["emit"], last.request_id)
    harness["slack"].chat_postMessage.assert_called_once()


@pytest.mark.parametrize("status", ["revoked", "expired", "denied", "failed"])
def test_a_later_row_that_already_ended_does_not_cover(harness, status):
    earlier = _approved("req-earlier", created_at=T0, hours=1)
    ended = _approved("req-ended", created_at=T0 + timedelta(minutes=50), hours=12, status=status)
    _seed(harness, earlier, ended)

    result = _fire(earlier, at=datetime.fromisoformat(earlier.expires_at))

    harness["provider"].revoke_role.assert_called_once()
    assert result["body"] == "ok"
    assert _stored_status("req-earlier") == "expired"


def test_equal_expiries_both_delete(harness):
    first = _approved("req-a", created_at=T0, hours=12)
    second = _approved("req-b", created_at=T0, hours=12)
    _seed(harness, first, second)

    _fire(first, at=datetime.fromisoformat(first.expires_at))
    _fire(second, at=datetime.fromisoformat(second.expires_at))

    assert harness["provider"].revoke_role.call_count == 2


def test_an_early_admin_revoke_of_the_later_row_lets_the_earlier_expiry_delete(harness):
    from src.core.grants import revoke

    earlier = _approved("req-earlier", created_at=T0, hours=1)
    later = _approved("req-later", created_at=T0 + timedelta(minutes=50), hours=12)
    _seed(harness, earlier, later)
    admin_provider = MagicMock()
    admin_provider.revoke_role.return_value = {"success": True}

    with (
        patch("src.core.grants.get_provider", return_value=admin_provider),
        patch("src.core.grants.cancel_revocation_schedule"),
    ):
        revoke("req-later", "U0ADMIN", "web", client=MagicMock())
    admin_provider.revoke_role.assert_called_once()  # explicit intent still deletes

    _fire(earlier, at=datetime.fromisoformat(earlier.expires_at))

    harness["provider"].revoke_role.assert_called_once()
    assert _stored_status("req-earlier") == "expired"


def test_a_manual_revoke_still_deletes_while_a_later_grant_covers(harness):
    """Behaviour preserved (passes before AND after this change): explicit
    removal never consults coverage."""
    from src.core.grants import revoke

    earlier = _approved("req-earlier", created_at=T0, hours=1)
    later = _approved("req-later", created_at=T0 + timedelta(minutes=50), hours=12)
    _seed(harness, earlier, later)
    admin_provider = MagicMock()
    admin_provider.revoke_role.return_value = {"success": True}

    with (
        patch("src.core.grants.get_provider", return_value=admin_provider),
        patch("src.core.grants.cancel_revocation_schedule"),
        patch.object(grant_coverage, "_utc_now", return_value=T0 + timedelta(minutes=55)),
    ):
        revoke("req-earlier", "U0ADMIN", "slack", client=MagicMock())

    admin_provider.revoke_role.assert_called_once()
    assert _stored_status("req-earlier") == "revoked"


def test_a_coverage_query_failure_deletes_as_before_after_one_attempt(harness):
    earlier = _approved("req-earlier", created_at=T0, hours=1)
    later = _approved("req-later", created_at=T0 + timedelta(minutes=50), hours=12)
    _seed(harness, earlier, later)
    throttled = ClientError({"Error": {"Code": "ProvisionedThroughputExceededException"}}, "Query")

    with patch("src.core.grant_coverage.query_requests_by_status_created_after", side_effect=throttled) as query:
        result = _fire(earlier, at=datetime.fromisoformat(earlier.expires_at))

    assert query.call_count == 1
    harness["provider"].revoke_role.assert_called_once()
    assert result["body"] == "ok"


def test_a_covered_grant_pending_row_hands_off_without_deleting(harness):
    pending = _approved("req-pending", created_at=T0, hours=1, status="grant_pending")
    pending.processing_attempt_id = "attempt-1"
    pending.provider_operation_id = "op-1"
    pending.reconciliation_generation = 0
    later = _approved("req-later", created_at=T0 + timedelta(minutes=50), hours=12)
    _seed(harness, pending, later)

    with patch("src.app_revoke.enqueue_grant_reconciliation") as enqueue:
        result = _fire(pending, at=datetime.fromisoformat(pending.expires_at))

    harness["provider"].revoke_role.assert_not_called()
    assert result == {"statusCode": 202, "body": "pending_reconciliation"}
    enqueue.assert_called_once_with("req-pending", expected_generation=0)
