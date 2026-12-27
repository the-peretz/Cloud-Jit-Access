"""create_request (console) -> the seam, over a real moto by_status GSI.

Catches the pre-emption trap (threat-model case 30a): a replacement that lived
only in create_request would be rejected by the seam's own guard. Also pins
both race orders against approve's real claim_request_processing."""

from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from src.api.principal import principal_from_oauth_token_record
from src.core.errors import PolicyViolation
from src.core.policies import RuleDecision
from src.models.request import AccessRequest

REQUESTER = "dana@acme.example"
ACCOUNT_ID = "900000001003"
ACCOUNT = {
    "account_id": ACCOUNT_ID,
    "account_name": "prod",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}


@pytest.fixture
def table():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "by_status",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        with patch("src.core.requests.query_requests_by_status", dynamo.query_requests_by_status):
            yield boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
        dynamo.reset_dynamodb()


def _bot_row(table):
    record = AccessRequest.create(
        user_email=REQUESTER,
        slack_user_id="U01ABCDEFGH",
        account_id=ACCOUNT_ID,
        cloud_provider="aws",
        permission="ReadOnly",
        justification="renewal bot",
        request_id="req-bot",
        source="mcp",
    )
    record.created_at = "2026-09-06T11:02:00+00:00"
    record.approval_message_refs = [{"channel": "C01ABCDEFGH", "ts": "1.1", "kind": "approval"}]
    table.put_item(Item=record.to_item())


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": REQUESTER}}}


def _console_create(presenter):
    from src.core.requests import create_request

    principal = principal_from_oauth_token_record({"email": REQUESTER, "first_party": True}, admin_emails=[])
    with (
        patch("src.core.requests.check_eligibility"),
        patch("src.services.submission_delivery.check_eligibility"),
        patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
        patch(
            "src.services.submission_delivery.evaluate_request", return_value=RuleDecision(action="allow", rule_id=None)
        ),
        patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
        patch(
            "src.services.submission_delivery.deliver_submission_notifications",
            side_effect=lambda c, r, owner_id=None: r,
        ),
        patch("src.core.requests.route_approval", side_effect=lambda c, r: r),
        patch("src.core.audit.emit"),
        patch("src.core.request_replacement.send_request_replaced"),
        patch("src.services.approval_presenter.stored_copies_presenter", return_value=presenter),
    ):
        return create_request(
            requester_email=REQUESTER,
            provider="aws",
            account_id=ACCOUNT_ID,
            role="ReadOnly",
            justification="renewing by hand",
            source="web",
            idempotency_token="tok-1",
            client=_Client(),
            slack_user_id="U01ABCDEFGH",
            actor=principal.actor,
            actor_type=principal.actor_type,
        )


def _get(request_id):
    from src.services.dynamo import get_access_request

    return get_access_request(request_id, consistent=True)


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
def test_a_console_request_replaces_the_bots_pending_request(table, replace_flag_state):
    _bot_row(table)
    presenter = MagicMock()
    created = _console_create(presenter)
    assert created.status == "pending" and created.self_submitted is True
    old = _get("req-bot")
    assert old.status == "denied" and old.replaced_by_request_id == created.request_id
    presenter.sync_copies.assert_called_once()
    assert presenter.sync_copies.call_args.args[0].approval_message_refs  # ALL_NEW carried the refs


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
def test_a_stale_approve_click_after_the_replacement_grants_nothing(table, replace_flag_state):
    """Replace-first order: approve's own fence refuses (case 'stale Approve')."""
    from src.services.dynamo import claim_request_processing

    _bot_row(table)
    _console_create(MagicMock())
    assert claim_request_processing("req-bot", approver_id="U09ADMIN123", attempt_id="a1", lease_seconds=600) is False
    assert _get("req-bot").status == "denied"


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
def test_an_admin_claim_landing_first_wins_and_the_console_request_is_rejected(table, replace_flag_state):
    """Approve-first order, forced deterministically: the claim lands between
    create_request's classification and the seam's write."""
    from src.services import dynamo

    _bot_row(table)
    real_write = dynamo.replace_pending_request_row

    def claim_then_write(request_id, *, replaced_by_request_id):
        assert dynamo.claim_request_processing(
            request_id, approver_id="U09ADMIN123", attempt_id="a1", lease_seconds=600
        )
        return real_write(request_id, replaced_by_request_id=replaced_by_request_id)

    with patch("src.core.request_replacement.replace_pending_request_row", claim_then_write):
        created = _console_create(MagicMock())
    assert created.status == "rejected"
    assert _get("req-bot").status == "processing"
    assert _get("req-bot").replaced_by_request_id is None


@pytest.mark.parametrize("replace_flag_state", ["never_enabled"], indirect=True)
def test_flag_off_is_a_zero_write_refusal(table, replace_flag_state):
    _bot_row(table)
    with pytest.raises(PolicyViolation, match="req-bot"):
        _console_create(MagicMock())
    assert _get("req-bot").status == "pending"
    assert table.scan()["Count"] == 1  # test-only read of a moto table: nothing new was written
