"""An API, web or MCP request is filed for the Slack account that carries the signed-in address, or not at all."""

from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from src.core import requests as core_requests
from src.core import slack_identity
from src.core.errors import PolicyViolation
from src.models.request import AccessRequest
from src.services import dynamo, submission_delivery

ADDRESS = "sam@acme.example"
PROFILES = {"U_OLD": "sam.smith@acme.example", "U_NEW": "Sam@acme.example"}


def _slack(owner="U_NEW"):
    client = MagicMock()
    client.users_info.side_effect = lambda user: {"user": {"profile": {"email": PROFILES[user]}}}
    client.users_lookupByEmail.return_value = {"user": {"id": owner}}
    return client


def _provisional(address=ADDRESS):
    return core_requests.build_provisional(
        request_id="r-1",
        submission_identity="i-1",
        slack_user_id="U_OLD",
        provider="aws",
        account_id="111",
        role="ReadOnly",
        justification="j",
        source="api",
        requester_address=address,
    )


def test_the_address_is_stored_and_survives_a_reload():
    assert AccessRequest.from_item(_provisional().to_item()).requester_address == ADDRESS


def _resolve(client, request):
    """Run the snapshot up to the eligibility check, returning who it was evaluated for."""
    seen = []

    def stop(email, *_args):
        seen.append(email)
        raise RuntimeError("far enough")

    with (
        patch.object(submission_delivery, "get_account", return_value={"account_id": "111", "account_name": "A"}),
        patch.object(submission_delivery, "validate_role_policy", return_value={}),
        patch.object(submission_delivery, "check_eligibility", side_effect=stop),
        patch("src.core.slack_identity.get_cached_slack_user_id", return_value="U_OLD") as cached,
        patch("src.core.slack_identity.put_cached_slack_user_id") as put,
    ):
        with pytest.raises(RuntimeError, match="far enough"):
            submission_delivery._resolve_submission_snapshot(client, request)
    cached.assert_not_called()
    return seen, put


def test_a_stale_stored_match_is_looked_up_again():
    seen, put = _resolve(_slack(), _provisional())

    assert seen == ["Sam@acme.example"]
    put.assert_called_once_with(ADDRESS, "U_NEW")


def test_a_row_without_the_address_behaves_as_before():
    client = _slack()

    seen, _put = _resolve(client, _provisional(address=None))

    assert seen == ["sam.smith@acme.example"]
    client.users_lookupByEmail.assert_not_called()


def test_an_address_that_still_differs_is_refused():
    with (
        patch.object(submission_delivery, "get_account", return_value={"account_id": "111", "account_name": "A"}),
        patch.object(submission_delivery, "validate_role_policy", return_value={}),
        patch("src.core.slack_identity.put_cached_slack_user_id"),
    ):
        with pytest.raises(submission_delivery._SubmissionInitializationRejected) as refused:
            submission_delivery._resolve_submission_snapshot(_slack(owner="U_OLD"), _provisional())

    assert refused.value.reason_code == "requester_address_mismatch"


@pytest.mark.parametrize(
    "stored, owner, expected",
    [("U_OLD", "U_NEW", "U_NEW"), ("U_NEW", "U_NEW", "U_NEW"), ("U_OLD", "U_OLD", None)],
    ids=["stale-match", "current-match", "still-differs"],
)
def test_a_caller_can_require_the_account_to_carry_the_address(stored, owner, expected):
    with (
        patch.object(slack_identity, "get_cached_slack_user_id", return_value=stored),
        patch.object(slack_identity, "put_cached_slack_user_id"),
    ):
        if expected is None:
            with pytest.raises(PolicyViolation):
                slack_identity.resolve_slack_user_id(ADDRESS, client=_slack(owner), require_profile_address=True)
        else:
            resolved = slack_identity.resolve_slack_user_id(ADDRESS, client=_slack(owner), require_profile_address=True)
            assert resolved == expected


def test_initialization_moves_the_row_to_the_matched_account(monkeypatch):
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.create_table(
            TableName="requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)
        monkeypatch.setattr(dynamo, "get_table_name", lambda _name: "requests")
        provisional = _provisional()
        dynamo.create_or_get_submission_request(provisional)

        stored = dynamo.initialize_submission_request(
            provisional,
            user_email="Sam@acme.example",
            account_name="A",
            approval_channel="C1",
            admin_user_ids=[],
            slack_user_id="U_NEW",
        )

    assert (stored.slack_user_id, stored.submission_requester_target) == ("U_NEW", "U_NEW")


@pytest.mark.parametrize("given_id, expected", [(None, ADDRESS), ("U_SLACK", None)])
def test_only_requests_named_by_address_record_it(given_id, expected):
    with (
        patch.object(core_requests, "require_provider_enabled"),
        patch.object(core_requests, "check_eligibility"),
        patch.object(core_requests, "require_sandbox_access_allowed"),
        patch.object(core_requests, "pending_request_for_account", return_value=None),
        patch.object(core_requests, "recent_identical_request", return_value=None),
        patch.object(core_requests, "resolve_slack_user_id", return_value="U_OLD"),
        patch.object(core_requests, "begin_submission", side_effect=RuntimeError("far enough")) as begin,
    ):
        with pytest.raises(RuntimeError, match="far enough"):
            core_requests.create_request(
                requester_email=" Sam@acme.example ",
                provider="aws",
                account_id="111",
                role="ReadOnly",
                justification="j",
                source="api",
                idempotency_token="t-1",
                client=MagicMock(),
                slack_user_id=given_id,
            )

    assert begin.call_args.kwargs["requester_address"] == expected
