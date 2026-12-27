"""AWSProvider.in_progress_deletions_for_account: the drain's read (Plan 2 Task 5c, G2).

``sso-admin list_account_assignment_deletion_status`` lists the in-progress deletions of the WHOLE Identity Center
instance and says nothing about their account, so each one is described and kept only when its ``TargetId`` is the
account being activated. A botocore ``Stubber`` validates every request against the real service model.
"""

import boto3
import pytest
from botocore.stub import Stubber

from src.core.provider_registry import get
from src.services.providers.aws import AWSProvider
from src.services.providers.errors import ProviderCredentialsMissing, ProviderOperationFailed

INSTANCE = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
ACCOUNT = "111122223333"
OTHER = "999988887777"


def rid(number: int) -> str:
    """A request id has the shape of a real one: Identity Center issues 36-character UUIDs."""
    return f"00000000-0000-0000-0000-{number:012d}"


@pytest.fixture
def sso(monkeypatch):
    client = boto3.client("sso-admin", region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    provider = AWSProvider(get("aws"))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: INSTANCE)
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: client)
    with Stubber(client) as stubber:
        yield provider, stubber


def _list(stubber, ids, *, next_token=None, token=None):
    request = {"InstanceArn": INSTANCE, "Filter": {"Status": "IN_PROGRESS"}, "MaxResults": 100}
    if token:
        request["NextToken"] = token
    response = {"AccountAssignmentsDeletionStatus": [{"Status": "IN_PROGRESS", "RequestId": i} for i in ids]}
    if next_token:
        response["NextToken"] = next_token
    stubber.add_response("list_account_assignment_deletion_status", response, request)


def _describe(stubber, request_id, *, target, status="IN_PROGRESS"):
    stubber.add_response(
        "describe_account_assignment_deletion_status",
        {"AccountAssignmentDeletionStatus": {"Status": status, "RequestId": request_id, "TargetId": target}},
        {"InstanceArn": INSTANCE, "AccountAssignmentDeletionRequestId": request_id},
    )


def test_drain_keeps_only_deletions_targeting_this_account(sso):
    provider, stubber = sso
    _list(stubber, [rid(1), rid(2), rid(3)])
    _describe(stubber, rid(1), target=OTHER)
    _describe(stubber, rid(2), target=ACCOUNT)
    _describe(stubber, rid(3), target=OTHER)

    assert provider.in_progress_deletions_for_account(ACCOUNT) == [rid(2)]
    stubber.assert_no_pending_responses()


def test_no_deletion_in_progress_is_an_empty_list_and_describes_nothing(sso):
    provider, stubber = sso
    _list(stubber, [])

    assert provider.in_progress_deletions_for_account(ACCOUNT) == []


def test_every_page_is_read_to_the_end(sso):
    provider, stubber = sso
    _list(stubber, [rid(1)], next_token="page-2")
    _describe(stubber, rid(1), target=OTHER)
    _list(stubber, [rid(2)], token="page-2")
    _describe(stubber, rid(2), target=ACCOUNT)

    assert provider.in_progress_deletions_for_account(ACCOUNT) == [rid(2)]
    stubber.assert_no_pending_responses()


def test_a_deletion_that_finished_between_the_list_and_the_describe_is_not_in_progress(sso):
    provider, stubber = sso
    _list(stubber, [rid(1), rid(2)])
    _describe(stubber, rid(1), target=ACCOUNT, status="SUCCEEDED")
    _describe(stubber, rid(2), target=ACCOUNT, status="IN_PROGRESS")

    assert provider.in_progress_deletions_for_account(ACCOUNT) == [rid(2)]


def test_a_request_id_that_no_longer_exists_is_not_in_progress(sso):
    provider, stubber = sso
    _list(stubber, [rid(1)])
    stubber.add_client_error(
        "describe_account_assignment_deletion_status", service_error_code="ResourceNotFoundException"
    )

    assert provider.in_progress_deletions_for_account(ACCOUNT) == []


def test_a_denied_list_call_raises_so_activation_never_opens_unproven(sso):
    provider, stubber = sso
    stubber.add_client_error("list_account_assignment_deletion_status", service_error_code="AccessDeniedException")

    with pytest.raises(ProviderOperationFailed) as caught:
        provider.in_progress_deletions_for_account(ACCOUNT)

    assert caught.value.error_code == "AccessDeniedException"


def test_a_failed_describe_raises(sso):
    provider, stubber = sso
    _list(stubber, [rid(1)])
    stubber.add_client_error("describe_account_assignment_deletion_status", service_error_code="ThrottlingException")

    with pytest.raises(ProviderOperationFailed):
        provider.in_progress_deletions_for_account(ACCOUNT)


def test_a_cycling_next_token_is_bounded_and_raises(sso):
    from src.services.providers import aws

    provider, stubber = sso
    for index in range(aws._MAX_ASSIGNMENT_PAGES):
        _list(stubber, [], next_token="again", token=None if index == 0 else "again")

    with pytest.raises(ProviderOperationFailed):
        provider.in_progress_deletions_for_account(ACCOUNT)


def test_a_missing_sso_instance_is_a_credentials_error(monkeypatch):
    provider = AWSProvider(get("aws"))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: None)

    with pytest.raises(ProviderCredentialsMissing):
        provider.in_progress_deletions_for_account(ACCOUNT)
