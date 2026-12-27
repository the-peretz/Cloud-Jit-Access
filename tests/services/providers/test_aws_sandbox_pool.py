"""AWSProvider calls the sandbox safety layer needs: pool listing and raw IDC assignments."""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.services.providers.errors import ProviderOperationFailed

INSTANCE_ARN = "arn:aws:sso:::instance/ssoins-1"
ACCOUNT = "123456789012"


def _make_provider():
    from src.services.providers import get_provider

    return get_provider("aws")


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "op")


@pytest.fixture(autouse=True)
def _reset_client_cache():
    from src.services.providers import aws

    aws._reset_clients()
    yield
    aws._reset_clients()


def _config(mock_config):
    mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_list_pool_account_ids_walks_child_ous_and_pages(mock_get_client, mock_config):
    _config(mock_config)
    org = MagicMock()
    mock_get_client.return_value = org
    children = {"ou-root": [{"Id": "ou-a"}], "ou-a": []}
    org.list_children.side_effect = lambda **kw: {"Children": children[kw["ParentId"]]}

    def accounts(**kw):
        if kw["ParentId"] == "ou-root" and "NextToken" not in kw:
            return {"Accounts": [{"Id": "111"}], "NextToken": "t"}
        if kw["ParentId"] == "ou-root":
            return {"Accounts": [{"Id": "222"}]}
        return {"Accounts": [{"Id": "333"}]}

    org.list_accounts_for_parent.side_effect = accounts

    assert _make_provider().list_pool_account_ids("ou-root") == frozenset({"111", "222", "333"})
    assert all(c.kwargs["ChildType"] == "ORGANIZATIONAL_UNIT" for c in org.list_children.call_args_list)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_list_pool_account_ids_raises_instead_of_partial_result(mock_get_client, mock_config):
    _config(mock_config)
    org = MagicMock()
    mock_get_client.return_value = org
    org.list_children.side_effect = lambda **kw: {"Children": [{"Id": "ou-a"}] if kw["ParentId"] == "ou-root" else []}

    def accounts(**kw):
        if kw["ParentId"] == "ou-a":
            raise _client_error("TooManyRequestsException")
        return {"Accounts": [{"Id": "111"}]}

    org.list_accounts_for_parent.side_effect = accounts

    with pytest.raises(ProviderOperationFailed):
        _make_provider().list_pool_account_ids("ou-root")


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_list_account_assignments_all_covers_every_provisioned_permission_set(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.list_permission_sets_provisioned_to_account.return_value = {"PermissionSets": ["arn:ps/a", "arn:ps/b"]}
    by_ps = {
        "arn:ps/a": [{"PrincipalType": "USER", "PrincipalId": "u1"}],
        "arn:ps/b": [{"PrincipalType": "GROUP", "PrincipalId": "g1"}],
    }
    sso.list_account_assignments.side_effect = lambda **kw: {"AccountAssignments": by_ps[kw["PermissionSetArn"]]}

    assert _make_provider().list_account_assignments_all(ACCOUNT) == [
        {"permission_set_arn": "arn:ps/a", "principal_type": "USER", "principal_id": "u1"},
        {"permission_set_arn": "arn:ps/b", "principal_type": "GROUP", "principal_id": "g1"},
    ]


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_list_account_assignments_all_raises_on_error(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.list_permission_sets_provisioned_to_account.side_effect = _client_error("AccessDeniedException")

    with pytest.raises(ProviderOperationFailed):
        _make_provider().list_account_assignments_all(ACCOUNT)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_list_account_assignments_all_raises_when_page_budget_exhausted(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.list_permission_sets_provisioned_to_account.return_value = {"PermissionSets": ["arn:ps/a"]}
    sso.list_account_assignments.return_value = {"AccountAssignments": [], "NextToken": "forever"}

    with pytest.raises(ProviderOperationFailed):
        _make_provider().list_account_assignments_all(ACCOUNT)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_delete_account_assignment_raw_returns_request_id(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.delete_account_assignment.return_value = {"AccountAssignmentDeletionStatus": {"RequestId": "req-1"}}

    result = _make_provider().delete_account_assignment_raw(ACCOUNT, "arn:ps/a", "GROUP", "g1")

    assert result == {"success": True, "error": None, "request_id": "req-1"}
    sso.delete_account_assignment.assert_called_once_with(
        InstanceArn=INSTANCE_ARN,
        TargetId=ACCOUNT,
        TargetType="AWS_ACCOUNT",
        PermissionSetArn="arn:ps/a",
        PrincipalType="GROUP",
        PrincipalId="g1",
    )


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_delete_account_assignment_raw_treats_not_found_as_success(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.delete_account_assignment.side_effect = _client_error("ResourceNotFoundException")

    assert _make_provider().delete_account_assignment_raw(ACCOUNT, "arn:ps/a", "USER", "u1") == {
        "success": True,
        "error": None,
        "request_id": None,
    }


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_delete_account_assignment_raw_reports_other_errors(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.delete_account_assignment.side_effect = _client_error("AccessDeniedException")

    result = _make_provider().delete_account_assignment_raw(ACCOUNT, "arn:ps/a", "USER", "u1")

    assert result["success"] is False and "AccessDeniedException" in result["error"]
    assert result["request_id"] is None


def _status(value):
    return {"AccountAssignmentDeletionStatus": {"Status": value}}


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_wait_assignment_deletion_true_on_succeeded_false_on_failed_and_timeout(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    provider = _make_provider()
    sleeps = []

    sso.describe_account_assignment_deletion_status.side_effect = [_status("IN_PROGRESS"), _status("SUCCEEDED")]
    assert provider.wait_assignment_deletion("req-1", sleep=sleeps.append) is True
    assert sleeps == [2]
    sso.describe_account_assignment_deletion_status.assert_called_with(
        InstanceArn=INSTANCE_ARN, AccountAssignmentDeletionRequestId="req-1"
    )

    sso.describe_account_assignment_deletion_status.side_effect = [_status("FAILED")]
    assert provider.wait_assignment_deletion("req-2", sleep=sleeps.append) is False

    sso.describe_account_assignment_deletion_status.side_effect = None
    sso.describe_account_assignment_deletion_status.return_value = _status("IN_PROGRESS")
    sleeps.clear()
    assert provider.wait_assignment_deletion("req-3", timeout_seconds=6, sleep=sleeps.append) is False
    assert sum(sleeps) >= 6


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_wait_assignment_deletion_raises_on_api_error(mock_get_client, mock_config):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.describe_account_assignment_deletion_status.side_effect = _client_error("ThrottlingException")

    with pytest.raises(ProviderOperationFailed):
        _make_provider().wait_assignment_deletion("req-1", sleep=lambda s: None)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_account_has_pool_tag(mock_get_client, mock_config):
    _config(mock_config)
    org = MagicMock()
    mock_get_client.return_value = org
    provider = _make_provider()

    org.list_tags_for_resource.side_effect = [
        {"Tags": [{"Key": "team", "Value": "x"}], "NextToken": "t"},
        {"Tags": [{"Key": "sandbox-pool", "Value": ""}]},
    ]
    assert provider.account_has_pool_tag(ACCOUNT) is True

    org.list_tags_for_resource.side_effect = [{"Tags": [{"Key": "team", "Value": "x"}]}]
    assert provider.account_has_pool_tag(ACCOUNT) is False

    org.list_tags_for_resource.side_effect = _client_error("AccessDeniedException")
    with pytest.raises(ProviderOperationFailed):
        provider.account_has_pool_tag(ACCOUNT)


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_wait_assignment_deletion_stops_at_a_real_deadline(mock_get_client, mock_config):
    """The caller's monotonic deadline bounds the wait even when the injected sleeps add up to little."""
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.describe_account_assignment_deletion_status.return_value = _status("IN_PROGRESS")
    now = [100.0]
    sleeps = []

    def tick(seconds):
        sleeps.append(seconds)
        now[0] += 40  # real time passes faster than the nominal 2 s

    result = _make_provider().wait_assignment_deletion(
        "req-1", sleep=tick, deadline=190.0, clock=lambda: now[0], timeout_seconds=600
    )

    assert result is False
    assert len(sleeps) == 3


@patch("src.services.providers.aws.get_config_value")
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_wait_assignment_deletion_with_an_expired_deadline_still_reports_a_finished_deletion(
    mock_get_client, mock_config
):
    _config(mock_config)
    sso = MagicMock()
    mock_get_client.return_value = sso
    sso.describe_account_assignment_deletion_status.return_value = _status("SUCCEEDED")

    assert _make_provider().wait_assignment_deletion("req-1", deadline=0.0, clock=lambda: 10.0) is True
