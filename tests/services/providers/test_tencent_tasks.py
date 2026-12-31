"""Tencent assignment changes are tasks: the outcome comes from GetTaskStatus, not from the accepted call."""

from unittest.mock import MagicMock, patch

import pytest
from tencentcloud.organization.v20210331 import models as org_models

from src.services.providers.tencent import TencentProvider

SNAPSHOT = {"provider_principal_id": "u-1", "provider_permission_id": "rc-1"}


def _status(value):
    response = org_models.GetTaskStatusResponse()
    response._deserialize({"TaskStatus": {"Status": value, "TaskId": "t-1", "FailureReason": "secret detail"}})
    return response


def _client(status):
    client = MagicMock()
    create = org_models.CreateRoleAssignmentResponse()
    create._deserialize({"Tasks": [{"TaskId": "t-1", "Status": "InProgress"}]})
    delete = org_models.DeleteRoleAssignmentResponse()
    delete._deserialize({"Task": {"TaskId": "t-1", "Status": "InProgress"}})
    client.CreateRoleAssignment.return_value = create
    client.DeleteRoleAssignment.return_value = delete
    client.GetTaskStatus.return_value = _status(status)
    return client


@pytest.fixture
def provider():
    instance = TencentProvider()
    with (
        patch.object(instance, "_get_zone_id", return_value="z-1"),
        patch("src.services.providers.tencent.POLL_INTERVAL_SECONDS", 0),
        patch("src.services.providers.tencent.POLL_TIMEOUT_SECONDS", 0.01),
    ):
        yield instance


@pytest.mark.parametrize("status, expected", [("Success", "success"), ("Failed", "failure"), ("InProgress", "pending")])
def test_assignment_follows_the_task(provider, status, expected):
    with patch.object(provider, "_get_org_client", return_value=_client(status)):
        result = provider.assign_role("a@example.com", "100000000001", "Admin", **SNAPSHOT)
        checked = provider.check_role_assignment("t-1")

    assert (result["status"], result["success"]) == (expected, expected == "success")
    assert (checked["status"], checked["success"]) == (expected, expected == "success")
    assert result["operation_id"] == checked["operation_id"] == "t-1"
    assert "secret detail" not in str(result)


@pytest.mark.parametrize(
    "status, success, error_code",
    [("Success", True, None), ("Failed", False, "DeletionFailed"), ("InProgress", False, "DeletionPending")],
)
def test_removal_follows_the_task(provider, status, success, error_code):
    with patch.object(provider, "_get_org_client", return_value=_client(status)):
        result = provider.revoke_role("a@example.com", "100000000001", "Admin", **SNAPSHOT)

    assert result["success"] is success
    assert result.get("error_code") == error_code


def test_unreadable_task_status_stays_pending(provider):
    client = _client("Success")
    client.GetTaskStatus.side_effect = RuntimeError("timeout")
    with patch.object(provider, "_get_org_client", return_value=client):
        assert provider.revoke_role("a@example.com", "100000000001", "Admin", **SNAPSHOT)["success"] is False
        assert provider.check_role_assignment("t-1")["status"] == "pending"


def test_removal_without_a_task_is_not_confirmed(provider):
    client = _client("Success")
    client.DeleteRoleAssignment.return_value = org_models.DeleteRoleAssignmentResponse()
    with patch.object(provider, "_get_org_client", return_value=client):
        assert provider.revoke_role("a@example.com", "100000000001", "Admin", **SNAPSHOT)["success"] is False
