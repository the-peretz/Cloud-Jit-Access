"""Observation-only log lines that give the dark absent-code revoke flags their evidence.

The revoke outcome must be identical in both flag states; only a log line is added.
"""

import logging
from types import SimpleNamespace

import pytest
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

from src.services.providers.alicloud import AlicloudProvider
from src.services.providers.tencent import TencentProvider

TENCENT_FLAG = "FLAG_REVOKE_TENCENT_ABSENT_CODES"
ALICLOUD_FLAG = "FLAG_REVOKE_ALICLOUD_EXACT_ABSENT_CODES"
TENCENT_CODES = ["ResourceNotFound.RoleConfigurationAuthorizationNotFound", "ResourceNotFound.UserNotExist"]
ARGS = ("person@example.com", "123", "ReadOnly")
IDS = {"provider_principal_id": "u", "provider_permission_id": "p"}


@pytest.fixture(autouse=True)
def _info_level(caplog):
    caplog.set_level(logging.INFO)


def _tencent(monkeypatch, code):
    provider = TencentProvider()
    monkeypatch.setattr(provider, "_get_zone_id", lambda: "zone-1")
    client = type("Client", (), {})()

    def delete(_request):
        raise TencentCloudSDKException(code, "fake failure")

    client.DeleteRoleAssignment = delete
    client.ListRoleAssignments = lambda _request: SimpleNamespace(RoleAssignments=[], IsTruncated=False, NextToken=None)
    monkeypatch.setattr(provider, "_get_org_client", lambda: client)
    return provider


def _observed(caplog):
    return [r.getMessage() for r in caplog.records if "cloud_access.revoke.absent_observed" in r.getMessage()]


@pytest.mark.parametrize("code", TENCENT_CODES)
def test_tencent_flag_off_logs_the_candidate(monkeypatch, caplog, code):
    monkeypatch.delenv(TENCENT_FLAG, raising=False)
    result = _tencent(monkeypatch, code).revoke_role(*ARGS, **IDS)
    if code.endswith("RoleConfigurationAuthorizationNotFound"):  # the listing settles this one
        assert result == {"success": True, "error": None}
    else:
        assert result["success"] is False and result["error_code"] == code
    assert _observed(caplog) == [
        f"cloud_access.revoke.absent_observed provider=tencent code={code} account_id=123 flag=off"
    ]


@pytest.mark.parametrize("code", TENCENT_CODES)
def test_tencent_flag_on_logs_the_candidate_and_succeeds(monkeypatch, caplog, code):
    monkeypatch.setenv(TENCENT_FLAG, "true")
    result = _tencent(monkeypatch, code).revoke_role(*ARGS, **IDS)
    assert result == {"success": True, "error": None}
    assert _observed(caplog) == [
        f"cloud_access.revoke.absent_observed provider=tencent code={code} account_id=123 flag=on"
    ]


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_tencent_other_codes_log_nothing(monkeypatch, caplog, flag):
    if flag:
        monkeypatch.setenv(TENCENT_FLAG, flag)
    else:
        monkeypatch.delenv(TENCENT_FLAG, raising=False)
    result = _tencent(monkeypatch, "FailedOperation.ZoneIdNotExist").revoke_role(*ARGS, **IDS)
    assert result["success"] is False
    assert _observed(caplog) == []


class ProviderError(Exception):
    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def _alicloud(monkeypatch, error=None, task_status=None):
    provider = AlicloudProvider()
    client = type("Client", (), {})()

    def delete(_request):
        if error is not None:
            raise error
        return SimpleNamespace(body=SimpleNamespace(task=SimpleNamespace(task_id="t1")))

    client.delete_access_assignment = delete
    monkeypatch.setattr(provider, "_get_client", lambda: client)
    monkeypatch.setattr(provider, "_get_directory_id", lambda: "directory-1")
    if task_status is not None:
        monkeypatch.setattr(provider, "_poll_task", lambda *_a, **_k: task_status)
    return provider


@pytest.mark.parametrize(
    "code", ["EntityNotExists.AccessAssignment", "EntityNotExists.User", "EntityNotExists.Directory"]
)
def test_alicloud_substring_success_logs_the_exact_code(monkeypatch, caplog, code):
    monkeypatch.delenv(ALICLOUD_FLAG, raising=False)
    result = _alicloud(monkeypatch, ProviderError(code, f"... {code} ...")).revoke_role(*ARGS, **IDS)
    assert result == {"success": True, "error": None}
    assert _observed(caplog) == [
        f"cloud_access.revoke.absent_observed provider=alicloud code={code} account_id=123 flag=off"
    ]


def test_alicloud_substring_without_code_attribute_logs_none(monkeypatch, caplog):
    monkeypatch.delenv(ALICLOUD_FLAG, raising=False)
    result = _alicloud(monkeypatch, Exception("boom EntityNotExists.X")).revoke_role(*ARGS, **IDS)
    assert result == {"success": True, "error": None}
    assert _observed(caplog) == [
        "cloud_access.revoke.absent_observed provider=alicloud code=none account_id=123 flag=off"
    ]


@pytest.mark.parametrize("code", ["EntityNotExists.AccessAssignment", "EntityNotExists.User"])
def test_alicloud_flag_on_logs_the_exact_code_and_succeeds(monkeypatch, caplog, code):
    monkeypatch.setenv(ALICLOUD_FLAG, "true")
    result = _alicloud(monkeypatch, ProviderError(code)).revoke_role(*ARGS, **IDS)
    assert result == {"success": True, "error": None}
    assert _observed(caplog) == [
        f"cloud_access.revoke.absent_observed provider=alicloud code={code} account_id=123 flag=on"
    ]


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_alicloud_unrelated_error_logs_nothing_and_fails(monkeypatch, caplog, flag):
    if flag:
        monkeypatch.setenv(ALICLOUD_FLAG, flag)
    else:
        monkeypatch.delenv(ALICLOUD_FLAG, raising=False)
    result = _alicloud(monkeypatch, ProviderError("Throttling.User")).revoke_role(*ARGS, **IDS)
    assert result["success"] is False
    assert _observed(caplog) == []


def test_alicloud_legacy_idempotent_line_is_unchanged(monkeypatch, caplog):
    monkeypatch.delenv(ALICLOUD_FLAG, raising=False)
    _alicloud(monkeypatch, ProviderError("EntityNotExists.AccessAssignment")).revoke_role(*ARGS, **IDS)
    legacy = [r.getMessage() for r in caplog.records if "idempotent success" in r.getMessage()]
    assert legacy == ["Access assignment not found for person@example.com on 123 — idempotent success"]


FAILED_TASK = {
    "status": "failure",
    "success": False,
    "error": "Task failed: EntityNotExists.AccessAssignment user@x",
    "operation_id": "t1",
}


@pytest.mark.parametrize("flag", ["true", None], ids=["on", "off"])
def test_alicloud_failed_delete_task_logs_only_the_reason_code(monkeypatch, caplog, flag):
    if flag:
        monkeypatch.setenv(ALICLOUD_FLAG, flag)
    else:
        monkeypatch.delenv(ALICLOUD_FLAG, raising=False)
    result = _alicloud(monkeypatch, task_status=dict(FAILED_TASK)).revoke_role(*ARGS, **IDS)
    assert result == FAILED_TASK
    lines = [r.getMessage() for r in caplog.records if "cloud_access.revoke.delete_task_failed" in r.getMessage()]
    assert lines == [
        "cloud_access.revoke.delete_task_failed provider=alicloud reason_code=EntityNotExists.AccessAssignment account_id=123"
    ]
    assert "user@x" not in lines[0]


def test_alicloud_failed_delete_task_without_known_shape_is_other(monkeypatch, caplog):
    task = {**FAILED_TASK, "error": "Task failed: boom for user@x"}
    result = _alicloud(monkeypatch, task_status=task).revoke_role(*ARGS, **IDS)
    assert result == task
    lines = [r.getMessage() for r in caplog.records if "delete_task_failed" in r.getMessage()]
    assert lines == ["cloud_access.revoke.delete_task_failed provider=alicloud reason_code=other account_id=123"]


def test_alicloud_pending_task_logs_no_failure_line(monkeypatch, caplog):
    task = {"status": "pending", "success": False, "error": None, "operation_id": "t1"}
    result = _alicloud(monkeypatch, task_status=task).revoke_role(*ARGS, **IDS)
    assert result == task
    assert "delete_task_failed" not in caplog.text
