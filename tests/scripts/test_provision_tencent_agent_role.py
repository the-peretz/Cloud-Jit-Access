"""Smoke tests for scripts/provision_tencent_agent_role.py.

This script has never been run against Tencent Cloud (see its own module
docstring's HUMAN-gated posture). What's pinned here: the CLI parses
(``--help`` exits 0), the DEFAULT is dry-run (no CAM client is ever
constructed unless ``--apply`` is passed), the trust/ceiling policy bodies
are built correctly and derived from the live scope catalog (never
hand-typed), and the check-before-create idempotency helpers behave
correctly against a stubbed CAM client -- none of which touches Tencent
Cloud.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from scripts.provision_tencent_agent_role import (
    _POLICY_NAME,
    _ROLE_NAME,
    _build_ceiling_policy,
    _build_trust_policy,
    _policy_exists,
    _role_exists,
    main,
    provision,
)


def test_help_exits_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.provision_tencent_agent_role", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    assert "--account-id" in proc.stdout
    assert "--trusted-uin" in proc.stdout
    assert "--trusted-owner-uin" in proc.stdout
    assert "--apply" in proc.stdout


def test_missing_required_args_exits_nonzero():
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.provision_tencent_agent_role"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode != 0


def test_dry_run_is_the_default_and_makes_no_cam_call(capsys):
    with patch("scripts.provision_tencent_agent_role._get_cam_client") as fake_get_client:
        exit_code = main(
            ["--account-id", "900000001004", "--trusted-owner-uin", "100000000001", "--trusted-uin", "100000000011"]
        )
    assert exit_code == 0
    fake_get_client.assert_not_called()
    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert "100000000001" not in out and "100000000011" not in out


def test_build_trust_policy_scopes_to_trusted_uin_only():
    policy = _build_trust_policy("100000000001", "100000000011")
    assert policy["version"] == "2.0"
    statement = policy["statement"][0]
    assert statement["effect"] == "allow"
    assert statement["principal"]["qcs"] == ["qcs::cam::uin/100000000001:uin/100000000011"]
    assert statement["action"] == "name/sts:AssumeRole"


def test_build_ceiling_policy_derives_from_catalog_not_hand_typed():
    from scripts.emit_ceiling_actions import derive_ceiling_actions

    actions = derive_ceiling_actions(provider="tencent")
    policy = _build_ceiling_policy(actions)
    assert policy["statement"][0]["action"] == actions
    assert policy["statement"][0]["effect"] == "allow"
    deny_statement = policy["statement"][1]
    assert deny_statement["effect"] == "deny"
    assert "cam:*" in deny_statement["action"]


def test_ceiling_action_count_matches_tencent_catalog_scopes():
    from scripts.emit_ceiling_actions import derive_ceiling_actions

    actions = derive_ceiling_actions(provider="tencent")
    # cos-read (3 actions) + cvm-read (2 actions), the two tencent-tagged
    # scopes in src.core.agent_scope_catalog.SCOPES today.
    assert set(actions) == {
        "cos:GetObject",
        "cos:GetBucket",
        "cos:HeadObject",
        "cvm:DescribeInstances",
        "cvm:DescribeImages",
    }


def test_role_exists_true_when_get_role_succeeds():
    client = MagicMock()
    client.GetRole.return_value = MagicMock()
    assert _role_exists(client, _ROLE_NAME) is True


def test_role_exists_false_on_resourcenotfound():
    from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

    client = MagicMock()
    client.GetRole.side_effect = TencentCloudSDKException("ResourceNotFound.Role", "not found")
    assert _role_exists(client, _ROLE_NAME) is False


def test_role_exists_reraises_other_errors():
    from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

    client = MagicMock()
    client.GetRole.side_effect = TencentCloudSDKException("AuthFailure", "bad credentials")
    try:
        _role_exists(client, _ROLE_NAME)
        raise AssertionError("expected TencentCloudSDKException to propagate")
    except TencentCloudSDKException:
        pass


def test_policy_exists_matches_by_name():
    attached = MagicMock()
    attached.PolicyName = _POLICY_NAME
    attached.PolicyId = 12345
    client = MagicMock()
    client.ListAttachedRolePolicies.return_value = MagicMock(List=[attached])
    assert _policy_exists(client, _POLICY_NAME) == "12345"


def test_policy_exists_none_when_not_attached():
    other = MagicMock()
    other.PolicyName = "some-other-policy"
    client = MagicMock()
    client.ListAttachedRolePolicies.return_value = MagicMock(List=[other])
    assert _policy_exists(client, _POLICY_NAME) is None


def test_apply_skips_create_when_role_and_policy_already_exist(capsys):
    with (
        patch("scripts.provision_tencent_agent_role._get_cam_client") as fake_get_client,
        patch("scripts.provision_tencent_agent_role._role_exists", return_value=True),
        patch("scripts.provision_tencent_agent_role._policy_exists", return_value="99999"),
    ):
        fake_client = MagicMock()
        fake_get_client.return_value = fake_client
        provision(account_id="900000001004", trusted_owner_uin="100000000001", trusted_uin="100000000011", apply=True)

    fake_client.CreateRole.assert_not_called()
    fake_client.CreatePolicy.assert_not_called()
    fake_client.AttachRolePolicy.assert_not_called()
    out = capsys.readouterr().out
    assert "already exists" in out
    assert "already attached" in out


def test_apply_creates_role_and_policy_when_absent():
    with (
        patch("scripts.provision_tencent_agent_role._get_cam_client") as fake_get_client,
        patch("scripts.provision_tencent_agent_role._role_exists", return_value=False),
        patch("scripts.provision_tencent_agent_role._policy_exists", return_value=None),
    ):
        fake_client = MagicMock()
        fake_client.CreatePolicy.return_value = MagicMock(PolicyId=42)
        fake_get_client.return_value = fake_client
        provision(account_id="900000001004", trusted_owner_uin="100000000001", trusted_uin="100000000011", apply=True)

    fake_client.CreateRole.assert_called_once()
    create_role_request = fake_client.CreateRole.call_args[0][0]
    assert create_role_request.RoleName == _ROLE_NAME
    # Matches the AWS template's MaxSessionDuration: 3600 and the Alicloud
    # script's max_session_duration=3600 -- NOT CAM AssumeRole's own 43200s
    # protocol ceiling (that's tencent_agent_vend._CAM_MAX_DURATION_SECONDS,
    # a separate per-call clamp, not this role's own provisioned maximum).
    assert create_role_request.SessionDuration == 3600

    fake_client.CreatePolicy.assert_called_once()
    create_policy_request = fake_client.CreatePolicy.call_args[0][0]
    assert create_policy_request.PolicyName == _POLICY_NAME

    fake_client.AttachRolePolicy.assert_called_once()
    attach_request = fake_client.AttachRolePolicy.call_args[0][0]
    assert attach_request.AttachRoleName == _ROLE_NAME
    assert attach_request.PolicyId == 42


def test_terraform_root_names_the_owner_and_the_sub_account():
    root = Path(__file__).resolve().parents[2] / "infrastructure" / "vendors" / "tencent"
    assert "qcs::cam::uin/${var.trusted_owner_uin}:uin/${var.trusted_uin}" in (root / "main.tf").read_text()
    assert "trusted_owner_uin" in (root / "terraform.tfvars.example").read_text()
