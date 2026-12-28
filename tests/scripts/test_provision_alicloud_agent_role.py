"""Smoke tests for scripts/provision_alicloud_agent_role.py.

Same shape as tests/scripts/test_provision_tencent_agent_role.py -- this
script has never been run against Alicloud (see its own module docstring's
HUMAN-gated posture). What's pinned here: the CLI parses, the DEFAULT is
dry-run (no RAM client constructed unless --apply is passed), the
trust/ceiling policy bodies are built correctly and derived from the live
scope catalog, and the check-before-create idempotency helpers behave
correctly against a stubbed RAM client.
"""

from __future__ import annotations

import subprocess
import sys
from unittest.mock import MagicMock, patch

from scripts.provision_alicloud_agent_role import (
    _POLICY_NAME,
    _ROLE_NAME,
    AccountRootTrustNotAllowed,
    _build_ceiling_policy,
    _build_trust_policy,
    _policy_exists,
    _role_exists,
    main,
    provision,
)


def test_help_exits_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.provision_alicloud_agent_role", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    assert "--account-id" in proc.stdout
    assert "--trusted-account-id" in proc.stdout
    assert "--trusted-ram-user" in proc.stdout
    assert "--allow-account-root" in proc.stdout
    assert "--apply" in proc.stdout


def test_missing_required_args_exits_nonzero():
    proc = subprocess.run(
        [sys.executable, "-m", "scripts.provision_alicloud_agent_role"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode != 0


def test_dry_run_is_the_default_and_makes_no_ram_call(capsys):
    with patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client:
        exit_code = main(["--account-id", "9000000010057081", "--trusted-account-id", "1234567890123456"])
    assert exit_code == 0
    fake_get_client.assert_not_called()
    out = capsys.readouterr().out
    assert "DRY RUN" in out
    # No --trusted-ram-user given -- falls back to root, and says so loudly.
    assert "root of account" in out
    assert "WIDE" in out


@patch("scripts.provision_alicloud_agent_role._build_trust_policy", wraps=_build_trust_policy)
def test_cli_wires_trusted_ram_user_through_to_the_trust_policy(build, capsys):
    with patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client:
        exit_code = main(
            [
                "--account-id",
                "9000000010057081",
                "--trusted-account-id",
                "1234567890123456",
                "--trusted-ram-user",
                "cab-vending-bot",
            ]
        )
    assert exit_code == 0
    fake_get_client.assert_not_called()
    out = capsys.readouterr().out
    assert "RAM user" in out
    assert "cab-vending-bot" not in out
    assert "1234567890123456" not in out
    build.assert_called_once_with("1234567890123456", "cab-vending-bot")


class TestAccountRootTrustGate:
    """--apply with no --trusted-ram-user is refused unless
    --allow-account-root explicitly confirms the wider trust -- a real
    fail-closed gate, not just a printed warning. Dry-run is NEVER blocked
    by this (covered by test_dry_run_is_the_default_and_makes_no_ram_call
    above, which passes neither flag and still succeeds as a preview)."""

    def test_apply_without_either_flag_exits_nonzero_with_a_clear_message(self, capsys):
        with patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client:
            exit_code = main(
                ["--account-id", "9000000010057081", "--trusted-account-id", "1234567890123456", "--apply"]
            )
        assert exit_code != 0
        fake_get_client.assert_not_called()
        err = capsys.readouterr().err
        assert "REFUSED" in err
        assert "--trusted-ram-user" in err
        assert "--allow-account-root" in err
        assert "root" in err

    def test_apply_with_allow_account_root_proceeds(self):
        with (
            patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client,
            patch("scripts.provision_alicloud_agent_role._role_exists", return_value=True),
            patch("scripts.provision_alicloud_agent_role._policy_exists", return_value=True),
        ):
            fake_client = MagicMock()
            fake_get_client.return_value = fake_client
            exit_code = main(
                [
                    "--account-id",
                    "9000000010057081",
                    "--trusted-account-id",
                    "1234567890123456",
                    "--apply",
                    "--allow-account-root",
                ]
            )
        assert exit_code == 0
        fake_get_client.assert_called_once()

    def test_apply_with_trusted_ram_user_proceeds_without_allow_account_root(self):
        with (
            patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client,
            patch("scripts.provision_alicloud_agent_role._role_exists", return_value=True),
            patch("scripts.provision_alicloud_agent_role._policy_exists", return_value=True),
        ):
            fake_client = MagicMock()
            fake_get_client.return_value = fake_client
            exit_code = main(
                [
                    "--account-id",
                    "9000000010057081",
                    "--trusted-account-id",
                    "1234567890123456",
                    "--apply",
                    "--trusted-ram-user",
                    "cab-vending-bot",
                ]
            )
        assert exit_code == 0
        fake_get_client.assert_called_once()

    def test_provision_raises_account_root_trust_not_allowed_directly(self):
        """Unit-level pin on the raised exception type itself, not just the
        CLI's translation of it to an exit code."""
        try:
            provision(
                account_id="9000000010057081",
                trusted_account_id="1234567890123456",
                trusted_ram_user=None,
                apply=True,
                allow_account_root=False,
            )
            raise AssertionError("expected AccountRootTrustNotAllowed")
        except AccountRootTrustNotAllowed:
            pass

    def test_dry_run_is_never_blocked_by_the_gate(self, capsys):
        """apply=False must succeed with neither --trusted-ram-user nor
        --allow-account-root -- the gate only applies to a LIVE apply."""
        with patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client:
            provision(
                account_id="9000000010057081",
                trusted_account_id="1234567890123456",
                trusted_ram_user=None,
                apply=False,
                allow_account_root=False,
            )
        fake_get_client.assert_not_called()
        out = capsys.readouterr().out
        assert "DRY RUN" in out
        assert "WIDE" in out


def test_build_trust_policy_defaults_to_account_root_when_no_ram_user_given():
    policy = _build_trust_policy("1234567890123456")
    assert policy["Version"] == "1"
    statement = policy["Statement"][0]
    assert statement["Effect"] == "Allow"
    assert statement["Principal"]["RAM"] == ["acs:ram::1234567890123456:root"]
    assert statement["Action"] == "sts:AssumeRole"


def test_build_trust_policy_scopes_to_the_specific_ram_user_when_given():
    """--trusted-ram-user narrows the trust from the whole account (:root,
    which trusts every principal in it) to one specific RAM user -- the
    identity ALICLOUD_ACCESS_KEY_ID/_SECRET actually belongs to."""
    policy = _build_trust_policy("1234567890123456", "cab-vending-bot")
    statement = policy["Statement"][0]
    assert statement["Principal"]["RAM"] == ["acs:ram::1234567890123456:user/cab-vending-bot"]


def test_build_ceiling_policy_derives_from_catalog_not_hand_typed():
    from scripts.emit_ceiling_actions import derive_ceiling_actions

    actions = derive_ceiling_actions(provider="alicloud")
    policy = _build_ceiling_policy(actions)
    assert policy["Statement"][0]["Action"] == actions
    assert policy["Statement"][0]["Effect"] == "Allow"
    deny_statement = policy["Statement"][1]
    assert deny_statement["Effect"] == "Deny"
    assert "ram:*" in deny_statement["Action"]


def test_ceiling_action_count_matches_alicloud_catalog_scopes():
    from scripts.emit_ceiling_actions import derive_ceiling_actions

    actions = derive_ceiling_actions(provider="alicloud")
    # oss-read (3 actions) + ecs-read (2 actions), the two alicloud-tagged
    # scopes in src.core.agent_scope_catalog.SCOPES today.
    assert set(actions) == {
        "oss:GetObject",
        "oss:ListObjects",
        "oss:GetBucketInfo",
        "ecs:DescribeInstances",
        "ecs:DescribeDisks",
    }


def test_role_exists_true_when_get_role_succeeds():
    client = MagicMock()
    client.get_role.return_value = MagicMock()
    assert _role_exists(client, _ROLE_NAME) is True


def test_role_exists_false_on_entity_not_exist():
    from Tea.exceptions import TeaException

    client = MagicMock()
    client.get_role.side_effect = TeaException({"code": "EntityNotExist.Role", "message": "not found"})
    assert _role_exists(client, _ROLE_NAME) is False


def test_role_exists_reraises_other_errors():
    from Tea.exceptions import TeaException

    client = MagicMock()
    client.get_role.side_effect = TeaException({"code": "Forbidden", "message": "denied"})
    try:
        _role_exists(client, _ROLE_NAME)
        raise AssertionError("expected TeaException to propagate")
    except TeaException:
        pass


def test_policy_exists_true_when_get_policy_succeeds():
    client = MagicMock()
    client.get_policy.return_value = MagicMock()
    assert _policy_exists(client, _POLICY_NAME) is True


def test_policy_exists_false_on_entity_not_exist():
    from Tea.exceptions import TeaException

    client = MagicMock()
    client.get_policy.side_effect = TeaException({"code": "EntityNotExist.Policy", "message": "not found"})
    assert _policy_exists(client, _POLICY_NAME) is False


def test_apply_skips_create_when_role_and_policy_already_exist():
    with (
        patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client,
        patch("scripts.provision_alicloud_agent_role._role_exists", return_value=True),
        patch("scripts.provision_alicloud_agent_role._policy_exists", return_value=True),
    ):
        fake_client = MagicMock()
        fake_get_client.return_value = fake_client
        provision(
            account_id="9000000010057081",
            trusted_account_id="1234567890123456",
            trusted_ram_user="cab-vending-bot",
            apply=True,
        )

    fake_client.create_role.assert_not_called()
    fake_client.create_policy.assert_not_called()
    fake_client.attach_policy_to_role.assert_not_called()


def test_apply_creates_role_and_policy_when_absent():
    with (
        patch("scripts.provision_alicloud_agent_role._get_ram_client") as fake_get_client,
        patch("scripts.provision_alicloud_agent_role._role_exists", return_value=False),
        patch("scripts.provision_alicloud_agent_role._policy_exists", return_value=False),
    ):
        fake_client = MagicMock()
        fake_get_client.return_value = fake_client
        provision(
            account_id="9000000010057081",
            trusted_account_id="1234567890123456",
            trusted_ram_user="cab-vending-bot",
            apply=True,
        )

    fake_client.create_role.assert_called_once()
    create_role_request = fake_client.create_role.call_args[0][0]
    assert create_role_request.role_name == _ROLE_NAME

    fake_client.create_policy.assert_called_once()
    create_policy_request = fake_client.create_policy.call_args[0][0]
    assert create_policy_request.policy_name == _POLICY_NAME

    fake_client.attach_policy_to_role.assert_called_once()
    attach_request = fake_client.attach_policy_to_role.call_args[0][0]
    assert attach_request.role_name == _ROLE_NAME
    assert attach_request.policy_name == _POLICY_NAME
