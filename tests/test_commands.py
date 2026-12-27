from unittest.mock import MagicMock, patch

import pytest

from src.handlers.commands import (
    ProviderVocabularyUnavailable,
    build_request_access_modal,
    handle_cloudaccess_command,
)
from src.handlers import commands as commands_module


EXPECTED_REQUEST_ACCESS_MODAL = {
    "type": "modal",
    "callback_id": "system_select_modal",
    "title": {"type": "plain_text", "text": "Cloud Access Request"},
    "submit": {"type": "plain_text", "text": "Next"},
    "close": {"type": "plain_text", "text": "Cancel"},
    "blocks": [
        {
            "type": "input",
            "block_id": "system_block",
            "label": {"type": "plain_text", "text": "System"},
            "element": {
                "type": "static_select",
                "action_id": "system_select",
                "placeholder": {"type": "plain_text", "text": "Select a cloud provider"},
                "options": [
                    {"text": {"type": "plain_text", "text": "Tencent Cloud"}, "value": "tencent"},
                    {"text": {"type": "plain_text", "text": "Alicloud"}, "value": "alicloud"},
                    {"text": {"type": "plain_text", "text": "AWS"}, "value": "aws"},
                ],
            },
        }
    ],
}


def test_build_request_access_modal_returns_expected_initial_view():
    # All three providers are configured (Task 2: a provider whose permission
    # vocabulary is empty is now omitted -- see
    # TestGracefulDegradationForEmptyProviders below), so this pins the
    # ORIGINAL "everything is offerable" shape unchanged.
    with patch.object(commands_module, "configured_permission_names", return_value={"x"}):
        view = build_request_access_modal()

    assert view == EXPECTED_REQUEST_ACCESS_MODAL


def test_handle_cloudaccess_request_opens_modal():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    respond = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }
    with patch.object(commands_module, "configured_permission_names", return_value={"x"}):
        handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)
    ack.assert_called_once()
    # The placeholder opens with the original trigger_id; the real modal
    # then replaces it in place via views_update (trigger_id race fix).
    assert client.views_open.call_args[1]["trigger_id"] == "trigger-123"
    client.views_update.assert_called_once_with(view_id="V_PLACEHOLDER", view=EXPECTED_REQUEST_ACCESS_MODAL)


def test_handle_cloudaccess_request_opens_shared_modal():
    ack = MagicMock()
    client = MagicMock()
    client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
    respond = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "request",
        "user_id": "U12345",
        "channel_id": "C123",
    }
    fake_view = EXPECTED_REQUEST_ACCESS_MODAL

    with patch("src.handlers.commands.build_request_access_modal", return_value=fake_view) as mock_build:
        handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

    ack.assert_called_once()
    mock_build.assert_called_once_with()
    client.views_update.assert_called_once_with(view_id="V_PLACEHOLDER", view=fake_view)


def test_handle_cloudaccess_unknown_subcommand():
    ack = MagicMock()
    client = MagicMock()
    respond = MagicMock()
    body = {
        "trigger_id": "trigger-123",
        "command": "/cloudaccess",
        "text": "unknown",
        "user_id": "U12345",
        "channel_id": "C123",
    }
    handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)
    ack.assert_called_once()
    client.views_open.assert_not_called()
    respond.assert_called_once()
    client.chat_postEphemeral.assert_not_called()


def test_system_dropdown_includes_aws():
    from src.handlers.commands import system_options

    values = [option["value"] for option in system_options()]
    assert "aws" in values


# --- Task 2: graceful degradation for providers with zero configured
# permissions ------------------------------------------------------------
#
# Alicloud is functionally empty by DATA (no `alicloud_access_config_ids`,
# no account with `available_roles`): every request for it dead-ends after
# the picker. `build_request_access_modal` omits any provider whose
# permission vocabulary -- the SAME vocabulary
# `modals._get_configured_permissions` would offer on the next screen -- is
# empty, so a requester never picks a provider that goes nowhere. Config
# reads only; no account scan happens at modal-open.
class TestGracefulDegradationForEmptyProviders:
    def test_omits_a_provider_whose_permission_vocabulary_is_empty(self):
        with patch.object(
            commands_module,
            "configured_permission_names",
            side_effect=lambda provider, **kw: set() if provider == "alicloud" else {"x"},
        ):
            view = build_request_access_modal()

        values = [o["value"] for o in view["blocks"][0]["element"]["options"]]
        assert "alicloud" not in values
        assert "tencent" in values
        assert "aws" in values

    def test_includes_a_provider_once_its_vocabulary_is_configured(self):
        with patch.object(commands_module, "configured_permission_names", return_value={"AliyunOSSFullAccess"}):
            view = build_request_access_modal()

        values = [o["value"] for o in view["blocks"][0]["element"]["options"]]
        assert "alicloud" in values

    def test_returns_none_when_every_provider_is_empty(self):
        """Slack rejects a static_select with an empty `options` array -- the
        modal must never be built at all in that case, not built with a
        broken control."""
        with patch.object(commands_module, "configured_permission_names", return_value=set()):
            view = build_request_access_modal()

        assert view is None

    def test_handle_cloudaccess_request_posts_ephemeral_error_when_all_empty(self):
        ack = MagicMock()
        client = MagicMock()
        client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
        respond = MagicMock()
        body = {
            "trigger_id": "trigger-123",
            "command": "/cloudaccess",
            "text": "request",
            "user_id": "U12345",
            "channel_id": "C123",
        }
        with patch.object(commands_module, "build_request_access_modal", return_value=None):
            handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

        ack.assert_called_once()
        # The placeholder is already open by the time "empty" is discovered;
        # it is updated into an error modal rather than left as a spinner,
        # and no separate ephemeral/respond is sent (no double-notify).
        client.views_update.assert_called_once()
        respond.assert_not_called()
        client.chat_postEphemeral.assert_not_called()

    def test_agrees_with_the_configured_permissions_vocabulary_for_a_real_empty_config(self):
        """Exercises the REAL `configured_permission_names` fallback (not a
        lambda-patched binding) against a config where alicloud has no
        `alicloud_access_config_ids` and no `available_permissions` fallback
        -- the exact shape alicloud ships with today."""
        config = {
            "role_config_ids": {"AdminPermissions": "rc-1"},
            "aws_permission_set_ids": {"AdministratorAccess": "ps-1"},
        }
        with patch("src.core.config.get_config_value", side_effect=lambda key, **kw: config.get(key)):
            view = build_request_access_modal()

        values = [o["value"] for o in view["blocks"][0]["element"]["options"]]
        assert "alicloud" not in values
        assert set(values) == {"tencent", "aws"}


# --- Code review finding: a transient config-read failure must not present
# as "no providers configured" ---------------------------------------------
#
# `configured_permission_names` fails soft (returns `set()` on exception) by
# DEFAULT, which is correct for its other caller (GET /v1/admin/permissions,
# where an unavailable vocabulary degrades to the available_roles catalog
# alone). But folding a read FAILURE into the same `set()` this module
# treats as "genuinely nothing configured" would make a transient
# DynamoDB/credentials outage present to the requester as the definitive
# "not configured, contact an admin" copy. `build_request_access_modal`
# passes `fail_soft=False` and raises `ProviderVocabularyUnavailable`
# instead -- exercised here against the REAL `get_config_value` raising, not
# a patched `configured_permission_names` binding, so the real
# raise-instead-of-swallow path in src/core/config.py actually runs.
class TestConfigReadFailureIsNotConfusedWithGenuinelyEmpty:
    def test_build_request_access_modal_raises_instead_of_claiming_empty(self):
        with patch("src.core.config.get_config_value", side_effect=RuntimeError("dynamo down")):
            with pytest.raises(ProviderVocabularyUnavailable):
                build_request_access_modal()

    def test_handle_cloudaccess_command_shows_transient_copy_not_the_configuration_claim(self):
        ack = MagicMock()
        client = MagicMock()
        client.views_open.return_value = {"view": {"id": "V_PLACEHOLDER"}}
        respond = MagicMock()
        body = {
            "trigger_id": "trigger-123",
            "command": "/cloudaccess",
            "text": "request",
            "user_id": "U12345",
            "channel_id": "C123",
        }
        with patch("src.core.config.get_config_value", side_effect=RuntimeError("dynamo down")):
            handle_cloudaccess_command(ack=ack, body=body, client=client, respond=respond)

        ack.assert_called_once()
        respond.assert_not_called()
        client.chat_postEphemeral.assert_not_called()
        client.views_update.assert_called_once()
        call_kwargs = client.views_update.call_args[1]
        blocks_text = " ".join(
            block["text"]["text"] for block in call_kwargs["view"]["blocks"] if block.get("type") == "section"
        )
        # NOT the "not configured, contact an admin" copy -- that would be a
        # false claim about configuration state during an infrastructure
        # failure.
        assert "not currently configured" not in blocks_text
        assert "try again" in blocks_text.lower()
