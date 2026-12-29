import ast
import inspect
import json
from unittest.mock import MagicMock, patch

import pytest

from src.handlers import modals


PLACEHOLDER = "Pick an account to see the permissions you can request."
NOT_ELIGIBLE = "You're not eligible for any permission on this account. Contact an administrator if you believe you should have access."


def _open(flag: bool, monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", str(flag).lower())
    ack = MagicMock()
    body = {
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
        "user": {"id": "U1"},
    }
    return ack, body


def _pick(account="900000001004"):
    return {
        "user": {"id": "U1"},
        "actions": [{"selected_option": {"value": account}}],
        "view": {"id": "V1", "hash": "H1", "private_metadata": json.dumps({"cloud_provider": "aws"})},
    }


def _legacy_view(provider):
    names = {"tencent": "Tencent Cloud", "alicloud": "Alicloud", "aws": "AWS"}
    duration_options = [
        {"text": {"type": "plain_text", "text": "Role default"}, "value": "default"},
        *[
            {"text": {"type": "plain_text", "text": f"{n} hour" if n == 1 else f"{n} hours"}, "value": str(n)}
            for n in (1, 2, 4, 8, 12, 24)
        ],
    ]
    return {
        "type": "modal",
        "callback_id": "details_submit_modal",
        "title": {"type": "plain_text", "text": "Cloud Access Request"},
        "submit": {"type": "plain_text", "text": "Submit"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "private_metadata": json.dumps({"cloud_provider": provider}),
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*System:* {names[provider]}"}},
            {
                "type": "input",
                "block_id": "account_block",
                "label": {"type": "plain_text", "text": "Account"},
                "element": {
                    "type": "external_select",
                    "action_id": "account_select",
                    "placeholder": {"type": "plain_text", "text": "Search accounts..."},
                    "min_query_length": 0,
                },
            },
            {
                "type": "input",
                "block_id": "permission_block",
                "label": {"type": "plain_text", "text": "Permission"},
                "element": {
                    "type": "static_select",
                    "action_id": "permission_select",
                    "options": [{"text": {"type": "plain_text", "text": "R"}, "value": "R"}],
                },
            },
            {
                "type": "input",
                "block_id": "duration_block",
                "optional": True,
                "label": {"type": "plain_text", "text": "Duration"},
                "element": {
                    "type": "static_select",
                    "action_id": "duration_select",
                    "initial_option": duration_options[0],
                    "options": duration_options,
                },
            },
            {
                "type": "input",
                "block_id": "justification_block",
                "label": {"type": "plain_text", "text": "Justification"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "justification_input",
                    "multiline": True,
                    "placeholder": {"type": "plain_text", "text": "Why do you need this access?"},
                },
            },
        ],
    }


@pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws"])
def test_flag_off_open_view_is_identical_to_legacy(monkeypatch, provider):
    ack, body = _open(False, monkeypatch)
    body["view"]["state"]["values"]["system_block"]["system_select"]["selected_option"]["value"] = provider
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value="a@example.com"),
        patch.object(
            modals,
            "_get_provider_permissions",
            return_value=[{"text": {"type": "plain_text", "text": "R"}, "value": "R"}],
        ),
    ):
        modals.handle_system_select_submission(ack, body, client=MagicMock())
    assert json.dumps(ack.call_args.kwargs["view"]) == json.dumps(_legacy_view(provider))


def test_flag_on_open_has_placeholder_and_dispatching_account_block(monkeypatch):
    ack, body = _open(True, monkeypatch)
    with (
        patch.object(modals, "_resolve_modal_requester_email", side_effect=AssertionError),
        patch.object(modals, "_get_provider_permissions", side_effect=AssertionError),
    ):
        modals.handle_system_select_submission(ack, body, client=MagicMock())
    view = ack.call_args.kwargs["view"]
    account = next(b for b in view["blocks"] if b.get("block_id") == "account_block")
    assert account["dispatch_action"] is True
    assert "dispatch_action" not in account["element"]
    assert not any(str(b.get("block_id", "")).startswith("permission_block") for b in view["blocks"])
    assert any(element.get("text") == PLACEHOLDER for block in view["blocks"] for element in block.get("elements", []))


def test_account_select_ack_is_immediate_and_does_no_io():
    ack = MagicMock()
    assert list(inspect.signature(modals.ack_account_select).parameters) == ["ack"]
    modals.ack_account_select(ack)
    ack.assert_called_once_with()


def test_flag_off_account_block_has_no_dispatch_action(monkeypatch):
    ack, body = _open(False, monkeypatch)
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "_get_provider_permissions", return_value=[]),
    ):
        modals.handle_system_select_submission(ack, body, client=MagicMock())
    account = next(b for b in ack.call_args.kwargs["view"]["blocks"] if b.get("block_id") == "account_block")
    assert "dispatch_action" not in account
    assert "dispatch_action" not in account["element"]


def test_github_metadata_skips_account_rebuild():
    body = _pick()
    body["view"]["private_metadata"] = json.dumps({"cloud_provider": "github"})
    client = MagicMock()
    with (
        patch.object(modals.logger, "warning") as warning,
        patch.object(modals, "requestable_permissions") as requestable,
        patch.object(modals, "account_role_names") as catalog,
    ):
        modals.handle_account_select_lazy(body, client)
    client.views_update.assert_not_called()
    requestable.assert_not_called()
    catalog.assert_not_called()
    warning.assert_called_once()


def test_lazy_handler_owns_view_update():
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=["Admin"]),
    ):
        modals.handle_account_select_lazy(_pick(), client)
    client.views_update.assert_called_once()


def test_external_permission_picker_limits_results_to_100_and_finds_later_matches(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    names = [f"Permission{i:03}" for i in range(101)]
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=names),
        patch.object(modals.logger, "warning") as warning,
    ):
        modals.handle_account_select_lazy(_pick(), client)
    permission = next(
        b
        for b in client.views_update.call_args.kwargs["view"]["blocks"]
        if b.get("block_id", "").startswith("permission_block:")
    )
    assert permission["element"]["type"] == "external_select"
    assert "options" not in permission["element"]
    assert permission["block_id"] == "permission_block:900000001004"
    warning.assert_not_called()
    body = {**_pick(), "block_id": permission["block_id"], "value": ""}
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=names),
    ):
        assert [option["value"] for option in modals._permission_options(body, client, None)] == names[:100]
        body["value"] = "100"
        assert [option["value"] for option in modals._permission_options(body, client, None)] == names[100:]


def test_account_pick_non_benign_slack_error_is_logged_and_swallowed():
    from slack_sdk.errors import SlackApiError

    client = MagicMock()
    client.views_update.side_effect = SlackApiError(message="failure", response={"error": "invalid_arguments"})
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=["Admin"]),
        patch.object(modals.logger, "error") as error,
    ):
        modals.handle_account_select_lazy(_pick(), client)
    error.assert_called_once()
    assert error.call_args.args[1:] == ("invalid_arguments", "V1")


def test_pick_rebuilds_with_view_id_hash_and_account_keyed_permission_block(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value="a@example.com"),
        patch.object(modals, "requestable_permissions", return_value=["ReadOnly"]) as requestable,
    ):
        modals.handle_account_select_lazy(_pick(), client)
    requestable.assert_called_once_with("a@example.com", "aws", "900000001004")
    kwargs = client.views_update.call_args.kwargs
    assert kwargs["view_id"] == "V1" and kwargs["hash"] == "H1"
    permission = next(b for b in kwargs["view"]["blocks"] if b.get("block_id", "").startswith("permission_block:"))
    assert permission["block_id"] == "permission_block:900000001004"
    assert [o["value"] for o in permission["element"]["options"]] == ["ReadOnly"]


def test_pick_with_nothing_allowed_shows_not_eligible_text_and_no_permission_input(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value="a@example.com"),
        patch.object(modals, "requestable_permissions", return_value=[]),
    ):
        modals.handle_account_select_lazy(_pick(), client)
    blocks = client.views_update.call_args.kwargs["view"]["blocks"]
    assert not any(b.get("block_id", "").startswith("permission_block:") for b in blocks)
    assert any(b.get("text", {}).get("text") == NOT_ELIGIBLE for b in blocks)


def test_pick_preserves_other_block_ids_and_metadata(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value="a@example.com"),
        patch.object(modals, "requestable_permissions", return_value=["ReadOnly"]),
    ):
        modals.handle_account_select_lazy(_pick(), client)
    rebuilt = client.views_update.call_args.kwargs["view"]
    blocks = {block.get("block_id"): block for block in rebuilt["blocks"]}
    assert blocks["account_block"]["dispatch_action"] is True
    assert "dispatch_action" not in blocks["account_block"]["element"]
    assert blocks["account_block"]["element"]["action_id"] == "account_select"
    assert blocks["duration_block"]["element"]["action_id"] == "duration_select"
    assert blocks["justification_block"]["element"]["action_id"] == "justification_input"
    assert json.loads(rebuilt["private_metadata"]) == {"cloud_provider": "aws"}


def test_pick_with_account_read_failure_shows_not_eligible_text(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=[]),
    ):
        modals.handle_account_select_lazy(_pick(), client)
    blocks = client.views_update.call_args.kwargs["view"]["blocks"]
    assert not any(b.get("block_id", "").startswith("permission_block:") for b in blocks)
    assert any(b.get("text", {}).get("text") == NOT_ELIGIBLE for b in blocks)


def test_pick_with_email_lookup_failure_uses_account_catalog_unfiltered(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=["Admin"]) as catalog,
        patch.object(modals, "requestable_permissions") as eligible,
    ):
        modals.handle_account_select_lazy(_pick(), client)
    catalog.assert_called_once_with("aws", "900000001004")
    eligible.assert_not_called()


@pytest.mark.parametrize("error", ["hash_conflict", "not_found"])
def test_hash_conflict_is_swallowed_and_logged(error):
    client = MagicMock()
    client.views_update.side_effect = __import__("slack_sdk.errors", fromlist=["SlackApiError"]).SlackApiError(
        message="failure", response={"error": error}
    )
    with patch.object(modals.logger, "warning") as warning:
        modals.update_or_log_benign(client, view_id="V1", view={}, hash="H1")
    warning.assert_called_once()


def test_other_slack_errors_still_raise():
    from slack_sdk.errors import SlackApiError

    client = MagicMock()
    client.views_update.side_effect = SlackApiError(message="failure", response={"error": "invalid_arguments"})
    with pytest.raises(SlackApiError):
        modals.update_or_log_benign(client, view_id="V1", view={})


def test_account_select_registered_as_options_and_action_listener():
    from pathlib import Path

    tree = ast.parse((Path(__file__).resolve().parents[2] / "src/app.py").read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    registrations = [
        n.func.func.attr
        for n in calls
        if isinstance(n.func, ast.Call)
        and isinstance(n.func.func, ast.Attribute)
        and isinstance(n.func.args[0], ast.Constant)
        and n.func.args[0].value == "account_select"
    ]
    assert "options" in registrations
    assert "action" in registrations


STALE_PICK = "The permission list is out of date — re-select the account."
EMPTY_PICK = "There's no permission you can request on this account."


def _submission(permission_blocks):
    values = {
        "account_block": {"account_select": {"selected_option": {"value": "B"}}},
        "justification_block": {"justification_input": {"value": "work"}},
    }
    values.update(permission_blocks)
    return {
        "api_app_id": "A1",
        "team": {"id": "T1"},
        "user": {"id": "U1"},
        "view": {
            "id": "V1",
            "private_metadata": json.dumps({"cloud_provider": "aws"}),
            "state": {"values": values},
        },
    }


def test_mismatched_account_key_gives_stale_list_error():
    body = _submission({"permission_block:A": {"permission_select": {"selected_option": {"value": "Read"}}}})
    ack = MagicMock()
    with patch.object(modals.core_requests, "begin_submission") as begin:
        modals.handle_details_submission(ack, body)
    ack.assert_called_once_with(response_action="errors", errors={"account_block": STALE_PICK})
    begin.assert_not_called()


def test_no_permission_block_gives_nothing_to_request_error():
    ack = MagicMock()
    with patch.object(modals.core_requests, "begin_submission") as begin:
        modals.handle_details_submission(ack, _submission({}))
    ack.assert_called_once_with(response_action="errors", errors={"account_block": EMPTY_PICK})
    begin.assert_not_called()


def test_no_permission_block_with_placeholder_gives_stale_error():
    body = _submission({})
    body["view"]["blocks"] = [{"type": "context", "elements": [{"type": "mrkdwn", "text": PLACEHOLDER}]}]
    ack = MagicMock()
    with patch.object(modals.core_requests, "begin_submission") as begin:
        modals.handle_details_submission(ack, body)
    ack.assert_called_once_with(response_action="errors", errors={"account_block": STALE_PICK})
    begin.assert_not_called()


def test_no_permission_block_with_not_eligible_section_gives_nothing_error():
    body = _submission({})
    body["view"]["blocks"] = [{"type": "section", "text": {"type": "mrkdwn", "text": NOT_ELIGIBLE}}]
    ack = MagicMock()
    with patch.object(modals.core_requests, "begin_submission") as begin:
        modals.handle_details_submission(ack, body)
    ack.assert_called_once_with(response_action="errors", errors={"account_block": EMPTY_PICK})
    begin.assert_not_called()


@pytest.mark.parametrize(
    "blocks",
    [
        [{"type": "context", "elements": [{"type": "mrkdwn", "text": PLACEHOLDER}]}],
        [{"type": "section", "text": {"type": "mrkdwn", "text": NOT_ELIGIBLE}}],
    ],
)
def test_lazy_half_returns_quietly_for_placeholder_and_not_eligible(blocks):
    body = _submission({})
    body["view"]["blocks"] = blocks
    with patch.object(modals.core_requests, "resume_submission") as resume:
        modals.handle_details_submission_lazy(body, MagicMock())
    resume.assert_not_called()


def test_stale_account_pick_precedes_overlong_duration_in_both_handlers():
    body = _submission({"permission_block:A": {"permission_select": {"selected_option": {"value": "Read"}}}})
    body["view"]["state"]["values"]["duration_block"] = {"duration_select": {"selected_option": {"value": "999"}}}

    ack = MagicMock()
    with (
        patch.object(modals, "_over_ask_error", return_value=ValueError("duration exceeds maximum")) as over_ask,
        patch.object(modals.core_requests, "begin_submission") as begin,
    ):
        modals.handle_details_submission(ack, body)
    ack.assert_called_once_with(response_action="errors", errors={"account_block": STALE_PICK})
    over_ask.assert_not_called()
    begin.assert_not_called()

    with (
        patch.object(modals, "_over_ask_error", return_value=ValueError("duration exceeds maximum")) as over_ask,
        patch.object(modals.core_requests, "resume_submission") as resume,
    ):
        modals.handle_details_submission_lazy(body, MagicMock())
    over_ask.assert_not_called()
    resume.assert_not_called()


@pytest.mark.parametrize(
    "permission_blocks",
    [
        {},
        {"permission_block:A": {"permission_select": {"selected_option": {"value": "Read"}}}},
    ],
)
def test_lazy_half_returns_quietly_for_both_errors(permission_blocks):
    with patch.object(modals.core_requests, "resume_submission") as resume:
        modals.handle_details_submission_lazy(_submission(permission_blocks), MagicMock())
    resume.assert_not_called()


def test_new_form_valid_submit_reaches_begin_submission_with_permission():
    body = _submission({"permission_block:B": {"permission_select": {"selected_option": {"value": "Read"}}}})
    ack = MagicMock()
    with (
        patch.object(modals, "_over_ask_error", return_value=None),
        patch.object(modals.core_requests, "begin_submission") as begin,
    ):
        modals.handle_details_submission(ack, body)
    assert begin.call_args.kwargs["role"] == "Read"


def test_legacy_permission_block_still_parses():
    body = _submission({"permission_block": {"permission_select": {"selected_option": {"value": "LegacyRead"}}}})
    assert modals._parse_details_submission(body)["permission"] == "LegacyRead"


def test_new_form_parses_with_flag_killed(monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "false")
    body = _submission({"permission_block:B": {"permission_select": {"selected_option": {"value": "Read"}}}})
    assert modals._parse_details_submission(body)["permission"] == "Read"


def test_multiple_prefixed_blocks_is_rejected_as_stale():
    body = _submission(
        {
            "permission_block:B": {"permission_select": {"selected_option": {"value": "Read"}}},
            "permission_block:A": {"permission_select": {"selected_option": {"value": "Admin"}}},
        }
    )
    ack = MagicMock()
    modals.handle_details_submission(ack, body)
    ack.assert_called_once_with(response_action="errors", errors={"account_block": STALE_PICK})
