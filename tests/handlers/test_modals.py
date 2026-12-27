from unittest.mock import MagicMock, patch


ALL_ROLES = [
    {"name": "AdminPermissions", "time_limited": True, "duration_hours": 12},
    {"name": "Billing", "time_limited": False},
    {"name": "ReadOnly", "time_limited": False},
]


@patch("src.handlers.modals.get_config_value")
def test_system_select_modal_shows_all_permissions(mock_config_value):
    from src.handlers.modals import handle_system_select_submission

    mock_config_value.return_value = ALL_ROLES
    ack = MagicMock()
    body = {
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "tencent"}}}}}}
    }
    handle_system_select_submission(ack, body, MagicMock())
    blocks = ack.call_args.kwargs["view"]["blocks"]
    permission_block = next(block for block in blocks if block.get("block_id") == "permission_block")
    option_values = [option["value"] for option in permission_block["element"]["options"]]
    assert option_values == ["AdminPermissions", "Billing", "ReadOnly"]


def _select_provider(provider: str) -> dict:
    return {
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": provider}}}}}}
    }


@patch("src.handlers.modals.get_config_value")
def test_system_select_modal_summary_renders_aws_display_name(mock_config_value):
    from src.handlers.modals import handle_system_select_submission

    mock_config_value.return_value = ALL_ROLES
    ack = MagicMock()
    handle_system_select_submission(ack, _select_provider("aws"), MagicMock())
    blocks = ack.call_args.kwargs["view"]["blocks"]
    summary_block = blocks[0]
    assert summary_block["text"]["text"] == "*System:* AWS"


@patch("src.handlers.modals.get_config_value")
def test_system_select_modal_summary_renders_alicloud_display_name(mock_config_value):
    from src.handlers.modals import handle_system_select_submission

    mock_config_value.return_value = ALL_ROLES
    ack = MagicMock()
    handle_system_select_submission(ack, _select_provider("alicloud"), MagicMock())
    blocks = ack.call_args.kwargs["view"]["blocks"]
    summary_block = blocks[0]
    assert summary_block["text"]["text"] == "*System:* Alicloud"
