import json
from unittest.mock import Mock

import pytest

from src.handlers import commands, modals

two_tenants = pytest.mark.parametrize(
    "azure_flag_state", [{"azure-primary": "on", "azure-dev": "on", "azure-research": "killed"}], indirect=True
)


@pytest.fixture(autouse=True)
def config(monkeypatch):
    data = {"aws_permission_set_ids": {"Admin": "ps"}, "azure_dev_role_ids": {"Reader": "id"}}

    def read(key, **kwargs):
        return data.get(key)

    monkeypatch.setattr(commands.core_config, "get_config_value", read)
    monkeypatch.setattr(modals, "get_config_value", read)
    return data


def _body(block, action, value, metadata=""):
    selection = {block: {action: {"selected_option": {"value": value}}}}
    return {"view": {"private_metadata": metadata, "state": {"values": selection}}}


def _next(value):
    ack = Mock()
    modals.handle_system_select_submission(ack, _body("system_block", "system_select", value), Mock())
    return ack.call_args.kwargs


def _tenant(value, metadata='{"group":"group:azure"}', *, context=None):
    ack = Mock()
    body = _body("provider_group_block", "provider_group_select", value, metadata)
    modals.handle_provider_group_submission(ack, body, Mock(), context=context)
    return ack.call_args.kwargs


@two_tenants
def test_system_menu_shows_one_azure_option(azure_flag_state):
    options = commands.build_request_access_modal()["blocks"][0]["element"]["options"]
    assert [(o["value"], o["text"]["text"]) for o in options if "azure" in o["value"]] == [("group:azure", "Azure")]


@two_tenants
def test_a_group_with_no_vocabulary_is_hidden(azure_flag_state, config):
    del config["azure_dev_role_ids"]
    options = commands.build_request_access_modal()["blocks"][0]["element"]["options"]
    assert not any("azure" in o["value"] for o in options)


@two_tenants
def test_choosing_azure_updates_to_the_tenant_select(azure_flag_state):
    result = _next("group:azure")
    assert result["response_action"] == "update"
    view = result["view"]
    assert view["callback_id"] == "provider_group_select_modal"
    assert json.loads(view["private_metadata"]) == {"group": "group:azure"}
    (block,) = view["blocks"]
    assert block["label"]["text"] == "Tenant"
    assert "initial_option" not in block["element"]
    assert [(o["value"], o["text"]["text"]) for o in block["element"]["options"]] == [
        ("azure-primary", "Primary"),
        ("azure-dev", "Dev"),
    ]


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
def test_one_enabled_tenant_is_preselected(azure_flag_state):
    view = _next("group:azure")["view"]
    assert view["blocks"][0]["element"]["initial_option"]["value"] == "azure-dev"


def test_unknown_group_cannot_open_details():
    assert "system_block" in _next("group:unknown")["errors"]


@two_tenants
def test_choosing_a_tenant_opens_the_existing_details_modal_for_it(azure_flag_state):
    view = _tenant("azure-dev")["view"]
    assert view["callback_id"] == "details_submit_modal"
    assert json.loads(view["private_metadata"]) == {"cloud_provider": "azure-dev"}
    assert "Azure · Dev" in json.dumps(view, ensure_ascii=False)


@pytest.mark.parametrize("chosen", ["aws", "azure-research", "azure-primary"])
@two_tenants
def test_unavailable_tenant_is_refused(azure_flag_state, chosen):
    assert _tenant(chosen) == {
        "response_action": "errors",
        "errors": {"provider_group_block": "That tenant is no longer available."},
    }


@two_tenants
def test_tenant_config_read_failure_requests_retry(azure_flag_state, monkeypatch):
    read = Mock(side_effect=RuntimeError("configuration unavailable"))
    monkeypatch.setattr(modals, "get_config_value", read)
    assert _tenant("azure-dev") == {
        "response_action": "errors",
        "errors": {"provider_group_block": modals._NEXT_RETRY_TEXT},
    }
    read.assert_called_once()


@two_tenants
def test_tenant_budget_exhaustion_requests_retry_without_reading(azure_flag_state, monkeypatch):
    read = Mock()
    monkeypatch.setattr(modals, "get_config_value", read)
    context = {modals.DEADLINE_CONTEXT_KEY: modals.Deadline.start(budget_seconds=0)}
    assert _tenant("azure-dev", context=context) == {
        "response_action": "errors",
        "errors": {"provider_group_block": modals._NEXT_RETRY_TEXT},
    }
    read.assert_not_called()


@pytest.mark.parametrize("metadata", ["bad", "[]", '{"group":"group:nope"}'])
@two_tenants
def test_invalid_group_metadata_is_refused(azure_flag_state, metadata):
    assert "provider_group_block" in _tenant("azure-dev", metadata)["errors"]


def test_the_view_is_registered(monkeypatch):
    from src import app

    bolt = Mock()
    monkeypatch.setattr(app, "_app", None)
    monkeypatch.setattr(app, "App", Mock(return_value=bolt))
    monkeypatch.setattr(app, "get_slack_client", Mock())
    app._get_app()
    bolt.view.assert_any_call("provider_group_select_modal")
