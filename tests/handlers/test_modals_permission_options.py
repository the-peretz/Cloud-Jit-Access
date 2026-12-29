"""The Slack permission picker above Slack's 100-option static_select cap."""

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.handlers import modals
from src.security.deadline import DEADLINE_CONTEXT_KEY, Deadline

ACCOUNT = "900000000001"


def _pick(account=ACCOUNT):
    return {
        "user": {"id": "U1"},
        "actions": [{"selected_option": {"value": account}}],
        "view": {"id": "V1", "hash": "H1", "private_metadata": json.dumps({"cloud_provider": "aws"})},
    }


def _permission_block(client):
    view = client.views_update.call_args.kwargs["view"]
    return next(b for b in view["blocks"] if b.get("block_id", "").startswith("permission_block:"))


def _render(names, monkeypatch):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "true")
    client = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "account_role_names", return_value=names),
    ):
        modals.handle_account_select_lazy(_pick(), client)
    return _permission_block(client)


def _options_body(value="", block_id=f"permission_block:{ACCOUNT}", provider="aws"):
    return {
        "value": value,
        "block_id": block_id,
        "action_id": "permission_select",
        "user": {"id": "U1"},
        "view": {"private_metadata": json.dumps({"cloud_provider": provider})},
    }


def _run_options(body, *, names=None, email="a@example.com", context=None):
    ack = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=email) as resolve,
        patch.object(modals, "requestable_permissions", return_value=names or []) as requestable,
        patch.object(modals, "account_role_names", return_value=names or []) as catalog,
    ):
        modals.handle_permission_options(ack, body, MagicMock(), context)
    return ack, resolve, requestable, catalog


def test_more_than_100_roles_render_an_external_select(monkeypatch):
    block = _render([f"role-{i:03}" for i in range(150)], monkeypatch)
    assert block["block_id"] == f"permission_block:{ACCOUNT}"
    assert block["element"]["type"] == "external_select"
    assert block["element"]["action_id"] == "permission_select"
    assert block["element"]["min_query_length"] == 0
    assert "options" not in block["element"]


def test_exactly_100_roles_keep_the_static_select_with_every_option(monkeypatch):
    names = [f"role-{i:03}" for i in range(100)]
    block = _render(names, monkeypatch)
    assert block["element"]["type"] == "static_select"
    assert [o["value"] for o in block["element"]["options"]] == names


def test_options_filter_by_typed_text_and_cap_at_100():
    names = [f"role-{i:03}" for i in range(250)]
    # "role-" matches all 250 (case-insensitively), so the cap is what limits the result.
    ack, *_ = _run_options(_options_body("ROLE-"), names=names)
    options = ack.call_args.kwargs["options"]
    assert len(options) == 100
    assert options[0]["value"] == "role-000"
    ack, *_ = _run_options(_options_body("ROLE-24"), names=names)
    assert [o["value"] for o in ack.call_args.kwargs["options"]] == [f"role-{i}" for i in range(240, 250)]


def test_options_use_eligibility_when_the_email_resolves():
    ack, _, requestable, catalog = _run_options(_options_body(), names=["ReadOnly"])
    requestable.assert_called_once_with("a@example.com", "aws", ACCOUNT)
    catalog.assert_not_called()
    assert [o["value"] for o in ack.call_args.kwargs["options"]] == ["ReadOnly"]


def test_options_for_a_malformed_block_id_are_empty():
    for block_id in ("permission_block", "other:123", "", None, 7):
        ack, _, requestable, catalog = _run_options(_options_body(block_id=block_id), names=["X"])
        ack.assert_called_once_with(options=[])
        requestable.assert_not_called()
        catalog.assert_not_called()


def test_options_for_a_malformed_body_are_empty():
    ack = MagicMock()
    modals.handle_permission_options(ack, {"value": "x"}, MagicMock(), None)
    ack.assert_called_once_with(options=[])


def test_options_for_github_are_empty():
    ack, resolve, requestable, catalog = _run_options(_options_body(provider="github"), names=["X"])
    ack.assert_called_once_with(options=[])
    resolve.assert_not_called()
    requestable.assert_not_called()
    catalog.assert_not_called()


def test_options_skip_the_email_lookup_when_the_budget_does_not_fit():
    clock = MagicMock(return_value=0.0)
    context = {DEADLINE_CONTEXT_KEY: Deadline.start(clock=clock, budget_seconds=0.1)}
    ack, resolve, requestable, catalog = _run_options(_options_body(), names=["Admin"], context=context)
    resolve.assert_not_called()
    requestable.assert_not_called()
    catalog.assert_called_once_with("aws", ACCOUNT)
    assert [o["value"] for o in ack.call_args.kwargs["options"]] == ["Admin"]


def test_options_ack_empty_when_the_budget_is_spent(caplog):
    clock = MagicMock(return_value=0.0)
    deadline = Deadline.start(clock=clock, budget_seconds=1.0)
    clock.return_value = 5.0
    with caplog.at_level(logging.WARNING, logger=modals.logger.name):
        ack, resolve, requestable, catalog = _run_options(
            _options_body(), names=["Admin"], context={DEADLINE_CONTEXT_KEY: deadline}
        )
    ack.assert_called_once_with(options=[])
    catalog.assert_not_called()
    requestable.assert_not_called()
    assert "permission_options_budget_exhausted provider=aws" in caplog.text


def test_options_exception_acks_empty_and_logs_class_only(caplog):
    ack = MagicMock()
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value="secret@example.com"),
        patch.object(modals, "requestable_permissions", side_effect=RuntimeError("secret@example.com")),
        caplog.at_level(logging.WARNING, logger=modals.logger.name),
    ):
        modals.handle_permission_options(ack, _options_body(), MagicMock(), None)
    ack.assert_called_once_with(options=[])
    assert "RuntimeError" in caplog.text
    assert "secret@example.com" not in caplog.text


def test_the_legacy_picker_caps_at_100_options(monkeypatch, caplog):
    monkeypatch.setenv("FLAG_SLACK_ACCOUNT_SCOPED_PERMISSION_PICKER", "false")
    ack = MagicMock()
    body = {
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
        "user": {"id": "U1"},
    }
    names = {f"role-{i:03}" for i in range(150)}
    with (
        patch.object(modals, "_resolve_modal_requester_email", return_value=None),
        patch.object(modals, "_get_configured_permissions", return_value=names),
        caplog.at_level(logging.WARNING, logger=modals.logger.name),
    ):
        modals.handle_system_select_submission(ack, body, client=MagicMock())
    view = ack.call_args.kwargs["view"]
    permission = next(b for b in view["blocks"] if b.get("block_id") == "permission_block")
    assert permission["element"]["type"] == "static_select"
    assert len(permission["element"]["options"]) == 100
    assert "Truncating provider permission options (provider=aws, total=150)" in caplog.text


def test_a_submission_from_the_external_select_parses():
    values = {
        "account_block": {"account_select": {"selected_option": {"value": ACCOUNT}}},
        f"permission_block:{ACCOUNT}": {
            "permission_select": {"type": "external_select", "selected_option": {"value": "role-007"}}
        },
        "justification_block": {"justification_input": {"value": "work"}},
    }
    body = {
        "api_app_id": "A1",
        "team": {"id": "T1"},
        "user": {"id": "U1"},
        "view": {"id": "V1", "private_metadata": json.dumps({"cloud_provider": "aws"}), "state": {"values": values}},
    }
    ack = MagicMock()
    with patch.object(modals.core_requests, "begin_submission") as begin:
        modals.handle_details_submission(ack, body)
    assert not any(c.kwargs.get("response_action") == "errors" for c in ack.call_args_list)
    begin.assert_called_once()
    assert "role-007" in repr(begin.call_args)


def test_the_permission_options_listener_is_registered():
    source = (Path(__file__).resolve().parents[2] / "src/app.py").read_text()
    assert 'app.options("permission_select")(handle_permission_options)' in source


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class _SlowTable:
    def __init__(self, clock, cost, item):
        self.clock, self.cost, self.item, self.calls = clock, cost, item, 0

    def get_item(self, **kwargs):
        self.calls += 1
        self.clock.now += self.cost
        return {"Item": self.item}


class _SlowResource:
    def __init__(self, table):
        self.table = table
        self.tables = []

    def Table(self, name):
        self.tables.append(name)
        return self.table


def test_slow_reads_stop_at_the_budget_and_ack_empty():
    """The real read chain (account row, then the ruleset) runs on the bounded gated
    resource: once the slow first read has spent the budget, the next never starts."""
    from src.services import dynamo

    clock = _Clock()
    account = {
        "account_id": ACCOUNT,
        "cloud_provider": "aws",
        "available_roles": [{"name": "Admin", "time_limited": False}],
    }
    table = _SlowTable(clock, cost=1.0, item=account)
    resource = _SlowResource(table)
    # attempt_fits needs 1.5 s: the account read fits (2.0 left), the ruleset read (1.0 left) does not.
    context = {DEADLINE_CONTEXT_KEY: Deadline.start(clock=clock, budget_seconds=2.0)}
    ack = MagicMock()

    def ruleset_read(policy_id):
        # The autouse conftest stub hides the real read; this keeps its seam (the
        # default resource) so the test sees which client the ruleset read lands on.
        return dynamo._get_dynamodb().Table("role_policies").get_item(Key={"policy_id": policy_id}).get("Item")

    unbounded = MagicMock()
    unbounded.Table.side_effect = AssertionError("unbounded client used")
    with (
        patch.object(dynamo, "get_interaction_dynamodb", return_value=resource),
        patch("src.handlers.interaction_budget.get_interaction_dynamodb", return_value=resource),
        patch.object(dynamo, "_dynamodb", unbounded),
        patch("src.core.policy_store.dynamo.get_role_policy_item", side_effect=ruleset_read),
        patch.object(modals, "_resolve_modal_requester_email", return_value="a@example.com"),
    ):
        modals.handle_permission_options(ack, _options_body(), MagicMock(), context)
    ack.assert_called_once_with(options=[])
    assert table.calls == 1, "the ruleset read must not start once the budget is spent"
