"""The boundary's /cloudaccess and App Home request-access modal, within budget.

``handle_modal_open`` serves both entry points inside the trusted boundary.
Its config reads must (a) run on the boundary's bounded DynamoDB resource,
(b) stop starting new reads once the handler Deadline cannot cover one, and
(c) render retry copy, never "no providers configured", when the budget is
gone or a read fails. Clocks are injected; no test sleeps.
"""

from __future__ import annotations

import json
from urllib.parse import urlencode

import pytest
from botocore.exceptions import ReadTimeoutError

import src.app_identity_boundary as boundary
from src.handlers import commands
from src.security.deadline import Deadline
from src.security.slack_ingress import SlackAssertion

WORKSPACE = "T_BUDGET"
RETRY_COPY = "Couldn't load the access request form in time"
PROVIDERS_UNAVAILABLE_COPY = "Couldn't load the cloud provider list just now"
EMPTY_COPY = "No cloud providers are currently configured"

THREE_PROVIDERS = [
    {"text": {"type": "plain_text", "text": "Tencent"}, "value": "tencent"},
    {"text": {"type": "plain_text", "text": "AWS"}, "value": "aws"},
    {"text": {"type": "plain_text", "text": "Alicloud"}, "value": "alicloud"},
]

FULL_CONFIG = {
    "role_config_ids": {"TencentReadOnly": "rc-1"},
    "aws_permission_set_ids": {"AWSAdmin": "ps-1"},
    "alicloud_access_config_ids": {},  # empty primary: falls back to available_permissions
    "available_permissions": {"AlicloudRead": "ar-1"},
}


class FakeClock:
    def __init__(self, now: float = 1000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeTable:
    def __init__(self, resource: "FakeDynamo"):
        self._resource = resource

    def get_item(self, *, Key, **_kwargs):
        key = Key["config_key"]
        self._resource.reads.append(key)
        behaviour = self._resource.behaviour.get(key, {})
        if "raise" in behaviour:
            raise behaviour["raise"]
        if "advance" in behaviour:
            self._resource.clock.now += behaviour["advance"]
        if key in self._resource.config:
            return {"Item": {"config_key": key, "config_value": self._resource.config[key]}}
        return {}


class FakeDynamo:
    """Stands in for a boto3 DynamoDB resource: records every config read,
    and can advance the injected clock or raise, per key."""

    def __init__(self, clock: FakeClock, config: dict, behaviour: dict | None = None):
        self.clock = clock
        self.config = config
        self.behaviour = behaviour or {}
        self.reads: list[str] = []

    def Table(self, _name):  # noqa: N802 -- mirrors the boto3 resource API
        return FakeTable(self)


class FakeGatewayClient:
    def __init__(self, events: list):
        self.events = events
        self.opened: dict | None = None
        self.updated: list[dict] = []

    def views_open(self, *, view, **_kwargs):
        self.events.append("views_open")
        self.opened = view
        return {"ok": True, "view": {"id": "V_BUDGET"}}

    def views_update(self, *, view, **_kwargs):
        self.events.append("views_update")
        self.updated.append(view)
        return {"ok": True, "view": {"id": "V_BUDGET"}}

    def rendered(self) -> dict:
        assert self.updated, "views_update was never called"
        return self.updated[-1]


def _body() -> bytes:
    return urlencode(
        {
            "command": "/cloudaccess",
            "text": "request",
            "user_id": "U_REQUESTER",
            "team_id": WORKSPACE,
            "channel_id": "C1",
            "trigger_id": "TRIGGER-BUDGET",
            "response_url": "https://hooks.slack.example/1",
        }
    ).encode()


def _event() -> dict:
    return {"body": _body().decode(), "isBase64Encoded": False, "headers": {}}


def _assertion() -> SlackAssertion:
    return SlackAssertion(
        actor_id="U_REQUESTER",
        workspace_id=WORKSPACE,
        body_sha256="0" * 64,
        signed_at=0,
        is_github_jit=False,
        action_id=None,
    )


def _modal_text(view: dict) -> str:
    return json.dumps(view)


@pytest.fixture
def stage(monkeypatch):
    """Wire the boundary's modal path to fakes. Returns a callable that runs
    ``handle_modal_open`` under a Deadline on a fake clock."""
    monkeypatch.setattr(commands, "system_options", lambda: list(THREE_PROVIDERS))
    monkeypatch.delenv("GITHUB_CATALOG_TABLE", raising=False)

    def _unbounded_default_must_not_be_used(*_args, **_kwargs):
        raise AssertionError("the unbounded default DynamoDB resource must not be used on this path")

    monkeypatch.setattr("src.services.dynamo._get_dynamodb", _unbounded_default_must_not_be_used)

    def run(*, config=None, behaviour=None, start_at_gone=False):
        clock = FakeClock()
        dynamo = FakeDynamo(clock, dict(FULL_CONFIG if config is None else config), behaviour)
        gateway = FakeGatewayClient(stage_events)

        def build_bounded():
            stage_events.append("bounded_built")
            return (dynamo, object())

        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: gateway)
        monkeypatch.setattr(boundary, "_bounded_dynamodb", build_bounded)
        deadline = Deadline.start(clock(), clock=clock)
        if start_at_gone:
            clock.now += 10.0
        response = boundary.handle_modal_open(_event(), _assertion(), deadline=deadline)
        return response, gateway, dynamo

    stage_events: list = []
    run.events = stage_events
    return run


def test_happy_path_within_budget_renders_the_real_modal_from_bounded_reads(stage):
    response, gateway, dynamo = stage()

    values = [o["value"] for o in gateway.rendered()["blocks"][0]["element"]["options"]]
    assert values == ["tencent", "aws", "alicloud"]
    assert gateway.rendered()["callback_id"] == "system_select_modal"
    assert RETRY_COPY not in _modal_text(gateway.rendered())
    # Tencent 1 + AWS 1 + Alicloud primary 1 + Alicloud fallback 1.
    assert dynamo.reads == [
        "role_config_ids",
        "aws_permission_set_ids",
        "alicloud_access_config_ids",
        "available_permissions",
    ]
    assert response == {"statusCode": 200, "body": "", "headers": {}}


def test_the_bounded_resource_is_the_one_every_config_read_uses(stage):
    _response, _gateway, dynamo = stage()

    assert dynamo.reads, "the modal build must read config through the bounded resource"


def test_budget_expiring_between_reads_stops_further_reads_and_renders_retry(stage):
    # The first read burns 1.2 s: 1.3 s remain, below one bounded read's
    # worst case (0.5 connect + 1.0 read), so no further read may start.
    _response, gateway, dynamo = stage(behaviour={"role_config_ids": {"advance": 1.2}})

    assert dynamo.reads == ["role_config_ids"]
    rendered = _modal_text(gateway.rendered())
    assert RETRY_COPY in rendered
    assert EMPTY_COPY not in rendered
    assert "system_select_modal" not in rendered


def test_budget_gone_before_the_first_read_makes_no_config_read(stage):
    _response, gateway, dynamo = stage(start_at_gone=True)

    assert dynamo.reads == []
    assert "bounded_built" not in stage.events
    assert RETRY_COPY in _modal_text(gateway.rendered())


def test_a_fully_built_form_is_sent_even_when_the_deadline_expired_during_the_last_read(stage):
    # Alicloud's primary key is populated, so no fallback read follows. The last
    # read runs the clock past the deadline, but every read was admitted in
    # budget and the form is built. views_update costs one call either way, so
    # the built form is sent, not swapped for retry copy.
    config = dict(FULL_CONFIG, alicloud_access_config_ids={"AlicloudAdmin": "ac-1"})
    _response, gateway, dynamo = stage(config=config, behaviour={"alicloud_access_config_ids": {"advance": 2.5}})

    assert dynamo.reads == ["role_config_ids", "aws_permission_set_ids", "alicloud_access_config_ids"]
    assert gateway.rendered()["callback_id"] == "system_select_modal"
    assert RETRY_COPY not in _modal_text(gateway.rendered())


def test_views_open_happens_before_the_bounded_resource_is_built(stage):
    # The trigger_id window is ~3 s. A cold resource build must run AFTER the
    # placeholder is open, so it can never spend the trigger_id.
    _response, _gateway, _dynamo = stage()

    assert stage.events[:2] == ["views_open", "bounded_built"]


def test_a_bounded_read_raising_renders_unavailable_copy_not_the_empty_providers_modal(stage):
    timeout = ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com/")
    _response, gateway, _dynamo = stage(behaviour={"aws_permission_set_ids": {"raise": timeout}})

    rendered = _modal_text(gateway.rendered())
    assert PROVIDERS_UNAVAILABLE_COPY in rendered
    assert EMPTY_COPY not in rendered
    assert "system_select_modal" not in rendered


def test_a_read_that_raises_stops_the_build_without_starting_later_reads(stage):
    timeout = ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com/")
    _response, _gateway, dynamo = stage(behaviour={"role_config_ids": {"raise": timeout}})

    assert dynamo.reads == ["role_config_ids"]


def test_handle_slack_request_passes_its_own_deadline_object_to_the_modal_open(monkeypatch):
    """Identity, not equality: a fresh ``Deadline.start()`` at the modal would
    still answer ``remaining() ~ 2.5`` and pass a value check."""
    seen = {}

    def record(event, assertion, deadline=None):
        seen["deadline"] = deadline
        return {"statusCode": 200, "body": "", "headers": {}}

    monkeypatch.setattr(boundary, "handle_modal_open", record)
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": "secret"})
    monkeypatch.setattr("src.security.slack_ingress.assert_slack_request", lambda event, **_kwargs: _assertion())

    deadline = Deadline.start(1000.0, clock=FakeClock())
    boundary.handle_slack_request(_event(), deadline=deadline)

    assert seen["deadline"] is deadline


def test_lambda_handler_anchors_the_deadline_at_receipt_and_hands_it_down(monkeypatch):
    """The receipt reading comes from the handler's own clock read, so the
    deadline is ``receipt + 2.5``, not a fresh timer started later."""
    seen = {}

    class _ReceiptClock:
        @staticmethod
        def monotonic():
            return 500.0

    def record(event, context_unused=None, *, deadline=None):
        seen["deadline"] = deadline
        return {"statusCode": 200, "body": "", "headers": {}}

    monkeypatch.setattr(boundary, "time", _ReceiptClock)
    monkeypatch.setattr(boundary, "is_web_request", lambda event: False)
    monkeypatch.setattr(boundary, "handle_slack_request", lambda event, deadline=None: record(event, deadline=deadline))

    boundary.lambda_handler(_event(), None)

    assert isinstance(seen["deadline"], Deadline)
    assert seen["deadline"]._deadline_at == 500.0 + 2.5


@pytest.mark.parametrize("azure_flag_state", [{"azure-dev": "on", "azure-primary": "on"}], indirect=True)
@pytest.mark.parametrize("first_configured", [True, False])
def test_group_stops_at_first_configured_tenant(stage, monkeypatch, azure_flag_state, first_configured):
    monkeypatch.setattr(commands, "system_options", lambda: [{"value": "group:azure"}])
    roles = {"Reader": "id"}
    config = {"azure_dev_role_ids": roles}
    if first_configured:
        config["azure_primary_role_ids"] = roles
    _, gateway, dynamo = stage(config=config)
    assert gateway.rendered()["callback_id"] == "system_select_modal"
    assert dynamo.reads == (
        ["azure_primary_role_ids"]
        if first_configured
        else ["azure_primary_role_ids", "available_permissions", "azure_dev_role_ids"]
    )
