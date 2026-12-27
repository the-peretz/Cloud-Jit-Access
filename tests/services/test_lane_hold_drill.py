import io
import json
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from src import app_grant_worker, app_revoke
from src.services.providers import lane_proxy

CALLERS = {"grant_worker": app_grant_worker, "revoke": app_revoke}


class FakeLam:
    def __init__(self, throttle=False):
        self.throttle = throttle
        self.calls = []

    @property
    def actions(self):
        return [json.loads(c["Payload"])["action"] for c in self.calls]

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        if self.throttle:
            raise ClientError({"Error": {"Code": "TooManyRequestsException", "Message": "x"}}, "Invoke")
        body = json.dumps({"ok": True, "result": {"held_ms": 8000}}).encode()
        return {"StatusCode": 200, "Payload": io.BytesIO(body)}


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "cloud-access-bot-oci-lane:live")
    monkeypatch.setenv("GCP_LANE_FUNCTION_NAME", "cloud-access-bot-gcp-lane:live")
    fake = FakeLam()
    monkeypatch.setattr(lane_proxy.boto3, "client", lambda service, config=None: fake)
    return fake


@pytest.fixture
def throttling_lam(monkeypatch):
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "cloud-access-bot-oci-lane:live")
    fake = FakeLam(throttle=True)
    monkeypatch.setattr(lane_proxy.boto3, "client", lambda service, config=None: fake)
    return fake


def invoke_caller(caller, event):
    ctx = SimpleNamespace(get_remaining_time_in_millis=lambda: 30_000)
    return CALLERS[caller].lambda_handler(event, ctx)


@pytest.mark.parametrize("caller", ["grant_worker", "revoke"])
@pytest.mark.parametrize("provider", ["gcp", "oci"])
def test_the_drill_action_makes_one_bounded_hold_call(caller, provider, lam):
    out = invoke_caller(caller, {"action": "lane_hold_drill", "provider": provider})
    assert lam.actions == ["hold"]
    assert out["ok"] is True and out["result"]["held"] is True
    assert isinstance(out["result"]["waited_ms"], int)
    sent = json.loads(lam.calls[0]["Payload"])
    assert sent["deadline_ms"] > 0 and lam.calls[0]["InvocationType"] == "RequestResponse"


@pytest.mark.parametrize("caller", ["grant_worker", "revoke"])
@pytest.mark.parametrize("provider", ["aws", "nope", None, 7])
def test_the_drill_action_refuses_a_provider_that_is_not_a_lane(caller, provider, lam):
    out = invoke_caller(caller, {"action": "lane_hold_drill", "provider": provider})
    assert out["ok"] is False and lam.actions == []


@pytest.mark.parametrize("caller", ["grant_worker", "revoke"])
def test_a_throttled_lane_returns_at_once(caller, throttling_lam):
    out = invoke_caller(caller, {"action": "lane_hold_drill", "provider": "oci"})
    assert out["ok"] is True
    assert out["result"]["held"] is False and out["result"]["waited_ms"] < 1000


def test_the_drill_runs_with_the_provider_dark(monkeypatch, lam):
    monkeypatch.setenv("FLAG_PROVIDER_GCP", "false")
    out = invoke_caller("revoke", {"action": "lane_hold_drill", "provider": "gcp"})
    assert out["result"]["held"] is True


def test_proxy_hold_is_false_on_lane_unavailable(throttling_lam):
    from src.core import provider_catalog

    assert lane_proxy.LaneProxyProvider(provider_catalog.get("oci")).hold(deadline_ms=10**13) is False
