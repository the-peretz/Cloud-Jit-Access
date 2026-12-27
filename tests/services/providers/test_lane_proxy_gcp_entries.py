import json
import time

import pytest

from tests.services.providers.test_lane_proxy import FakeLambda, _lazy, _reply  # noqa: F401
from src.services.providers import lane_proxy
from src.services.providers.lane_proxy import LaneProxyProvider, LaneUnavailable
from types import SimpleNamespace


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("GCP_LANE_FUNCTION_NAME", "cloud-access-bot-gcp-lane:live")
    fake = FakeLambda(_lazy({"ok": True, "result": {"entries": []}}))
    monkeypatch.setattr(lane_proxy.boto3, "client", lambda service, config=None: fake)
    return fake


def _deadline():
    return int(time.time() * 1000) + 25000


def test_list_entries_returns_the_lane_entries_for_the_project(lam):
    entry = {"role": "roles/writer", "member": "user:a@x.com", "title": "cab-jit r", "expression": "e"}
    lam.reply = _lazy({"ok": True, "result": {"entries": [entry]}})
    provider = LaneProxyProvider(SimpleNamespace(lane="gcp", id="gcp"))
    assert provider.list_entries("proj-a", deadline_ms=_deadline()) == [entry]
    assert json.loads(lam.calls[0]["Payload"])["project_id"] == "proj-a"


@pytest.mark.parametrize("result", [{}, {"entries": "bad"}, {"entries": None}])
def test_a_missing_or_malformed_entries_list_is_unavailable(lam, result):
    lam.reply = _lazy({"ok": True, "result": result})
    provider = LaneProxyProvider(SimpleNamespace(lane="gcp", id="gcp"))
    with pytest.raises(LaneUnavailable):
        provider.list_entries("proj-a", deadline_ms=_deadline())
