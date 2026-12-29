from dataclasses import replace
from types import SimpleNamespace

from src.core.provider_catalog import get
from src.services.providers import gcp_identity, lane_proxy
from src.services.providers.lane_proxy import LaneProxyProvider


def test_identity_is_bound_to_its_provider(monkeypatch):
    module = SimpleNamespace(for_provider=lambda provider_id: SimpleNamespace(provider_id=provider_id))
    monkeypatch.setitem(lane_proxy._IDENTITY, "fake", module)
    monkeypatch.setitem(lane_proxy._FUNCTION_ENV, "fake", "FAKE_LANE_FUNCTION_NAME")
    entry = replace(get("gcp"), id="fake-b", lane="fake")
    assert LaneProxyProvider(entry)._identity.provider_id == "fake-b"


def test_modules_without_for_provider_are_used_as_is():
    assert LaneProxyProvider(get("gcp"))._identity is gcp_identity
