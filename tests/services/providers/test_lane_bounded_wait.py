import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from botocore.exceptions import ReadTimeoutError

from src.core.lane_contract import ACTION_ADD_MEMBER, ACTION_REMOVE_MEMBER, cap_for
from src.services.providers import lane_proxy
from src.services.providers.lane_proxy import LaneProxyProvider
from tests.services.providers.test_lane_proxy import FakeLambda, _lazy

TERRAFORM = Path(__file__).resolve().parents[3] / "infrastructure" / "terraform"
KW = dict(provider_principal_id="u1", provider_permission_id="g1")


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "cloud-access-bot-oci-lane:live")
    monkeypatch.setenv("GCP_LANE_FUNCTION_NAME", "cloud-access-bot-gcp-lane:live")
    monkeypatch.setenv("AZURE_LANE_FUNCTION_NAME", "cloud-access-bot-azure-lane:live")
    fake = FakeLambda(_lazy({"ok": True, "result": {}}))
    fake.configs = []

    def factory(service, config=None):
        fake.configs.append(config)
        return fake

    monkeypatch.setattr(lane_proxy.boto3, "client", factory)
    return fake


@pytest.fixture
def hung_lane(lam):
    lam.reply = ReadTimeoutError(endpoint_url="https://lambda.invalid")
    return lam


def _proxy(lane):
    return LaneProxyProvider(SimpleNamespace(lane=lane, id={"oci": "oci", "gcp": "gcp", "azure": "azure-dev"}[lane]))


@pytest.mark.parametrize("lane", ["oci", "gcp", "azure"])
@pytest.mark.parametrize("action", [ACTION_ADD_MEMBER, ACTION_REMOVE_MEMBER])
def test_a_caller_never_waits_on_a_lane_longer_than_cap_plus_margin(lane, action, lam):
    _proxy(lane)._invoke(action, {}, None)
    cfg = lam.configs[-1]
    assert (cfg.connect_timeout, cfg.read_timeout, cfg.retries) == (1, cap_for(action) + 2, {"max_attempts": 0})
    assert cfg.connect_timeout + cfg.read_timeout <= 11


@pytest.mark.parametrize("lane", ["oci", "gcp", "azure"])
def test_a_hung_lane_gives_a_pending_grant_not_an_error(lane, hung_lane):
    result = _proxy(lane).assign_role("a@example.com", "acct", "Admin", expires_epoch=5000, **KW)
    assert result["status"] == "pending" and result["success"] is False
    assert len(hung_lane.calls) == 1


@pytest.mark.parametrize("lane", ["oci", "gcp", "azure"])
def test_a_hung_lane_gives_lane_unavailable_for_a_revoke(lane, hung_lane):
    result = _proxy(lane).revoke_role("a@example.com", "acct", "Admin", **KW)
    assert result["error_code"] == "lane_unavailable" and result["success"] is False
    assert len(hung_lane.calls) == 1


def _reserved(filename, function):
    text = (TERRAFORM / filename).read_text()
    block = text.split(f'resource "aws_lambda_function" "{function}"', maxsplit=1)[1].split("\nresource ", 1)[0]
    return int(re.search(r"reserved_concurrent_executions\s*=\s*(\d+)", block).group(1))


#: Each caller's own slots, before any lane (gcp spec 5.7, Alex 2026-11-19).
CALLER_BASE = 10


def test_both_callers_reserve_ten_plus_every_counted_lane_bulkhead():
    """Each caller can hold every synchronous GCP and Azure wait. OCI is deliberately excluded."""
    gcp = _reserved("gcp_lane.tf", "gcp_lane")
    azure = _reserved("azure_lane.tf", "azure_lane")
    assert (gcp, azure) == (10, 5)
    assert _reserved("grant_worker.tf", "grant_worker") == CALLER_BASE + gcp + azure
    assert _reserved("lambda.tf", "revoke") == CALLER_BASE + gcp + azure
