"""Task 7: the worker's Oracle Cloud branch under each real `provider.oci` flag state (spec 5.1a, F7-2).

Only the lane's `add_member` refuses when the flag is off or killed. The check path never runs the provider gate
(its failure result would push OCI down reconciliation's `failure` branch); the lane's `provider_disabled` refusal
reaches it as an unknown outcome, which the proxy turns into pending.
"""

from unittest.mock import patch

import pytest

from src.core import provider_catalog
from src.services.providers.lane_proxy import LaneProxyProvider, LaneUnavailable
from tests.services.test_grant_worker_lane import CHECK, CREATE, World, _request

STATES = pytest.mark.parametrize("oci_flag_state", ["on", "never_enabled", "killed"], indirect=True)
PENDING = {"status": "pending", "success": False, "error": None}


def _refusing_proxy():
    proxy = LaneProxyProvider(provider_catalog.get("oci"))
    return patch.object(proxy, "_invoke", side_effect=LaneUnavailable("lane refused")), proxy


@STATES
def test_check_is_pending_in_every_flag_state(oci_flag_state):
    world = World(_request("grant_pending"))
    refusal, proxy = _refusing_proxy()
    world.provider = proxy
    with refusal:
        result = world.run(CHECK)
    assert result["ok"] is True
    assert result["result"]["status"] == "pending" and result["result"]["success"] is False
    assert result["result"].get("error") is None
    world.stamp_reensure.assert_called_once()


@STATES
def test_create_gate_behaviour_per_flag_state(oci_flag_state):
    world = World(_request())
    result = world.run(CREATE)
    if oci_flag_state == "on":
        assert result["ok"] is True and result["result"]["success"] is True
        return
    # The provider gate runs before the lane branch on create (brief step 3): no stamp, no add.
    assert result == {
        "ok": True,
        "result": {"status": "failure", "success": False, "error": "provider_disabled"},
    }
    world.stamp_create.assert_not_called()
    world.provider.assign_role.assert_not_called()
