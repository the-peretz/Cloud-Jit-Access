"""A lane's definite refusal and a stored member cross proxy -> grant worker -> ``invoke_grant_worker`` unchanged."""

import io
import json
from unittest.mock import patch

import pytest

from src import app_grant_worker
from src.core.provider_catalog import get as catalog_get
from src.services import grant_execution
from src.services import lane_request_store as store
from src.services.providers import oci_identity
from src.services.providers.lane_proxy import LaneProxyProvider
from tests.services.test_grant_worker_lane import _request

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]

LANE_FUNCTION = "cloud-access-bot-oci-lane:live"
WORKER_FUNCTION = "cloud-access-bot-grant-worker:live"


class Hop:
    """One fake Lambda client: the worker function runs the real handler, the lane function answers ``lane_result``."""

    def __init__(self, lane_result):
        self.lane_result = lane_result
        self.request = _request()

    def invoke(self, **kwargs):
        if kwargs["FunctionName"] == LANE_FUNCTION:
            body = {"ok": True, "result": self.lane_result}
        else:
            event = json.loads(kwargs["Payload"])
            with (
                patch("src.app_grant_worker.get_access_request", return_value=self.request),
                patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
                patch("src.app_grant_worker.require_sandbox_access_allowed", return_value=None),
                patch("src.app_grant_worker.get_provider", return_value=LaneProxyProvider(catalog_get("oci"))),
                patch.object(store, "stamp_add_window_for_create", return_value=store.STAMPED),
            ):
                body = app_grant_worker.lambda_handler(event, None)
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(body).encode())}


def _create(monkeypatch, lane_result):
    monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", WORKER_FUNCTION)
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", LANE_FUNCTION)
    hop = Hop(lane_result)
    monkeypatch.setattr(grant_execution.boto3, "client", lambda *a, **k: hop)
    with (
        patch.object(oci_identity, "get_config_value", return_value={"Admin": {"DEFAULT": "g1"}}),
        patch.object(grant_execution, "require_provider_enabled"),
        patch.object(grant_execution, "require_sandbox_access_allowed", return_value=None),
    ):
        return grant_execution.execute_assign_role(None, hop.request, {})


def test_a_definite_refusal_arrives_unchanged(monkeypatch):
    result = _create(monkeypatch, {"added": False, "refused": "user_not_found"})
    assert result == {
        "status": "failure",
        "success": False,
        "error": "lane_user_not_found",
        "error_code": "lane_user_not_found",
    }


def test_a_stored_member_arrives_unchanged(monkeypatch):
    result = _create(monkeypatch, {"added": True, "member": "user:a@acme.example"})
    assert result["status"] == "success" and result["lane_member"] == "user:a@acme.example"
