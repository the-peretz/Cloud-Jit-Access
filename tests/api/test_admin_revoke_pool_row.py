"""POST /v1/grants/{id}/revoke for a sandbox pool row (Plan 2 Task 5a, G3).

The only revoke surface that exists today (there is no MCP or Slack cloud revoke). A queued revoke answers
``202 {"status": "revoke_queued"}`` with the row still active; with the queue disabled it runs inline and
stays ``200 revoked`` (Plan 1 behaviour). Everything below the router is real, on moto.
"""

from unittest.mock import patch

import pytest

from src.core.errors import Transient
from src.core.sandbox import work_hook
from tests.core.sandbox.pool_world import NORMAL_ACCOUNT, POOL_ACCOUNT, pool_world

ADMIN = "admin@acme.example"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture
def world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=True) as built:
        with patch("src.api.routers.admin_actions.get_slack_client", return_value=built.client):
            yield built


@pytest.fixture
def inline_world(monkeypatch):
    with pool_world(monkeypatch, queue_enabled=False) as built:
        with patch("src.api.routers.admin_actions.get_slack_client", return_value=built.client):
            yield built


def _post(make_client, request_id="req-1"):
    return make_client(email=ADMIN, is_admin=True).post(f"/v1/grants/{request_id}/revoke", json={"reason": "done"})


def test_manual_revoke_of_pool_row_is_queued(world, make_client):
    world.row("req-1", status="approved")

    response = _post(make_client)

    assert response.status_code == 202
    assert response.json() == {"request_id": "req-1", "status": "revoke_queued"}
    assert world.stored("req-1").status == "approved"  # the row is unchanged
    [(action, payload, group)] = world.sqs.messages()
    assert (action, group) == ("sandbox_retire_request", f"account#{POOL_ACCOUNT}")
    assert payload["request_id"] == "req-1"
    assert payload["reason"] == "done"
    assert payload["final_status"] == "revoked"
    assert payload["source"] in {"api", "web", "mcp"}
    assert payload["actor"] and payload["actor_type"]
    assert world.provider.revokes == []


def test_manual_revoke_of_pool_row_runs_inline_while_queue_disabled(inline_world, make_client):
    world = inline_world
    world.row("req-1", status="approved")

    response = _post(make_client)

    assert response.status_code == 200
    assert response.json() == {"request_id": "req-1", "status": "revoked"}
    assert len(world.provider.revokes) == 1
    assert world.sqs.sent == []
    assert world.stored("req-1").status == "revoked"


def test_manual_revoke_of_normal_account_is_unchanged(world, make_client):
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    response = _post(make_client)

    assert response.status_code == 200
    assert response.json()["status"] == "revoked"
    assert len(world.provider.revokes) == 1
    assert world.sqs.sent == []


def test_a_queue_that_cannot_take_the_message_is_an_error_not_a_202(world, make_client):
    world.row("req-1", status="approved")

    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    response = _post(make_client)

    assert response.status_code == 503
    assert world.stored("req-1").status == "approved"


def test_the_failed_revoke_still_writes_its_failure_audit_row_not_a_success_one(world, make_client):
    world.row("req-1", status="revoked", expires_in=None)

    with patch("src.core.audit.put_audit_event") as put:
        response = _post(make_client)

    assert response.status_code == 409
    assert [call.args[0]["action"] for call in put.call_args_list] == ["grant.revoke_failed"]


def test_a_queued_admin_revoke_is_attributed_to_the_admin_in_the_audit_row_and_the_dm(world, make_client):
    world.row("req-1", status="approved")

    with patch("src.core.audit.put_audit_event") as put:
        response = _post(make_client)
        assert response.status_code == 202
        assert world.run_queue() == ["revoked"]

    assert world.stored("req-1").status == "revoked"
    rows = [call.args[0] for call in put.call_args_list]
    [revoked] = [r for r in rows if r["action"] == "grant.revoked"]
    assert revoked["actor"] and revoked["actor"] != "sandbox-sweep"
    assert revoked["details"]["reason"] == "done"
    assert revoked["details"]["action_source"] in {"api", "web", "mcp"}
    [dm] = world.dms()
    assert f"revoked by {revoked['actor']}: done" in dm["text"]
    assert "<@" not in dm["text"]
    assert "sandbox-sweep" not in dm["text"]


def test_a_throttled_accounts_table_fails_the_revoke_with_503_while_the_queue_is_enabled(world, make_client):
    world.row("req-1", status="approved")

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        response = _post(make_client)

    assert response.status_code == 503
    assert world.stored("req-1").status == "approved"
    assert world.provider.revokes == []


def test_a_throttled_accounts_table_does_not_fail_a_normal_account_revoke_while_the_queue_is_disabled(
    inline_world, make_client
):
    world = inline_world
    world.row("req-1", status="approved", account_id=NORMAL_ACCOUNT, lease_id=None)

    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("accounts table throttled")):
        response = _post(make_client)

    assert response.status_code == 200
    assert response.json()["status"] == "revoked"
    assert len(world.provider.revokes) == 1
