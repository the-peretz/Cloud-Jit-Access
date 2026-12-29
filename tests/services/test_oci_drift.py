"""Alert-only membership drift report, Oracle Cloud adapter (spec 5.1a), driven through the lane-neutral runner.

The fake proxy records every method the drift path calls, so "alert-only" is proven by what was asked of the lane.
"""

import ast
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.oci import CONFIRMED_GRANT_MIN_AGE_SECONDS
from src.models.request import AccessRequest
from src.services import lane_drift, lane_cleanup, oci_drift, ops_notify

SRC = Path(__file__).resolve().parents[2] / "src"
STATE_KEY = "oci_drift_report_state"
GROUP_IDS = {
    "Admin": {"DEFAULT": "gA", "TEST": "tA"},
    "ReadOnly": {"DEFAULT": "gR", "TEST": "tR"},
    "Billing": {"DEFAULT": "gB", "TEST": "tB"},
}
ALL_GROUPS = [("DEFAULT", "gA"), ("DEFAULT", "gB"), ("DEFAULT", "gR"), ("TEST", "tA"), ("TEST", "tB"), ("TEST", "tR")]


class FakeConfig:
    """Config table with the generation fence of ``put_config_value_if_newer``."""

    def __init__(self):
        self.items = {}
        self.refuse = False
        self.writes = []

    def get(self, key, *, consistent=False, dynamodb_resource=None):
        return self.items.get(key)

    def put(self, key, value, *, force=False):
        self.writes.append(key)
        if self.refuse:
            return False
        current = self.items.get(key)
        if not force and current is not None and not current["generation"] < value["generation"]:
            return False
        self.items[key] = value
        return True


class FakeProxy:
    def __init__(self, members=None):
        self.members = members or {}
        self.actions = []
        self.fail = set()

    def list_members(self, tenancy, group_id, *, deadline_ms):
        self.actions.append("list_members")
        if (tenancy, group_id) in self.fail:
            raise RuntimeError("lane unavailable")
        return list(self.members.get((tenancy, group_id), []))

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        self.actions.append(name)
        raise AssertionError(f"drift path called the lane action {name}")


def _row(
    request_id="r1",
    *,
    status="granted",
    tenancy="DEFAULT",
    group="gA",
    user="u1",
    confirmed_age=3600,
    created_hours_ago=1,
    expires_in_hours=2,
    provider="oci",
):
    now = datetime.now(timezone.utc)  # fresh per row: a module-level clock goes stale in a long full run
    item = {
        "request_id": request_id,
        "user_email": f"{request_id}@example.com",
        "slack_user_id": "U1",
        "account_id": tenancy,
        "cloud_provider": provider,
        "permission": "Admin",
        "justification": "j",
        "status": status,
        "created_at": (now - timedelta(hours=created_hours_ago)).isoformat(),
        "provider_principal_id": user,
        "provider_permission_id": group,
        "expires_at": (now + timedelta(hours=expires_in_hours)).isoformat(),
    }
    if confirmed_age is not None:
        item["lane_add_confirmed_at"] = (now - timedelta(seconds=confirmed_age)).isoformat()
    return AccessRequest.from_item(item)


@pytest.fixture
def env(monkeypatch):
    config = FakeConfig()
    proxy = FakeProxy()
    rows: dict[str, list] = {}
    alerts: list[tuple[str, str]] = []

    monkeypatch.setattr(lane_drift, "get_config_value", config.get)
    monkeypatch.setattr(lane_drift, "put_config_value_if_newer", config.put)
    monkeypatch.setattr(oci_drift, "get_config_value", lambda key, **kw: GROUP_IDS if key == "oci_group_ids" else None)
    monkeypatch.setattr(oci_drift, "get_provider", lambda provider_id: proxy)

    def query(status, created_after, *, limit, start_key=None):
        return list(rows.get(status, [])), None

    monkeypatch.setattr(lane_cleanup, "query_requests_by_status_created_after", query)

    def notify(client, *, reason, detail=None):
        alerts.append((reason, detail or ""))
        return True

    monkeypatch.setattr(lane_drift, "notify_operators", notify)

    class Env:
        pass

    e = Env()
    e.config, e.proxy, e.rows, e.alerts = config, proxy, rows, alerts
    e.run = lambda: lane_drift.run_drift_report(client=object(), now=datetime.now(timezone.utc), provider_id="oci")
    return e


def _reasons(env):
    return [reason for reason, _ in env.alerts]


def test_constants():
    assert lane_drift.DRIFT_ACTION == "lane_drift_report"
    assert lane_drift.DRIFT_RUN_SECONDS == 25
    assert lane_drift.DRIFT_CONFIRM_RUNS == 2
    assert lane_drift.DRIFT_INCOMPLETE_ALERT_RUNS == 3
    assert lane_drift.MEMBER_WITHOUT_GRANT == "member_without_grant"
    assert lane_drift.GRANT_WITHOUT_MEMBER == "grant_without_member"
    assert lane_drift.state_key("oci") == STATE_KEY


def test_drift_path_invokes_only_list_members(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.rows["granted"] = [_row(user="u9")]
    env.run()
    env.run()

    assert set(env.proxy.actions) <= {"list_members"}
    assert env.proxy.actions.count("list_members") == 12
    for module in ("lane_drift.py", "oci_drift.py"):
        text = (SRC / "services" / module).read_text()
        for forbidden in ("assign_role", "revoke_role", "add_member", "remove_member"):
            assert forbidden not in text, (module, forbidden)


def test_complete_run_with_no_discrepancy_is_quiet(env):
    result = env.run()
    assert result == {
        "provider": "oci",
        "complete": True,
        "found": [],
        "resolved": [],
        "incomplete_runs": 0,
        "open": 0,
        "not_running": False,
    }
    assert env.alerts == []


def test_alert_only_on_second_consecutive_complete_run(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    first = env.run()
    assert first["found"] == [] and env.alerts == []
    second = env.run()
    assert second["found"] == ["DEFAULT|gA|stray|member_without_grant"]
    assert _reasons(env) == ["lane_drift_found"]
    assert "DEFAULT|gA|stray|member_without_grant" in env.alerts[0][1]


def test_alerted_discrepancy_is_not_realerted_every_run(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    for _ in range(5):
        env.run()
    assert _reasons(env) == ["lane_drift_found"]


def test_incomplete_run_neither_counts_nor_resets(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.proxy.fail = {("DEFAULT", "gA")}
    incomplete = env.run()
    assert incomplete["complete"] is False and incomplete["incomplete_runs"] == 1
    env.proxy.fail = set()
    env.run()
    assert _reasons(env) == ["lane_drift_found"]


def test_incomplete_run_between_a_seen_and_a_cleared_run_gives_no_alert(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.proxy.fail = {("DEFAULT", "gA")}
    env.run()
    env.proxy.fail = set()
    env.proxy.members = {}
    env.run()
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    assert env.alerts == []


def test_incomplete_run_alerts_nothing_even_with_a_seen_discrepancy(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.proxy.fail = {("TEST", "tR")}
    env.run()
    assert env.alerts == []


def test_every_configured_group_is_listed(env):
    env.run()
    assert env.proxy.actions == ["list_members"] * 6


def test_missing_group_config_is_incomplete(env, monkeypatch):
    monkeypatch.setattr(oci_drift, "get_config_value", lambda key, **kw: None)
    result = env.run()
    assert result["complete"] is False


def test_complete_requires_every_group_and_grant_query_within_deadline(env, monkeypatch):
    clock = {"t": time.time()}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    calls = {"n": 0}
    original = env.proxy.list_members

    def slow(tenancy, group_id, *, deadline_ms):
        calls["n"] += 1
        if calls["n"] == 3:
            clock["t"] += 30
        return original(tenancy, group_id, deadline_ms=deadline_ms)

    env.proxy.list_members = slow
    assert env.run()["complete"] is False

    # the grant query finishing past the deadline is incomplete too
    clock["t"] = time.time()
    env.proxy.list_members = original
    env.rows["processing"] = [_row(status="processing")]

    def slow_query(status, created_after, *, limit, start_key=None):
        clock["t"] += 30
        return [], None

    monkeypatch.setattr(lane_cleanup, "query_requests_by_status_created_after", slow_query)
    assert env.run()["complete"] is False


def test_drift_query_is_not_capped_at_coverage_max_pages(env, monkeypatch):
    """F12-1: a big partition must not make every run incomplete; only the run deadline bounds the walk."""
    pages = {"n": 0}

    def query(status, created_after, *, limit, start_key=None):
        if status != "approved":
            return [], None
        pages["n"] += 1
        return [], ({"k": pages["n"]} if pages["n"] < 25 else None)

    monkeypatch.setattr(lane_cleanup, "query_requests_by_status_created_after", query)
    assert env.run()["complete"] is True
    assert pages["n"] == 25


def test_member_without_grant_includes_hand_added(env):
    env.proxy.members = {("TEST", "tB"): ["hand-added"]}
    env.run()
    result = env.run()
    assert result["found"] == ["TEST|tB|hand-added|member_without_grant"]


def test_live_row_of_other_provider_does_not_cover_a_member(env):
    env.proxy.members = {("DEFAULT", "gA"): ["u1"]}
    env.rows["granted"] = [_row(provider="aws")]
    env.run()
    assert env.run()["found"] == ["DEFAULT|gA|u1|member_without_grant"]


def test_grant_without_member_needs_confirmed_5min_and_excludes_pending(env):
    env.rows["granted"] = [
        _row("old", user="u-old", confirmed_age=CONFIRMED_GRANT_MIN_AGE_SECONDS + 60),
        _row("fresh", user="u-fresh", confirmed_age=CONFIRMED_GRANT_MIN_AGE_SECONDS - 60),
        _row("unconfirmed", user="u-unconf", confirmed_age=None),
    ]
    env.rows["processing"] = [_row("p", status="processing", user="u-proc", confirmed_age=3600)]
    env.rows["grant_pending"] = [_row("gp", status="grant_pending", user="u-gp", confirmed_age=3600)]
    env.rows["finalizing"] = [_row("fin", status="finalizing", user="u-fin", confirmed_age=3600)]
    env.rows["approved"] = [_row("app", status="approved", user="u-app", confirmed_age=3600)]
    env.run()
    result = env.run()
    assert result["found"] == [
        "DEFAULT|gA|u-app|grant_without_member",
        "DEFAULT|gA|u-fin|grant_without_member",
        "DEFAULT|gA|u-old|grant_without_member",
    ]


def test_expired_row_is_not_live(env):
    env.proxy.members = {("DEFAULT", "gA"): ["u1"]}
    env.rows["granted"] = [_row(expires_in_hours=-1)]
    env.run()
    assert env.run()["found"] == ["DEFAULT|gA|u1|member_without_grant"]


def test_resolved_reported_once_when_complete_run_no_longer_sees_it(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.run()
    env.proxy.members = {}
    resolved = env.run()
    assert resolved["resolved"] == ["DEFAULT|gA|stray|member_without_grant"]
    env.run()
    assert _reasons(env) == ["lane_drift_found", "lane_drift_resolved"]


def test_incomplete_run_does_not_resolve(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.run()
    env.proxy.fail = {("DEFAULT", "gA")}
    env.run()
    assert _reasons(env) == ["lane_drift_found"]


def test_three_incomplete_runs_alert_not_running(env):
    env.proxy.fail = {("DEFAULT", "gA")}
    results = [env.run() for _ in range(4)]
    assert [r["incomplete_runs"] for r in results] == [1, 2, 3, 4]
    assert _reasons(env) == ["lane_drift_not_running"]
    env.proxy.fail = set()
    assert env.run()["incomplete_runs"] == 0


def test_state_in_config_table_not_audit_log(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    assert env.config.writes == [STATE_KEY]
    state = env.config.items[STATE_KEY]
    assert set(state) == {
        "generation",
        "discrepancies",
        "alerted",
        "incomplete_runs",
        "not_running_alerted",
        "updated_at",
    }
    assert state["discrepancies"] == ["DEFAULT|gA|stray|member_without_grant"]
    assert state["generation"] == 1
    source = (SRC / "services" / "lane_drift.py").read_text()
    assert "audit" not in source


def test_state_is_written_before_any_alert(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    order = []
    original_put = env.config.put
    env.config.put = lambda *a, **kw: (order.append("write"), original_put(*a, **kw))[1]
    lane_drift.put_config_value_if_newer = env.config.put
    with patch.object(lane_drift, "notify_operators", lambda *a, **kw: order.append("alert")):
        env.run()
    assert order == ["write", "alert"]


def test_refused_state_write_sends_no_alert(env):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.config.refuse = True
    result = env.run()
    assert env.alerts == [] and result["found"] == []


def test_late_approval_not_reported(env):
    env.proxy.members = {("DEFAULT", "gA"): ["u1"]}
    env.rows["approved"] = [_row(status="approved", created_hours_ago=20, confirmed_age=None)]
    env.run()
    assert env.run()["found"] == []


def test_late_add_after_revoke_listed_after_two_complete_runs(env):
    env.proxy.members = {("DEFAULT", "gA"): ["u1"]}
    env.rows["revoked"] = [_row(status="revoked")]
    env.run()
    result = env.run()
    assert result["found"] == ["DEFAULT|gA|u1|member_without_grant"]
    assert set(env.proxy.actions) == {"list_members"}


def test_late_cleanup_remove_reported_and_not_repaired(env):
    env.rows["approved"] = [_row(status="approved", confirmed_age=CONFIRMED_GRANT_MIN_AGE_SECONDS + 1)]
    env.run()
    result = env.run()
    assert result["found"] == ["DEFAULT|gA|u1|grant_without_member"]
    assert "add_member" not in env.proxy.actions and "assign_role" not in env.proxy.actions


def test_failed_alert_delivery_does_not_raise(env, monkeypatch):
    def boom(client, *, reason, detail=None):
        raise RuntimeError("slack down")

    monkeypatch.setattr(lane_drift, "notify_operators", boom)
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    assert env.run()["found"] == ["DEFAULT|gA|stray|member_without_grant"]


def test_ops_notify_registers_lane_drift_reasons():
    for reason in ("lane_drift_found", "lane_drift_resolved", "lane_drift_not_running"):
        assert reason in ops_notify.OPERATOR_MESSAGES
    assert "by hand" in ops_notify.OPERATOR_MESSAGES["lane_drift_found"]
    assert "|" not in ops_notify.OPERATOR_MESSAGES["lane_drift_found"]


def test_drift_action_routed_before_request_id_read():
    tree = ast.parse((SRC / "app_revoke.py").read_text())
    handler = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "lambda_handler")
    source = ast.unparse(handler)
    assert "lane_drift.DRIFT_ACTION" in source
    assert source.index("lane_drift.DRIFT_ACTION") < source.index(
        "return run_scheduled_expiry(event, context, origin='schedule')"
    )


def test_handler_runs_the_named_lane_and_never_raises(monkeypatch):
    from unittest.mock import MagicMock

    from src import app_revoke

    seen = []
    monkeypatch.setattr(app_revoke, "_get_slack_client", lambda: object())
    monkeypatch.setattr(
        lane_drift, "run_drift_report", lambda **kw: seen.append(kw["provider_id"]) or {"complete": True}
    )
    result = app_revoke.lambda_handler({"action": "lane_drift_report", "provider": "oci"}, MagicMock())
    assert result["statusCode"] == 200 and seen == ["oci"]

    def boom(**kw):
        raise RuntimeError("x")

    monkeypatch.setattr(lane_drift, "run_drift_report", boom)
    result = app_revoke.lambda_handler({"action": "lane_drift_report", "provider": "oci"}, MagicMock())
    assert result["statusCode"] == 200 and result["result"]["complete"] is False


@pytest.fixture
def real_config(env, monkeypatch):
    """The state goes through the REAL config helpers on a moto table, so DynamoDB returns Decimal numbers."""
    import boto3
    from moto import mock_aws

    from src.services import dynamo
    from src.services.dynamo import get_config_value, get_table_name, put_config_value_if_newer

    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=get_table_name("config"),
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamo.reset_dynamodb()
        monkeypatch.setattr(lane_drift, "get_config_value", get_config_value)
        monkeypatch.setattr(lane_drift, "put_config_value_if_newer", put_config_value_if_newer)
        yield env
        dynamo.reset_dynamodb()


def test_state_round_trips_through_real_dynamodb_types(real_config):
    env = real_config
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    assert env.run()["found"] == []
    assert env.run()["found"] == ["DEFAULT|gA|stray|member_without_grant"]
    assert _reasons(env) == ["lane_drift_found"]

    env.proxy.fail = {("DEFAULT", "gA")}
    assert [env.run()["incomplete_runs"] for _ in range(3)] == [1, 2, 3]
    assert _reasons(env) == ["lane_drift_found", "lane_drift_not_running"]


def test_undelivered_alert_is_not_recorded_and_is_resent(env, monkeypatch):
    delivered = {"ok": False}

    def notify(client, *, reason, detail=None):
        env.alerts.append((reason, detail or ""))
        return delivered["ok"]

    monkeypatch.setattr(lane_drift, "notify_operators", notify)
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    env.run()
    env.run()
    assert env.config.items[STATE_KEY]["alerted"] == []
    delivered["ok"] = True
    env.run()
    assert env.config.items[STATE_KEY]["alerted"] == ["DEFAULT|gA|stray|member_without_grant"]
    env.run()
    assert _reasons(env) == ["lane_drift_found", "lane_drift_found"]


def test_undelivered_not_running_alert_is_resent_then_recorded(env, monkeypatch):
    delivered = {"ok": False}

    def notify(client, *, reason, detail=None):
        env.alerts.append((reason, detail or ""))
        return delivered["ok"]

    monkeypatch.setattr(lane_drift, "notify_operators", notify)
    env.proxy.fail = {("DEFAULT", "gA")}
    for _ in range(3):
        env.run()
    assert _reasons(env) == ["lane_drift_not_running"]
    delivered["ok"] = True
    env.run()
    assert _reasons(env) == ["lane_drift_not_running"] * 2
    env.run()
    assert _reasons(env) == ["lane_drift_not_running"] * 2

    # a complete run resets the flag, so a later outage alerts again
    env.proxy.fail = set()
    env.run()
    env.proxy.fail = {("DEFAULT", "gA")}
    for _ in range(3):
        env.run()
    assert _reasons(env) == ["lane_drift_not_running"] * 3


def test_a_confirmed_mismatch_logs_open_on_every_run_until_resolved(env, caplog):
    env.proxy.members = {("DEFAULT", "gA"): ["stray"]}
    assert env.run()["open"] == 0  # first sighting, unconfirmed
    for _ in range(3):
        assert env.run()["open"] == 1
    assert caplog.text.count("cloud_access.lane_drift.open provider=oci count=1") == 3
    env.proxy.members = {("DEFAULT", "gA"): []}
    assert env.run()["open"] == 0
    assert caplog.text.count("cloud_access.lane_drift.open") == 3


def test_incomplete_runs_log_not_running_from_the_threshold(env, caplog):
    env.proxy.fail = {("DEFAULT", "gA")}
    results = [env.run() for _ in range(4)]
    assert [r["not_running"] for r in results] == [False, False, True, True]
    assert caplog.text.count("cloud_access.lane_drift.not_running provider=oci") == 2
    env.proxy.fail = set()
    assert env.run()["not_running"] is False
    assert caplog.text.count("cloud_access.lane_drift.not_running") == 2


TOKEN = "cloud_access.lane_drift.not_running provider=oci"


def test_a_state_read_failure_reports_not_running(env, monkeypatch, caplog):
    def boom(*a, **kw):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(lane_drift, "get_config_value", boom)
    result = env.run()
    assert result["not_running"] is True and result["open"] == 0
    assert caplog.text.count(TOKEN) == 1
    assert "secret detail" not in caplog.text.split(TOKEN)[-1]


def test_a_state_write_failure_or_refusal_reports_not_running(env, monkeypatch, caplog):
    env.config.refuse = True
    assert env.run()["not_running"] is True
    assert caplog.text.count(TOKEN) == 1

    def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(lane_drift, "put_config_value_if_newer", boom)
    assert env.run()["not_running"] is True
    assert caplog.text.count(TOKEN) == 2


def test_run_all_lanes_reports_not_running_when_a_lane_run_raises(env, monkeypatch, caplog):
    def boom(**kw):
        raise RuntimeError("x")

    monkeypatch.setattr(lane_drift, "lane_provider_ids", lambda: ["oci"])
    monkeypatch.setattr(lane_drift, "run_drift_report", boom)
    results = lane_drift.run_all_lanes(client=object(), now=datetime.now(timezone.utc))
    assert results[0]["not_running"] is True
    assert caplog.text.count(TOKEN) == 1


def test_handler_failure_logs_not_running_for_the_named_lane(monkeypatch, caplog):
    from unittest.mock import MagicMock

    from src import app_revoke

    def boom(**kw):
        raise RuntimeError("x")

    monkeypatch.setattr(app_revoke, "_get_slack_client", lambda: object())
    monkeypatch.setattr(lane_drift, "run_drift_report", boom)
    result = app_revoke.lambda_handler({"action": "lane_drift_report", "provider": "oci"}, MagicMock())
    assert result["result"]["not_running"] is True
    assert caplog.text.count(TOKEN) == 1
