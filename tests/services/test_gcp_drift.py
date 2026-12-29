"""GCP plan Task 11: the alert-only drift runner, per project, confirmed by two consecutive successful reads."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from src.core.gcp import expiry_expression
from src.services import gcp_drift, lane_drift

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RID = "11111111-1111-4111-8111-111111111111"
RID2 = "22222222-2222-4222-8222-222222222222"
NEVER = "33333333-3333-4333-8333-333333333333"
ROLE = "roles/storage.admin"
MEMBER = "user:a@acme.example"
EXPIRES = NOW + timedelta(hours=2)
EXPR = expiry_expression(int(EXPIRES.timestamp()))
LATER = expiry_expression(int((EXPIRES + timedelta(days=30)).timestamp()))


def live(project, request_id=RID, confirmed_minutes_ago=30, status="granted"):
    return SimpleNamespace(
        request_id=request_id,
        cloud_provider="gcp",
        account_id=project,
        provider_permission_id=ROLE,
        provider_principal_id=MEMBER,
        lane_member=MEMBER,
        user_email="requester@acme.example",
        status=status,
        expires_at=EXPIRES.isoformat(),
        lane_add_confirmed_at=(NOW - timedelta(minutes=confirmed_minutes_ago)).isoformat(),
        lane_end_requested_at=None,
        created_at=(NOW - timedelta(hours=1)).isoformat(),
    )


def ended(project, days_ago=1, request_id=RID, status="revoked"):
    row = live(project, request_id=request_id, status=status)
    row.created_at = (NOW - timedelta(days=days_ago)).isoformat()
    row.expires_at = (NOW - timedelta(days=days_ago) + timedelta(hours=1)).isoformat()
    return row


def tagged(request_id=RID, expression=EXPR, member=MEMBER, role=ROLE):
    return {"role": role, "member": member, "title": f"cab-jit {request_id}", "expression": expression}


def untagged_owner():
    return {"role": "roles/owner", "member": "user:boss@acme.example", "title": "", "expression": None}


class FakeConfig:
    def __init__(self):
        self.items = {}

    def get(self, key, *, consistent=False, dynamodb_resource=None):
        return self.items.get(key)

    def put(self, key, value, *, force=False):
        current = self.items.get(key)
        if not force and current is not None and not current["generation"] < value["generation"]:
            return False
        self.items[key] = value
        return True


class Alerts:
    def __init__(self):
        self.sent = []

    @property
    def reasons(self):
        return [r for r, _ in self.sent]

    def one(self, reason):
        found = [d for r, d in self.sent if r == reason]
        assert len(found) == 1, self.sent
        detail = found[0]
        keys = [line for line in detail.splitlines() if "|" in line]
        return SimpleNamespace(detail=detail, keys=keys)


class Drift:
    def __init__(self, monkeypatch):
        self.config = FakeConfig()
        self.alerts = Alerts()
        self.live_rows = []
        self.ended_rows = []
        self.policies = {}
        self.failing = set()
        self.projects_read = []
        self.actions = []
        self.walk_complete = True
        self.delivered = True
        self.now = NOW
        monkeypatch.setattr(lane_drift, "get_config_value", self.config.get)
        monkeypatch.setattr(lane_drift, "put_config_value_if_newer", self.config.put)
        monkeypatch.setattr(
            gcp_drift.lane_cleanup, "iter_lane_live_rows", lambda pid, **kw: (list(self.live_rows), self.walk_complete)
        )
        monkeypatch.setattr(gcp_drift, "query_requests_by_status_created_after", self._query)
        monkeypatch.setattr(gcp_drift, "get_access_request", lambda rid, **kw: self._by_id().get(rid))
        monkeypatch.setattr(gcp_drift, "get_provider", lambda pid: self)
        monkeypatch.setattr(gcp_drift, "notify_operators", self._notify)

    def _by_id(self):
        return {r.request_id: r for r in self.live_rows + self.ended_rows}

    def _query(self, status, created_after, *, limit=100, start_key=None):
        floor = datetime.fromisoformat(created_after)
        return [r for r in self.ended_rows if r.status == status and datetime.fromisoformat(r.created_at) > floor], None

    def _notify(self, client, *, reason, detail=None, lane_names=None):
        self.alerts.sent.append((reason, detail))
        return self.delivered

    def list_entries(self, project, *, deadline_ms):
        self.actions.append("list_members")
        self.projects_read.append(project)
        if project in self.failing:
            raise RuntimeError("lane down")
        return list(self.policies.get(project, []))

    def rows(self, *rows):
        self.live_rows = [r for r in rows if r.status not in gcp_drift.ENDED_STATUSES]
        self.ended_rows = [r for r in rows if r.status in gcp_drift.ENDED_STATUSES]

    def policy(self, project, entries):
        self.policies[project] = entries

    def fail_read(self, project):
        self.failing = {project}

    def run(self):
        self.projects_read = []
        return gcp_drift.run(client=object(), now=self.now)


@pytest.fixture
def drift(monkeypatch):
    return Drift(monkeypatch)


@pytest.fixture
def alerts(drift):
    return drift.alerts


def test_only_projects_with_live_or_recent_grants_are_read(drift):
    drift.rows(live("proj-a"), ended("proj-b", days_ago=3), ended("proj-c", days_ago=9, request_id=RID2))
    result = drift.run()
    assert sorted(drift.projects_read) == ["proj-a", "proj-b"]
    assert result["read"] == 2 and result["complete"] is True and result["provider"] == "gcp"


def test_no_grants_at_all_is_a_complete_quiet_run(drift, alerts):
    result = drift.run()
    assert result["complete"] is True and alerts.reasons == [] and result["read"] == 0


def test_a_confirmed_grant_without_its_binding_alerts_on_the_second_read(drift, alerts):
    drift.rows(live("proj-a", confirmed_minutes_ago=11))
    drift.policy("proj-a", [])
    drift.run()
    assert alerts.reasons == []
    result = drift.run()
    assert alerts.one("lane_drift_found").keys == [f"proj-a|{RID}|{gcp_drift.GRANT_WITHOUT_BINDING}"]
    assert result["found"] == 1


def test_an_alert_is_sent_once_then_a_resolved_alert_once(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    drift.run()
    assert alerts.reasons == ["lane_drift_found"]
    drift.policy("proj-a", [tagged()])
    result = drift.run()
    assert alerts.reasons == ["lane_drift_found", "lane_drift_resolved"]
    assert result["resolved"] == 1
    drift.run()
    assert alerts.reasons == ["lane_drift_found", "lane_drift_resolved"]


def test_a_grant_confirmed_under_ten_minutes_ago_is_not_expected_yet(drift, alerts):
    drift.rows(live("proj-a", confirmed_minutes_ago=5))
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    assert alerts.reasons == []


def test_a_grant_still_being_processed_is_not_expected(drift, alerts):
    drift.rows(live("proj-a", status="processing"))
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    assert alerts.reasons == []


def test_a_tagged_binding_with_no_live_grant_alerts(drift, alerts):
    drift.rows(ended("proj-a", days_ago=1, request_id=RID))
    drift.policy("proj-a", [tagged(RID)])
    drift.run()
    drift.run()
    assert gcp_drift.BINDING_WITHOUT_GRANT in alerts.one("lane_drift_found").keys[0]


def test_a_tag_the_bot_never_issued_alerts(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged(RID), tagged(NEVER, member="user:evil@acme.example")])
    drift.run()
    drift.run()
    keys = alerts.one("lane_drift_found").keys
    assert keys == [f"proj-a|{NEVER}|{gcp_drift.BINDING_WITHOUT_GRANT}"]


def test_a_later_expiry_inside_the_bots_binding_alerts(drift, alerts):
    drift.rows(live("proj-a", request_id=RID))
    drift.policy("proj-a", [tagged(RID, expression=LATER)])
    drift.run()
    drift.run()
    assert gcp_drift.BINDING_NOT_AS_WRITTEN in alerts.one("lane_drift_found").keys[0]


def test_member_case_does_not_matter(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged(RID, member=MEMBER.upper().replace("USER:", "user:"))])
    drift.run()
    drift.run()
    assert alerts.reasons == []


def test_untagged_access_is_never_reported(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged(RID), untagged_owner()])
    drift.run()
    drift.run()
    assert alerts.reasons == []


def test_an_alert_names_no_member_or_email(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged(NEVER, member="user:evil@acme.example")])
    drift.run()
    drift.run()
    detail = alerts.one("lane_drift_found").detail
    assert "evil@" not in detail and "@acme" not in detail


def test_a_failed_read_is_evidence_of_nothing(drift, alerts):
    drift.rows(live("proj-a", confirmed_minutes_ago=11))
    drift.policy("proj-a", [])
    drift.run()
    drift.fail_read("proj-a")
    result = drift.run()
    assert alerts.reasons == [] and result["complete"] is False and result["read"] == 0
    drift.failing = set()
    drift.run()  # the failed run neither confirmed nor reset: the next successful read is the second one
    assert alerts.reasons == ["lane_drift_found"]


def test_an_incomplete_live_walk_is_an_incomplete_run(drift):
    drift.rows(live("proj-a"))
    drift.walk_complete = False
    assert drift.run()["complete"] is False


def test_a_project_unread_for_thirty_minutes_alerts_not_running(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged()])
    drift.run()
    drift.fail_read("proj-a")
    drift.now = NOW + timedelta(minutes=10)
    drift.run()
    assert alerts.reasons == []
    drift.now = NOW + timedelta(minutes=31)
    drift.run()
    assert alerts.reasons == ["lane_drift_not_running"]
    drift.now = NOW + timedelta(minutes=41)
    drift.run()
    assert alerts.reasons == ["lane_drift_not_running"]


def test_three_runs_that_read_nothing_alert_not_running(drift, alerts):
    drift.rows(live("proj-a"))
    drift.fail_read("proj-a")
    drift.run()
    drift.run()
    assert alerts.reasons == []
    drift.run()
    assert alerts.reasons == ["lane_drift_not_running"]


def test_the_oldest_read_project_goes_first_when_time_runs_out(drift, monkeypatch):
    drift.rows(live("proj-a"), live("proj-b", request_id=RID2))
    drift.now = NOW - timedelta(minutes=5)
    drift.run()
    drift.now = NOW
    order = []
    for _ in range(3):
        reads = []
        monkeypatch.setattr(gcp_drift, "_expired", lambda deadline, reads=reads: len(drift.projects_read) >= 1)
        result = drift.run()
        assert result["complete"] is False and result["read"] == 1
        order.append(drift.projects_read[0])
        drift.now += timedelta(minutes=1)
    assert order[0] != order[1] and order[1] != order[2]


def test_the_report_never_writes_to_google(drift):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged()])
    drift.run()
    assert set(drift.actions) <= {"list_members"}


def test_an_undelivered_alert_is_sent_again_next_run(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    drift.delivered = False
    drift.run()
    drift.run()
    drift.run()
    assert alerts.reasons == ["lane_drift_found", "lane_drift_found"]
    drift.delivered = True
    drift.run()
    drift.run()
    assert alerts.reasons.count("lane_drift_found") == 3


def test_a_project_with_an_alerted_key_stays_read_after_its_grants_age_out(drift, alerts):
    drift.rows(ended("proj-a", days_ago=1))
    drift.policy("proj-a", [tagged(RID)])
    drift.run()
    drift.run()
    drift.rows()
    drift.policy("proj-a", [])
    drift.run()
    assert alerts.reasons == ["lane_drift_found", "lane_drift_resolved"]


def test_the_runner_is_registered_for_gcp():
    assert lane_drift._RUNNERS["gcp"] is gcp_drift.run


def test_constants():
    assert gcp_drift.LOOKBACK == timedelta(days=7)
    assert gcp_drift.ENDED_STATUSES == ("revoked", "expired")
    assert gcp_drift.NOT_RUNNING_AFTER == timedelta(minutes=30)
    assert gcp_drift.EMPTY_RUNS_ALERT == 3


def _cut_short(drift):
    drift.walk_complete = False


def test_a_cut_short_walk_after_an_alerted_key_sends_no_resolved_alert_and_keeps_state(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    assert alerts.reasons == ["lane_drift_found"]
    before = drift.config.items[lane_drift.state_key("gcp")]["projects"]
    _cut_short(drift)
    drift.rows()  # the partial walk did not return the row
    result = drift.run()
    assert alerts.reasons == ["lane_drift_found"] and result["complete"] is False and result["read"] == 0
    assert drift.config.items[lane_drift.state_key("gcp")]["projects"] == before
    assert drift.projects_read == []


def test_a_key_seen_once_then_a_cut_short_walk_then_seen_again_alerts(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    drift.run()
    _cut_short(drift)
    drift.rows()
    drift.run()
    drift.walk_complete = True
    drift.rows(live("proj-a"))
    drift.run()
    assert alerts.reasons == ["lane_drift_found"]


def test_projects_not_reached_for_thirty_minutes_because_walks_keep_failing_alert_not_running(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged()])
    drift.run()
    _cut_short(drift)
    drift.now = NOW + timedelta(minutes=10)
    drift.run()
    assert alerts.reasons == []
    drift.now = NOW + timedelta(minutes=31)
    drift.run()
    assert alerts.reasons == ["lane_drift_not_running"]


def test_a_project_leaves_state_only_when_a_complete_walk_shows_it_out_of_scope(drift):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [tagged()])
    drift.run()
    _cut_short(drift)
    drift.rows()
    drift.run()
    assert "proj-a" in drift.config.items[lane_drift.state_key("gcp")]["projects"]
    drift.walk_complete = True
    drift.run()
    assert "proj-a" not in drift.config.items[lane_drift.state_key("gcp")]["projects"]


def test_a_provider_that_cannot_be_built_makes_the_run_incomplete(drift, monkeypatch):
    drift.rows(live("proj-a"))

    def boom(pid):
        raise RuntimeError("no provider")

    monkeypatch.setattr(gcp_drift, "get_provider", boom)
    assert drift.run()["complete"] is False


def _logged_run(drift):
    return lane_drift.run_drift_report(client=object(), now=drift.now, provider_id="gcp")


def test_gcp_open_counts_confirmed_and_alerted_keys(drift, alerts, caplog):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    assert _logged_run(drift)["open"] == 0
    for _ in range(3):
        assert _logged_run(drift)["open"] == 1
    assert caplog.text.count("cloud_access.lane_drift.open provider=gcp count=1") == 3
    drift.policy("proj-a", [tagged()])
    assert _logged_run(drift)["open"] == 0


def test_gcp_unread_project_keeps_its_alerted_key_open(drift, alerts):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    drift.fail_read("proj-a")
    assert drift.run()["open"] == 1


def test_gcp_not_running_is_reported_in_the_result(drift, alerts, caplog):
    drift.rows(live("proj-a"))
    drift.fail_read("proj-a")
    assert [_logged_run(drift)["not_running"] for _ in range(3)] == [False, False, True]
    assert caplog.text.count("cloud_access.lane_drift.not_running provider=gcp") == 1


GCP_TOKEN = "cloud_access.lane_drift.not_running provider=gcp"


def test_a_state_read_or_rows_failure_reports_not_running(drift, monkeypatch, caplog):
    def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(gcp_drift.lane_drift, "load_state", boom)
    assert _logged_run(drift)["not_running"] is True
    monkeypatch.undo()
    drift2 = type(drift)(monkeypatch)
    monkeypatch.setattr(gcp_drift.lane_cleanup, "iter_lane_live_rows", boom)
    assert _logged_run(drift2)["not_running"] is True
    assert caplog.text.count(GCP_TOKEN) == 2


def test_a_state_write_failure_or_refusal_reports_not_running_and_zero_open(drift, monkeypatch, caplog):
    drift.rows(live("proj-a"))
    drift.policy("proj-a", [])
    monkeypatch.setattr(gcp_drift.lane_drift, "save_state", lambda *a, **kw: False)
    result = _logged_run(drift)
    assert result["not_running"] is True and result["complete"] is False

    def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(gcp_drift.lane_drift, "save_state", boom)
    assert _logged_run(drift)["not_running"] is True
    assert caplog.text.count(GCP_TOKEN) == 2


def test_a_pruned_leftover_never_becomes_grant_without_binding(drift, alerts):
    # LIFE-12: the lane prunes only bindings expired more than 24 h ago; _expects_binding needs expires_at > now.
    row = live("proj-a")
    row.expires_at = (NOW - timedelta(hours=25)).isoformat()
    drift.rows(row)
    drift.policy("proj-a", [])
    drift.run()
    drift.run()
    assert alerts.reasons == []


def test_pruning_an_ended_rows_leftover_clears_binding_without_grant(drift, alerts):
    drift.rows(ended("proj-a", days_ago=2, request_id=RID))
    drift.policy("proj-a", [tagged(RID)])
    drift.run()
    drift.run()
    assert gcp_drift.BINDING_WITHOUT_GRANT in alerts.one("lane_drift_found").keys[0]
    drift.policy("proj-a", [])
    result = drift.run()
    assert alerts.reasons == ["lane_drift_found", "lane_drift_resolved"]
    assert result["resolved"] == 1


def test_a_run_that_reads_every_project_is_not_budget_exhausted(drift, caplog):
    drift.rows(live("proj-a"), live("proj-b", request_id=RID2))
    with caplog.at_level("INFO"):
        result = drift.run()
    assert result["budget_exhausted"] is False
    assert "gcp_drift.coverage scope=2 read=2 attempted=2 budget_exhausted=false stalest_age_s=0" in caplog.text


def test_a_run_cut_by_the_deadline_reports_budget_exhausted(drift, monkeypatch, caplog):
    drift.rows(*(live(f"proj-{i}", request_id=f"r-{i}") for i in range(5)))
    monkeypatch.setattr(gcp_drift, "_expired", lambda deadline: len(drift.projects_read) >= 2)
    with caplog.at_level("INFO"):
        result = drift.run()
    assert result["budget_exhausted"] is True and result["read"] == 2
    assert "gcp_drift.coverage scope=5 read=2 attempted=2 budget_exhausted=true" in caplog.text


def test_a_cut_short_walk_is_not_budget_exhausted(drift, caplog):
    drift.rows(live("proj-a"))
    _cut_short(drift)
    with caplog.at_level("INFO"):
        result = drift.run()
    assert result["budget_exhausted"] is False
    assert "budget_exhausted=false" in caplog.text


def test_the_stalest_age_is_the_oldest_unread_project(drift, caplog):
    drift.rows(live("proj-a"))
    drift.run()
    drift.fail_read("proj-a")
    drift.now = NOW + timedelta(minutes=7)
    with caplog.at_level("INFO"):
        drift.run()
    assert "stalest_age_s=420" in caplog.text
