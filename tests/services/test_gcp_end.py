"""GCP plan Task 10: what GCP does when a grant ends, and the before-and-after comparison for elevated roles."""

import logging
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from src.core.gcp import expiry_expression
from src.services import gcp_end, lane_end

RID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
FAKE = "33333333-3333-4333-8333-333333333333"
PROJECT = "proj-a"
ROLE = "roles/admin"
MEMBER = "user:a@acme.example"
EXPIRES = "2026-11-19T12:00:00+00:00"
EPOCH = int(datetime.fromisoformat(EXPIRES).timestamp())
EXPR = expiry_expression(EPOCH)
REQUESTER = "requester.person@acme.example"
SIBLING_MEMBER = "user:c@acme.example"


def _entry(role="roles/viewer", member="user:z@acme.example", title="", expression=None):
    return {"role": role, "member": member, "title": title, "expression": expression}


E1 = _entry(member="user:e1@acme.example")
E2 = _entry(member="user:e2@acme.example")
E3 = _entry(member="user:e3@acme.example")
OWN_OTHER = _entry(role=ROLE, member=SIBLING_MEMBER, title=f"cab-jit {OTHER}", expression=EXPR)
FAKE_TAGGED = _entry(role=ROLE, member="user:evil@acme.example", title=f"cab-jit {FAKE}", expression=EXPR)


def _row(request_id=RID, **extra):
    row = dict(
        request_id=request_id,
        cloud_provider="gcp",
        account_id=PROJECT,
        provider_permission_id=ROLE,
        provider_principal_id=MEMBER,
        lane_member=MEMBER,
        user_email=REQUESTER,
        status="granted",
        expires_at=EXPIRES,
        lane_add_confirmed_at="2026-11-19T10:00:01+00:00",
    )
    row.update(extra)
    return SimpleNamespace(**row)


class World:
    def __init__(self, monkeypatch):
        self.alerts = []
        self.details = []
        self.names = []
        self.baselines = {}
        self.deleted = []
        self.rows = {RID: _row(), OTHER: _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER)}
        self.delivered = True
        monkeypatch.setattr(gcp_end, "get_access_request", lambda rid, **kw: self.rows.get(rid))
        monkeypatch.setattr(gcp_end.lane_baseline, "load_baseline", lambda rid: self.baselines.get(rid))
        monkeypatch.setattr(gcp_end.lane_baseline, "delete_baseline", lambda rid: self.deleted.append(rid))

        def notify(client, *, reason, detail=None, lane_names=None):
            self.alerts.append(reason)
            self.details.append(detail)
            self.names.append(lane_names)
            return self.delivered

        monkeypatch.setattr(gcp_end, "notify_operators", notify)

    def baseline(self, entries):
        self.baselines[RID] = entries

    def end(self, outcome="removed", *, entries=None, held="expected", duplicates=0, first_attempt=True, client=True):
        if held == "expected":
            held = {"role": ROLE, "members": [MEMBER], "expression": EXPR} if outcome == "removed" else None
        result = {
            "success": True,
            "error": None,
            "lane_outcome": outcome,
            "lane_held": held,
            "lane_duplicates": duplicates,
            "lane_entries": entries,
        }
        gcp_end.handle(RID, result, first_attempt=first_attempt, client=object() if client else None)


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


def test_it_registers_for_gcp_at_import():
    assert lane_end._END_HANDLERS["gcp"] is gcp_end.handle


def test_the_absent_probe_switch_is_off():
    assert gcp_end.ABSENT_ALERT_ONLY_BEFORE_EXPIRY is False


def test_end_reports_what_changed_and_leaves_the_bots_own_out(world):
    world.baseline([E1, E2])
    world.end(entries=[E1, E3, OWN_OTHER, FAKE_TAGGED])
    assert world.alerts == ["access_list_changed"]
    detail = world.details[0]
    for must in (PROJECT, RID, E3["member"], FAKE_TAGGED["member"], E2["member"], f"cab-jit {FAKE}"):
        assert must in detail
    assert E1["member"] not in detail and OWN_OTHER["member"] not in detail
    assert detail.index("added") < detail.index(E3["member"])
    assert world.names[0]["provider"] == "Google Cloud"


def test_the_bots_own_entry_is_left_out_of_the_baseline_side_too(world):
    world.baseline([E1, OWN_OTHER])
    world.end(entries=[E1])
    assert world.alerts == []
    assert world.deleted == [RID]


def test_an_entry_titled_like_the_bot_for_another_projects_row_is_not_its_own(world):
    world.rows[OTHER] = _row(
        OTHER, account_id="proj-b", provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER
    )
    world.baseline([E1])
    world.end(entries=[E1, OWN_OTHER])
    assert world.alerts == ["access_list_changed"]


def test_a_changed_expression_under_the_same_title_is_reported(world):
    old = _entry(role=ROLE, member="user:q@acme.example", title="human", expression="old")
    new = dict(old, expression="new")
    world.baseline([old])
    world.end(entries=[new])
    assert world.alerts == ["access_list_changed"]
    assert "old" in world.details[0] and "new" in world.details[0]


def test_an_identical_list_alerts_nothing_and_drops_the_baseline(world):
    world.baseline([E1, E2])
    world.end(entries=[E2, E1])
    assert world.alerts == []
    assert world.deleted == [RID]


def test_no_baseline_means_no_comparison(world):
    world.end(entries=[E1])
    assert world.alerts == []
    assert world.deleted == []


def test_no_after_list_skips_the_comparison_and_keeps_the_baseline(world, caplog):
    world.baseline([E1])
    with caplog.at_level(logging.INFO):
        world.end(entries=None)
    assert world.alerts == [] and world.deleted == []
    assert "gcp_end.no_after_list" in caplog.text


def test_an_empty_after_list_is_a_real_comparison(world):
    world.baseline([E1])
    world.end(entries=[])
    assert world.alerts == ["access_list_changed"]


def test_an_undelivered_comparison_keeps_the_baseline(world):
    world.delivered = False
    world.baseline([E1])
    world.end(entries=[])
    assert world.alerts == ["access_list_changed"]
    assert world.deleted == []


def test_no_client_logs_and_keeps_the_baseline(world, caplog):
    world.baseline([E1])
    with caplog.at_level(logging.INFO):
        world.end(entries=[], client=False)
    assert world.alerts == [] and world.deleted == []
    assert "gcp_end.no_client" in caplog.text


def test_removed_with_different_content_alerts(world):
    world.end(held={"role": ROLE, "members": [MEMBER, "user:x@acme.example"], "expression": EXPR})
    assert world.alerts == ["binding_changed"]
    assert PROJECT in world.details[0] and RID in world.details[0] and "user:x@acme.example" in world.details[0]


@pytest.mark.parametrize(
    "held",
    [
        {"role": "roles/owner", "members": [MEMBER], "expression": EXPR},
        {"role": ROLE, "members": [MEMBER], "expression": 'request.time < timestamp("2099-01-01T00:00:00Z")'},
    ],
)
def test_a_different_role_or_expression_alerts(world, held):
    world.end(held=held)
    assert world.alerts == ["binding_changed"]


def test_removed_with_the_expected_binding_alerts_nothing(world):
    world.end()
    assert world.alerts == []


def test_a_missing_lane_member_falls_back_to_the_principal(world):
    world.rows[RID] = _row(lane_member=None)
    world.end()
    assert world.alerts == []


def test_absent_on_the_first_removal_of_a_confirmed_grant_alerts(world):
    world.end("absent", first_attempt=True)
    assert world.alerts == ["binding_missing"]


def test_absent_on_a_retry_does_not_alert(world):
    world.end("absent", first_attempt=False)
    assert world.alerts == []


def test_absent_when_the_add_was_never_confirmed_does_not_alert(world):
    world.rows[RID] = _row(lane_add_confirmed_at=None)
    world.end("absent")
    assert world.alerts == []


def test_absent_after_expiry_is_quiet_only_when_the_probe_switch_is_on(world, monkeypatch):
    monkeypatch.setattr(gcp_end, "ABSENT_ALERT_ONLY_BEFORE_EXPIRY", True)
    monkeypatch.setattr(gcp_end, "_now", lambda: datetime.fromtimestamp(EPOCH + 5, tz=timezone.utc))
    world.end("absent")
    assert world.alerts == []
    monkeypatch.setattr(gcp_end, "_now", lambda: datetime.fromtimestamp(EPOCH - 5, tz=timezone.utc))
    world.end("absent")
    assert world.alerts == ["binding_missing"]


def test_duplicates_alert(world):
    world.end(duplicates=2)
    assert "binding_duplicated" in world.alerts


def test_one_duplicate_count_is_not_a_duplicate(world):
    world.end(duplicates=1)
    assert world.alerts == []


def test_no_row_means_no_alert_and_an_error(world):
    world.rows.pop(RID)
    with pytest.raises(LookupError):
        world.end()


def test_entries_are_never_logged_above_debug(world, caplog):
    world.baseline([E1])
    with caplog.at_level(logging.INFO):
        world.end(entries=[E3], held={"role": ROLE, "members": [MEMBER, "user:leak@acme.example"], "expression": EXPR})
    assert "e3@acme" not in caplog.text and "leak@acme" not in caplog.text


def test_the_alert_copy_exists_for_every_new_reason():
    from src.core.lanes import lane_alert_names
    from src.services import ops_notify

    for reason in ("binding_changed", "binding_duplicated", "binding_missing", "access_list_changed"):
        text = ops_notify._canned_message(reason, lane_alert_names("gcp"))
        assert "{" not in text and "Google Cloud" in text
        assert "Oracle" not in text


@pytest.mark.parametrize(
    "copied",
    [
        dict(role="roles/owner"),
        dict(member="user:outsider@acme.example"),
        dict(expression='request.time < timestamp("2099-01-01T00:00:00Z")'),
        dict(expression=None),
    ],
    ids=["role", "member", "expression", "no-expression"],
)
def test_a_copied_tag_with_different_content_is_reported(world, copied):
    forged = dict(OWN_OTHER, **copied)
    world.baseline([E1])
    world.end(entries=[E1, forged])
    assert world.alerts == ["access_list_changed"]
    assert forged["member"] in world.details[0]


@pytest.mark.parametrize("status", ["denied", "ended", "revoked", "failed", "expired"])
def test_a_tag_naming_an_ended_request_the_bot_never_wrote_is_reported(world, status):
    world.rows[OTHER] = _row(
        OTHER,
        provider_principal_id=SIBLING_MEMBER,
        lane_member=SIBLING_MEMBER,
        status=status,
        lane_add_confirmed_at=None,
    )
    world.baseline([E1])
    world.end(entries=[E1, OWN_OTHER])
    assert world.alerts == ["access_list_changed"]


@pytest.mark.parametrize("status", ["ended", "revoked", "expired"])
def test_a_sibling_that_ended_during_the_grant_is_not_a_change(world, status):
    # The reviewer's scenario: the sibling's binding is in the baseline, the bot removes it when that grant ends.
    world.rows[OTHER] = _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER, status=status)
    world.baseline([E1, OWN_OTHER])
    world.end(entries=[E1])
    assert world.alerts == []
    assert world.deleted == [RID]


def test_a_sibling_the_bot_removed_is_its_own_even_if_never_confirmed(world):
    world.rows[OTHER] = _row(
        OTHER,
        provider_principal_id=SIBLING_MEMBER,
        lane_member=SIBLING_MEMBER,
        status="expired",
        lane_add_confirmed_at=None,
        lane_end_outcome="removed",
    )
    world.baseline([E1, OWN_OTHER])
    world.end(entries=[E1])
    assert world.alerts == []


def test_an_ended_sibling_with_different_content_is_still_reported(world):
    world.rows[OTHER] = _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER, status="expired")
    world.baseline([E1])
    world.end(entries=[E1, dict(OWN_OTHER, member="user:outsider@acme.example")])
    assert world.alerts == ["access_list_changed"]


def test_an_exact_live_sibling_is_left_out(world):
    world.baseline([E1])
    world.end(entries=[E1, OWN_OTHER])
    assert world.alerts == []


def test_a_sibling_whose_row_has_no_lane_member_matches_its_principal(world):
    world.rows[OTHER] = _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=None)
    world.baseline([E1])
    world.end(entries=[E1, OWN_OTHER])
    assert world.alerts == []


@pytest.mark.parametrize("reason", ["binding_changed", "binding_duplicated", "binding_missing", "access_list_changed"])
def test_every_alert_detail_names_the_requester(world, reason):
    world.baseline([E1])
    held = {"role": ROLE, "members": [MEMBER, "user:x@acme.example"], "expression": EXPR}
    world.end("removed", entries=[], held=held, duplicates=2)
    world.end("absent", entries=[])
    by_reason = dict(zip(world.alerts, world.details))
    assert reason in by_reason
    assert PROJECT in by_reason[reason] and RID in by_reason[reason] and REQUESTER in by_reason[reason]


def test_the_requester_is_never_logged(world, caplog):
    world.baseline([E1])
    with caplog.at_level(logging.DEBUG):
        world.end(entries=[E3], duplicates=2)
    assert "requester.person" not in caplog.text


def test_a_huge_access_list_change_is_capped_and_keeps_the_baseline(world):
    world.baseline([E1])
    flood = [_entry(member=f"user:u{i}@acme.example") for i in range(500)]
    world.end(entries=[E1] + flood)
    assert world.alerts == ["access_list_changed"]
    detail = world.details[0]
    assert len(detail.splitlines()) <= 40 + 8
    assert "500 added, 0 removed" in detail
    assert "... and" in detail and "more added" in detail and "u499@acme" not in detail
    assert "Cloud Audit Logs" in detail
    assert PROJECT in detail and RID in detail
    assert world.deleted == []


def test_a_change_within_the_cap_is_complete_and_drops_the_baseline(world):
    world.baseline([E1])
    world.end(entries=[E1, E3])
    assert "more" not in world.details[0]
    assert world.deleted == [RID]


def test_a_baseline_load_failure_does_not_drop_the_binding_alerts(world, monkeypatch, caplog):
    def boom(rid):
        raise RuntimeError("dynamo down")

    monkeypatch.setattr(gcp_end.lane_baseline, "load_baseline", boom)
    with caplog.at_level(logging.ERROR):
        world.end(duplicates=2, entries=[E1])
    assert world.alerts == ["binding_duplicated"]
    assert "gcp_end.baseline_load_failed" in caplog.text
    assert world.deleted == []


def test_one_enormous_entry_is_truncated(world):
    world.baseline([E1])
    world.end(entries=[E1, _entry(title="x" * 100_000)])
    assert len(world.details[0]) < 2_000


@pytest.mark.parametrize("status", ["ended", "revoked", "expired"])
def test_an_after_entry_matching_an_ended_sibling_is_reported_as_added(world, status):
    world.rows[OTHER] = _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER, status=status)
    world.baseline([E1])
    world.end(entries=[E1, OWN_OTHER])
    assert world.alerts == ["access_list_changed"]
    assert SIBLING_MEMBER in world.details[0]


def test_many_additions_cannot_push_removals_out_of_the_alert(world):
    gone = [_entry(member=f"user:gone{i}@acme.example") for i in range(3)]
    flood = [_entry(member=f"user:u{i}@acme.example") for i in range(200)]
    world.baseline([E1] + gone)
    world.end(entries=[E1] + flood)
    detail = world.details[0]
    assert "200 added, 3 removed" in detail
    for entry in gone:
        assert entry["member"] in detail
    assert "more added" in detail and "more removed" not in detail
    assert detail.index("removed:") < detail.index("added:")
    assert "Cloud Audit Logs" in detail
    assert world.deleted == []


def test_many_removals_are_capped_per_section_too(world):
    gone = [_entry(member=f"user:gone{i}@acme.example") for i in range(200)]
    world.baseline([E1] + gone)
    world.end(entries=[E1, E3])
    detail = world.details[0]
    assert "1 added, 200 removed" in detail
    assert E3["member"] in detail
    assert "more removed" in detail and "gone199@acme" not in detail


def test_a_pruned_leftover_in_the_baseline_is_not_reported(world):
    # LIFE-12: the lane may prune an expired cab-jit leftover of an ended row between baseline and end.
    world.rows[OTHER] = _row(OTHER, provider_principal_id=SIBLING_MEMBER, lane_member=SIBLING_MEMBER, status="expired")
    assert world.rows[OTHER].lane_add_confirmed_at
    world.baseline([E1, OWN_OTHER])
    world.end(entries=[E1])
    assert world.alerts == []
    assert world.deleted == [RID]
