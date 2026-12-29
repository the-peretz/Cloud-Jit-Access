from __future__ import annotations

import logging
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from src.services import ops_recipients as rec
from src.services.ops_recipients import AdminHealth, assess_admins, check_admin_destinations, scim_state

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
LIVE = [{"id": "U1", "deleted": False, "profile": {"email": "a@x"}}]


def test_deactivated_admin_is_inactive_and_missing_admin_is_unknown():
    members = [{"id": "U1", "deleted": False}, {"id": "U2", "deleted": True}]
    h = assess_admins(members, ["U1", "U2", "U3"], [], scim_state=lambda e: "active")
    assert h.inactive_user_ids == ("U2",) and h.unknown_user_ids == ("U3",) and h.departed_emails == ()


def test_admin_removed_in_the_idp_with_a_live_slack_account_is_inactive():
    members = [
        {"id": "U1", "deleted": False, "profile": {"email": "Gone@X"}},
        {"id": "U2", "deleted": False, "profile": {"email": "here@x"}},
        {"id": "U3", "deleted": False, "profile": {"email": "nosc@x"}},
    ]
    states = {"gone@x": "deleted", "here@x": "active", "nosc@x": "unknown"}
    h = assess_admins(members, ["U1", "U2", "U3"], [], scim_state=states.__getitem__)
    assert h.inactive_user_ids == ("U1",)


def test_admin_email_states_from_scim_and_lookup_errors_are_not_reported():
    states = {"a@x": "deleted", "b@x": "inactive", "c@x": "unknown", "d@x": "active"}
    h = assess_admins([{"id": "U1"}], [], list(states), scim_state=states.__getitem__)
    assert h.departed_emails == ("a@x", "b@x")


def test_fingerprint_is_sorted_and_prefixed():
    assert AdminHealth(("U2",), ("U1",), ("z@x",)).fingerprint == ["email:z@x", "id:U1", "id:U2"]


def test_scim_state_maps_tombstone_record_and_errors(monkeypatch):
    def setup(tomb=None, record=None, boom=False):
        def tombstone(email):
            if boom:
                raise RuntimeError("ddb")
            return tomb

        monkeypatch.setattr(rec.scim_store, "get_user_tombstone", tombstone)
        monkeypatch.setattr(rec.scim_store, "get_user_record_by_email", lambda email: record)

    setup(tomb={"email": "a"})
    assert scim_state("a@x") == "deleted"
    setup(record={"active": False})
    assert scim_state("a@x") == "inactive"
    setup(record={"active": True})
    assert scim_state("a@x") == "active"
    setup()
    assert scim_state("a@x") == "unknown"
    setup(boom=True)
    assert scim_state("a@x") == "unknown"


class _World:
    def __init__(self, monkeypatch, admins=("U1", "U_GONE")):
        self.docs = []
        self.notify = MagicMock(return_value=True)
        monkeypatch.setattr(rec.config, "load_admin_user_ids", lambda: list(admins))
        monkeypatch.setattr(rec.config, "get_admin_emails", lambda: [])
        monkeypatch.setattr(rec, "scim_state", lambda e: "active")
        monkeypatch.setattr(rec, "get_config_value", lambda key: self.docs[-1] if self.docs else None)
        monkeypatch.setattr(rec, "set_config_value", lambda key, value: self.docs.append(value))
        monkeypatch.setattr(rec, "notify_operators", self.notify)


def test_empty_or_failed_walk_writes_nothing(monkeypatch):
    world = _World(monkeypatch)
    for members in ([], [{"id": "U1", "deleted": True}], [{"id": "UB", "is_bot": True}]):
        check_admin_destinations(members, client=MagicMock(), now=NOW)
    assert world.docs == [] and world.notify.call_count == 0


def test_stale_set_is_alerted_once_per_change_and_marked_only_after_delivery(monkeypatch):
    world = _World(monkeypatch)
    client = MagicMock()
    world.notify.return_value = False
    check_admin_destinations(LIVE, client=client, now=NOW)
    assert world.notify.call_count == 1 and world.docs[-1]["reported"] == []
    assert world.docs[-1]["unknown_user_ids"] == ["U_GONE"]
    assert world.notify.call_args.kwargs["reason"] == "ops_admin_list_stale"
    assert "U_GONE" in world.notify.call_args.kwargs["detail"]

    world.notify.return_value = True
    check_admin_destinations(LIVE, client=client, now=NOW)
    assert world.notify.call_count == 2 and world.docs[-1]["reported"] == ["id:U_GONE"]

    check_admin_destinations(LIVE, client=client, now=NOW)
    assert world.notify.call_count == 2

    monkeypatch.setattr(rec.config, "load_admin_user_ids", lambda: ["U1", "U_GONE", "U_NEW"])
    check_admin_destinations(LIVE, client=client, now=NOW)
    assert world.notify.call_count == 3


def test_healthy_admins_notify_nothing_and_record_the_doc(monkeypatch):
    world = _World(monkeypatch, admins=("U1",))
    check_admin_destinations(LIVE, client=MagicMock(), now=NOW)
    assert world.notify.call_count == 0 and world.docs[-1]["inactive_user_ids"] == []
    assert world.docs[-1]["checked_at"] == NOW.isoformat()


def test_warning_token_carries_counts_only(monkeypatch, caplog):
    _World(monkeypatch)
    caplog.set_level(logging.WARNING, logger=rec.logger.name)
    check_admin_destinations(LIVE, client=MagicMock(), now=NOW)
    line = next(r.getMessage() for r in caplog.records if rec.STALE_ADMINS_EVENT in r.getMessage())
    assert line.endswith("inactive=0 unknown=1 departed_emails=0") and "U_GONE" not in line


def test_check_never_raises(monkeypatch):
    world = _World(monkeypatch)

    def boom():
        raise RuntimeError("ddb down")

    monkeypatch.setattr(rec.config, "load_admin_user_ids", boom)
    assert check_admin_destinations(LIVE, client=MagicMock(), now=NOW) is None
    assert world.docs == [] and world.notify.call_count == 0


@pytest.mark.parametrize("failing", ["set_config_value", "notify_operators"])
def test_check_never_raises_on_write_or_notify_failure(monkeypatch, failing):
    _World(monkeypatch)
    monkeypatch.setattr(rec, failing, MagicMock(side_effect=RuntimeError("x")))
    assert check_admin_destinations(LIVE, client=MagicMock(), now=NOW) is None


def test_scim_state_live_row_outranks_a_leftover_tombstone(monkeypatch):
    monkeypatch.setattr(rec.scim_store, "get_user_tombstone", lambda e: {"email": e})
    monkeypatch.setattr(rec.scim_store, "get_user_record_by_email", lambda e: {"active": True})
    assert scim_state("a@x") == "active"
    monkeypatch.setattr(rec.scim_store, "get_user_record_by_email", lambda e: {"active": False})
    assert scim_state("a@x") == "inactive"


def test_a_recovered_admin_that_goes_stale_again_is_reported_again(monkeypatch):
    world = _World(monkeypatch)
    check_admin_destinations(LIVE, client=MagicMock(), now=NOW)
    assert world.notify.call_count == 1 and world.docs[-1]["reported"] == ["id:U_GONE"]

    monkeypatch.setattr(rec.config, "load_admin_user_ids", lambda: ["U1"])
    check_admin_destinations(LIVE, client=MagicMock(), now=NOW)
    assert world.docs[-1]["reported"] == []

    monkeypatch.setattr(rec.config, "load_admin_user_ids", lambda: ["U1", "U_GONE"])
    check_admin_destinations(LIVE, client=MagicMock(), now=NOW)
    assert world.notify.call_count == 2
