"""Hook 4 row side: the stored member, the first-remove mark and the end outcome (real moto DynamoDB)."""

import pytest

from src.models.request import AccessRequest
from tests.services.test_lane_request_store import (  # noqa: F401 -- shared moto world and row builders
    _granted_create,
    _granted_reconcile,
    _grant_pending,
    _raw,
    _row,
    _seed,
    world,
)

MEMBER = "user:a@acme.example"


def test_granted_from_processing_saves_the_stored_member(world):  # noqa: F811
    _seed(_row())
    assert _granted_create(world, lane_member=MEMBER) is True
    assert _raw()["lane_member"] == MEMBER
    assert AccessRequest.from_item(_raw()).lane_member == MEMBER


def test_granted_from_grant_pending_saves_the_stored_member(world):  # noqa: F811
    _seed(_grant_pending())
    assert _granted_reconcile(world, lane_member=MEMBER) is True
    assert _raw()["lane_member"] == MEMBER


def test_granted_writes_no_member_by_default(world):  # noqa: F811
    _seed(_row())
    assert _granted_create(world) is True
    assert "lane_member" not in _raw()


def test_the_three_fields_survive_a_whole_row_save(world):  # noqa: F811
    from src.services import dynamo

    item = _row(lane_member=MEMBER, lane_end_outcome="removed", lane_remove_sent_at="2026-11-20T10:00:00+00:00")
    request = AccessRequest.from_item(item)
    assert (request.lane_member, request.lane_end_outcome, request.lane_remove_sent_at) == (
        MEMBER,
        "removed",
        "2026-11-20T10:00:00+00:00",
    )
    dynamo.save_access_request(request)
    saved = _raw()
    assert saved["lane_member"] == MEMBER
    assert saved["lane_end_outcome"] == "removed"
    assert saved["lane_remove_sent_at"] == "2026-11-20T10:00:00+00:00"


def test_first_remove_mark_is_true_once(world):  # noqa: F811
    _seed(_row())
    assert world.mark_lane_remove_sent("r1", sent_at="2026-11-20T10:00:00+00:00") is True
    assert world.mark_lane_remove_sent("r1", sent_at="2026-11-20T10:05:00+00:00") is False
    assert _raw()["lane_remove_sent_at"] == "2026-11-20T10:00:00+00:00"


def test_the_remove_mark_on_a_missing_row_is_false(world):  # noqa: F811
    assert world.mark_lane_remove_sent("nope", sent_at="2026-11-20T10:00:00+00:00") is False


def test_record_lane_end_outcome(world):  # noqa: F811
    _seed(_row())
    world.record_lane_end_outcome("r1", outcome="absent")
    assert _raw()["lane_end_outcome"] == "absent"


@pytest.mark.parametrize("field", ["lane_member", "lane_end_outcome", "lane_remove_sent_at"])
def test_reclaiming_a_failed_row_clears_the_three_fields(world, field):  # noqa: F811
    from src.services import dynamo

    _seed(
        _row(
            status="failed",
            lane_member=MEMBER,
            lane_end_outcome="removed",
            lane_remove_sent_at="2026-11-20T10:00:00+00:00",
        )
    )
    assert dynamo.claim_request_processing("r1", approver_id="A1", attempt_id="attempt-2", lease_seconds=60) is True
    assert field not in _raw()
