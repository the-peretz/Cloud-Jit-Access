"""Oracle Cloud follow-up remove (spec 5.1a): scheduling, the live-holder re-check and the never-raising handler.

Tests marked REGRESSION PIN pass before Task 9: they pin behaviour the cleanup relies on.
"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core.lanes import lane_alert_names
from src.core.oci import ADD_WINDOW_SECONDS, FOLLOWUP_DELAY_SECONDS, OCI_LIVE_STATUSES
from src.models.request import AccessRequest
from src.services import ops_notify

NOW = datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)
ROLE_ARN = "arn:aws:iam::1:role/scheduler"
TARGET = "arn:aws:lambda:us-east-1:1:function:revoke:live"


def _row(**extra) -> AccessRequest:
    item = {
        "request_id": "r1",
        "user_email": "alice@example.com",
        "slack_user_id": "U1",
        "account_id": "DEFAULT",
        "cloud_provider": "oci",
        "permission": "Admin",
        "justification": "j",
        "status": "granted",
        "created_at": "2026-11-19T09:00:00+00:00",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "expires_at": "2026-11-19T12:00:00+00:00",
        "lane_end_requested_at": "2026-11-19T10:00:00+00:00",
        "lane_add_until": (NOW + timedelta(seconds=ADD_WINDOW_SECONDS)).isoformat(),
    }
    item.update(extra)
    return AccessRequest.from_item({k: v for k, v in item.items() if v is not None})


@pytest.fixture
def cleanup(monkeypatch):
    from src.services import lane_cleanup

    monkeypatch.setenv("SCHEDULER_ROLE_ARN", ROLE_ARN)
    return lane_cleanup


# --- scheduling ----------------------------------------------------------------------------------------------------


def test_followup_constants(cleanup):
    assert cleanup.FOLLOWUP_ACTION == "lane_followup_remove"
    assert cleanup.followup_schedule_name("oci", "r1") == "oci-followup-r1"


def test_followup_payload_shape(cleanup):
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        cleanup.schedule_followup_remove(_row(), target_arn=TARGET, now=NOW)

    kwargs = create.call_args.kwargs
    assert kwargs["name"] == "oci-followup-r1"
    assert kwargs["target_arn"] == TARGET
    assert kwargs["scheduler_role_arn"] == ROLE_ARN
    assert kwargs["payload"] == {
        "action": "lane_followup_remove",
        "request_id": "r1",
        "provider": "oci",
        "cloud_provider": "oci",
        "account_id": "DEFAULT",
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
    }


def test_followup_fires_at_add_until_plus_delay(cleanup):
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        cleanup.schedule_followup_remove(_row(), target_arn=TARGET, now=NOW)

    assert create.call_args.kwargs["delay_seconds"] == ADD_WINDOW_SECONDS + FOLLOWUP_DELAY_SECONDS


def test_followup_delay_rounds_up_and_floors_at_one(cleanup):
    soon = (NOW + timedelta(seconds=10, milliseconds=300)).isoformat()
    past = (NOW - timedelta(hours=1)).isoformat()
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        cleanup.schedule_followup_remove(_row(lane_add_until=soon), target_arn=TARGET, now=NOW)
        cleanup.schedule_followup_remove(_row(lane_add_until=past), target_arn=TARGET, now=NOW)

    assert [c.kwargs["delay_seconds"] for c in create.call_args_list] == [41, 1]


@pytest.mark.parametrize("missing", ["provider_principal_id", "provider_permission_id", "lane_add_until"])
def test_followup_refuses_a_row_without_ids_or_window(cleanup, missing):
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        with pytest.raises(ValueError):
            cleanup.schedule_followup_remove(_row(**{missing: None}), target_arn=TARGET, now=NOW)
    create.assert_not_called()


def test_followup_refuses_an_empty_target(cleanup):
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        with pytest.raises(ValueError):
            cleanup.schedule_followup_remove(_row(), target_arn="", now=NOW)
    create.assert_not_called()


def test_existing_followup_name_is_an_idempotent_noop(cleanup):
    conflict = ClientError({"Error": {"Code": "ConflictException", "Message": "x"}}, "CreateSchedule")
    scheduler = MagicMock()
    scheduler.create_schedule.side_effect = conflict
    with patch("src.services.scheduler.boto3.client", return_value=scheduler):
        cleanup.schedule_followup_remove(_row(), target_arn=TARGET, now=NOW)
    scheduler.create_schedule.assert_called_once()


# --- the live-holder walk ------------------------------------------------------------------------------------------


class _Index:
    """A fake status index: ``rows`` by status, paged ``size`` at a time; ``consistent`` is the GetItem truth."""

    def __init__(self, rows, consistent=None, size=100):
        self.rows = rows
        self.consistent = consistent if consistent is not None else {r.request_id: r for v in rows.values() for r in v}
        self.size = size
        self.queries = []

    def query(self, status, created_after, *, limit, start_key=None):
        self.queries.append(status)
        rows = self.rows.get(status, [])
        offset = int(start_key["o"]) if start_key else 0
        page = rows[offset : offset + self.size]
        more = offset + self.size < len(rows)
        return page, ({"o": offset + self.size} if more else None)

    def get(self, request_id, consistent=False):
        assert consistent is True
        return self.consistent.get(request_id)


def _holders(cleanup, index, **extra):
    kwargs = dict(account_id="DEFAULT", principal_id="u1", permission_id="g1", excluding="r1", now=NOW)
    kwargs.update(extra)
    with (
        patch.object(cleanup, "query_requests_by_status_created_after", side_effect=index.query),
        patch.object(cleanup, "get_access_request", side_effect=index.get),
    ):
        return cleanup.live_membership_holders("oci", **kwargs)


def _other(status="granted", **extra) -> AccessRequest:
    base = dict(request_id="r2", status=status, lane_end_requested_at=None, lane_add_until=None)
    base.update(extra)
    return _row(**base)


@pytest.mark.parametrize("status", OCI_LIVE_STATUSES)
def test_followup_skips_newer_grant_in_any_live_status(cleanup, status):
    index = _Index({status: [_other(status)]})

    holders = _holders(cleanup, index)

    assert [h.request_id for h in holders] == ["r2"]
    assert sorted(index.queries) == sorted(OCI_LIVE_STATUSES)


def test_holder_with_end_mark_is_not_a_holder(cleanup):
    marked = _other(lane_end_requested_at="2026-11-19T09:59:00+00:00")
    assert _holders(cleanup, _Index({"granted": [marked]})) == []


def test_a_stale_index_hit_is_reproved_by_a_consistent_read(cleanup):
    listed = _other("granted")
    now_revoked = _other("revoked")
    assert _holders(cleanup, _Index({"granted": [listed]}, consistent={"r2": now_revoked})) == []
    assert _holders(cleanup, _Index({"granted": [listed]}, consistent={})) == []


def test_an_expired_holder_is_not_a_holder(cleanup):
    lapsed = _other(expires_at=(NOW - timedelta(seconds=1)).isoformat())
    assert _holders(cleanup, _Index({"granted": [lapsed]})) == []


@pytest.mark.parametrize("expires_at", [None, "not-a-time"])
def test_a_row_without_a_usable_future_expiry_is_not_a_holder(cleanup, expires_at):
    """The brief's predicate is ``expires_at > now``; a row that cannot satisfy it is not a holder."""
    assert _holders(cleanup, _Index({"granted": [_other(expires_at=expires_at)]})) == []


@pytest.mark.parametrize(
    "other",
    [
        dict(account_id="TEST"),
        dict(provider_principal_id="u2"),
        dict(provider_permission_id="g2"),
        dict(cloud_provider="aws"),
        dict(request_id="r1"),
    ],
)
def test_other_memberships_and_the_excluded_row_are_not_holders(cleanup, other):
    assert _holders(cleanup, _Index({"granted": [_other(**other)]})) == []


def test_truncated_walk_raises_incomplete(cleanup):
    rows = [_other(request_id=f"x{i}", account_id="TEST") for i in range(5)]
    index = _Index({"granted": rows}, size=1)
    with patch.object(cleanup, "COVERAGE_MAX_PAGES", 2):
        with pytest.raises(cleanup.HolderWalkIncomplete):
            _holders(cleanup, index)


def test_read_error_raises_incomplete(cleanup):
    with (
        patch.object(cleanup, "query_requests_by_status_created_after", side_effect=RuntimeError("boom")),
        pytest.raises(cleanup.HolderWalkIncomplete),
    ):
        cleanup.live_membership_holders(
            "oci", account_id="DEFAULT", principal_id="u1", permission_id="g1", excluding="r1", now=NOW
        )


def test_consistent_read_error_raises_incomplete(cleanup):
    index = _Index({"granted": [_other()]})
    with (
        patch.object(cleanup, "query_requests_by_status_created_after", side_effect=index.query),
        patch.object(cleanup, "get_access_request", side_effect=RuntimeError("boom")),
        pytest.raises(cleanup.HolderWalkIncomplete),
    ):
        cleanup.live_membership_holders(
            "oci", account_id="DEFAULT", principal_id="u1", permission_id="g1", excluding="r1", now=NOW
        )


def test_iter_lane_live_rows_is_the_shared_public_walk(cleanup):
    index = _Index(
        {
            "granted": [_other(), _other(request_id="r3", cloud_provider="aws")],
            "processing": [_other("processing", request_id="r4")],
        }
    )
    with patch.object(cleanup, "query_requests_by_status_created_after", side_effect=index.query):
        rows, complete = cleanup.iter_lane_live_rows("oci", created_after="2026-10-01T00:00:00+00:00")

    assert complete is True
    assert sorted(r.request_id for r in rows) == ["r2", "r4"]


def test_iter_lane_live_rows_reports_truncation_and_deadline(cleanup):
    rows = [_other(request_id=f"x{i}") for i in range(5)]
    index = _Index({"granted": rows}, size=1)
    with patch.object(cleanup, "query_requests_by_status_created_after", side_effect=index.query):
        got, complete = cleanup.iter_lane_live_rows("oci", created_after="2026-10-01T00:00:00+00:00", max_pages=2)
        assert complete is False and len(got) == 2
        got, complete = cleanup.iter_lane_live_rows("oci", created_after="2026-10-01T00:00:00+00:00", deadline_ms=1)
        assert complete is False and got == []


# --- the handler ---------------------------------------------------------------------------------------------------

EVENT = {
    "action": "lane_followup_remove",
    "request_id": "r1",
    "provider": "oci",
    "account_id": "DEFAULT",
    "provider_principal_id": "u1",
    "provider_permission_id": "g1",
}


@pytest.fixture
def handler(cleanup):
    with (
        patch.object(cleanup, "live_membership_holders", return_value=[]) as holders,
        patch.object(cleanup, "get_provider") as get_provider,
        patch.object(cleanup, "notify_operators", return_value=True) as notify,
    ):
        get_provider.return_value.revoke_role.return_value = {"success": True, "error": None}
        yield MagicMock(cleanup=cleanup, holders=holders, provider=get_provider, notify=notify)


def test_followup_removes_when_no_holder(handler):
    client = MagicMock()

    result = handler.cleanup.process_lane_followup_remove(EVENT, client=client, deadline_ms=123)

    assert result == {"result": "removed"}
    handler.provider.assert_called_once_with("oci")
    args, kwargs = handler.provider.return_value.revoke_role.call_args
    assert args == ("", "DEFAULT", "")
    assert kwargs == {
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "deadline_ms": 123,
        "request_id": "r1",
    }
    assert handler.holders.call_args.kwargs["excluding"] == "r1"
    handler.notify.assert_not_called()


def test_followup_skips_when_a_holder_exists(handler):
    handler.holders.return_value = [_other()]

    assert handler.cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1) == {
        "result": "skipped_holder"
    }
    handler.provider.assert_not_called()
    handler.notify.assert_not_called()


def test_followup_failed_walk_skips_and_alerts(handler):
    handler.holders.side_effect = handler.cleanup.HolderWalkIncomplete("truncated")

    result = handler.cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1)

    assert result == {"result": "skipped_incomplete"}
    handler.provider.assert_not_called()
    assert handler.notify.call_args.kwargs["reason"] == "lane_followup_skipped"


@pytest.mark.parametrize("failure", ["result", "raises", "provider_lookup"])
def test_failed_followup_alerts_and_is_not_retried(handler, failure):
    if failure == "result":
        handler.provider.return_value.revoke_role.return_value = {"success": False, "error_code": "lane_unavailable"}
    elif failure == "raises":
        handler.provider.return_value.revoke_role.side_effect = RuntimeError("boom")
    else:
        handler.provider.side_effect = RuntimeError("no provider")

    result = handler.cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1)

    assert result == {"result": "failed"}
    assert handler.notify.call_count == 1
    assert handler.notify.call_args.kwargs["reason"] == "lane_followup_failed"
    assert "r1" in handler.notify.call_args.kwargs["detail"]


def test_followup_never_raises_even_when_the_alert_fails(handler):
    handler.provider.return_value.revoke_role.return_value = {"success": False}
    handler.notify.side_effect = RuntimeError("slack down")

    assert handler.cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1) == {
        "result": "failed"
    }


@pytest.mark.parametrize(
    "missing", ["provider", "request_id", "account_id", "provider_principal_id", "provider_permission_id"]
)
def test_followup_malformed_payload_alerts_and_does_not_raise(handler, missing):
    event = {k: v for k, v in EVENT.items() if k != missing}

    assert handler.cleanup.process_lane_followup_remove(event, client=MagicMock(), deadline_ms=1) == {
        "result": "failed"
    }
    assert handler.notify.call_args.kwargs["reason"] == "lane_followup_failed"
    handler.provider.assert_not_called()


@pytest.mark.parametrize("reason", ["lane_followup_skipped", "lane_followup_failed"])
def test_followup_ops_copy_is_registered_and_names_no_user(reason):
    template = ops_notify.OPERATOR_MESSAGES[reason]
    assert "provider}" in template
    assert "@" not in template
    text = ops_notify._canned_message(reason, lane_alert_names("oci"))
    assert "Oracle Cloud" in text
    assert "{provider}" not in text
    assert "cloud lane" in ops_notify._canned_message(reason, lane_alert_names(None))


def test_proxy_never_resolves_identity_when_snapshot_ids_are_present(cleanup, monkeypatch):
    """F9-3: the follow-up passes ``""`` for email and role, so it must reach the lane on the ids alone."""
    from src.services.providers import lane_proxy
    from src.services.providers.lane_proxy import LaneProxyProvider

    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "lane")
    proxy = LaneProxyProvider(MagicMock(lane="oci"))
    with (
        patch.object(lane_proxy.oci_identity, "resolve_snapshot", side_effect=AssertionError("resolved")) as resolve,
        patch.object(proxy, "_invoke", return_value={"removed": True}) as invoke,
        patch.object(cleanup, "get_provider", return_value=proxy),
        patch.object(cleanup, "live_membership_holders", return_value=[]),
    ):
        result = cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=5_000_000_000_000)

    assert result == {"result": "removed"}
    resolve.assert_not_called()
    assert invoke.call_args.args[1] == {"tenancy": "DEFAULT", "group_id": "g1", "user_id": "u1"}


def test_followup_payload_is_json_serialisable(cleanup):
    with patch.object(cleanup, "create_one_shot_schedule") as create:
        cleanup.schedule_followup_remove(_row(), target_arn=TARGET, now=NOW)
    json.dumps(create.call_args.kwargs["payload"])


def test_followup_without_a_provider_is_refused_with_an_alert_never_guessed(handler):
    event = {k: v for k, v in EVENT.items() if k != "provider"}

    assert handler.cleanup.process_lane_followup_remove(event, client=MagicMock(), deadline_ms=1) == {
        "result": "failed"
    }
    assert handler.notify.call_args.kwargs["reason"] == "lane_followup_failed"
    handler.provider.assert_not_called()
    handler.holders.assert_not_called()


def test_followup_for_a_non_lane_provider_is_refused(handler):
    event = {**EVENT, "provider": "aws"}

    assert handler.cleanup.process_lane_followup_remove(event, client=MagicMock(), deadline_ms=1) == {
        "result": "failed"
    }
    handler.provider.assert_not_called()


def test_iter_lane_live_rows_filters_by_the_given_provider(cleanup):
    index = _Index({"granted": [_other(), _other(request_id="r3", cloud_provider="gcp")]})
    with patch.object(cleanup, "query_requests_by_status_created_after", side_effect=index.query):
        oci_rows, _ = cleanup.iter_lane_live_rows("oci", created_after="2026-10-01T00:00:00+00:00")
        gcp_rows, _ = cleanup.iter_lane_live_rows("gcp", created_after="2026-10-01T00:00:00+00:00")

    assert [row.request_id for row in oci_rows] == ["r2"]
    assert [row.request_id for row in gcp_rows] == ["r3"]


def test_followup_schedule_name_fits_the_scheduler_limit_for_any_provider_id(cleanup):
    request_id = "0123456789abcdef0123456789abcdef0123"
    assert cleanup.followup_schedule_name("oci", request_id) == f"oci-followup-{request_id}"
    long_id = "a-very-long-lane-id-x"  # 21 characters
    names = {
        cleanup.followup_schedule_name(long_id, request_id),
        cleanup.followup_schedule_name(long_id, request_id[:-1] + "9"),
        cleanup.followup_schedule_name(long_id + "y", request_id),
        cleanup.followup_schedule_name("z" * 80, request_id),
    }
    assert len(names) == 4
    assert all(len(name) <= 64 for name in names)
    assert cleanup.followup_schedule_name(long_id, request_id) == cleanup.followup_schedule_name(long_id, request_id)


@pytest.mark.parametrize("pid", ["azure-primary", "azure-dev", "azure-research"])
def test_azure_schedule_names_fit_the_scheduler_limit(pid):
    from src.services.lane_cleanup import followup_schedule_name
    from src.services.lane_deprovision import second_pass_schedule_name

    RID = "01234567-1234-1234-1234-123456789abd"
    assert len(followup_schedule_name(pid, RID)) <= 64
    assert len(second_pass_schedule_name(pid, "a@acme.example", "2026-12-19T00:00:00+00:00")) <= 64
