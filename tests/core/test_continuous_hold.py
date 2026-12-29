"""LIFE-11: the weekly report of access renewed back to back for more than 7 days."""

import json
from datetime import datetime, timedelta, timezone

from src.core import continuous_hold as ch
from src.models.request import AccessRequest

NOW = datetime(2026, 12, 9, 7, 0, tzinfo=timezone.utc)


def _iso(value):
    return value.isoformat()


def _row(start, end, *, status="approved", email="a@acme.example", account="111", permission="Admin", **extra):
    fields = dict(
        request_id=f"r-{start.timestamp()}-{permission}-{account}-{email}",
        user_email=email,
        slack_user_id="U1",
        account_id=account,
        cloud_provider="aws",
        permission=permission,
        justification="j",
        status=status,
        created_at=_iso(start),
        granted_at=_iso(start),
        expires_at=_iso(end),
    )
    fields.update(extra)
    return AccessRequest(**fields)


def _chain(count, *, hours=9, gap_minutes=0, first_start=None, **extra):
    start = first_start or NOW - timedelta(hours=count * hours + (count - 1) * gap_minutes)
    rows = []
    for index in range(count):
        row_start = start + timedelta(hours=index * hours, minutes=index * gap_minutes)
        rows.append(_row(row_start, row_start + timedelta(hours=hours), **extra))
    return rows


def test_three_back_to_back_9h_grants_over_8_days_are_one_chain():
    rows = _chain(22, gap_minutes=30)
    # the last row must still be live
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    result = ch.continuous_holds(rows, now=NOW)
    assert len(result) == 1
    assert result[0].rows == 22
    assert result[0].user_email == "a@acme.example"
    assert result[0].started_at == datetime.fromisoformat(rows[0].granted_at)


def test_a_gap_breaks_the_chain():
    rows = [
        _row(NOW - timedelta(days=9), NOW - timedelta(days=5, minutes=61)),
        _row(NOW - timedelta(days=5), NOW + timedelta(hours=1)),
    ]
    assert ch.continuous_holds(rows, now=NOW) == []
    rows[0].expires_at = _iso(NOW - timedelta(days=5, minutes=60))
    assert len(ch.continuous_holds(rows, now=NOW)) == 1


def test_an_ended_chain_is_not_reported():
    rows = _chain(22)
    for row in rows:
        row.status = "expired"
    rows[-1].expires_at = _iso(NOW - timedelta(days=1))
    assert ch.continuous_holds(rows, now=NOW) == []


def _live_last(rows):
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    return rows


def test_different_permission_or_account_are_separate_chains():
    # Ungrouped these 11 rows are one live 8-day chain; split, each half is under 7 days.
    rows = _live_last(_chain(11, hours=18, permission="Admin")[:6] + _chain(11, hours=18, permission="Read")[6:])
    assert ch.continuous_holds(rows, now=NOW) == []
    rows = _live_last(_chain(11, hours=18, account="1")[:6] + _chain(11, hours=18, account="2")[6:])
    assert ch.continuous_holds(rows, now=NOW) == []


def test_email_matches_by_casefold():
    rows = _chain(11, hours=18)
    for index, row in enumerate(rows):
        row.user_email = "A@Acme.example" if index % 2 else "a@acme.example"
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    result = ch.continuous_holds(rows, now=NOW)
    assert len(result) == 1 and result[0].rows == 11


def test_agent_and_github_rows_are_ignored():
    rows = _chain(11, hours=18)
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    assert len(ch.continuous_holds(rows, now=NOW)) == 1
    for row in rows[:6]:
        row.grant_kind = "agent_session"
    assert ch.continuous_holds(rows, now=NOW) == []
    rows = _live_last(_chain(11, hours=18, cloud_provider="github"))
    assert ch.continuous_holds(rows, now=NOW) == []
    rows[0].cloud_provider = "aws"
    assert ch.continuous_holds(rows, now=NOW) == []  # github rows stay ignored while the one aws row is alone


def test_a_revoked_row_ends_at_revoked_at():
    rows = _chain(11, hours=18)
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    assert len(ch.continuous_holds(rows, now=NOW)) == 1
    # a revoked row breaks the chain when revoked early: its end is revoked_at, not expires_at
    middle = rows[5]
    middle.status = "revoked"
    middle.revoked_at = _iso(datetime.fromisoformat(middle.granted_at) + timedelta(hours=1))
    assert ch.continuous_holds(rows, now=NOW) == []


def test_rows_without_a_parseable_expiry_or_start_are_skipped():
    rows = _chain(11, hours=18)
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    rows[3].expires_at = "garbage"
    assert ch.continuous_holds(rows, now=NOW) == []
    rows = _chain(11, hours=18)
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    rows[3].expires_at = "2026-12-01T00:00:00"  # naive
    assert ch.continuous_holds(rows, now=NOW) == []


def _fake_pages(monkeypatch, by_status, *, pages=None):
    calls = []

    def query(status, created_after_iso, *, limit=100, start_key=None):
        calls.append((status, created_after_iso))
        if pages is not None:
            return [], {"k": 1}
        return by_status.get(status, []), None

    monkeypatch.setattr(ch, "query_requests_by_status_created_after", query)
    return calls


def _capture(monkeypatch):
    sent = []

    def notify(client, *, reason, detail=None, **kwargs):
        sent.append({"reason": reason, "detail": detail})
        return True

    monkeypatch.setattr(ch, "notify_operators", notify)
    return sent


def test_run_posts_once_with_details_only_in_detail(monkeypatch):
    rows = _chain(22)
    rows[-1].expires_at = _iso(NOW + timedelta(hours=1))
    calls = _fake_pages(monkeypatch, {"approved": rows[11:], "expired": rows[:11]})
    sent = _capture(monkeypatch)
    result = ch.run_continuous_hold_report(now=NOW, client=object())
    assert result == {"reported": 1, "truncated": False}
    assert [call[0] for call in calls] == list(ch.REPORT_STATUSES)
    assert calls[0][1] == _iso(NOW - ch.READ_WINDOW)
    assert len(sent) == 1 and sent[0]["reason"] == "continuous_hold_report"
    assert "a@acme.example" in sent[0]["detail"] and "Admin" in sent[0]["detail"]
    from src.services.ops_notify import OPERATOR_MESSAGES

    assert "@" not in OPERATOR_MESSAGES["continuous_hold_report"]


def test_run_posts_nothing_when_no_chain(monkeypatch):
    _fake_pages(monkeypatch, {})
    sent = _capture(monkeypatch)
    assert ch.run_continuous_hold_report(now=NOW, client=object()) == {"reported": 0, "truncated": False}
    assert sent == []


def test_a_page_cap_with_no_findings_still_posts_a_notice(monkeypatch, caplog):
    calls = _fake_pages(monkeypatch, {}, pages=True)
    sent = _capture(monkeypatch)
    with caplog.at_level("WARNING"):
        result = ch.run_continuous_hold_report(now=NOW, client=object())
    assert result == {"reported": 0, "truncated": True}
    assert len(calls) == ch.MAX_PAGES_PER_STATUS * len(ch.REPORT_STATUSES)
    assert len(sent) == 1 and sent[0]["reason"] == "continuous_hold_report_incomplete"
    assert sent[0]["detail"] == ch.INCOMPLETE_ONLY_DETAIL == "report incomplete: read cap reached"
    assert "cloud_access.continuous_hold.read_capped" in caplog.text


def test_a_page_cap_with_findings_posts_them_and_the_notice(monkeypatch, caplog):
    rows = _live_last(_chain(22))
    _fake_pages(monkeypatch, {"approved": rows})
    original = ch.query_requests_by_status_created_after

    def capped_expired(status, created_after_iso, *, limit=100, start_key=None):
        if status == "expired":
            return [], {"k": 1}
        return original(status, created_after_iso, limit=limit, start_key=start_key)

    monkeypatch.setattr(ch, "query_requests_by_status_created_after", capped_expired)
    sent = _capture(monkeypatch)
    with caplog.at_level("WARNING"):
        result = ch.run_continuous_hold_report(now=NOW, client=object())
    assert result == {"reported": 1, "truncated": True}
    assert len(sent) == 1
    assert "a@acme.example" in sent[0]["detail"] and ch.INCOMPLETE_LINE in sent[0]["detail"]
    assert "cloud_access.continuous_hold.read_capped" in caplog.text


def test_a_long_result_fits_a_slack_message(monkeypatch):
    rows = []
    for index in range(200):
        rows += _chain(11, hours=18, email=f"user{index}@acme.example")
    # every user's last row is live
    for index in range(200):
        rows[index * 11 + 10].expires_at = _iso(NOW + timedelta(hours=1))
    _fake_pages(monkeypatch, {"approved": rows})
    sent = _capture(monkeypatch)
    result = ch.run_continuous_hold_report(now=NOW, client=object())
    assert result["reported"] == 200
    assert len(sent[0]["detail"]) <= ch.MAX_DETAIL_CHARS
    assert "more" in sent[0]["detail"].splitlines()[-1]


def test_handler_routes_the_action_without_a_request_id(monkeypatch):
    import src.app_revoke as app_revoke

    seen = {}

    def run(**kwargs):
        seen.update(kwargs)
        return {"reported": 0, "truncated": False}

    monkeypatch.setattr(app_revoke.continuous_hold, "run_continuous_hold_report", run)
    monkeypatch.setattr(app_revoke, "_get_slack_client", lambda: "client")

    class Context:
        def get_remaining_time_in_millis(self):
            return 60000

    response = app_revoke.lambda_handler({"action": "continuous_hold_report"}, Context())
    assert response["statusCode"] == 200
    assert json.loads(response["body"]) == {"reported": 0, "truncated": False}
    assert seen["client"] == "client"
