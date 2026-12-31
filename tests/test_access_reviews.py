import json
from datetime import datetime, timezone
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from src import access_reviews as reviews

NOW = 1800000000
ROLE = "independent"
ALIAS = "arn:aws:lambda:us-east-1:123456789012:function:reviews:independent"


def stamp(seconds):
    return datetime.fromtimestamp(NOW + seconds, timezone.utc).isoformat()


@pytest.fixture
def tables(monkeypatch):
    with mock_aws():
        db = boto3.resource("dynamodb")

        def table(name, key):
            return db.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )

        requests = table("requests", "request_id")
        records = table("records", "review_id")
        monkeypatch.setenv("REQUESTS", "requests")
        monkeypatch.setenv("REVIEWS", "records")
        monkeypatch.setenv("REVIEWERS", json.dumps({ROLE: {"email": "other@example.org", "slack_id": "UOTHER"}}))
        monkeypatch.setattr(reviews, "now", lambda: NOW)
        monkeypatch.setattr(reviews, "PAGE_SIZE", 1)
        yield requests, records


def grant(request_id="one", **values):
    return (
        dict(
            request_id=request_id,
            status="approved",
            user_email="owner@example.org",
            slack_user_id="UOWNER",
            approver_id="UBOSS",
            permission="Reader",
            account_id="123",
            cloud_provider="aws",
            granted_at=stamp(-20),
            expires_at=stamp(86400 * 3),
        )
        | values
    )


def invoke(action, **fields):
    return reviews.handler(dict(action=action, **fields), SimpleNamespace(invoked_function_arn=ALIAS))


def snapshot():
    return reviews.handler({"scheduled_time": stamp(0)}, SimpleNamespace(invoked_function_arn=ALIAS.rsplit(":", 1)[0]))


def test_pages_retries_expiry_and_overdue(tables, monkeypatch):
    requests, records = tables
    for i, changes in enumerate(
        [
            {},
            {"status": "granted"},
            {"status": "grant_pending"},
            {"expires_at": stamp(0)},
            {"expires_at": "bad"},
            {"granted_at": None},
            {"retire_requested_at": stamp(-1)},
            {"status": "revoked"},
            {"granted_at": stamp(1)},
        ]
    ):
        requests.put_item(Item=grant(str(i), **changes))
    assert snapshot() == 2
    assert snapshot() == 0
    monkeypatch.setattr(reviews, "now", lambda: NOW + 86401)
    first = invoke("list")
    second = invoke("list", cursor=first["cursor"])
    rows = first["items"] + second["items"]
    json.dumps(rows)
    assert len(rows) == 2
    assert all(row["overdue"] and int(row["ttl"]) == NOW + 90 * 86400 for row in rows)


@pytest.mark.parametrize("action", ["certify", "flag-for-revocation"])
def test_decision_once_and_never_mutate_grant(tables, action):
    requests, records = tables
    requests.put_item(Item=grant())
    snapshot()
    key = invoke("list")["items"][0]["review_id"]
    invoke(action, review_id=key, reason="ticket 123")
    assert snapshot() == 0
    item = invoke("list")["items"][0]
    assert (item["decision"], item["reviewer"], item["reason"], int(item["decided_at"])) == (
        action,
        ROLE,
        "ticket 123",
        NOW,
    )
    assert requests.scan()["Items"] == [grant()]
    with pytest.raises(ValueError):
        invoke("certify", review_id=key, reason="duplicate")


@pytest.mark.parametrize(
    "changes", [{"slack_user_id": "UOTHER"}, {"approver_id": "UOTHER"}, {"user_email": "OTHER@example.org"}]
)
def test_no_self_review(tables, changes):
    tables[0].put_item(Item=grant(**changes))
    snapshot()
    with pytest.raises(ValueError):
        invoke("certify", review_id=invoke("list")["items"][0]["review_id"], reason="self")


def test_untrusted_events_and_stale_grants(tables, monkeypatch):
    tables[0].put_item(Item=grant())
    snapshot()
    key = invoke("list")["items"][0]["review_id"]
    with pytest.raises(ValueError):
        reviews.handler({"action": "list", "reviewer": ROLE}, SimpleNamespace(invoked_function_arn=ALIAS + "x"))
    with pytest.raises(ValueError):
        invoke("snapshot", scheduled_time=stamp(0))
    tables[0].put_item(Item=grant(status="revoked"))
    with pytest.raises(ValueError):
        invoke("certify", review_id=key, reason="stale")
    tables[0].put_item(Item=grant())
    monkeypatch.setattr(reviews, "now", lambda: NOW + 86400 * 3)
    with pytest.raises(ValueError):
        invoke("certify", review_id=key, reason="expired")


def test_short_deadline_and_exclusions(tables, monkeypatch):
    requests, records = tables
    requests.put_item(Item=grant(expires_at=stamp(600)))
    requests.put_item(Item=grant("agent", grant_kind="agent_session"))
    requests.put_item(Item=grant("github", cloud_provider="github"))
    assert snapshot() == 1
    assert invoke("list")["items"][0]["due_at"] == NOW + 300
    monkeypatch.setattr(reviews, "now", lambda: NOW + 90 * 86400)
    assert not invoke("list")["items"]


@pytest.mark.parametrize(
    "elapsed, overdue, expired",
    [(299, False, False), (300, True, False), (599, True, False), (600, False, True), (601, False, True)],
)
def test_overdue_window(tables, monkeypatch, elapsed, overdue, expired):
    requests, _ = tables
    requests.put_item(Item=grant(expires_at=stamp(600)))
    assert snapshot() == 1
    monkeypatch.setattr(reviews, "now", lambda: NOW + elapsed)
    (row,) = invoke("list")["items"]
    assert row["due_at"] == NOW + 300
    assert row["expires"] == NOW + 600
    assert row["overdue"] is overdue
    assert row["expired"] is expired


def test_decided_review_is_no_longer_overdue(tables, monkeypatch):
    requests, _ = tables
    requests.put_item(Item=grant(expires_at=stamp(600)))
    assert snapshot() == 1
    monkeypatch.setattr(reviews, "now", lambda: NOW + 300)
    key = invoke("list")["items"][0]["review_id"]
    invoke("certify", review_id=key, reason="ticket 123")
    (row,) = invoke("list")["items"]
    assert row["decision"] == "certify"
    assert row["overdue"] is False
    assert row["expired"] is False


def test_cursor_reaches_open_review_after_expired_page(tables, monkeypatch):
    requests, records = tables
    for request_id in ("a", "b"):
        requests.put_item(Item=grant(request_id, expires_at=stamp(900)))
    assert snapshot() == 2

    # Shorten whichever review appears first in the mock table's scan order.
    (short_review,) = records.scan(Limit=1)["Items"]
    short_review.update(expires_at=stamp(600), expires=NOW + 600, due_at=NOW + 300)
    records.put_item(Item=short_review)
    monkeypatch.setattr(reviews, "now", lambda: NOW + 600)
    first = invoke("list")
    (expired,) = first["items"]
    assert expired["expired"] is True
    assert expired["overdue"] is False
    assert first["cursor"]
    (active,) = invoke("list", cursor=first["cursor"])["items"]
    assert {expired["request_id"], active["request_id"]} == {"a", "b"}
    assert active["expired"] is False
    assert active["overdue"] is True


def test_cli_follows_cursor_without_identity_payload(monkeypatch, capsys):
    import io
    import sys
    from scripts import access_review

    calls = []

    def invoke_page(FunctionName, Payload):
        assert FunctionName == ALIAS
        calls.append(json.loads(Payload))
        page = {"items": [{"page": len(calls)}], "cursor": "next" if len(calls) == 1 else None}
        return {"Payload": io.BytesIO(json.dumps(page).encode())}

    monkeypatch.setattr(sys, "argv", ["access_review", "--alias", ALIAS, "list"])
    monkeypatch.setattr(access_review.boto3, "client", lambda _: SimpleNamespace(invoke=invoke_page))
    access_review.main()
    assert calls == [{"action": "list"}, {"action": "list", "cursor": "next"}]
    assert [json.loads(line)["page"] for line in capsys.readouterr().out.splitlines()] == [1, 2]


def test_snapshot_skips_lane_revocation_in_progress(tables):
    requests, _ = tables
    requests.put_item(Item=grant(cloud_provider="gcp", lane_end_requested_at=stamp(-1)))
    assert snapshot() == 0
    assert invoke("list")["items"] == []


@pytest.mark.parametrize("action", ["certify", "flag-for-revocation"])
def test_lane_revocation_after_snapshot_prevents_decision(tables, action):
    requests, _ = tables
    requests.put_item(Item=grant(cloud_provider="oci"))
    assert snapshot() == 1
    key = invoke("list")["items"][0]["review_id"]
    requests.update_item(
        Key={"request_id": "one"},
        UpdateExpression="SET lane_end_requested_at = :at",
        ExpressionAttributeValues={":at": stamp(0)},
    )
    with pytest.raises(ValueError, match="changed"):
        invoke(action, review_id=key, reason="ticket 123")
    assert "decision" not in invoke("list")["items"][0]
