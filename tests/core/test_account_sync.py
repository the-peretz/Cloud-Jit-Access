import ast
import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

from src.core import account_sync
from src.core.account_sync import (
    ACCOUNT_SYNC_MAX_PAGES,
    SYNC_REQUESTED_ACTION,
    account_sync_status,
    enqueue_account_sync,
    request_account_sync,
)
from src.core.errors import SyncCooldown, Transient

NOW = datetime(2026, 10, 19, 12, 0, tzinfo=timezone.utc)
MODULE_FILE = Path(account_sync.__file__)


@pytest.fixture(autouse=True)
def clock():
    with patch("src.core.account_sync._utc_now", return_value=NOW) as m:
        yield m


@pytest.fixture(autouse=True)
def revoke_env(monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
    monkeypatch.delenv("SELF_INVOKE_QUALIFIER", raising=False)


@pytest.fixture
def query():
    with patch("src.core.account_sync.query_audit_events_for_date") as m:
        m.return_value = ([], None)
        yield m


@pytest.fixture
def boto():
    with patch("src.core.account_sync.boto3") as m:
        m.client.return_value.invoke.return_value = {"StatusCode": 202}
        yield m


@pytest.fixture
def emit():
    with patch("src.core.audit.emit", return_value="evt-1") as m:
        yield m


def sync_row(action, *, at, provider=None, actor="system", details=None):
    row = {
        "date": at.date().isoformat(),
        "timestamp": f"{at.isoformat()}#evt",
        "event_time": at.isoformat(),
        "action": action,
        "actor": actor,
        "actor_type": "system",
    }
    if provider is not None:
        row["provider"] = provider
    if details is not None:
        row["details"] = details
    return row


def fake_query(*rows):
    table: dict[str, list[dict]] = {}
    for row in rows:
        table.setdefault(row["date"], []).append(row)

    def _fake(day, *, start_ts=None, end_ts=None, limit=100, start_key=None, newest_first=False):
        return list(table.get(day, [])), None

    return _fake


# --- enqueue -----------------------------------------------------------------


def test_enqueue_invokes_revoke_live_async_with_manual_payload(boto):
    enqueue_account_sync()

    kwargs = boto.client.return_value.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access-bot-revoke"
    assert kwargs["Qualifier"] == "live"
    assert kwargs["InvocationType"] == "Event"
    assert json.loads(kwargs["Payload"]) == {"action": "sync_accounts", "trigger": "manual"}


def test_enqueue_honours_self_invoke_qualifier(boto, monkeypatch):
    monkeypatch.setenv("SELF_INVOKE_QUALIFIER", "$LATEST")

    enqueue_account_sync()

    assert boto.client.return_value.invoke.call_args.kwargs["Qualifier"] == "$LATEST"


@pytest.mark.parametrize("value", [None, "", "   "])
def test_enqueue_without_function_name_raises_before_any_client(boto, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("REVOKE_LAMBDA_NAME", raising=False)
    else:
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", value)

    with pytest.raises(RuntimeError):
        enqueue_account_sync()
    boto.client.assert_not_called()


def test_enqueue_not_accepted_raises(boto):
    boto.client.return_value.invoke.return_value = {"StatusCode": 200}

    with pytest.raises(RuntimeError) as err:
        enqueue_account_sync()

    assert "StatusCode=200" in str(err.value)


# --- request -----------------------------------------------------------------


def test_request_queues_then_audits(boto, emit, query):
    calls: list[str] = []
    boto.client.return_value.invoke.side_effect = lambda **_kw: (calls.append("invoke"), {"StatusCode": 202})[1]
    emit.side_effect = lambda *a, **kw: (calls.append("emit"), "evt-1")[1]

    result = request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert result == {
        "status": "queued",
        "requested_at": NOW.isoformat(),
        "cooldown_until": (NOW + timedelta(seconds=300)).isoformat(),
    }
    emit.assert_called_once_with("sync.requested", "admin@acme.example", "oauth_user", details={"trigger": "manual"})
    assert calls == ["invoke", "emit"]


def test_request_inside_cooldown_raises_and_does_not_invoke(boto, emit, query):
    row_time = NOW - timedelta(seconds=299)
    query.side_effect = fake_query(sync_row(SYNC_REQUESTED_ACTION, at=row_time, actor="admin@acme.example"))

    with pytest.raises(SyncCooldown) as excinfo:
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    expected_until = (row_time + timedelta(seconds=300)).isoformat()
    assert excinfo.value.cooldown_until == expected_until
    assert expected_until in str(excinfo.value)
    boto.client.assert_not_called()
    emit.assert_not_called()


def test_request_after_cooldown_queues(boto, emit, query):
    query.side_effect = fake_query(
        sync_row(SYNC_REQUESTED_ACTION, at=NOW - timedelta(seconds=301), actor="admin@acme.example")
    )

    result = request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert result["status"] == "queued"
    emit.assert_called_once()


def test_cooldown_query_window_is_last_300_seconds(boto, emit, query):
    request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert query.call_args_list
    for call in query.call_args_list:
        assert call.kwargs["start_ts"] == (NOW - timedelta(seconds=300)).isoformat()
        assert call.kwargs["newest_first"] is True
        assert call.kwargs["limit"] == 200


def test_cooldown_reads_previous_partition_across_midnight(boto, emit, query, clock):
    midnight = datetime(2026, 10, 19, 0, 1, tzinfo=timezone.utc)
    clock.return_value = midnight
    query.side_effect = fake_query(
        sync_row(
            SYNC_REQUESTED_ACTION,
            at=datetime(2026, 10, 18, 23, 58, tzinfo=timezone.utc),
            actor="admin@acme.example",
        )
    )

    with pytest.raises(SyncCooldown):
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert {call.args[0] for call in query.call_args_list} == {"2026-10-19", "2026-10-18"}


def test_request_audit_read_failure_is_transient_and_does_not_invoke(boto, emit, query):
    query.side_effect = RuntimeError("dynamo down")

    with pytest.raises(Transient) as excinfo:
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert excinfo.value.reason_code == "audit_read_failed"
    boto.client.assert_not_called()


def test_request_invoke_failure_is_transient_and_emits_nothing(boto, emit, query):
    boto.client.return_value.invoke.side_effect = RuntimeError("lambda throttled")

    with pytest.raises(Transient) as excinfo:
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert excinfo.value.reason_code == "sync_enqueue_failed"
    emit.assert_not_called()


def test_request_invoke_failure_logs_boto_error_code(boto, emit, query, caplog):
    error = ClientError({"Error": {"Code": "TooManyRequestsException", "Message": "slow down"}}, "Invoke")
    boto.client.return_value.invoke.side_effect = error

    with caplog.at_level(logging.ERROR, logger="src.core.account_sync"), pytest.raises(Transient):
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    messages = [record.getMessage() for record in caplog.records if record.levelno == logging.ERROR]
    assert any("TooManyRequestsException" in message and "ClientError" in message for message in messages)


def test_request_fails_closed_when_cooldown_read_hits_page_cap(boto, emit, query, caplog):
    query.side_effect = lambda *a, **kw: ([], {"k": 1})

    with caplog.at_level(logging.ERROR, logger="src.core.account_sync"), pytest.raises(Transient) as excinfo:
        request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert excinfo.value.reason_code == "audit_read_failed"
    boto.client.return_value.invoke.assert_not_called()
    emit.assert_not_called()
    assert any(
        record.levelno == logging.ERROR and str(ACCOUNT_SYNC_MAX_PAGES) in record.getMessage()
        for record in caplog.records
    )


def test_request_still_returns_when_emit_drops_the_row(emit, query, boto, caplog):
    emit.return_value = None

    with caplog.at_level(logging.ERROR, logger="src.core.account_sync"):
        result = request_account_sync(actor="admin@acme.example", actor_type="oauth_user")

    assert result["status"] == "queued"
    assert any(record.levelno == logging.ERROR and "sync.requested" in record.getMessage() for record in caplog.records)


# --- status ------------------------------------------------------------------


def test_status_latest_row_per_provider(query):
    query.side_effect = fake_query(
        sync_row("sync.completed", at=NOW.replace(hour=8, minute=1), provider="aws", details={"n": 1}),
        sync_row("sync.failed", at=NOW.replace(hour=11), provider="tencent"),
        sync_row("sync.completed", at=NOW.replace(hour=8), provider="tencent"),
    )

    status = account_sync_status()

    assert [p["provider"] for p in status["providers"]] == ["aws", "tencent"]
    aws, tencent = status["providers"]
    assert aws["status"] == "completed"
    assert aws["display_name"] == "AWS"
    assert aws["at"] == NOW.replace(hour=8, minute=1).isoformat()
    assert aws["details"] == {"n": 1}
    assert tencent["status"] == "failed"
    assert tencent["at"] == NOW.replace(hour=11).isoformat()


def test_status_queries_newest_first_with_window_start(query):
    account_sync_status()

    assert {call.args[0] for call in query.call_args_list} == {"2026-10-19", "2026-10-18"}
    for call in query.call_args_list:
        assert call.kwargs["start_ts"] == (NOW - timedelta(hours=24)).isoformat()
        assert call.kwargs["newest_first"] is True


def test_status_follows_pagination(query):
    aws_row = sync_row("sync.completed", at=NOW.replace(hour=9), provider="aws")
    pages = {
        ("2026-10-19", None): ([sync_row("grant.created", at=NOW)], {"k": 1}),
        ("2026-10-19", (("k", 1),)): ([aws_row], None),
    }

    def _paged(day, *, start_ts=None, end_ts=None, limit=100, start_key=None, newest_first=False):
        key = None if start_key is None else tuple(sorted(start_key.items()))
        return pages.get((day, key), ([], None))

    query.side_effect = _paged

    status = account_sync_status()

    assert [p["provider"] for p in status["providers"]] == ["aws"]


def test_status_stops_at_page_cap(query, caplog):
    query.side_effect = lambda *a, **kw: ([], {"k": 1})

    with caplog.at_level(logging.WARNING, logger="src.core.account_sync"):
        status = account_sync_status()

    assert query.call_count == ACCOUNT_SYNC_MAX_PAGES
    assert status["providers"] == []
    assert any(record.levelno == logging.WARNING for record in caplog.records)


def test_status_last_requested_and_cooldown(query):
    requested_at = NOW - timedelta(seconds=60)
    query.side_effect = fake_query(sync_row(SYNC_REQUESTED_ACTION, at=requested_at, actor="admin@acme.example"))

    status = account_sync_status()

    assert status["last_requested"] == {"at": requested_at.isoformat(), "by": "admin@acme.example"}
    assert status["cooldown_until"] == (requested_at + timedelta(seconds=300)).isoformat()


def test_status_cooldown_is_none_once_expired(query):
    query.side_effect = fake_query(
        sync_row(SYNC_REQUESTED_ACTION, at=NOW - timedelta(seconds=400), actor="admin@acme.example")
    )

    status = account_sync_status()

    assert status["last_requested"] is not None
    assert status["cooldown_until"] is None


def test_status_empty(query):
    assert account_sync_status() == {"last_requested": None, "cooldown_until": None, "providers": []}


def test_status_details_decimals_become_plain_numbers(query):
    query.side_effect = fake_query(
        sync_row(
            "sync.completed",
            at=NOW.replace(hour=9),
            provider="aws",
            details={"accounts": {"added": Decimal("2"), "ratio": Decimal("0.5")}, "tags": [Decimal("3")]},
        )
    )

    details = account_sync_status()["providers"][0]["details"]

    assert details == {"accounts": {"added": 2, "ratio": 0.5}, "tags": [3]}
    assert type(details["accounts"]["added"]) is int
    assert type(details["accounts"]["ratio"]) is float
    assert type(details["tags"][0]) is int


def test_status_unknown_provider_uses_id_as_display_name(query):
    query.side_effect = fake_query(sync_row("sync.completed", at=NOW.replace(hour=9), provider="not-a-provider"))

    providers = account_sync_status()["providers"]

    assert providers[0]["display_name"] == "not-a-provider"


def test_status_audit_read_failure_is_transient(query):
    query.side_effect = RuntimeError("dynamo down")

    with pytest.raises(Transient) as excinfo:
        account_sync_status()

    assert excinfo.value.reason_code == "audit_read_failed"


# --- layering ----------------------------------------------------------------


def test_module_imports_neither_sync_nor_providers():
    tree = ast.parse(MODULE_FILE.read_text())
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.append(node.module)

    forbidden = ("src.services.sync", "src.services.providers")
    offenders = [m for m in modules if m.startswith(forbidden)]
    assert offenders == []
