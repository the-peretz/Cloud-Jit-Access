"""Exercise the standalone stream consumer without AWS or network access."""

import json
from unittest.mock import Mock

import pytest

from src import siem_export as export
from src.core import audit, provider_catalog

EVENT_ID = "448abffa-a902-4d4e-86b7-ab8374ba2993"
TIME = "2026-12-27T14:20:32.111222+00:00"
SECRET = {"url": "https://logs.example.com/events?key=private", "authorization": "Bearer private"}


@pytest.fixture
def record():
    item = dict(
        event_id=EVENT_ID,
        event_time=TIME,
        action="grant.created",
        provider="aws",
        actor="private@example.org",
        session_id="private",
        request_id="private",
        future="private",
    )
    image = {key: {"S": value} for key, value in item.items()}
    image["details"] = {"M": {"password": {"S": "private"}}}
    return {"eventName": "INSERT", "dynamodb": {"NewImage": image}}


@pytest.fixture
def clients(monkeypatch):
    monkeypatch.setenv("HOST", "logs.example.com")
    monkeypatch.setenv("SECRET_ARN", "secret-reference")
    secrets = Mock()
    secrets.get_secret_value.return_value = {"SecretString": json.dumps(SECRET)}
    monkeypatch.setattr(export.boto3, "client", Mock(return_value=secrets))
    connection = Mock()
    connection.getresponse.return_value.status = 204
    factory = Mock(return_value=connection)
    monkeypatch.setattr(export, "HTTPSConnection", factory)
    return secrets, factory, connection


def test_allowlist_tracks_audit_writer():
    assert export.ACTIONS == audit.ACTIONS
    assert export.PROVIDERS == set(provider_catalog.registered_ids()) | {"github"}


def test_redacted_replay_and_rotation(record, clients, caplog):
    secrets, factory, connection = clients
    for _ in range(2):
        export.handler({"Records": [record]}, None)
    assert secrets.get_secret_value.call_count == 2
    secrets.get_secret_value.assert_called_with(SecretId="secret-reference")
    factory.assert_called_with("logs.example.com", timeout=4)
    assert connection.request.call_count == 2
    for call in connection.request.call_args_list:
        assert call.args == ("POST", "/events?key=private")
        assert json.loads(call.kwargs["body"]) == dict(
            event_id=EVENT_ID, event_time=TIME, action="grant.created", provider="aws"
        )
        assert call.kwargs["headers"] == {
            "Content-Type": "application/json",
            "Authorization": "Bearer private",
            "Idempotency-Key": EVENT_ID,
        }
    assert "private" not in caplog.text


@pytest.mark.parametrize(
    "name,value",
    [
        ("action", {"S": "private"}),
        ("event_time", {"S": "private"}),
        ("event_id", {"S": "private"}),
        ("action", {"N": "1"}),
        ("event_time", {"S": "2026-02-30T10:21:00+00:00"}),
    ],
)
def test_malformed(record, clients, name, value, caplog):
    record["dynamodb"]["NewImage"][name] = value
    with pytest.raises(RuntimeError, match="SIEM delivery failed"):
        export.handler({"Records": [record]}, None)
    clients[0].get_secret_value.assert_not_called()
    assert "private" not in caplog.text


def test_ignore_edits_and_omit_unknown_provider(record, clients):
    record["eventName"] = "MODIFY"
    export.handler({"Records": [record]}, None)
    clients[0].get_secret_value.assert_not_called()
    record["eventName"] = "INSERT"
    record["dynamodb"]["NewImage"]["provider"] = {"S": "private"}
    export.handler({"Records": [record]}, None)
    assert "provider" not in json.loads(clients[2].request.call_args.kwargs["body"])


@pytest.mark.parametrize(
    "override",
    [
        {"url": "http://logs.example.com"},
        {"url": "https://logs.example.com.evil.org"},
        {"url": "https://user@logs.example.com"},
        {"url": "https://logs.example.com:8443"},
        {"url": "https://logs.example.com/#private"},
        {"url": "https://logs.example.com/\n"},
        {"authorization": "private\r\nFoo: injected"},
        {"authorization": ""},
    ],
)
def test_bad_secret(record, clients, override, caplog):
    clients[0].get_secret_value.return_value = {"SecretString": json.dumps(SECRET | override)}
    with pytest.raises(RuntimeError, match="SIEM delivery failed"):
        export.handler({"Records": [record]}, None)
    clients[1].assert_not_called()
    assert "private" not in caplog.text


@pytest.mark.parametrize("status", [301, 307, 400, 429, 500, None])
def test_failure_no_redirect_or_leak(record, clients, status, caplog):
    connection = clients[2]
    connection.getresponse.return_value.status = status
    if status is None:
        connection.request.side_effect = TimeoutError("private")
    with pytest.raises(RuntimeError, match="^SIEM delivery failed$") as caught:
        export.handler({"Records": [record]}, None)
    assert caught.value.__context__ is None
    connection.request.assert_called_once()
    connection.close.assert_called_once()
    assert "private" not in caplog.text


def test_secret_lookup_failure_is_sanitized(record, clients, caplog):
    clients[0].get_secret_value.side_effect = RuntimeError("private")
    with pytest.raises(RuntimeError, match="^SIEM delivery failed$") as caught:
        export.handler({"Records": [record]}, None)
    assert caught.value.__context__ is None
    clients[1].assert_not_called()
    assert "private" not in caplog.text
