"""No directory data or request paths may enter SCIM diagnostics."""

import logging

import pytest

from src.api.scim.wirelog import log_scim_operation


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("resource", ["Users", "Groups"])
def test_only_fixed_labels_are_logged(method, resource, caplog):
    with caplog.at_level(logging.INFO):
        log_scim_operation(method, resource)
    assert caplog.messages == [f"scim {method} {resource}"]


@pytest.mark.parametrize(
    "value",
    [
        "Users/identifier",
        "Groups/private",
        "private@example.com",
        "PATCH\nprivate",
        "/scim/v2/Users",
        {"Operations": []},
        ["member"],
        None,
        "x" * 8192,
        "GET",
    ],
)
def test_request_data_is_never_formatted(value, caplog):
    with caplog.at_level(logging.INFO):
        log_scim_operation(value, "Users")
        log_scim_operation("PUT", value)
    assert not caplog.records


@pytest.mark.parametrize("status", [200, 401, 500])
def test_directory_outcomes_are_private(status, caplog, monkeypatch):
    from fastapi.testclient import TestClient
    from src.api import auth
    from src.core import scim_tokens
    from src.security.directory_ingress import create_scim_app

    def authenticate(token):
        if status == 500:
            raise RuntimeError("Bearer private@example.invalid")
        return {"token_id": "private-id"} if status == 200 else None

    monkeypatch.setattr(auth, "authenticate_scim_token", authenticate)
    monkeypatch.setattr(scim_tokens, "touch_scim_token_record_last_used", lambda *args, **kwargs: None)
    for name in ("httpx", "httpx2"):
        caplog.set_level(logging.WARNING, logger=name)
    caplog.set_level(logging.INFO)
    with TestClient(create_scim_app(), raise_server_exceptions=False) as client:
        response = client.get(
            "/scim/v2/Schemas?filter=private-id", headers={"Authorization": "Bearer private@example.invalid"}
        )
    assert response.status_code == status
    assert "private@example.invalid" not in caplog.text
    assert "Bearer" not in caplog.text
    assert "private-id" not in caplog.text
    assert "/scim/" not in caplog.text
    resource = "Other" if status == 500 else "Discovery"
    assert f"scim GET {resource} {status // 100}xx" in caplog.messages


def test_untrusted_outcome_labels(caplog):
    from src.api.scim.wirelog import log_scim_outcome

    caplog.set_level(logging.INFO)
    log_scim_outcome("PRIVATE", "/scim/v2/Users/private-id", 404)
    assert caplog.messages == ["scim Other Other 4xx"]


def test_enqueue_error_is_private(caplog, monkeypatch):
    from src.api.scim.routers import users, groups

    def fail(*args, **kwargs):
        raise RuntimeError("Bearer private@example.invalid")

    monkeypatch.setattr(users, "enqueue_scim_deprovision", fail)
    monkeypatch.setattr(groups, "enqueue_scim_deprovision", fail)
    monkeypatch.setattr(groups.store, "get_user", lambda _: None)
    users._enqueue_deprovision("private-id", reason="deleted", email=None)
    groups._enqueue_membership_removed("private-id")
    assert "private@example.invalid" not in caplog.text
    assert "Bearer" not in caplog.text
    assert len(caplog.records) == 2


def test_queue_success_has_no_identifier(monkeypatch, caplog):
    from unittest.mock import Mock
    from src.services import scim_deprovision

    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "fixture")
    client = Mock()
    client.invoke.return_value = {"StatusCode": 202}
    monkeypatch.setattr(scim_deprovision.boto3, "client", lambda _: client)
    with caplog.at_level(logging.INFO):
        scim_deprovision.enqueue_scim_deprovision("private-id", reason="deleted")
    assert "private-id" not in caplog.text


def test_invalid_secret_has_no_token_id(scim_tables_and_tokens, caplog):
    from src.api.scim import tokens

    record, _ = tokens.create_scim_token("fixture")
    assert tokens.authenticate_scim_token(f"scim_{record['token_id']}_wrong") is None
    assert record["token_id"] not in caplog.text
