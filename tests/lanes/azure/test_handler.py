import json
import time

import pytest

from src import app_lane_azure as handler
from src.core.azure import TENANT_IDS


class Ctx:
    def get_remaining_time_in_millis(self):
        return 30000


def _ms():
    return int(time.time() * 1000)


def test_readiness_makes_no_azure_call():
    assert handler.lambda_handler({"action": "readiness"}, Ctx())["git_sha"] is not None


def test_list_users_is_unknown():
    assert handler.lambda_handler({"v": 1, "action": "list_users", "deadline_ms": _ms() + 9000}, Ctx()) == {
        "ok": False,
        "error_code": "unknown_action",
    }


def test_wrong_version_is_refused():
    out = handler.lambda_handler({"v": 2, "action": "add_member", "deadline_ms": _ms() + 9000}, Ctx())
    assert out == {"ok": False, "error_code": "unknown_version"}


@pytest.mark.parametrize("event", [None, [], "readiness", 7])
def test_a_non_dict_event_is_a_bad_payload(event):
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "bad_payload"}


def test_a_handler_exception_is_cloud_unavailable_and_logs_only_the_class(monkeypatch, caplog):
    def boom(event, *, deadline):
        raise RuntimeError("secret user@acme.example")

    monkeypatch.setitem(handler._HANDLERS, "add_member", boom)
    with caplog.at_level("INFO"):
        out = handler.lambda_handler(
            {
                "v": 1,
                "action": "add_member",
                "deadline_ms": _ms() + 9000,
                "provider_id": "azure-dev",
                "subscription_id": "subscription@acme.example",
                "request_id": "request@acme.example",
            },
            Ctx(),
        )
    assert out == {"ok": False, "error_code": "cloud_unavailable"}
    assert "RuntimeError" in caplog.text
    assert "provider_id=azure-dev subscription_id=- request_id=-" in caplog.text
    assert "@acme.example" not in caplog.text


def test_swapped_tenant_ids_fail_readiness(monkeypatch):
    entry = {"client_id": "11111111-1111-1111-1111-111111111111", "user_domain": "example.net"}
    swapped = {
        "azure-dev": {**entry, "tenant_id": TENANT_IDS["azure-primary"]},
        "azure-primary": {**entry, "tenant_id": TENANT_IDS["azure-dev"]},
    }
    monkeypatch.setenv("AZURE_TENANTS", json.dumps(swapped))
    answer = handler.lambda_handler({"action": "readiness"}, Ctx())
    assert answer["ok"] is False
    assert "tenant_mismatch:azure-dev" in answer["tenant_map_problems"]


def test_an_empty_map_is_ready(monkeypatch):
    monkeypatch.setenv("AZURE_TENANTS", "{}")
    assert "tenant_map_problems" not in handler.lambda_handler({"action": "readiness"}, Ctx())


@pytest.mark.parametrize("action", ["list_accounts", "list_members", "add_member", "remove_member"])
def test_missing_tenant_configuration_is_typed(monkeypatch, action):
    monkeypatch.setenv("AZURE_TENANTS", "{}")
    guid = "11111111-1111-1111-1111-111111111111"
    event = {
        "v": 1,
        "action": action,
        "deadline_ms": _ms() + 9000,
        "provider_id": "azure-dev",
        "subscription_id": guid,
        "subscription_ids": [guid],
        "request_id": guid,
        "email": "person@acme.example",
        "expires_epoch": _ms(),
        "role_definition_id": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    }
    assert handler.lambda_handler(event, Ctx()) == {"ok": False, "error_code": "credentials_missing"}


def test_hold_needs_no_tenant():
    assert handler.lambda_handler({"v": 1, "action": "hold", "deadline_ms": 0}, Ctx()) == {
        "ok": True,
        "result": {"held_ms": 0},
    }
