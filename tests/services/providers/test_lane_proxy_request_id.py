"""Hook 2: the proxy asks the lane's identity module for every payload and passes the request id through."""

import json
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.lanes import lane_operation_id
from src.services.providers import lane_proxy, oci_identity
from src.services.providers.lane_proxy import LaneProxyProvider
from tests.services.providers.test_lane_proxy import KW, lam  # noqa: F401 -- shared fake Lambda fixture

ENTRY = SimpleNamespace(lane="oci", id="oci")
CFG = {"Admin": {"DEFAULT": "g1", "TEST": "g2"}}


def _deadline():
    return int(time.time() * 1000) + 25000


def _sent(lam, index=-1):  # noqa: F811
    return json.loads(lam.calls[index]["Payload"])


class FakeIdentity:
    def __init__(self):
        self.add_calls, self.remove_calls = [], []

    def add_payload(self, **kwargs):
        self.add_calls.append(kwargs)
        return {"custom": "add"}

    def remove_payload(self, **kwargs):
        self.remove_calls.append(kwargs)
        return {"custom": "remove"}

    def accounts_payload(self):
        return {"custom": "accounts"}


@pytest.fixture
def fake_identity():
    fake = FakeIdentity()
    with patch.dict(lane_proxy._IDENTITY, {"oci": fake}):
        yield fake


def test_oracle_payloads_are_byte_identical(lam):  # noqa: F811
    proxy = LaneProxyProvider(ENTRY)
    with (
        patch.object(oci_identity, "get_config_value", return_value=CFG),
    ):
        proxy.assign_role(
            "e",
            "DEFAULT",
            "Admin",
            provider_principal_id="u1",
            provider_permission_id="g1",
            expires_epoch=1,
            deadline_ms=_deadline(),
            request_id="r1",
        )
        proxy.revoke_role("e", "DEFAULT", "Admin", **KW, deadline_ms=_deadline(), request_id="r1")
        proxy.list_accounts(_deadline())
    add, remove, accounts = (_sent(lam, i) for i in range(3))
    envelope = {k: add[k] for k in ("v", "action", "deadline_ms")}
    assert add == {"tenancy": "DEFAULT", "group_id": "g1", "user_id": "u1", "expires_epoch": 1, **envelope}
    assert set(remove) == {"tenancy", "group_id", "user_id", "v", "action", "deadline_ms"}
    assert (remove["tenancy"], remove["group_id"], remove["user_id"]) == ("DEFAULT", "g1", "u1")
    assert accounts["expected_tenancies"] == ["DEFAULT", "TEST"]
    assert "request_id" not in add and "request_id" not in remove


def test_the_identity_module_builds_the_payload(fake_identity, lam):  # noqa: F811
    proxy = LaneProxyProvider(ENTRY)
    proxy.assign_role(
        "e",
        "p",
        "role",
        provider_principal_id="m",
        provider_permission_id="role",
        expires_epoch=1,
        deadline_ms=_deadline(),
        request_id="r1",
    )
    assert fake_identity.add_calls == [
        dict(account_id="p", principal_id="m", permission_id="role", request_id="r1", expires_epoch=1)
    ]
    assert _sent(lam)["custom"] == "add"
    proxy.revoke_role(
        "e",
        "p",
        "role",
        provider_principal_id="m",
        provider_permission_id="role",
        deadline_ms=_deadline(),
        request_id="r2",
    )
    assert fake_identity.remove_calls == [dict(account_id="p", principal_id="m", permission_id="role", request_id="r2")]
    proxy.list_accounts(_deadline())
    assert _sent(lam)["custom"] == "accounts"


def test_request_id_defaults_to_none(fake_identity, lam):  # noqa: F811
    proxy = LaneProxyProvider(ENTRY)
    proxy.assign_role(
        "e",
        "p",
        "role",
        provider_principal_id="m",
        provider_permission_id="role",
        expires_epoch=1,
        deadline_ms=_deadline(),
    )
    proxy.revoke_role(
        "e", "p", "role", provider_principal_id="m", provider_permission_id="role", deadline_ms=_deadline()
    )
    assert fake_identity.add_calls[0]["request_id"] is None
    assert fake_identity.remove_calls[0]["request_id"] is None


def test_oracle_operation_id_ignores_the_request_id():
    parts = dict(account_id="DEFAULT", permission_id="g1", principal_id="u1", expires_epoch=5000)
    assert lane_operation_id("oci", request_id="r1", **parts) == lane_operation_id("oci", **parts)
    assert lane_operation_id("oci", request_id="r1", **parts) == lane_operation_id("oci", request_id="r2", **parts)
