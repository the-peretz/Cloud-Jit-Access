import io
import json
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from src.core import lane_contract as lc
from src.core.oci import operation_id
from src.services.providers import lane_proxy, oci_identity
from src.services.providers.lane_proxy import LaneProxyProvider, LaneUnavailable

ENTRY = SimpleNamespace(lane="oci", id="oci")
OP = operation_id("DEFAULT", "g1", "u1", 5000)
KW = dict(provider_principal_id="u1", provider_permission_id="g1")


DEFAULT_RESULT = {
    "ok": True,
    "result": {
        "added": True,
        "work_email_verified": True,
        "removed": True,
        "user_ids": [],
        "accounts": [],
        "users": [],
    },
}


def _reply(envelope, status=200, function_error=None):
    out = {"StatusCode": status, "Payload": io.BytesIO(json.dumps(envelope).encode())}
    if function_error:
        out["FunctionError"] = function_error
    return out


def _lazy(envelope, **kw):
    """A reply factory: every invoke gets a fresh Payload stream."""
    return lambda: _reply(envelope, **kw)


class FakeLambda:
    def __init__(self, reply):
        self.reply = reply
        self.calls = []
        self.configs = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply() if callable(self.reply) else self.reply


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "cloud-access-bot-oci-lane:live")
    fake = FakeLambda(lambda: _reply(DEFAULT_RESULT))

    def factory(service, config=None):
        assert service == "lambda"
        fake.configs.append(config)
        return fake

    monkeypatch.setattr(lane_proxy.boto3, "client", factory)
    return fake


@pytest.fixture
def groups():
    cfg = {"Admin": {"DEFAULT": "g1", "TEST": "g2"}}
    # list_accounts' tenancies are read by oci_identity.accounts_payload; list_users still reads them in the proxy.
    with (
        patch.object(lane_proxy, "get_config_value", side_effect=lambda k, **_: cfg),
        patch.object(oci_identity, "get_config_value", side_effect=lambda k, **_: cfg),
    ):
        yield


@pytest.fixture
def provider():
    return LaneProxyProvider(ENTRY)


def _assign(provider, **extra):
    return provider.assign_role("a@example.com", "DEFAULT", "Admin", expires_epoch=5000, **KW, **extra)


def _revoke(provider, **extra):
    return provider.revoke_role("a@example.com", "DEFAULT", "Admin", **KW, **extra)


def test_assign_success_carries_verified_flag(lam, provider):
    assert _assign(provider) == {"status": "success", "success": True, "error": None, "work_email_verified": True}
    lam.reply = _lazy({"ok": True, "result": {"added": True, "work_email_verified": None}})
    assert _assign(provider)["work_email_verified"] is None
    assert len(lam.calls) == 2


UNKNOWN_REPLIES = [
    ReadTimeoutError(endpoint_url="x"),
    ClientError({"Error": {"Code": "TooManyRequestsException", "Message": "m"}}, "Invoke"),
    _lazy({"errorMessage": "boom"}, function_error="Unhandled"),
    _lazy({"ok": True, "result": {"added": True}}, status=202),
    _lazy("not-an-envelope"),
    _lazy({"ok": True, "result": "nope"}),
    _lazy({"ok": True, "result": {"unexpected": 1}}),
    *[
        _lazy({"ok": False, "error_code": code})
        for code in (
            lc.ERR_UNKNOWN_VERSION,
            lc.ERR_UNKNOWN_ACTION,
            lc.ERR_BAD_PAYLOAD,
            lc.ERR_DEADLINE_PASSED,
            lc.ERR_GRANT_EXPIRED,
            lc.ERR_PROVIDER_DISABLED,
            lc.ERR_CREDENTIALS_MISSING,
            lc.ERR_ORACLE_UNAVAILABLE,
            lc.ERR_ORACLE_REJECTED,
        )
    ],
]


@pytest.mark.parametrize("reply", UNKNOWN_REPLIES)
def test_assign_unknown_outcomes_are_pending_with_op_id(lam, provider, reply):
    lam.reply = reply
    assert _assign(provider) == {"status": "pending", "success": False, "error": None, "operation_id": OP}
    assert len(lam.calls) == 1


@pytest.mark.parametrize("reply", UNKNOWN_REPLIES)
def test_revoke_unknown_is_lane_unavailable(lam, provider, reply):
    lam.reply = reply
    assert _revoke(provider) == {"success": False, "error": "lane_unavailable", "error_code": "lane_unavailable"}


def test_unknown_action_refusal_is_unknown_outcome(lam, provider):
    lam.reply = _lazy({"ok": False, "error_code": "unknown_action"})
    assert _assign(provider)["status"] == "pending"
    assert _revoke(provider)["error_code"] == "lane_unavailable"


def test_throttle_is_one_invoke_no_retry(lam, provider):
    lam.reply = ClientError({"Error": {"Code": "TooManyRequestsException", "Message": "m"}}, "Invoke")
    _assign(provider)
    assert len(lam.calls) == 1
    assert lam.configs[0].retries == {"max_attempts": 0}
    assert lam.calls[0]["InvocationType"] == "RequestResponse"


@pytest.mark.parametrize("result", [{"removed": True}, {"absent": True}])
def test_revoke_absent_or_removed_is_success(lam, provider, result):
    lam.reply = _lazy({"ok": True, "result": result})
    assert _revoke(provider) == {"success": True, "error": None}


def test_revoke_without_snapshot_resolves_locally(lam, provider):
    lam.reply = _lazy({"ok": True, "result": {"removed": True}})
    snap = {"success": True, "provider_principal_id": "u9", "provider_permission_id": "g9"}
    with patch.object(lane_proxy.oci_identity, "resolve_snapshot", return_value=snap) as resolve:
        assert provider.revoke_role("a@example.com", "DEFAULT", "Admin") == {"success": True, "error": None}
    resolve.assert_called_once_with("a@example.com", "DEFAULT", "Admin", notify=False)
    body = json.loads(lam.calls[0]["Payload"])
    assert (body["group_id"], body["user_id"]) == ("g9", "u9")


def test_revoke_unresolvable_snapshot_never_invokes(lam, provider):
    with patch.object(lane_proxy.oci_identity, "resolve_snapshot", return_value={"success": False}):
        assert provider.revoke_role("a@example.com", "DEFAULT", "Admin")["error_code"] == "identity_unresolved"
    assert lam.calls == []


def test_revoke_identity_lookup_error_stays_lane_unavailable(lam, provider):
    with patch.object(lane_proxy.oci_identity, "resolve_snapshot", side_effect=RuntimeError("ddb down")):
        assert provider.revoke_role("a@example.com", "DEFAULT", "Admin")["error_code"] == "lane_unavailable"
    assert lam.calls == []


def test_check_role_assignment_never_invokes(lam, provider):
    assert provider.check_role_assignment(OP) == {"status": "pending", "success": False, "error": None}
    assert lam.calls == []


def test_list_failures_raise(lam, provider, groups):
    lam.reply = ReadTimeoutError(endpoint_url="x")
    for call in (
        provider.list_accounts,
        provider.list_users,
        lambda: provider.list_members("DEFAULT", "g1", deadline_ms=int(time.time() * 1000) + 25000),
    ):
        with pytest.raises(LaneUnavailable):
            call()
    lam.reply = _lazy({"ok": False, "error_code": "oracle_unavailable"})
    with pytest.raises(LaneUnavailable):
        provider.list_users()
    lam.reply = _lazy({"ok": True, "result": {"users": "bad"}})
    with pytest.raises(LaneUnavailable):
        provider.list_users()


def test_list_accounts_and_users_use_expected_tenancies(lam, provider, groups):
    lam.reply = lambda: _reply(
        {"ok": True, "result": {"accounts": [{"account_id": "DEFAULT"}], "users": [{"email": "e"}]}}
    )
    assert provider.list_accounts() == [{"account_id": "DEFAULT"}]
    assert json.loads(lam.calls[0]["Payload"])["expected_tenancies"] == ["DEFAULT", "TEST"]
    lam.calls.clear()
    assert provider.list_users() == [{"email": "e"}, {"email": "e"}]
    assert [json.loads(c["Payload"])["tenancy"] for c in lam.calls] == ["DEFAULT", "TEST"]


def test_list_members_returns_ids(lam, provider):
    lam.reply = _lazy({"ok": True, "result": {"user_ids": ["u1"]}})
    assert provider.list_members("DEFAULT", "g1", deadline_ms=int(time.time() * 1000) + 25000) == ["u1"]


def test_payload_carries_v1_and_deadline(lam, provider, groups):
    outer = int(time.time() * 1000) + 5000
    _assign(provider, deadline_ms=outer)
    _revoke(provider, deadline_ms=outer)
    provider.list_members("DEFAULT", "g1", deadline_ms=outer)
    provider.list_accounts(deadline_ms=outer)
    provider.list_users(deadline_ms=outer)
    assert len(lam.calls) >= 5
    for call in lam.calls:
        body = json.loads(call["Payload"])
        assert body["v"] == 1
        assert body["deadline_ms"] <= outer - 2000


def test_payload_without_outer_deadline_uses_cap(lam, provider):
    before = int(time.time() * 1000)
    _assign(provider)
    body = json.loads(lam.calls[0]["Payload"])
    assert before + 8000 <= body["deadline_ms"] <= int(time.time() * 1000) + 8000


def test_read_timeout_is_cap_plus_two(lam, provider, groups):
    _assign(provider)
    _revoke(provider)
    provider.list_members("DEFAULT", "g1", deadline_ms=int(time.time() * 1000) + 25000)
    provider.list_accounts()
    provider.list_users()
    timeouts = [c.read_timeout for c in lam.configs]
    assert timeouts == [10, 10, 22, 22, 22, 22]
    assert {c.connect_timeout for c in lam.configs} == {1}


def test_cap_and_deadline_formula():
    assert lc.cap_for(lc.ACTION_LIST_MEMBERS) == lc.LIST_CAP_SECONDS == 20
    assert lc.cap_for(lc.ACTION_ADD_MEMBER) == lc.cap_for(lc.ACTION_REMOVE_MEMBER) == lc.MEMBERSHIP_CAP_SECONDS == 8
    assert lc.lane_deadline_ms(None, lc.ACTION_ADD_MEMBER, 1_000_000) == 1_008_000
    assert lc.lane_deadline_ms(1_100_000, lc.ACTION_ADD_MEMBER, 1_000_000) == 1_008_000
    assert lc.lane_deadline_ms(1_005_000, lc.ACTION_ADD_MEMBER, 1_000_000) == 1_003_000
    assert lc.lane_deadline_ms(1_100_000, lc.ACTION_LIST_MEMBERS, 1_000_000) == 1_020_000


def test_function_name_read_at_invoke_not_construction(monkeypatch, lam):
    monkeypatch.delenv("OCI_LANE_FUNCTION_NAME")
    provider = LaneProxyProvider(ENTRY)  # constructing without the env var must not raise
    assert _assign(provider)["status"] == "pending"  # empty name is LaneUnavailable -> unknown
    assert lam.calls == []
    monkeypatch.setenv("OCI_LANE_FUNCTION_NAME", "fn:live")
    assert _assign(provider)["status"] == "success"
    assert lam.calls[0]["FunctionName"] == "fn:live"


@pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True)
def test_factory_returns_proxy_for_oci(oci_flag_state):
    from src.services.providers import get_provider, reset_provider_instances

    reset_provider_instances()
    assert isinstance(get_provider("oci"), LaneProxyProvider)
    reset_provider_instances()


def test_prepare_role_assignment_is_class_attribute_and_delegates():
    assert callable(LaneProxyProvider.prepare_role_assignment)
    snap = {"success": True}
    with patch.object(lane_proxy.oci_identity, "resolve_snapshot", return_value=snap) as r:
        assert LaneProxyProvider(ENTRY).prepare_role_assignment("a@example.com", "DEFAULT", "Admin") is snap
    r.assert_called_once_with("a@example.com", "DEFAULT", "Admin")
    with patch.object(lane_proxy.oci_identity, "verify_user", return_value=True):
        assert LaneProxyProvider(ENTRY).verify_user("a@example.com") is True
