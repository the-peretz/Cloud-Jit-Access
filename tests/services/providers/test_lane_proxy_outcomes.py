"""Hooks 3 and 4: a lane's definite add refusal and its removal outcome reach the proxy's callers."""

import types
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core import lane_contract as lc
from src.services.providers import lane_proxy, oci_identity
from src.services.providers.lane_proxy import LaneProxyProvider
from tests.services.providers.test_lane_proxy import KW, _lazy, groups, lam  # noqa: F401 -- shared fixtures

ENTRY = SimpleNamespace(lane="oci", id="oci")
ADD = dict(provider_principal_id="u1", provider_permission_id="g1", expires_epoch=5000, request_id="r1")
HELD = {"role": "roles/x", "expiry": "2026-11-20T10:00:00Z"}


def _ok(result):
    return {"ok": True, "result": result}


@pytest.fixture
def reporting_identity():
    """A fixture identity module that opts in to removal outcomes, the shape GCP will have."""
    module = types.ModuleType("reporting_identity")
    module.REPORTS_REMOVAL_OUTCOME = True
    module.add_payload = lambda **kw: {"custom": "add"}
    module.remove_payload = lambda **kw: {"custom": "remove"}
    module.accounts_payload = lambda: {}
    with patch.dict(lane_proxy._IDENTITY, {"oci": module}):
        yield module


def _reply(lam, result):  # noqa: F811
    lam.reply = _lazy(_ok(result))


def _oracle_add(lam, result):  # noqa: F811
    _reply(lam, result)
    with patch.object(oci_identity, "get_config_value", return_value={"Admin": {"DEFAULT": "g1"}}):
        return LaneProxyProvider(ENTRY).assign_role("e", "DEFAULT", "Admin", **ADD)


def test_the_contract_constants():
    assert lc.ADD_REFUSALS == frozenset(
        {
            "user_not_found",
            "member_refused",
            "role_refused",
            "expiry_refused",
            "binding_limit",
            "binding_edited",
            "baseline_too_large",
            "subscription_refused",
            "user_not_member",
            "user_disabled",
            "user_email_mismatch",
            "assignment_exists",
            "assignment_name_taken",
        }
    )
    assert lc.LANE_DEFINITE_FAILURES == frozenset(f"lane_{c}" for c in lc.ADD_REFUSALS)
    assert lc.ERR_CLOUD_UNAVAILABLE == "cloud_unavailable"
    assert lc.ERR_CLOUD_REJECTED == "cloud_rejected"


@pytest.mark.parametrize("code", sorted(lc.ADD_REFUSALS))
def test_a_refusal_becomes_a_definite_failure(lam, code):  # noqa: F811
    result = _oracle_add(lam, {"added": False, "refused": code})
    assert result == {
        "status": "failure",
        "success": False,
        "error": f"lane_{code}",
        "error_code": f"lane_{code}",
    }


def test_an_unknown_refusal_code_stays_pending(lam):  # noqa: F811
    assert _oracle_add(lam, {"added": False, "refused": "something_new"})["status"] == "pending"


def test_no_refusal_and_not_added_stays_pending(lam):  # noqa: F811
    assert _oracle_add(lam, {"added": False})["status"] == "pending"


def test_oracle_add_result_is_unchanged(lam):  # noqa: F811
    assert _oracle_add(lam, {"added": True, "work_email_verified": True}) == {
        "status": "success",
        "success": True,
        "error": None,
        "work_email_verified": True,
    }


def test_oracle_ignores_a_member_it_never_returns_but_a_returned_one_is_passed_on(lam):  # noqa: F811
    assert "lane_member" not in _oracle_add(lam, {"added": True})
    assert _oracle_add(lam, {"added": True, "member": "user:a@acme.example"})["lane_member"] == "user:a@acme.example"
    assert "lane_member" not in _oracle_add(lam, {"added": True, "member": 5})


def test_oracle_revoke_result_is_unchanged(lam):  # noqa: F811
    _reply(lam, {"absent": True, "entries": []})
    assert LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW) == {"success": True, "error": None}
    _reply(lam, {"removed": True, "held": HELD, "duplicates": 1, "entries": []})
    assert LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW) == {"success": True, "error": None}


@pytest.mark.parametrize(
    "reply,outcome,held,duplicates,entries",
    [
        ({"removed": True, "held": HELD, "duplicates": 1, "entries": [HELD]}, "removed", HELD, 1, [HELD]),
        ({"absent": True, "entries": []}, "absent", None, 0, []),
    ],
)
def test_removed_and_absent_are_told_apart(lam, reporting_identity, reply, outcome, held, duplicates, entries):  # noqa: F811
    _reply(lam, reply)
    result = LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW)
    assert result == {
        "success": True,
        "error": None,
        "lane_outcome": outcome,
        "lane_held": held,
        "lane_duplicates": duplicates,
        "lane_entries": entries,
    }


def test_a_reporting_lane_without_an_entries_list_reports_none(lam, reporting_identity):  # noqa: F811
    _reply(lam, {"absent": True})
    assert LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW)["lane_entries"] is None


def test_a_reporting_lane_failure_stays_failed(lam, reporting_identity):  # noqa: F811
    _reply(lam, {"removed": False})
    assert LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW)["success"] is False


def test_a_truncated_removal_reply_reports_no_after_list(lam, reporting_identity):  # noqa: F811
    _reply(lam, {"removed": True, "entries": [], "entries_truncated": True})
    result = LaneProxyProvider(ENTRY).revoke_role("e", "DEFAULT", "Admin", **KW)
    assert result["lane_entries"] is None


def test_the_proxy_asks_the_identity_whether_a_baseline_is_needed(reporting_identity):
    provider = LaneProxyProvider(ENTRY)
    assert provider.needs_baseline(SimpleNamespace()) is False  # the fixture identity has no hook
    reporting_identity.needs_baseline = lambda request: True
    assert provider.needs_baseline(SimpleNamespace()) is True
    reporting_identity.needs_baseline = lambda request: "yes"
    assert provider.needs_baseline(SimpleNamespace()) is False
