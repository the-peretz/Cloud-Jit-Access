from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest

from src.core import azure
from src.services import lane_drift
from src.services.providers.lane_proxy import LaneUnavailable
from tests.support.azure_roles import ROLES

ROLE = ROLES["Reader"]
SUB = str(UUID(int=1))
ASSIGNMENT = {"subscription_id": SUB, "role_definition_id": ROLE, "user": "name"}


@pytest.fixture
def drift(monkeypatch):
    from src.services import azure_drift

    state = {}
    proxy = Mock()
    proxy.list_assignments.return_value = []
    now = datetime.now(timezone.utc)
    data = SimpleNamespace(proxy=proxy, rows=[], count=1, now=now, module=azure_drift)

    def accounts(provider_id):
        return [{"account_id": str(UUID(int=i))} for i in range(data.count, 0, -1)]

    def save(key, value):
        state[key] = value
        return True

    monkeypatch.setattr(lane_drift, "get_config_value", lambda key, **kwargs: state.get(key))
    monkeypatch.setattr(lane_drift, "put_config_value_if_newer", save)
    monkeypatch.setattr(lane_drift, "notify_operators", Mock(return_value=True))
    monkeypatch.setattr(azure_drift, "get_accounts_by_provider", accounts)
    monkeypatch.setattr(azure_drift, "get_provider", Mock(return_value=proxy))
    monkeypatch.setattr("src.core.azure_config.get_config_value", lambda key: {"Reader": ROLE})
    monkeypatch.setattr(azure_drift.lane_cleanup, "iter_lane_live_rows", Mock(return_value=(data.rows, True)))
    return data


def run(drift, provider="azure-dev"):
    return lane_drift.run_drift_report(client=None, now=drift.now, provider_id=provider)


@pytest.mark.parametrize("count,sizes", [(95, [32, 32, 31]), (27, [27]), (2, [2])])
def test_one_lane_call_per_chunk(drift, count, sizes):
    drift.count = count
    assert run(drift)["complete"]
    calls = drift.proxy.list_assignments.call_args_list
    assert [len(call.args[0]) for call in calls] == sizes
    assert [sub for call in calls for sub in call.args[0]] == [str(UUID(int=i)) for i in range(1, count + 1)]
    assert all(call.kwargs["deadline_ms"] == int(drift.now.timestamp() * 1000) + 25000 for call in calls)


@pytest.mark.parametrize("failed", [1, 2])
def test_a_failed_chunk_makes_the_run_incomplete(drift, failed):
    drift.count = 95
    drift.proxy.list_assignments.side_effect = [[ASSIGNMENT]] * (failed - 1) + [LaneUnavailable()]
    result = run(drift, "azure-primary")
    assert not result["complete"] and result["found"] == result["resolved"] == []
    assert lane_drift.load_state("azure-primary")["incomplete_runs"] == 1
    assert drift.proxy.list_assignments.call_count == failed


def test_no_chunk_starts_after_the_run_deadline(drift, monkeypatch):
    drift.count = 95
    start = int(drift.now.timestamp() * 1000)
    monkeypatch.setattr(drift.module, "_now_ms", Mock(side_effect=[start, start + 26000]))
    assert not run(drift)["complete"]
    drift.proxy.list_assignments.assert_called_once()


def test_groups_include_observed_roles_outside_allowlist(drift):
    outside = str(UUID(int=42))
    drift.proxy.list_assignments.return_value = [{**ASSIGNMENT, "role_definition_id": outside}]
    adapter = drift.module.AzureDriftAdapter("azure-dev", int(drift.now.timestamp() * 1000) + 25000)
    assert adapter.groups() == sorted((SUB, role) for role in [*ROLES.values(), outside])
    assert adapter.list_members(SUB, outside, deadline_ms=adapter.deadline_ms) == ["name"]


@pytest.mark.parametrize(
    "assigned,age,direction",
    [
        (True, None, "member_without_grant"),
        (False, 900, "grant_without_member"),
        (False, 599, None),
        (True, 900, None),
    ],
)
@pytest.mark.parametrize("role", ROLES.values(), ids=ROLES.keys())
def test_drift_matches_user_keys_and_confirms_both_directions(drift, assigned, age, direction, role):
    if assigned:
        drift.proxy.list_assignments.return_value = [{**ASSIGNMENT, "role_definition_id": role}]
    if age:
        drift.rows.append(
            SimpleNamespace(
                account_id=SUB,
                provider_permission_id=role,
                provider_principal_id="Name@Acme.example",
                status="granted",
                lane_add_confirmed_at=(drift.now - timedelta(seconds=age)).isoformat(),
                expires_at=(drift.now + timedelta(hours=1)).isoformat(),
            )
        )
    assert run(drift)["found"] == []
    result = run(drift)
    assert drift.proxy.list_assignments.call_count == 2
    assert result["complete"]
    assert result["found"] == ([f"{SUB}|{role}|name|{direction}"] if direction else [])


def test_tenants_have_separate_state(drift):
    assert set(azure.TENANT_IDS) <= lane_drift._RUNNERS.keys()
    run(drift)
    assert lane_drift.load_state("azure-primary") == {}
    assert lane_drift.load_state("azure-dev")["generation"] == 1
    drift.module.get_provider.assert_called_once_with("azure-dev")
    assert drift.module.lane_cleanup.iter_lane_live_rows.call_args.args == ("azure-dev",)
