"""``GET /v1/accounts`` labels a leased pool account (Plan 2, Task 7).

Pool accounts that are not leased never appear. A leased one carries
``sandbox: {holder_email, expires_at}``, read from the authoritative account
pointer and its lease (``leases.sandbox_labels``), never from a GSI row. A read
that fails hides the pool row: the safe outcome.
"""

from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

from src.core.sandbox import leases
from tests.api.sandbox_world import ALICE, HOLDER_CLIENT, activate, post_lease

ROLES = [{"name": "DevAdminAccess", "time_limited": True, "duration_hours": 4}]
NORMAL = {
    "account_id": "111111111111",
    "account_name": "prod",
    "cloud_provider": "aws",
    "available_roles": ROLES,
}


def pool_row(account_id="222222222222", name="sandbox-7"):
    return {
        "account_id": account_id,
        "account_name": name,
        "cloud_provider": "aws",
        "sandbox_pool": True,
        "available_roles": ROLES,
    }


@pytest.fixture
def client(make_client):
    return make_client(**HOLDER_CLIENT)


def _accounts(client, rows):
    with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=rows):
        return client.get("/v1/accounts?provider=aws").json()["items"]


def _lease_on(client, store, account_id, *, started_ago=timedelta(days=2)):
    lease_id = post_lease(client).json()["lease_id"]
    started = activate(store, lease_id, account_id=account_id, started_ago=started_ago)
    assert store.point_account(account_id, lease_id, expected_generation=None)
    return lease_id, started


def test_an_ordinary_account_has_no_sandbox_label(client, store, world):
    items = _accounts(client, [NORMAL])

    assert [item["account_id"] for item in items] == ["111111111111"]
    assert items[0]["sandbox"] is None


def test_a_leased_pool_account_carries_the_holder_and_the_end(client, store, world):
    _, started = _lease_on(client, store, "222222222222")

    items = _accounts(client, [NORMAL, pool_row()])

    pool = next(item for item in items if item["account_id"] == "222222222222")
    assert pool["sandbox"]["holder_email"] == ALICE
    assert datetime.fromisoformat(pool["sandbox"]["expires_at"]) == started + timedelta(days=15)
    assert set(pool["sandbox"]) == {"holder_email", "expires_at"}


def test_a_pool_account_with_no_lease_is_hidden_even_with_roles(client, store, world):
    items = _accounts(client, [NORMAL, pool_row()])

    assert [item["account_id"] for item in items] == ["111111111111"]


def test_a_pool_account_whose_pointer_names_another_lease_or_an_ended_lease_is_hidden(client, store, world):
    lease_id, _ = _lease_on(client, store, "222222222222")
    assert store.finish(lease_id, from_statuses={"active"}, to_status="ended", end_reason="terminated")

    assert _accounts(client, [pool_row()]) == []


def test_a_pool_account_past_its_expiry_is_hidden(client, store, world):
    _lease_on(client, store, "222222222222", started_ago=timedelta(days=16))

    assert _accounts(client, [pool_row()]) == []


def test_a_read_error_hides_the_pool_row_and_keeps_the_rest(client, store, world):
    with patch.object(leases.store, "current_lease_for_account", side_effect=RuntimeError("ddb down")):
        items = _accounts(client, [NORMAL, pool_row()])

    assert [item["account_id"] for item in items] == ["111111111111"]


def test_the_lease_store_is_never_read_when_no_pool_row_is_listed(client, store, world):
    with patch.object(leases.store, "current_lease_for_account", side_effect=AssertionError("must not read")):
        items = _accounts(client, [NORMAL])

    assert len(items) == 1


def test_only_leased_pool_accounts_among_several_are_listed(client, store, world):
    _lease_on(client, store, "222222222222")

    items = _accounts(client, [pool_row("222222222222"), pool_row("333333333333", "sandbox-8"), NORMAL])

    assert sorted(item["account_id"] for item in items) == ["111111111111", "222222222222"]


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(actor_type="api_key"),
        dict(actor_type="oauth_user", first_party=False),  # an MCP / DCR client
        dict(actor_type="oauth_user", first_party=True, agent_context=True),
    ],
)
def test_a_non_console_caller_gets_the_end_but_never_the_holders_email(make_client, store, world, kwargs):
    human = make_client(**HOLDER_CLIENT)
    _lease_on(human, store, "222222222222")
    other = make_client(email="svc@acme.example", **kwargs)

    items = _accounts(other, [pool_row()])

    assert len(items) == 1
    assert items[0]["sandbox"]["holder_email"] is None
    assert items[0]["sandbox"]["expires_at"]
    assert ALICE not in str(items)
