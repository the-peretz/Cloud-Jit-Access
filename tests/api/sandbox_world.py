"""Seeding helpers for the sandbox API tests (Plan 2, Task 7).

The ``store`` (moto-backed lease table) and ``world`` (directory, ruleset, config, flag,
audit seams) fixtures are the core tests' own, re-exported by ``tests/api/conftest.py`` so
the api tests drive the REAL core and store and stub only the same seams.
"""

from datetime import UTC, datetime, timedelta

from tests.core.sandbox.test_leases import ALICE, JUSTIFICATION

HOLDER_CLIENT = dict(email=ALICE, actor_type="oauth_user", first_party=True)
BODY = {"justification": JUSTIFICATION}


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def post_lease(client, *, key="key-1", body=None):
    headers = {"Idempotency-Key": key} if key is not None else {}
    return client.post("/v1/sandbox/leases", json=BODY if body is None else body, headers=headers)


def activate(store, lease_id, *, account_id="111122223333", started_ago=timedelta(days=5)):
    started = datetime.now(UTC) - started_ago
    assert store.claim(
        lease_id,
        from_statuses={"requested"},
        to_status="active",
        set_fields={
            "account_id": account_id,
            "account_name": "sandbox-7",
            "started_at": iso(started),
            "expires_at": iso(started + timedelta(days=15)),
        },
    )
    return started
