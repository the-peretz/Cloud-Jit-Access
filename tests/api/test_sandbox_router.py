"""The sandbox lease routes (Plan 2, Task 7).

The real core, the real routes and a moto-backed store; only the directory, the
ruleset, the config reads and the work queue are seams (``world``, as in the core
tests). The flag is driven through ``FLAG_SANDBOX_LEASES``, never by patching
``is_enabled``.
"""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core.errors import Transient
from src.core.sandbox import leases
from tests.api.sandbox_world import ALICE, HOLDER_CLIENT, activate, iso, post_lease

LEASES = "/v1/sandbox/leases"
MINE = "/v1/sandbox/leases/mine"
ADMIN = "/v1/admin/sandbox/leases"

#: Every key a SandboxLease response may carry, and nothing else.
LEASE_KEYS = {
    "lease_id",
    "status",
    "end_reason",
    "holder_email",
    "team",
    "account_id",
    "account_name",
    "justification",
    "jira_ref",
    "created_at",
    "started_at",
    "expires_at",
    "extension",
    "provisioning_delayed",
    "can_extend",
    "last_spend_usd",
    "last_spend_at",
    "grants",
}


@pytest.fixture
def client(make_client):
    return make_client(**HOLDER_CLIENT)


@pytest.fixture
def admin(make_client):
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def work(monkeypatch):
    """A recording stand-in for the producer a registered hook would supply.

    The routes pass NO ``enqueue=``: they use core's own default (R5-1: core never imports
    ``work``). Swapping the keyword default is how this test plays "the hook is registered".
    """
    recorder = MagicMock()
    for function in (leases.request_lease, leases.extend_lease):
        monkeypatch.setitem(function.__kwdefaults__, "enqueue", recorder)
    return recorder


def _pause(monkeypatch):
    monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")


def _only_lease(store):
    rows = [row for row in store._table().scan()["Items"] if row.get("kind") == "lease"]
    assert len(rows) == 1
    return rows[0]


def _table_scan_for_test(store):
    return store._table().scan()["Items"]


class TestCreate:
    def test_a_new_request_is_accepted_enqueued_and_returns_the_allow_listed_lease(self, client, store, world, work):
        response = post_lease(client)

        assert response.status_code == 202
        body = response.json()
        assert set(body) == LEASE_KEYS
        assert body["status"] == "requested"
        assert body["holder_email"] == ALICE
        assert body["team"] == "Platform"
        assert body["can_extend"] is False
        assert body["provisioning_delayed"] is False
        assert body["extension"] is None
        row = _only_lease(store)
        assert row["lease_id"] == body["lease_id"]
        work.assert_called_once()
        assert work.call_args.args[0] == "sandbox_provision"
        assert work.call_args.kwargs["group"] == f"lease#{body['lease_id']}"

    def test_the_source_is_hardcoded_to_the_web(self, client, store, world, work):
        post_lease(client)

        assert _only_lease(store)["source"] == "web"

    def test_a_same_key_replay_returns_the_same_lease_and_enqueues_once(self, client, store, world, work):
        first = post_lease(client).json()
        second = post_lease(client)

        assert second.status_code == 202
        assert second.json()["lease_id"] == first["lease_id"]
        assert work.call_count == 1

    def test_the_same_key_with_a_different_body_is_a_409_conflict(self, client, store, world, work):
        post_lease(client)

        response = post_lease(client, body={"justification": "something else entirely"})

        assert response.status_code == 409
        assert response.json()["code"] == "idempotency_conflict"

    def test_a_second_lease_under_a_new_key_is_refused_with_the_one_lease_copy(self, client, store, world, work):
        post_lease(client)

        response = post_lease(client, key="key-2")

        assert response.status_code == 409
        assert response.json()["code"] == "invalid_state"
        assert response.json()["message"] == leases.ONE_LEASE_MESSAGE

    def test_a_missing_idempotency_key_is_a_400(self, client, store, world, work):
        response = post_lease(client, key=None)

        assert response.status_code == 400
        assert response.json()["code"] == "missing_idempotency_key"
        work.assert_not_called()

    def test_a_missing_justification_is_the_core_422_not_a_500(self, client, store, world, work):
        response = post_lease(client, body={"justification": "   "})

        assert response.status_code == 422
        assert response.json()["code"] == "policy_violation"

    def test_no_team_group_is_a_422_with_the_planned_copy(self, client, store, world, work):
        world["teams"] = []

        response = post_lease(client)

        assert response.status_code == 422
        assert response.json()["message"] == leases.NO_TEAM_MESSAGE

    @pytest.mark.parametrize("action", ["deny", "require_approval"])
    def test_a_ruleset_refusal_is_a_422_and_creates_nothing(self, client, store, world, work, action):
        world["action"] = action

        response = post_lease(client)

        assert response.status_code == 422
        assert response.json()["code"] == "policy_violation"
        assert [row for row in _table_scan_for_test(store) if row.get("kind") == "lease"] == []

    def test_an_unreadable_ruleset_is_a_retryable_503(self, client, store, world, work):
        world["action"] = RuntimeError("ddb down")

        response = post_lease(client)

        assert response.status_code == 503
        assert response.json()["code"] == "transient"


class TestUnavailableQueue:
    """While the work queue is disabled (the pre-flip state) or no enqueuer is registered, the default enqueue
    raises. The lease row is the durable truth, so the route still answers 202 and logs the miss; convergence
    re-enqueues."""

    def test_create_is_still_202_with_the_flag_on_and_no_queue(self, client, store, world, caplog):
        with caplog.at_level("ERROR"):
            response = post_lease(client)

        assert response.status_code == 202
        assert response.json()["status"] == "requested"
        assert _only_lease(store)["lease_id"] == response.json()["lease_id"]
        assert any("QueueDisabled" in record.getMessage() for record in caplog.records)

    def test_create_is_still_202_when_no_enqueuer_is_registered(self, client, store, world, caplog):
        from src.core.sandbox import work_hook

        previous = work_hook.registered()
        work_hook.register(None)
        try:
            with caplog.at_level("ERROR"):
                response = post_lease(client)
        finally:
            work_hook.register(*previous)

        assert response.status_code == 202
        assert any("EnqueueUnavailable" in record.getMessage() for record in caplog.records)

    def test_extend_is_still_202_with_no_queue(self, client, store, world, caplog):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)

        response = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        assert response.status_code == 202
        assert response.json()["extension"]["status"] == "pending"

    def test_the_routes_do_not_name_an_enqueue(self):
        import ast
        from pathlib import Path

        tree = ast.parse((Path(leases.__file__).parents[2] / "api" / "routers" / "sandbox.py").read_text())
        keywords = {kw.arg for node in ast.walk(tree) if isinstance(node, ast.Call) for kw in node.keywords}

        assert "enqueue" not in keywords


class TestPaused:
    def test_a_new_request_is_a_422_with_the_paused_copy(self, client, store, world, work, monkeypatch):
        _pause(monkeypatch)

        response = post_lease(client)

        assert response.status_code == 422
        assert response.json()["message"] == leases.PAUSED_MESSAGE
        work.assert_not_called()

    def test_a_kill_switch_pauses_new_requests_too(self, client, store, world, work):
        world["killed"].add("sandbox.leases")

        assert post_lease(client).status_code == 422

    def test_a_replay_still_answers_while_paused(self, client, store, world, work, monkeypatch):
        first = post_lease(client).json()
        _pause(monkeypatch)

        replay = post_lease(client)

        assert replay.status_code == 202
        assert replay.json()["lease_id"] == first["lease_id"]
        assert work.call_count == 1

    def test_a_new_extension_is_paused_but_a_replayed_one_answers(self, client, store, world, work, monkeypatch):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        _pause(monkeypatch)
        paused = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})
        assert paused.status_code == 422
        assert paused.json()["message"] == leases.PAUSED_MESSAGE
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "true")
        accepted = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})
        assert accepted.status_code == 202
        _pause(monkeypatch)

        replay = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        assert replay.status_code == 202
        assert replay.json()["extension"]["status"] == "pending"

    def test_the_read_routes_work_while_paused(self, client, admin, store, world, work, monkeypatch):
        _pause(monkeypatch)

        mine = client.get(MINE)
        listing = admin.get(ADMIN)

        assert mine.status_code == 200
        assert mine.json()["accepting"] is False
        assert listing.status_code == 200


class TestHumanOnly:
    CALLERS = [
        dict(actor_type="api_key", is_admin=True),
        dict(actor_type="oauth_user", first_party=False),  # an MCP / DCR client
        dict(actor_type="oauth_user", first_party=True, agent_context=True),
    ]

    @pytest.mark.parametrize("kwargs", CALLERS)
    def test_a_non_human_caller_is_403_sandbox_requires_human_on_create(self, make_client, store, world, work, kwargs):
        client = make_client(email=ALICE, **kwargs)

        response = post_lease(client)

        assert response.status_code == 403
        assert response.json()["code"] == "sandbox_requires_human"
        assert [row for row in _table_scan_for_test(store) if row.get("kind") == "lease"] == []
        work.assert_not_called()

    @pytest.mark.parametrize("kwargs", CALLERS)
    def test_a_non_human_caller_is_403_on_extend(self, make_client, store, world, work, kwargs):
        client = make_client(email=ALICE, **kwargs)

        response = client.post(f"{LEASES}/anything/extend", headers={"Idempotency-Key": "k"})

        assert response.status_code == 403
        assert response.json()["code"] == "sandbox_requires_human"

    @pytest.mark.parametrize("kwargs", CALLERS)
    def test_a_non_human_caller_cannot_read_a_holders_lease_either(self, make_client, store, world, work, kwargs):
        client = make_client(email=ALICE, **kwargs)

        assert client.get(MINE).status_code == 403

    def test_the_guard_fires_before_body_validation(self, make_client, store, world, work):
        client = make_client(email=ALICE, actor_type="api_key")

        response = client.post(LEASES, json={"nonsense": 1}, headers={"Idempotency-Key": "k"})

        assert response.status_code == 403

    def test_the_guard_runs_before_the_idempotency_key_check(self, make_client, store, world, work):
        client = make_client(email=ALICE, actor_type="api_key")

        assert post_lease(client, key=None).status_code == 403

    def test_unauthenticated_is_401(self, make_client, store, world, work):
        assert post_lease(make_client(unauthenticated=True)).status_code == 401


class TestEdgeCaps:
    def test_an_oversized_idempotency_key_is_a_400_not_a_500(self, client, store, world, work):
        response = post_lease(client, key="k" * 201)

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_idempotency_key"

    def test_an_oversized_lease_id_is_refused_before_it_reaches_the_store(self, client, store, world, work):
        response = client.post(f"{LEASES}/{'x' * 201}/extend", headers={"Idempotency-Key": "k"})

        assert response.status_code == 422

    def test_the_response_models_pin_extra_ignore(self):
        from src.api.routers import sandbox

        for model in (sandbox.SandboxLease, sandbox.SandboxExtension, sandbox.SandboxGrant, sandbox.MySandbox):
            assert model.model_config.get("extra") == "ignore", model

    def test_the_post_response_carries_the_derived_fields_of_present_lease(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        # A freshly active lease the holder can extend: only present_lease derives this.
        assert client.get(MINE).json()["lease"]["can_extend"] is True
        extended = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"}).json()
        assert extended["can_extend"] is False
        assert extended["extension"]["status"] == "pending"


class TestExtend:
    def _active(self, client, store):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        return lease_id

    def test_an_active_lease_is_extended_to_a_pending_extension(self, client, store, world, work):
        lease_id = self._active(client, store)
        work.reset_mock()

        response = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        assert response.status_code == 202
        body = response.json()
        assert set(body) == LEASE_KEYS
        assert set(body["extension"]) == {"status", "target_expires_at"}
        assert body["extension"]["status"] == "pending"
        assert body["can_extend"] is False
        work.assert_called_once()
        assert work.call_args.args[0] == "sandbox_extend"
        assert work.call_args.kwargs["group"] == "account#111122223333"

    def test_a_missing_idempotency_key_is_a_400(self, client, store, world, work):
        lease_id = self._active(client, store)

        response = client.post(f"{LEASES}/{lease_id}/extend")

        assert response.status_code == 400
        assert response.json()["code"] == "missing_idempotency_key"

    def test_someone_elses_lease_is_a_404(self, client, make_client, store, world, work):
        lease_id = self._active(client, store)
        mallory = make_client(email="mallory@example.com", actor_type="oauth_user", first_party=True)

        response = mallory.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        assert response.status_code == 404

    def test_a_lease_that_is_not_active_is_a_409(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]

        response = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        assert response.status_code == 409
        assert response.json()["code"] == "invalid_state"

    def test_a_second_extension_key_is_refused(self, client, store, world, work):
        lease_id = self._active(client, store)
        client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        response = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-2"})

        assert response.status_code == 409
        assert response.json()["message"] == leases.ALREADY_EXTENDED_MESSAGE


class TestRetryable:
    def test_a_transaction_conflict_is_a_503_with_retry_after(self, client, store, world, work):
        conflict = Transient(
            "Your request collided with another one; try again.", reason_code="sandbox_request_conflict"
        )
        with patch("src.core.sandbox.leases.request_lease", side_effect=conflict):
            response = post_lease(client)

        assert response.status_code == 503
        assert response.json()["code"] == "transient"
        assert response.headers["Retry-After"] == "2"

    def test_a_raw_throttle_on_the_transaction_is_the_same_retryable_503(self, client, store, world, work):
        throttle = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "TransactWriteItems")
        with patch("src.core.sandbox.leases.store.create_lease_with_reservation", side_effect=throttle):
            response = post_lease(client)

        assert response.status_code == 503
        assert response.json()["code"] == "transient"
        assert response.headers["Retry-After"] == "2"

    def test_a_throttle_on_extend_is_a_503_too(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        throttle = ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "UpdateItem"
        )
        with patch("src.core.sandbox.leases.store.claim", side_effect=throttle):
            response = client.post(f"{LEASES}/{lease_id}/extend", headers={"Idempotency-Key": "e-1"})

        # extend_lease already turns a contention code into a re-read, then a Transient
        assert response.status_code == 503
        assert response.headers["Retry-After"] == "2"

    def test_a_contention_only_cancellation_with_no_visible_winner_is_a_503_with_retry_after(
        self, client, store, world, work
    ):
        with patch(
            "src.core.sandbox.leases.store.create_lease_with_reservation", side_effect=store.TransactionConflict()
        ):
            response = post_lease(client)

        assert response.status_code == 503
        assert response.headers["Retry-After"] == "2"

    def test_a_throttle_reading_my_lease_is_a_503_with_retry_after(self, client, store, world, work):
        throttle = ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetItem")
        with patch("src.core.sandbox.leases.store.get_holder", side_effect=throttle):
            response = client.get(MINE)

        assert response.status_code == 503
        assert response.headers["Retry-After"] == "2"

    def test_a_request_while_isb_cannot_be_built_is_a_503_that_creates_nothing(self, client, store, world, work):
        """Final review I-3. 503 (retryable), but no Retry-After: a configuration fix has no honest 2-second
        estimate (the header is for races and throttles only)."""
        store.note_isb_unavailable(now=datetime.now(UTC))

        response = post_lease(client)

        assert response.status_code == 503
        assert response.json()["code"] == "transient"
        assert "try again later" in response.json()["message"]
        assert "Retry-After" not in response.headers
        assert [row for row in _table_scan_for_test(store) if row.get("kind") == "lease"] == []
        work.assert_not_called()

    def test_a_non_contention_client_error_is_still_a_500(self, client, store, world, work):
        broken = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "TransactWriteItems")
        with patch("src.core.sandbox.leases.store.create_lease_with_reservation", side_effect=broken):
            response = post_lease(client)

        assert response.status_code == 500
        assert response.json()["code"] == "internal_error"
        assert "Retry-After" not in response.headers

    def test_other_transient_outcomes_have_no_retry_after(self, client, store, world, work):
        world["action"] = RuntimeError("down")

        response = post_lease(client)

        assert response.status_code == 503
        assert "Retry-After" not in response.headers


class TestResponseAllowList:
    def test_a_raw_row_with_internals_serialises_without_them(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        store.set_fields(
            lease_id,
            {
                "isb_lease_id": "isb-secret",
                "provision_attempt_id": "attempt-1",
                "pending_notice": "1",
                "notice_note": "internal",
                "last_spend_usd": "12.5",
                "last_spend_at": iso(datetime.now(UTC)),
                "extension": {
                    "key": "idem-key-secret",
                    "status": "pending",
                    "target_expires_at": iso(datetime.now(UTC) + timedelta(days=20)),
                    "requested_at": iso(datetime.now(UTC)),
                    "attempts": 3,
                    "last_attempt_at": iso(datetime.now(UTC)),
                },
            },
        )

        text = client.get(MINE).text
        body = json.loads(text)["lease"]

        assert set(body) == LEASE_KEYS
        assert set(body["extension"]) == {"status", "target_expires_at"}
        for forbidden in (
            "fingerprint",
            "idempotency_key",
            "notices",
            "pending_notice",
            "isb_lease_id",
            "isb-secret",
            "provision_attempt_id",
            "idem-key-secret",
            "attempts",
            "requested_at",
            "source",
            "holder_slack_user_id",
        ):
            assert forbidden not in text, forbidden
        assert body["last_spend_usd"] == 12.5

    def test_the_create_response_does_not_leak_the_idempotency_key_or_fingerprint(self, client, store, world, work):
        text = post_lease(client, key="my-secret-key").text

        assert "my-secret-key" not in text
        assert "fingerprint" not in text


class TestMine:
    def test_a_credential_without_requests_read_is_refused_by_the_scope_check(self, client, store, world, work):
        """Task 7 N-1: the human guard already refuses every non-person, so the `requests:read` dependency is
        defence in depth, and a check nothing exercises is the one a refactor drops. The credential context the
        scope check reads is the real ApiPrincipal; only its scopes differ."""
        from src.api.principal import ApiPrincipal

        def context(*scopes):
            return ApiPrincipal(
                actor=ALICE,
                actor_type="oauth_user",
                email=ALICE,
                scopes=frozenset(scopes),
                is_admin=False,
                first_party=True,
            )

        with patch("src.api.scopes.get_principal", lambda: context("requests:create")):
            refused = client.get(MINE)
        with patch("src.api.scopes.get_principal", lambda: context("requests:read")):
            allowed = client.get(MINE)

        assert refused.status_code == 403
        assert refused.json()["code"] == "not_authorized"
        assert allowed.status_code == 200

    def test_no_lease_is_null_with_teams_terms_and_accepting(self, client, store, world, work):
        response = client.get(MINE)

        assert response.status_code == 200
        body = response.json()
        assert body["lease"] is None
        assert body["teams"] == ["Platform"]
        assert body["accepting"] is True
        assert body["terms"] == {"lease_days": 15, "extend_total_days": 30, "notice_usd": 200, "freeze_usd": 400}

    def test_an_unreadable_directory_is_teams_null_and_the_lease_still_shows(self, client, store, world, work):
        post_lease(client)
        world["teams"] = Transient("directory down", reason_code="directory_unavailable")

        body = client.get(MINE).json()

        assert body["teams"] is None
        assert body["lease"]["status"] == "requested"

    def test_an_active_lease_can_be_extended_by_its_holder_only_while_accepting(
        self, client, store, world, work, monkeypatch
    ):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)

        assert client.get(MINE).json()["lease"]["can_extend"] is True
        _pause(monkeypatch)
        assert client.get(MINE).json()["lease"]["can_extend"] is False

    def test_a_lease_that_ended_long_ago_is_not_shown(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        started = activate(store, lease_id, started_ago=timedelta(days=90))
        assert store.finish(lease_id, from_statuses={"active"}, to_status="ended", end_reason="expired")
        assert started < datetime.now(UTC) - timedelta(days=60)

        assert client.get(MINE).json()["lease"] is None

    def test_a_lease_long_in_provisioning_is_flagged_delayed(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        assert store.claim(
            lease_id,
            from_statuses={"requested"},
            to_status="provisioning",
            set_fields={"created_at": iso(datetime.now(UTC) - timedelta(minutes=45))},
        )

        assert client.get(MINE).json()["lease"]["provisioning_delayed"] is True

    def test_a_fresh_provisioning_lease_is_not_delayed(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        assert store.claim(lease_id, from_statuses={"requested"}, to_status="provisioning", set_fields={})

        assert client.get(MINE).json()["lease"]["provisioning_delayed"] is False

    def test_grants_list_who_has_access_bound_to_this_lease_with_exact_account_match(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id, account_id="111122223333")
        mine = _grant("bob@example.com", "DevAdminAccess", "111122223333", lease_id)
        stale = _grant("carol@example.com", "DevAdminAccess", "111122223333", "an-older-lease")
        substring = _grant("dave@example.com", "DevAdminAccess", "9111122223333", lease_id)
        with patch("src.core.grants.list_active_grants", return_value=([mine, stale, substring], None)):
            body = client.get(MINE).json()

        assert body["lease"]["grants"] == [
            {"email": "bob@example.com", "role": "DevAdminAccess", "expires_at": "2026-10-26T00:00:00+00:00"}
        ]

    def test_grants_are_null_when_they_cannot_be_read(self, client, store, world, work):
        lease_id = post_lease(client).json()["lease_id"]
        activate(store, lease_id)
        with patch("src.core.grants.list_active_grants", side_effect=RuntimeError("down")):
            body = client.get(MINE).json()

        assert body["lease"]["grants"] is None
        assert body["lease"]["status"] == "active"


def _grant(email, role, account_id, lease_id):
    from types import SimpleNamespace

    return SimpleNamespace(
        user_email=email,
        permission=role,
        account_id=account_id,
        sandbox_lease_id=lease_id,
        expires_at="2026-10-26T00:00:00+00:00",
        grant_kind=None,
    )


class TestAdminList:
    def _lease(self, store, email, *, key, age_minutes):
        lease = {
            "lease_id": f"lease-{key}",
            "status": "requested",
            "holder_email": email,
            "created_at": iso(datetime.now(UTC) - timedelta(minutes=age_minutes)),
            "team": "Platform",
            "justification": "j",
            "idempotency_key": key,
            "fingerprint": "f" * 64,
            "source": "web",
            "notices": {},
        }
        store.create_lease_with_reservation(
            lease, holder_email=email, idempotency={"key": key, "fingerprint": "f" * 64}
        )
        return lease

    def test_lists_newest_first_across_pages_with_an_opaque_cursor(self, admin, store, world, work):
        for index in range(5):
            self._lease(store, f"user{index}@example.com", key=f"k{index}", age_minutes=index)

        with patch.object(leases, "ADMIN_PAGE_SIZE", 2):
            seen, token, pages = [], None, 0
            while True:
                url = ADMIN + (f"?next_token={token}" if token else "")
                body = admin.get(url).json()
                pages += 1
                seen += [item["lease_id"] for item in body["items"]]
                token = body["next_token"]
                if token is None:
                    break

        assert seen == [f"lease-k{index}" for index in range(5)]
        assert pages == 3

    def test_items_are_allow_listed_and_never_carry_grants_or_internals(self, admin, store, world, work):
        self._lease(store, "user@example.com", key="k1", age_minutes=1)

        text = admin.get(ADMIN).text
        item = json.loads(text)["items"][0]

        assert set(item) == LEASE_KEYS
        assert item["can_extend"] is False
        assert "fingerprint" not in text and "idempotency_key" not in text and "notices" not in text

    def test_a_forged_cursor_is_a_400_never_a_500(self, admin, store, world, work):
        from src.api.pagination import encode_token

        for forged in (
            {"pk": "lease#x"},
            {"pk": 5, "kind": "lease", "created_at": "z"},
            {"pk": "lease#x", "kind": "lease", "created_at": "z", "extra": "y"},
            {"pk": "account#1", "kind": "account", "created_at": "z"},
            {"pk": "lease#x", "kind": "lease", "created_at": "not-a-date"},
        ):
            response = admin.get(f"{ADMIN}?next_token={encode_token(forged)}")
            assert response.status_code == 400, forged
            assert response.json()["code"] == "invalid_next_token"
        assert admin.get(f"{ADMIN}?next_token=garbage!!").status_code == 400

    def test_a_non_admin_is_403(self, make_client, store, world, work):
        assert make_client(**HOLDER_CLIENT).get(ADMIN).status_code == 403

    def test_pool_counts_come_from_the_bots_own_catalog_and_lease_rows(self, admin, store, world, work):
        lease = self._lease(store, "user@example.com", key="k1", age_minutes=1)
        activate(store, lease["lease_id"], account_id="111111111111")
        assert store.point_account("111111111111", lease["lease_id"], expected_generation=None)
        rows = [
            {"account_id": "111111111111", "sandbox_pool": True},
            {"account_id": "222222222222", "sandbox_pool": True},
            {"account_id": "333333333333", "sandbox_pool": True},
            {"account_id": "444444444444"},
        ]
        with patch.object(leases, "get_accounts_by_provider", return_value=rows) as catalog:
            body = admin.get(ADMIN).json()

        catalog.assert_called_with("aws")
        assert body["pool"] == {"total": 3, "leased": 1, "idle": 2}

    def test_an_unreadable_catalog_degrades_the_counts_not_the_list(self, admin, store, world, work):
        self._lease(store, "user@example.com", key="k1", age_minutes=1)
        with patch.object(leases, "get_accounts_by_provider", side_effect=RuntimeError("down")):
            body = admin.get(ADMIN).json()

        assert len(body["items"]) == 1
        assert body["pool"] == {"total": None, "leased": None, "idle": None}
