"""Per-key DynamoDB token bucket -- unit tests plus an end-to-end 429 proof.

Adapted from the Task 6 brief's sketch to the shipped layering rules
(``tests/api/test_api_layering.py``): Task 3 already hit the wall this task
would otherwise hit again -- ``src/api/`` may never contain a literal
``.update_item(``/``.scan(`` etc, and may never import ``src.config``
directly (it is not on ``ALLOWED_MODULE_PREFIXES``). So the brief's
single-file ``src/api/rate_limit.py`` (raw GetItem + conditional UpdateItem
in the API layer) is split the same way ``key_store.py``/``core/api_keys.py``
already are for API-key CRUD:

* ``src/services/dynamo.py`` -- one new raw writer
  (``write_api_key_bucket_tokens``), doing only the conditional
  ``update_item``. The existing ``get_api_key_item`` reader is reused rather
  than adding a second one.
* ``src/core/api_keys.py`` -- the whole algorithm (read, refill math, capacity
  clamp, the one-retry-on-race loop) lives here, since refill math is an
  allow/deny decision and ``src/api/`` must hold zero business logic.
* ``src/api/rate_limit.py`` -- ``consume_token``/``RateLimitExceeded`` as a
  thin pass-through to ``src.core.api_keys.consume_bucket_token``, plus the
  module docstring carrying the usage-plans-vs-HTTP-API design decision.

The bucket fixture, unit test bodies, and their exact behavioral assertions
are otherwise verbatim from the brief.
"""

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws

from src.api import rate_limit

NOW = datetime(2026, 8, 8, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("API_KEYS_TABLE", "CloudAccess-ApiKeys")
    with mock_aws():
        client = boto3.resource("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="CloudAccess-ApiKeys",
            KeySchema=[{"AttributeName": "key_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "key_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.Table("CloudAccess-ApiKeys").put_item(
            Item={"key_id": "k1", "owner_email": "a@acme.example", "scopes": ["requests:read"], "revoked": False}
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


class TestTokenBucket:
    def test_first_request_is_allowed(self, table):
        assert rate_limit.consume_token("k1", now=NOW) is True

    def test_burst_up_to_capacity_is_allowed(self, table):
        assert all(rate_limit.consume_token("k1", now=NOW, capacity=5) for _ in range(5))

    def test_request_beyond_capacity_is_denied(self, table):
        for _ in range(5):
            rate_limit.consume_token("k1", now=NOW, capacity=5)
        assert rate_limit.consume_token("k1", now=NOW, capacity=5) is False

    def test_tokens_refill_over_time(self, table):
        for _ in range(5):
            rate_limit.consume_token("k1", now=NOW, capacity=5)
        assert rate_limit.consume_token("k1", now=NOW, capacity=5) is False
        later = NOW + timedelta(seconds=3)
        assert rate_limit.consume_token("k1", now=later, capacity=5, refill_per_second=1.0) is True

    def test_refill_never_exceeds_capacity(self, table):
        rate_limit.consume_token("k1", now=NOW, capacity=5)
        far_future = NOW + timedelta(hours=1)
        for _ in range(5):
            assert rate_limit.consume_token("k1", now=far_future, capacity=5) is True
        assert rate_limit.consume_token("k1", now=far_future, capacity=5) is False

    def test_buckets_are_independent_per_key(self, table):
        from src.services.dynamo import _get_dynamodb
        from src.config import get_table_name

        _get_dynamodb().Table(get_table_name("api_keys")).put_item(
            Item={"key_id": "k2", "owner_email": "b@acme.example", "scopes": [], "revoked": False}
        )
        for _ in range(5):
            rate_limit.consume_token("k1", now=NOW, capacity=5)
        assert rate_limit.consume_token("k1", now=NOW, capacity=5) is False
        assert rate_limit.consume_token("k2", now=NOW, capacity=5) is True

    def test_unknown_key_is_denied(self, table):
        assert rate_limit.consume_token("nope", now=NOW) is False

    def test_a_corrupt_bucket_row_is_denied_not_treated_as_fresh(self, table, monkeypatch):
        """Mutation-mindset: a non-numeric bucket_tokens/bucket_updated_at (a
        crafted or corrupted row) must not fall through to 'no bucket state
        yet -> full capacity'. That direction (treat corrupt as trustworthy)
        would let a broken row silently grant a full new bucket forever."""
        from src.services.dynamo import _get_dynamodb
        from src.config import get_table_name

        _get_dynamodb().Table(get_table_name("api_keys")).update_item(
            Key={"key_id": "k1"},
            UpdateExpression="SET bucket_tokens = :t, bucket_updated_at = :u",
            ExpressionAttributeValues={":t": "not-a-number", ":u": "also-not-a-number"},
        )
        assert rate_limit.consume_token("k1", now=NOW, capacity=5) is False


class TestConcurrencyControl:
    """The ConditionExpression is the only thing standing between two racing
    requests and minting an extra token. Conditioning solely on
    ``bucket_updated_at = :expected`` (the brief's literal sketch) is
    provably unsafe against an INTERVENING WRITE that happens to leave
    ``bucket_updated_at`` set to exactly the value a slower, still-in-flight
    consume already read -- not merely "two consumes at the identical
    instant" (a timestamp-only condition actually handles that fine: the
    first writer to land moves the timestamp forward, so the second writer's
    condition, matching what IT read, correctly fails). The real hole is a
    second, independent consume committing its own (tokens, updated_at)
    between this caller's read and write, with a timestamp that happens to
    collide with what this caller is still holding as "expected" -- a
    timestamp-only condition cannot distinguish that from "nothing changed
    since I read it" and lets the write land anyway, double-spending a
    token. Conditioning on the STORED TOKEN COUNT too (which strictly
    decreases on every successful consume) closes that hole: a second write
    with a stale expected-tokens value fails the condition and retries, even
    when the timestamp collided.
    """

    def test_an_intervening_write_with_a_colliding_timestamp_is_not_allowed_to_double_spend(self, table):
        # Prime the bucket to a known, low count so a double-spend is easy to see.
        rate_limit.consume_token("k1", now=NOW, capacity=2)  # tokens: 2 -> 1

        from src.services import dynamo as dynamo_module
        from src.config import get_table_name

        real_writer = dynamo_module.write_api_key_bucket_tokens
        calls = []

        def racing_writer(*args, **kwargs):
            # Simulate a second, independent consume's write landing BETWEEN
            # this call's read and its own write -- committing a fresh
            # (tokens, updated_at) whose timestamp happens to COLLIDE with the
            # "now" this call is still holding as its expected state. A
            # timestamp-only condition could not tell this apart from "no one
            # touched the row" and would let the write land anyway.
            if not calls:
                from decimal import Decimal

                racer_table = dynamo_module._get_dynamodb().Table(get_table_name("api_keys"))
                racer_table.update_item(
                    Key={"key_id": "k1"},
                    UpdateExpression="SET bucket_tokens = :t, bucket_updated_at = :u",
                    ConditionExpression="attribute_exists(key_id)",
                    ExpressionAttributeValues={":t": Decimal(0), ":u": Decimal(str(NOW.timestamp()))},
                )
            calls.append((args, kwargs))
            return real_writer(*args, **kwargs)

        import unittest.mock as mock

        with mock.patch.object(dynamo_module, "write_api_key_bucket_tokens", side_effect=racing_writer):
            # This call reads tokens=1 (pre-race), then the racer (simulated
            # above) drains the bucket to 0 with a COLLIDING "now" timestamp,
            # then this call's own conditional write attempts to land against
            # STALE expected state. It must fail its condition and retry (and
            # correctly find 0 tokens left) rather than blindly overwrite.
            result = rate_limit.consume_token("k1", now=NOW, capacity=2)

        assert result is False, (
            "a racing consume whose write collides on timestamp must not be "
            "allowed to double-spend -- the ConditionExpression must key on "
            "the token count (which changes every write), not only the "
            "timestamp (which cannot distinguish a colliding intervening "
            "write from no write at all)"
        )
        # The one write attempt made lost its condition (the racer's write
        # landed first with a mismatched token count), so it correctly failed
        # -- verified directly, rather than only inferring it from the
        # overall False, so a future change that returns False for some OTHER
        # reason (e.g. an unrelated early exit) does not silently pass this
        # test without ever having exercised the race at all.
        assert len(calls) == 1
        write_kwargs = calls[0][1]
        assert write_kwargs["expected_tokens"] == Decimal("1.0"), (
            "the write must have been attempted with the PRE-race expected "
            "token count (1.0), proving it was evaluated against the row "
            "this call itself read, not the racer's post-race state"
        )


class TestEndToEnd429:
    """Proves the actual wiring: an exhausted key's bucket produces a
    STRUCTURED 429 on a real route through the real middleware + exception
    handlers, not a bare 500.

    Design decision (see also src/api/rate_limit.py's module docstring and the
    task-6 report): ``PrincipalMiddleware.dispatch`` sits OUTSIDE
    ``ExceptionMiddleware`` (confirmed by ``src/api/app.py``'s own
    ``_CorrelationIdApp`` docstring and ``auth.py::PrincipalMiddleware``'s own
    docstring on why it "never rejects a request itself") -- raising there
    becomes an un-enveloped bare 500, exactly the Task 5 review finding this
    task's brief flags. So the middleware only RECORDS the rate-limited
    outcome (``request.state.rate_limited = True``) after authenticating and
    consuming a token; ``auth.require_principal`` -- a normal FastAPI
    dependency, evaluated inside the exception-handling stack -- is what
    actually raises the structured ``ApiError("rate_limited", ..., 429)``,
    exactly mirroring how a bad/missing JWT already becomes a structured 401
    from the same function.

    Built on ``test_auth_middleware.py``'s own fixture shape (a bare
    ``FastAPI()`` + the real ``PrincipalMiddleware`` + the real
    ``install_exception_handlers`` + a route behind ``Depends(require_scope(...))``)
    rather than ``conftest.py``'s ``make_client``, because ``make_client``'s
    ``actor_type="api_key"`` path overrides ``auth.require_principal`` via
    ``app.dependency_overrides`` -- which would bypass the exact raise this
    test exists to exercise.
    """

    @pytest.fixture
    def app_and_key(self, monkeypatch):
        from src.api.auth import PrincipalMiddleware
        from src.api.errors import install_exception_handlers
        from src.api.scopes import require_scope

        key_record = {
            "key_id": "e2ee2ee2ee2ee2ee",
            "owner_email": "agent@acme.example",
            "scopes": ["requests:read"],
        }
        credential = "cab_" + key_record["key_id"] + "_secret-value"

        app = FastAPI()
        install_exception_handlers(app)
        app.add_middleware(PrincipalMiddleware)

        @app.get("/whoami")
        def whoami(_=Depends(require_scope("requests:read"))):
            return {"ok": True}

        monkeypatch.setattr("src.api.auth.key_store.authenticate", lambda cred: key_record)
        monkeypatch.setattr("src.api.auth.key_store.touch_last_used", lambda *a, **k: True)

        return app, credential

    def test_exhausted_key_gets_a_structured_429_not_a_bare_500(self, app_and_key):
        app, credential = app_and_key
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"Authorization": f"Bearer {credential}"}

        # Deny every consume attempt for this key, as if its bucket were
        # already empty -- avoids depending on rate_limit's real capacity
        # default (60) to exhaust a bucket in a unit test.
        with __import__("unittest.mock", fromlist=["patch"]).patch(
            "src.api.auth.rate_limit.consume_token", return_value=False
        ):
            response = client.get("/whoami", headers=headers)

        assert response.status_code == 429, response.text
        assert response.status_code != 500
        body = response.json()
        assert body["code"] == "rate_limited"
        assert "request_id" in body

    def test_a_key_with_tokens_left_is_allowed_through(self, app_and_key):
        app, credential = app_and_key
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"Authorization": f"Bearer {credential}"}

        with __import__("unittest.mock", fromlist=["patch"]).patch(
            "src.api.auth.rate_limit.consume_token", return_value=True
        ):
            response = client.get("/whoami", headers=headers)

        assert response.status_code == 200, response.text

    def test_exhausted_key_gets_a_structured_429_through_the_real_create_app(self, monkeypatch):
        """The two tests above exercise a minimal, hand-built FastAPI app
        (``test_auth_middleware.py``'s own fixture shape). Production is
        ``_CorrelationIdApp`` (``src/api/app.py::create_app``), which
        pre-populates ``scope["state"]`` with ``request_id`` BEFORE
        ``PrincipalMiddleware`` ever runs and wraps ``send`` to guarantee the
        ``x-request-id`` response header -- a materially different `state`
        lifecycle than a bare ``FastAPI()``'s lazily-created one. This proves
        the 429 envelope survives that real stack end to end, on a real
        scope-gated route (``GET /v1/requests``), not a synthetic one.

        Cannot use ``conftest.py``'s ``make_client``: its
        ``actor_type="api_key"`` path overrides ``auth.require_principal`` via
        ``app.dependency_overrides``, which would bypass the exact raise this
        test exists to exercise.
        """
        from src.api import auth
        from src.api.app import create_app

        # Legacy non-Lambda bearer adapter; production enforcement is tested
        # through trusted ingress in tests/security/test_admin_key_trust.py.
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        key_record = {
            "key_id": "e2eprod0e2eprod0",
            "owner_email": "agent@acme.example",
            "scopes": ["requests:read"],
        }
        credential = "cab_" + key_record["key_id"] + "_secret-value"
        monkeypatch.setattr(auth.key_store, "authenticate", lambda cred: key_record)
        monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
        monkeypatch.setattr(auth.rate_limit, "consume_token", lambda *a, **k: False)

        app = create_app()
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/v1/requests", headers={"Authorization": f"Bearer {credential}"})

        assert response.status_code == 429, response.text
        assert response.status_code != 500
        body = response.json()
        assert body["code"] == "rate_limited"
        assert body["request_id"] == response.headers["x-request-id"]

    def test_consume_token_is_called_exactly_once_per_request_despite_multiple_dependency_paths(self, monkeypatch):
        """Nothing else in this suite pins "exactly one consume per HTTP
        request" -- the other tests patch ``consume_token`` with a bare
        ``return_value`` and never look at how many times it was called.
        That matters because ``require_principal`` -- the dependency that
        actually raises the 429 -- is reachable via MORE THAN ONE path on a
        single real route: ``GET /v1/requests`` declares both
        ``dependencies=[Depends(require_scope("requests:read"))]`` (which
        itself wraps ``Depends(require_principal)``) AND its own
        ``principal: CurrentPrincipal`` parameter (``Annotated[Principal,
        Depends(require_principal)]``). If a future refactor ever moved token
        consumption FROM the middleware INTO ``require_principal`` itself
        (rather than the middleware recording a flag and the dependency only
        reading it, as this module actually does), FastAPI's dependency cache
        would need to collapse those two paths to one call for the rate limit
        to mean what it claims -- and nothing before this test would notice
        if that collapsing silently stopped holding, since a key's effective
        rate would then be multiplied by the route's own dependency fan-out.
        This asserts the real invariant directly: exactly one call to
        ``rate_limit.consume_token`` for one HTTP request against a route
        with multiple ``require_principal`` reach paths, for BOTH the
        allowed-through and the exhausted outcome.
        """
        from unittest.mock import Mock, patch

        from src.api import auth
        from src.api.app import create_app

        # Legacy non-Lambda bearer adapter; production enforcement is tested
        # through trusted ingress in tests/security/test_admin_key_trust.py.
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        key_record = {
            "key_id": "e2ecallcnte2ecall",
            "owner_email": "agent@acme.example",
            "scopes": ["requests:read"],
        }
        credential = "cab_" + key_record["key_id"] + "_secret-value"
        monkeypatch.setattr(auth.key_store, "authenticate", lambda cred: key_record)
        monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)

        app = create_app()
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"Authorization": f"Bearer {credential}"}

        # The allowed-through leg reaches the real route body, which queries
        # DynamoDB -- patched here exactly like tests/api/test_requests_endpoints.py
        # does, to isolate this test to the rate-limit invariant under test
        # rather than needing a live/mocked table.
        allowed_mock = Mock(return_value=True)
        monkeypatch.setattr(auth.rate_limit, "consume_token", allowed_mock)
        with patch("src.api.routers.requests.query_requests_by_status", return_value=([], None)):
            response = client.get("/v1/requests", headers=headers)
        assert response.status_code == 200, response.text
        assert allowed_mock.call_count == 1, (
            f"expected exactly one consume_token call for one request against "
            f"a route with multiple require_principal reach paths, got "
            f"{allowed_mock.call_count}"
        )

        exhausted_mock = Mock(return_value=False)
        monkeypatch.setattr(auth.rate_limit, "consume_token", exhausted_mock)
        response = client.get("/v1/requests", headers=headers)
        assert response.status_code == 429, response.text
        assert exhausted_mock.call_count == 1, (
            f"expected exactly one consume_token call for one request even "
            f"when the bucket is exhausted, got {exhausted_mock.call_count}"
        )

    def test_rate_limit_state_flag_survives_a_bare_starlette_app(self, app_and_key):
        """Regression guard for the specific shape this design leans on:
        ``request.state.rate_limited`` must round-trip through a BARE
        ``FastAPI()`` app (this test app has none of ``_CorrelationIdApp``'s
        extra ``scope.setdefault("state", {})`` machinery) -- Starlette's own
        ``HTTPConnection.state`` lazily creates ``scope["state"]`` on first
        access, so this must work without any extra scaffolding, and this
        test pins that rather than relying on it silently."""
        app, credential = app_and_key
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"Authorization": f"Bearer {credential}"}

        with __import__("unittest.mock", fromlist=["patch"]).patch(
            "src.api.auth.rate_limit.consume_token", return_value=False
        ):
            response = client.get("/whoami", headers=headers)
        assert response.status_code == 429


class TestFailOpenOnRateLimiterFault:
    """``src.api.auth.authenticate_request`` deliberately fails OPEN when
    ``rate_limit.consume_token`` itself raises (e.g. DynamoDB throttled) --
    the opposite of the fail-CLOSED stance the surrounding key-lookup code
    takes, on the reasoning that a Dynamo blip must not turn into a 500-via-429
    on every request for every key while ``consume_token``'s own logic already
    fails closed for the cases that matter (unknown key, corrupt row). That
    branch had zero coverage: nothing exercised it, so a future accidental
    flip to fail-closed (e.g. someone "fixing" the bare ``except Exception``)
    would pass this suite silently. This pins the CURRENT, reviewed-and-
    approved behavior directly, so a change to it is a deliberate, visible
    diff here rather than a silent regression.
    """

    def test_a_raising_rate_limiter_fails_open_the_request_still_succeeds(self, monkeypatch):
        from unittest.mock import patch

        from src.api import auth
        from src.api.app import create_app

        # Legacy non-Lambda bearer adapter; production enforcement is tested
        # through trusted ingress in tests/security/test_admin_key_trust.py.
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        key_record = {
            "key_id": "e2efailopene2efai",
            "owner_email": "agent@acme.example",
            "scopes": ["requests:read"],
        }
        credential = "cab_" + key_record["key_id"] + "_secret-value"
        monkeypatch.setattr(auth.key_store, "authenticate", lambda cred: key_record)
        monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
        monkeypatch.setattr(
            auth.rate_limit,
            "consume_token",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("dynamo throttled")),
        )

        app = create_app()
        client = TestClient(app, raise_server_exceptions=False)
        # Fail-open means the request reaches the real route body, which
        # queries DynamoDB -- patched exactly like
        # tests/api/test_requests_endpoints.py does, so this test isolates
        # the fail-open invariant rather than needing a live/mocked table.
        with patch("src.api.routers.requests.query_requests_by_status", return_value=([], None)):
            response = client.get("/v1/requests", headers={"Authorization": f"Bearer {credential}"})

        assert response.status_code == 200, response.text

    def test_a_raising_rate_limiter_never_logs_credential_material(self, monkeypatch, caplog):
        import logging
        from unittest.mock import patch

        from src.api import auth
        from src.api.app import create_app

        # Legacy non-Lambda bearer adapter; production enforcement is tested
        # through trusted ingress in tests/security/test_admin_key_trust.py.
        monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
        key_record = {
            "key_id": "e2efailopenlogging",
            "owner_email": "agent@acme.example",
            "scopes": ["requests:read"],
        }
        credential = "cab_" + key_record["key_id"] + "_secret-value"
        monkeypatch.setattr(auth.key_store, "authenticate", lambda cred: key_record)
        monkeypatch.setattr(auth.key_store, "touch_last_used", lambda *a, **k: True)
        monkeypatch.setattr(
            auth.rate_limit,
            "consume_token",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("dynamo throttled")),
        )

        app = create_app()
        client = TestClient(app, raise_server_exceptions=False)
        with (
            caplog.at_level(logging.WARNING),
            patch("src.api.routers.requests.query_requests_by_status", return_value=([], None)),
        ):
            response = client.get("/v1/requests", headers={"Authorization": f"Bearer {credential}"})
        assert response.status_code == 200, response.text
        for record in caplog.records:
            assert credential not in record.getMessage()
            assert "cab_" not in record.getMessage()


class TestNoCredentialMaterialInLogs:
    def test_consume_token_never_logs_the_full_key(self, table, caplog):
        import logging

        with caplog.at_level(logging.WARNING):
            for _ in range(2):
                rate_limit.consume_token("k1", now=NOW, capacity=1)
        for record in caplog.records:
            assert "cab_" not in record.getMessage()


class TestConsumeScimTokenPassThrough:
    """``rate_limit.consume_scim_token`` is a thin pass-through to
    ``src.core.scim_tokens.consume_bucket_token`` -- the algorithm itself
    (refill math, corrupt-row denial, race retry) is exercised directly
    against a real moto-backed table in ``tests/core/test_scim_tokens.py``.
    This only pins the wrapper's OWN job: forwarding to the right core
    function with the module's ``SCIM_CAPACITY``/``SCIM_REFILL_PER_SECOND``
    constants, exactly mirroring how ``consume_token`` delegates to
    ``src.core.api_keys.consume_bucket_token`` above."""

    def test_delegates_to_the_core_scim_bucket_with_the_scim_constants(self, monkeypatch):
        from unittest.mock import Mock

        mock_consume = Mock(return_value=True)
        monkeypatch.setattr("src.api.rate_limit._scim_tokens_core.consume_bucket_token", mock_consume)
        result = rate_limit.consume_scim_token("t1", now=NOW)

        assert result is True
        mock_consume.assert_called_once_with(
            "t1",
            now=NOW,
            capacity=rate_limit.SCIM_CAPACITY,
            refill_per_second=rate_limit.SCIM_REFILL_PER_SECOND,
        )
