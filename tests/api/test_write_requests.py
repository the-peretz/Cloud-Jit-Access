"""POST /v1/requests -- the first write endpoint in the v1 API.

Route module under test: ``src.api.routers.write_requests``. Patch targets are
``src.api.routers.write_requests.<name>`` throughout, per the reconciliation
note (``src/api/routers/``, not ``src/api/routes/``).

Uses the shared ``make_client`` fixture from ``tests/api/conftest.py``, extended
with an ``actor_type`` kwarg so an api_key principal can be minted without a
hand-rolled parallel fixture.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import IdempotencyConflict, PolicyViolation, Transient

BODY = {
    "provider": "aws",
    "account_id": "123456789012",
    "role": "ReadOnly",
    "justification": "debugging a prod incident",
}


def _access_request(**overrides):
    """A MagicMock standing in for the AccessRequest create_request returns."""
    defaults = dict(
        request_id="r-1",
        status="pending",
        source="web",
        user_email="alice@example.test",
        cloud_provider="aws",
        permission="ReadOnly",
    )
    defaults.update(overrides)
    mock = MagicMock()
    for key, value in defaults.items():
        setattr(mock, key, value)
    return mock


@pytest.fixture
def core_create():
    with patch("src.api.routers.write_requests.create_request") as mock:
        mock.return_value = _access_request()
        yield mock


@pytest.fixture
def real_audit():
    """Exercise the REAL src.core.audit.emit, stubbing only its DynamoDB write.

    This is what makes the round-trip mutation test meaningful: if
    ``request.create_failed`` is missing from ``ACTIONS``, ``emit`` returns
    ``None`` and ``put_audit_event`` is never called -- a test that only
    asserts ``emit`` was invoked with the right action name would still pass
    in that broken state. Asserting the write actually reached
    ``put_audit_event`` (or that ``emit`` returned a real event id) is what
    catches the allowlist gap.
    """
    with patch("src.core.audit.put_audit_event") as mock:
        yield mock


@pytest.fixture(autouse=True)
def slack_client():
    with patch("src.api.routers.write_requests.get_slack_client") as mock:
        yield mock


class TestCreateRequestHappyPath:
    def test_web_principal_creates_with_source_web(self, make_client, core_create, real_audit):
        # A real console human is a first-party oauth_user (2026-08-14 JWT
        # deletion: "user" no longer exists at runtime in the API layer --
        # see src/api/principal.py's _PRE_AUTHENTICATED_ACTOR_TYPES docstring).
        # source_for keys "web" specifically on first_party, not merely on
        # "not an api_key" -- see tests/api/test_write_requests_source.py for
        # the full credential-classification matrix this pins one case of.
        client = make_client(email="alice@example.test", is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-1"})
        assert response.status_code == 201
        kwargs = core_create.call_args.kwargs
        assert kwargs["requester_email"] == "alice@example.test"
        assert kwargs["source"] == "web"
        assert kwargs["idempotency_token"] == "tok-1"
        assert kwargs["provider"] == "aws"
        assert kwargs["account_id"] == "123456789012"
        assert kwargs["role"] == "ReadOnly"
        assert kwargs["justification"] == "debugging a prod incident"
        assert "slack_user_id" not in kwargs or kwargs["slack_user_id"] is None

    def test_api_key_principal_creates_with_source_api(self, make_client, core_create, real_audit):
        client = make_client(email="bot@acme.example", is_admin=False, actor_type="api_key")
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-2"})
        assert response.status_code == 201
        assert core_create.call_args.kwargs["source"] == "api"

    def test_passes_actor_and_actor_type_to_core(self, make_client, core_create, real_audit):
        """The route no longer emits request.created itself (see
        test_exactly_one_request_created_row_is_emitted below for the
        regression test that pins this) -- its job is to hand the real
        principal's identity to core.requests.create_request, which is the
        single place that emits the audit row (inside resume_submission).

        For an api_key caller, the audit actor is the key's key_id, never its
        owner_email -- ``make_client``'s stubbed ``key_store.authenticate``
        returns ``key_id="a"*16`` with ``owner_email=email``, so the two are
        distinct and this assertion actually discriminates the phase-4
        defect (auditing owner_email) from the fix (auditing key_id).
        """
        client = make_client(email="bot@acme.example", is_admin=False, actor_type="api_key")
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-3"})

        kwargs = core_create.call_args.kwargs
        assert kwargs["actor"] == "a" * 16
        assert kwargs["actor"] != "bot@acme.example"
        assert kwargs["actor_type"] == "api_key"

    def test_human_caller_actor_is_still_the_email(self, make_client, core_create, real_audit):
        """No-regression proof: a human caller has no key_id at all, so its
        audit actor must remain its email exactly as before this fix."""
        client = make_client(email="alice@example.test", is_admin=False)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-3c"})

        kwargs = core_create.call_args.kwargs
        assert kwargs["actor"] == "alice@example.test"
        assert kwargs["actor_type"] == "user"

    def test_route_itself_never_emits_request_created(self, make_client, core_create, real_audit):
        """Direct regression test for the phase-4 duplicate-audit defect:
        with create_request mocked out (so core's own emission never fires),
        the router must not independently call put_audit_event for
        request.created. Only request.create_failed may still originate here
        (see TestEmailSeamErrors.test_failed_create_is_still_audited_round_trip)."""
        client = make_client(email="bot@acme.example", is_admin=False, actor_type="api_key")
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-3b"})

        actions = [call.args[0]["action"] for call in real_audit.call_args_list]
        assert "request.created" not in actions

    def test_passes_a_slack_client_so_notifications_fire(self, make_client, core_create, real_audit, slack_client):
        client = make_client(email="alice@example.test", is_admin=False)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-4"})
        assert core_create.call_args.kwargs["client"] is slack_client.return_value

    def test_response_is_201_with_request_id_status_source(self, make_client, core_create, real_audit):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-1b"})
        assert response.status_code == 201
        payload = response.json()
        assert payload["request_id"] == "r-1"
        assert payload["status"] == "pending"
        assert payload["source"] == "web"


class TestIdempotency:
    def test_missing_header_is_400_and_never_calls_core(self, make_client, core_create):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY)
        assert response.status_code == 400
        assert response.json()["code"] == "missing_idempotency_key"
        core_create.assert_not_called()

    @pytest.mark.parametrize("bad", ["", "   "])
    def test_blank_header_is_400(self, make_client, core_create, bad):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": bad})
        assert response.status_code == 400
        core_create.assert_not_called()

    def test_replay_of_identical_payload_is_not_an_error(self, make_client, core_create, real_audit):
        # create_request is idempotent by CONTRACT (core dedupes on the token);
        # the route re-reads nothing, so both calls reach core and both are
        # answered 201 -- an identical-body replay is still correct behavior.
        client = make_client(email="alice@example.test", is_admin=False)
        first = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "same"})
        second = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "same"})
        assert first.status_code == 201
        assert second.status_code == 201
        assert second.json()["request_id"] == "r-1"
        assert core_create.call_count == 2
        assert {c.kwargs["idempotency_token"] for c in core_create.call_args_list} == {"same"}

    def test_same_key_different_payload_is_409(self, make_client, core_create, real_audit):
        core_create.side_effect = IdempotencyConflict("payload differs")
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "same"})
        assert response.status_code == 409
        assert response.json()["code"] == "idempotency_conflict"


class TestEmailSeamErrors:
    def test_unresolvable_requester_is_422(self, make_client, core_create, real_audit):
        core_create.side_effect = PolicyViolation("requester has no Slack account")
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-5"})
        assert response.status_code == 422
        payload = response.json()
        assert payload["code"] == "policy_violation"
        assert payload["message"] == "requester has no Slack account"
        assert payload["request_id"]

    def test_failed_create_is_still_audited_round_trip(self, make_client, core_create, real_audit):
        """The MUTATION-TESTED assertion (brief's mandatory failure audit).

        Asserts the actual write reached put_audit_event with the right
        action -- not merely that some audit function was invoked. Removing
        'request.create_failed' from core.audit.ACTIONS must fail this test,
        because emit() would then short-circuit before ever calling
        put_audit_event.
        """
        core_create.side_effect = PolicyViolation("requester has no Slack account")
        client = make_client(email="alice@example.test", is_admin=False)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-6"})

        real_audit.assert_called_once()
        item = real_audit.call_args.args[0]
        assert item["action"] == "request.create_failed"
        assert item["actor_type"] == "user"
        assert item["actor"] == "alice@example.test"
        assert item["details"]["code"] == "policy_violation"

    def test_failed_create_audits_an_api_key_caller_by_key_id(self, make_client, core_create, real_audit):
        """Same defect class as test_passes_actor_and_actor_type_to_core, but
        on the failure-path emit (request.create_failed) rather than the
        success-path one core emits inside resume_submission."""
        core_create.side_effect = PolicyViolation("requester has no Slack account")
        client = make_client(email="bot@acme.example", is_admin=False, actor_type="api_key")
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-6b"})

        real_audit.assert_called_once()
        item = real_audit.call_args.args[0]
        assert item["action"] == "request.create_failed"
        assert item["actor_type"] == "api_key"
        assert item["actor"] == "a" * 16
        assert item["actor"] != "bot@acme.example"

    def test_slack_outage_is_503(self, make_client, core_create, real_audit):
        core_create.side_effect = Transient("slack down", reason_code="slack_lookup_failed")
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-7"})
        assert response.status_code == 503
        assert response.json()["code"] == "transient"

    def test_invalid_role_is_422(self, make_client, core_create, real_audit):
        core_create.side_effect = PolicyViolation("role is not offered for this account")
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-8"})
        assert response.status_code == 422


class TestRequesterEmailAuthz:
    def test_non_admin_cannot_request_for_someone_else(self, make_client, core_create):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post(
            "/v1/requests",
            json={**BODY, "requester_email": "someone@acme.example"},
            headers={"Idempotency-Key": "tok-9"},
        )
        assert response.status_code == 403
        # Structured error shape {code, message, request_id} is frozen
        # (Global Constraints) -- pin the code, not just the status.
        payload = response.json()
        assert payload["code"] == "not_authorized"
        assert payload["request_id"]
        core_create.assert_not_called()

    def test_non_admin_may_name_itself(self, make_client, core_create, real_audit):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post(
            "/v1/requests",
            json={**BODY, "requester_email": "alice@example.test"},
            headers={"Idempotency-Key": "tok-10"},
        )
        assert response.status_code == 201

    @pytest.mark.parametrize("blank", ["", "   "])
    @pytest.mark.parametrize("is_admin", [True, False])
    def test_blank_requester_email_means_self_not_empty_string(
        self, make_client, core_create, real_audit, blank, is_admin
    ):
        """Regression: a blank requester_email must resolve to the principal's
        own email, never fall through to core as "" -- core's email->Slack-ID
        seam raises a bare ValueError (not a CoreError) on an empty email,
        which would otherwise escape this router's error handling as a 500.

        Parametrized over both admin and non-admin: _resolve_requester checks
        `not requested.strip()` BEFORE the is_admin branch, so a non-admin
        sending a blank requester_email must also resolve to itself (not hit
        the 403 that a non-blank foreign email would trigger) -- that path
        was previously unpinned even though the code already handled it
        correctly.
        """
        email = "admin@acme.example" if is_admin else "alice@example.test"
        client = make_client(email=email, is_admin=is_admin)
        response = client.post(
            "/v1/requests",
            json={**BODY, "requester_email": blank},
            headers={"Idempotency-Key": "tok-blank"},
        )
        assert response.status_code == 201
        assert core_create.call_args.kwargs["requester_email"] == email

    def test_admin_may_request_on_behalf(self, make_client, core_create, real_audit):
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.post(
            "/v1/requests",
            json={**BODY, "requester_email": "someone@acme.example"},
            headers={"Idempotency-Key": "tok-11"},
        )
        assert response.status_code == 201
        assert core_create.call_args.kwargs["requester_email"] == "someone@acme.example"


class TestValidation:
    @pytest.mark.parametrize("missing", ["provider", "account_id", "role", "justification"])
    def test_missing_required_field_is_422(self, make_client, core_create, missing):
        body = {k: v for k, v in BODY.items() if k != missing}
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post("/v1/requests", json=body, headers={"Idempotency-Key": "tok-12"})
        assert response.status_code == 422
        core_create.assert_not_called()

    def test_blank_justification_is_422(self, make_client, core_create):
        client = make_client(email="alice@example.test", is_admin=False)
        response = client.post(
            "/v1/requests",
            json={**BODY, "justification": "   "},
            headers={"Idempotency-Key": "tok-13"},
        )
        assert response.status_code == 422
        core_create.assert_not_called()


class TestExactlyOneAuditRow:
    """Regression tests for the phase-4 defect: two request.created audit rows
    per API-created request (one from the router, one from
    core.requests.resume_submission, disagreeing on actor_type and -- for an
    admin-on-behalf request -- on actor too).

    These drive the emission through a ``create_request`` double that mimics
    core's REAL behavior (calling ``src.core.audit.emit`` itself, exactly as
    ``resume_submission`` does) rather than mocking emission away entirely --
    that is what makes mutation (a) (re-adding the router's own emit) fail
    this test: with both call sites active, ``real_audit`` would observe TWO
    ``request.created`` rows instead of one.
    """

    def _core_double(self, mock, *, request_id="r-1", provider="aws", details=None):
        from src.core.audit import emit as real_emit

        def _side_effect(*, actor, actor_type, provider=provider, **kwargs):
            real_emit(
                "request.created",
                actor,
                actor_type,
                provider=provider,
                request_id=request_id,
                details=details or {"account_id": "123456789012", "role": "ReadOnly", "source": kwargs.get("source")},
            )
            result = MagicMock()
            result.request_id = request_id
            result.status = "pending"
            result.source = kwargs.get("source")
            return result

        mock.side_effect = _side_effect

    def test_exactly_one_request_created_row_is_emitted(self, make_client, core_create, real_audit):
        self._core_double(core_create)
        client = make_client(email="bot@acme.example", is_admin=False, actor_type="api_key")
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-one-row"})
        assert response.status_code == 201

        created_rows = [
            call.args[0] for call in real_audit.call_args_list if call.args[0]["action"] == "request.created"
        ]
        assert len(created_rows) == 1
        assert created_rows[0]["actor_type"] == "api_key"
        # key_id, not owner_email -- see test_passes_actor_and_actor_type_to_core
        # for why make_client's fixture makes these two values distinct.
        assert created_rows[0]["actor"] == "a" * 16
        assert created_rows[0]["actor"] != "bot@acme.example"

    def test_user_principal_row_carries_actor_type_user(self, make_client, core_create, real_audit):
        self._core_double(core_create, request_id="r-2")
        client = make_client(email="alice@example.test", is_admin=False)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-user-row"})

        created_rows = [
            call.args[0] for call in real_audit.call_args_list if call.args[0]["action"] == "request.created"
        ]
        assert len(created_rows) == 1
        assert created_rows[0]["actor_type"] == "user"
        assert created_rows[0]["actor"] == "alice@example.test"

    def test_admin_on_behalf_row_attributes_to_the_acting_admin(self, make_client, core_create, real_audit):
        """Decided semantics: the audit row's actor is the ADMIN who performed
        the mutation, not the target user the request was created for. The
        target stays recoverable via the record's request_id/requester_email;
        actor/actor_type describe who acted, which is the acting admin and
        their own (user) actor_type -- never an incoherent
        actor=<target>, actor_type=<admin's type> pairing.
        """
        self._core_double(core_create, request_id="r-3")
        client = make_client(email="admin@acme.example", is_admin=True)
        client.post(
            "/v1/requests",
            json={**BODY, "requester_email": "someone@acme.example"},
            headers={"Idempotency-Key": "tok-admin-row"},
        )

        kwargs = core_create.call_args.kwargs
        assert kwargs["requester_email"] == "someone@acme.example"
        assert kwargs["actor"] == "admin@acme.example"
        assert kwargs["actor_type"] == "user"

        created_rows = [
            call.args[0] for call in real_audit.call_args_list if call.args[0]["action"] == "request.created"
        ]
        assert len(created_rows) == 1
        assert created_rows[0]["actor"] == "admin@acme.example"
        assert created_rows[0]["actor_type"] == "user"


class TestNoBusinessLogic:
    def test_route_makes_exactly_one_core_call(self, make_client, core_create, real_audit):
        client = make_client(email="alice@example.test", is_admin=False)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "tok-14"})
        assert core_create.call_count == 1
