# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""Task 11: the console's GitHub submit route (dark behind github_jit.web_requests) and identity route.

The real submit core runs over the in-memory fakes of ``test_github_email_submit``; only the
boundary's service bundle and deps are replaced, so the route's own gating, parsing, header
handling and error mapping are what these tests exercise.
"""

from __future__ import annotations

import json
import types

import pytest

from src.core.flags import env_var_name
from src.github_jit.authority import RequestRecord
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.github_jit.policy import PolicyBlocked
from src.github_jit.requester_ids import web_actor_id
from src.handlers import github_jit as handler
from src.security import github_email_submit as core
from src.security import web_github
from src.security.github_email_submit import EmailSubmitOutcome
from tests.security.test_github_email_submit import (
    EMAIL,
    ORG_A,
    ORG_B,
    REPO,
    Harness,
    _intent,
)
from tests.security.test_web_github_boundary import (  # noqa: F401 -- fixtures
    BODY_EMAIL,
    _web_event,
    asserted_human,
    no_forwarding,
)

KEY = "a" * 16  # Synthetic idempotency key.
ORGS = OrganizationConfig((GitHubOrganization(ORG_A, "orga"), GitHubOrganization(ORG_B, "orgb")))


def _body(**overrides) -> bytes:
    payload = {
        "organization_id": ORG_A,
        "repository_id": REPO,
        "role": "write",
        "justification": "Shipping the release branch",
        "requested_duration_hours": 2,
        "shown_github_user_id": "77001",
        "shown_github_login": "octocat",
        # Claims of identity in the body are never read.
        "requester_email": BODY_EMAIL,
        "email": BODY_EMAIL,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _event(body: bytes | None = None, *, key: str | None = KEY, **kwargs):
    event = _web_event(body=_body() if body is None else body, **kwargs)
    if key is not None:
        event["headers"]["idempotency-key"] = key
    return event


@pytest.fixture
def flags_on(monkeypatch):
    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
    monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")


class World:
    """A harness whose claim store, commit and snapshot read are stateful, so replays work."""

    def __init__(self):
        self.h = Harness(surface="web")
        self.h.record = RequestRecord(intent=_intent("web"), evaluation={"approved_duration_hours": 2}, eligible=True)
        self.claims: dict[str, dict] = {}
        self.submissions: dict[str, dict] = {}
        self.status = "awaiting_approval"
        self.built = 0
        outer = self

        class Claims:
            def begin_claim(self, key, *, claimant, now):
                result = outer.claims.get(key)
                return types.SimpleNamespace(replayed=result is not None, result=result)

            def read_claim(self, key):
                return None

        self.h.claims = Claims()
        real_commit = self.h._commit

        def commit(**kwargs):
            real_commit(**kwargs)
            outer.claims[kwargs["claim_key"]] = {"intent_id": kwargs["intent_id"], "route": kwargs["route"]}
            outer.submissions[kwargs["intent_id"]] = kwargs["submission_payload"]

        def read_snapshot(intent_id):
            return types.SimpleNamespace(
                intent=self.h.record.intent,
                evaluation={"approved_duration_hours": 2},
                submission=outer.submissions[intent_id],
                status=(outer.status, None),
            )

        self.h.snapshot_error = None
        self.h._read_snapshot = read_snapshot
        self._commit = commit

    def install(self, monkeypatch):
        from src import app_identity_boundary as boundary

        deps = types.SimpleNamespace(
            organizations=ORGS,
            repository_record=lambda **_: types.SimpleNamespace(name="orga/repo-one"),
        )

        def services(*, deps, deadline):
            self.built += 1
            built = self.h.services()
            return core.EmailSubmitServices(
                **{**built.__dict__, "commit": self._commit, "deps": built.deps, "deadline": deadline}
            )

        monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps)
        monkeypatch.setattr(boundary, "_email_submit_services", services)
        return deps


@pytest.fixture
def world(monkeypatch):
    w = World()
    w.install(monkeypatch)
    return w


def _json(response):
    return json.loads(response["body"])


def _handle(event):
    from src import app_identity_boundary as boundary

    return boundary.handle_web_request(event)


class TestFlagOff:
    def test_flag_off_answers_exactly_as_today(self, asserted_human, no_forwarding, monkeypatch):
        from src import app_identity_boundary as boundary

        def boom(**_):
            raise AssertionError("no deps may be built while dark")

        monkeypatch.setattr(handler, "web_boundary_deps", boom)
        monkeypatch.setattr(boundary, "_email_submit_services", boom)

        for body in (_body(), b"not json at all", b""):
            response = _handle(_event(body, key=None))
            assert response["statusCode"] == 409, response
            parsed = _json(response)
            assert parsed["code"] == "github_confirm_in_slack"
            assert parsed["message"] == web_github.GITHUB_CONFIRM_IN_SLACK_MESSAGE
        assert no_forwarding == []

    def test_intake_off_is_503_before_the_surface_flag(self, asserted_human, monkeypatch):
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "false")
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        for body in (_body(), b"garbage"):
            response = _handle(_event(body))
            assert response["statusCode"] == 503
            assert _json(response)["code"] == "github_intake_paused"


class TestSubmit:
    def test_flag_on_creates_and_answers_201(self, asserted_human, flags_on, world):
        response = _handle(_event())
        assert response["statusCode"] == 201, response
        body = _json(response)
        assert body["request_id"] == "gh_1"
        assert body["status"] == "awaiting_approval"
        assert body["route"] == "approval"
        assert body["organization_id"] == ORG_A
        assert body["organization_login"] == "orga"
        assert body["repository_id"] == REPO
        assert body["repository_name"] == "orga/repo-one"
        assert body["role"] == "write"
        assert body["github_login"] == "octocat"
        assert body["requested_duration_hours"] == 2
        assert body["approved_duration_hours"] == 2
        assert body["replayed"] is False

    def test_the_principal_is_the_verified_session_never_the_body(self, asserted_human, flags_on, world):
        from tests.security.test_web_github_boundary import ASSERTED_EMAIL

        assert _handle(_event())["statusCode"] == 201
        create = world.h.creates[0]
        assert create["verified_email"] == ASSERTED_EMAIL
        assert BODY_EMAIL not in json.dumps(create, default=str)
        key = world.h.commits[0]["claim_key"]
        assert key == core.web_claim_key(web_actor_id(ASSERTED_EMAIL), KEY)

    def test_the_shown_subject_travels_to_the_create(self, asserted_human, flags_on, world):
        _handle(_event())
        assert dict(world.h.creates[0]["shown_subject"]) == {"github_user_id": "77001", "github_login": "octocat"}

    @pytest.mark.parametrize("key", [None, "short", "has space in it 0123456789", "x" * 129, "bad!chars0123456789"])
    def test_missing_or_malformed_idempotency_key_is_400(self, asserted_human, flags_on, world, key):
        response = _handle(_event(key=key))
        assert response["statusCode"] == 400, response
        assert _json(response)["code"] == "invalid_request"
        assert world.built == 0

    def test_the_idempotency_key_header_is_case_insensitive(self, asserted_human, flags_on, world):
        event = _event(key=None)
        event["headers"]["Idempotency-Key"] = KEY
        assert _handle(event)["statusCode"] == 201

    @pytest.mark.parametrize(
        "overrides",
        [
            {"shown_github_user_id": ""},
            {"shown_github_login": "  "},
            {"shown_github_user_id": 5},
            {"justification": "x" * 1001},
            {"justification": "   "},
            {"role": "owner"},
            {"role": "push"},
            {"repository_id": ""},
        ],
    )
    def test_an_invalid_body_is_400(self, asserted_human, flags_on, world, overrides):
        response = _handle(_event(_body(**overrides)))
        assert response["statusCode"] == 400, response
        assert _json(response)["code"] == "invalid_request"

    @pytest.mark.parametrize("body", [b"not json", b"[]", b"{}", b"[" * 5000, b'{"a":' * 5000])
    def test_a_malformed_body_is_400(self, asserted_human, flags_on, world, body):
        assert _handle(_event(body))["statusCode"] == 400

    def test_the_boundary_justification_length_is_accepted(self, asserted_human, flags_on, world):
        assert _handle(_event(_body(justification="x" * 1000)))["statusCode"] == 201

    def test_a_replay_answers_200_with_the_same_request_id_and_current_status(self, asserted_human, flags_on, world):
        first = _handle(_event())
        assert first["statusCode"] == 201
        world.status = "denied"
        second = _handle(_event())
        assert second["statusCode"] == 200, second
        body = _json(second)
        assert body["request_id"] == _json(first)["request_id"]
        assert body["status"] == "denied"
        assert body["replayed"] is True
        assert len(world.h.creates) == 1

    def test_a_reused_idempotency_key_with_a_different_body_is_refused(self, asserted_human, flags_on, world):
        """Review Focus 1: the console retried after the user edited the form."""
        assert _handle(_event())["statusCode"] == 201
        response = _handle(_event(_body(justification="A different justification")))
        assert response["statusCode"] == 409, response
        assert _json(response)["code"] == "idempotency_key_reused"
        assert len(world.h.creates) == 1 and len(world.h.commits) == 1

    def test_policy_blocked_is_409_per_reason(self, asserted_human, flags_on, world):
        from src.github_jit.policy_messages import policy_blocked_message

        world.h.create_error = PolicyBlocked("requester_inactive", "internal text")
        response = _handle(_event())
        assert response["statusCode"] == 409
        body = _json(response)
        assert body["code"] == "requester_inactive"
        assert body["message"] == policy_blocked_message("requester_inactive")

    def test_a_non_first_party_or_agent_session_is_refused_403(self, asserted_human, flags_on, world, monkeypatch):
        from src.security import web_ingress

        for kwargs in ({"first_party": False}, {"agent_context": True}):
            monkeypatch.setattr(
                web_ingress,
                "authenticate_human",
                lambda credential, kwargs=kwargs: asserted_human.identity(email=EMAIL, **kwargs),
            )
            response = _handle(_event())
            assert response["statusCode"] == 403, (kwargs, response)
            assert _json(response)["code"] == "github_requires_human"
        assert world.built == 0


@pytest.mark.parametrize("code", sorted(web_github.ERROR_STATUS))
def test_each_outcome_code_maps_to_its_status(asserted_human, flags_on, world, monkeypatch, code):
    monkeypatch.setattr(
        core, "submit_email_request", lambda *a, **k: EmailSubmitOutcome(code=code, message="code-authored message")
    )
    response = _handle(_event())
    assert response["statusCode"] == web_github.ERROR_STATUS[code]
    body = _json(response)
    assert body["code"] == code
    assert body["message"] == "code-authored message"
    assert set(body) >= {"code", "message"}


def test_an_unlisted_per_reason_code_is_409(asserted_human, flags_on, world, monkeypatch):
    monkeypatch.setattr(
        core, "submit_email_request", lambda *a, **k: EmailSubmitOutcome(code="some_reason", message="m")
    )
    assert _handle(_event())["statusCode"] == 409


class TestIdentity:
    def _identity_event(self):
        return _web_event(method="GET", path="/v1/github/identity", body=b"")

    def _install(self, monkeypatch, *, multi_org, resolver):
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        if multi_org:
            monkeypatch.setenv(env_var_name("github_jit.multi_org_picker"), "true")
        deps = types.SimpleNamespace(organizations=ORGS, resolve_identity=resolver)
        monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps)

    def test_identity_reports_flag_and_per_org_logins(self, asserted_human, monkeypatch):
        from tests.security.test_web_github_boundary import ASSERTED_EMAIL

        seen = []

        def resolver(*, corporate_identity, organization_id, surface):
            seen.append((corporate_identity, organization_id, surface))
            if organization_id == ORG_B:
                raise handler.IdentityUnresolved("playground_unresolved")
            return types.SimpleNamespace(github_user_id="77001", github_login="alice-gh")

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        self._install(monkeypatch, multi_org=True, resolver=resolver)
        response = _handle(self._identity_event())

        assert response["statusCode"] == 200, response
        body = _json(response)
        assert body["web_requests_enabled"] is True
        first, second = body["organizations"]
        assert first == {
            "organization_id": ORG_A,
            "organization_login": "orga",
            "github_login": "alice-gh",
            "github_user_id": "77001",
            "unresolved_reason": None,
        }
        assert second["organization_id"] == ORG_B
        assert second["github_login"] is None and second["github_user_id"] is None
        assert second["unresolved_reason"] == "playground_unresolved"
        assert seen == [(ASSERTED_EMAIL, ORG_A, "web"), (ASSERTED_EMAIL, ORG_B, "web")]

    def test_identity_lists_only_the_primary_when_multi_org_is_off(self, asserted_human, monkeypatch):
        calls = []

        def resolver(*, corporate_identity, organization_id, surface):
            calls.append(organization_id)
            return types.SimpleNamespace(github_user_id="1", github_login="a")

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        self._install(monkeypatch, multi_org=False, resolver=resolver)
        body = _json(_handle(self._identity_event()))
        assert [o["organization_id"] for o in body["organizations"]] == [ORG_A]
        assert calls == [ORG_A]

    def test_an_unexpected_resolver_failure_is_reported_per_org_never_a_500(self, asserted_human, monkeypatch):
        def resolver(*, corporate_identity, organization_id, surface):
            raise RuntimeError("secret detail")

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        self._install(monkeypatch, multi_org=False, resolver=resolver)
        response = _handle(self._identity_event())
        assert response["statusCode"] == 200
        assert "secret detail" not in response["body"]
        assert _json(response)["organizations"][0]["unresolved_reason"] == "identity_unavailable"

    def _forbid_deps(self, monkeypatch):
        def boom(**_):
            raise AssertionError("deps built for a dark identity answer")

        monkeypatch.setattr(handler, "web_boundary_deps", boom)

    def _assert_dark(self, response):
        assert response["statusCode"] == 200, response
        assert _json(response) == {"web_requests_enabled": False, "organizations": []}

    def test_flag_off_answers_200_disabled_without_building_deps(self, asserted_human, monkeypatch):
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        self._forbid_deps(monkeypatch)
        self._assert_dark(_handle(self._identity_event()))

    def test_intake_paused_answers_200_disabled_even_with_the_flag_on(self, asserted_human, monkeypatch):
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "false")
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        self._forbid_deps(monkeypatch)
        self._assert_dark(_handle(self._identity_event()))

    def test_a_killed_web_flag_answers_200_disabled(self, asserted_human, monkeypatch):
        from unittest.mock import patch

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        self._forbid_deps(monkeypatch)
        with patch("src.core.flags._killed", side_effect=lambda name: name == "github_jit.web_requests"):
            self._assert_dark(_handle(self._identity_event()))

    def test_a_non_person_is_refused_403(self, asserted_human, monkeypatch):
        from src.security import web_ingress

        monkeypatch.setattr(
            web_ingress,
            "authenticate_human",
            lambda credential: asserted_human.identity(email=EMAIL, first_party=False),
        )
        assert _handle(self._identity_event())["statusCode"] == 403


class TestMyRequests:
    """GET /v1/github/requests: the signed-in person's own requests (dark behind the web flag)."""

    def _get_event(self, query: str = ""):
        event = _web_event(method="GET", path="/v1/github/requests", body=b"")
        event["rawQueryString"] = query
        return event

    def _install(self, monkeypatch, *, resolver=None, rows=None):
        from src import app_identity_boundary as boundary
        from src.security import github_followup

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        seen = {"resolved": [], "limits": []}

        def default_resolver(*, corporate_identity, organization_id, surface):
            seen["resolved"].append((corporate_identity, organization_id, surface))
            return types.SimpleNamespace(github_user_id="77001", github_login="octocat")

        class Store:
            def query_subject_intent_ids(self, subject, *, limit):
                seen["limits"].append(limit)
                return [("gh_1", "2026-12-20T12:00:00+00:00")]

        deps = types.SimpleNamespace(
            organizations=ORGS,
            resolve_identity=resolver or default_resolver,
            repository_record=lambda **_: types.SimpleNamespace(name="orga/repo-one"),
        )
        monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps)
        monkeypatch.setattr(boundary, "_get_email_surface_stores", lambda: {"authority_store": Store()})
        monkeypatch.setattr(boundary, "_followup_deps", lambda **_: object())

        def read_snapshot(intent_id, _deps):
            from tests.security.test_github_my_requests import ALICE, _intent, _state

            email = rows if rows is not None else ALICE
            return _state(_intent(intent_id, actor=f"web:{email}", evidence_email=email, minutes=1))

        monkeypatch.setattr(github_followup, "read_snapshot", read_snapshot)
        return seen

    def test_get_requests_lists_mine(self, asserted_human, monkeypatch):
        from tests.security.test_web_github_boundary import ASSERTED_EMAIL

        seen = self._install(monkeypatch, rows=ASSERTED_EMAIL)
        response = _handle(self._get_event("limit=5"))
        assert response["statusCode"] == 200, response
        body = _json(response)
        assert body["count"] == 1 and body["truncated"] is False
        assert body["requests"][0]["request_id"] == "gh_1"
        assert body["requests"][0]["source"] == "web"
        assert "items" not in body
        assert seen["limits"] == [5]
        assert seen["resolved"] == [(ASSERTED_EMAIL, ORG_A, "web")]

    def test_get_requests_hides_rows_that_are_not_mine(self, asserted_human, monkeypatch):
        self._install(monkeypatch, rows="someone.else@example.test")
        body = _json(_handle(self._get_event()))
        assert body["requests"] == [] and body["count"] == 0

    @pytest.mark.parametrize("query", ["limit=0", "limit=51", "limit=abc", "limit=-3", "limit=1.5"])
    def test_get_requests_with_bad_limit_is_400(self, asserted_human, monkeypatch, query):
        self._install(monkeypatch)
        response = _handle(self._get_event(query))
        assert response["statusCode"] == 400
        body = _json(response)
        assert body["code"] == "invalid_request"
        assert "abc" not in body["message"]
        assert body["message"] == "limit must be a whole number between 1 and 50"

    def test_get_requests_with_a_huge_limit_is_400_with_a_code_authored_message(self, asserted_human, monkeypatch):
        self._install(monkeypatch)
        response = _handle(self._get_event("limit=" + "9" * 5000))
        assert response["statusCode"] == 400
        assert _json(response)["message"] == "limit must be a whole number between 1 and 50"

    def test_get_requests_identity_unresolved_is_409(self, asserted_human, monkeypatch):
        def resolver(*, corporate_identity, organization_id, surface):
            raise handler.IdentityUnresolved("playground_unresolved")

        self._install(monkeypatch, resolver=resolver)
        monkeypatch.setenv(env_var_name("github_jit.multi_org_picker"), "true")
        response = _handle(self._get_event())
        assert response["statusCode"] == 409
        assert _json(response)["code"] == "github_identity_unresolved"

    def test_get_requests_transient_identity_fault_is_503_with_no_text(self, asserted_human, monkeypatch):
        def resolver(*, corporate_identity, organization_id, surface):
            raise RuntimeError("secret detail")

        self._install(monkeypatch, resolver=resolver)
        response = _handle(self._get_event())
        assert response["statusCode"] == 503
        assert _json(response)["code"] == "github_busy"
        assert "secret detail" not in response["body"]

    def test_get_requests_unresolved_reason_is_a_code_never_free_text(self, asserted_human, monkeypatch):
        def resolver(*, corporate_identity, organization_id, surface):
            raise handler.IdentityUnresolved("Some free text: with spaces")

        self._install(monkeypatch, resolver=resolver)
        response = _handle(self._get_event())
        assert response["statusCode"] == 409
        assert "free text" not in response["body"]

    def test_get_requests_one_org_transient_marks_truncated(self, asserted_human, monkeypatch):
        def resolver(*, corporate_identity, organization_id, surface):
            if organization_id == ORG_B:
                raise RuntimeError("throttled")
            return types.SimpleNamespace(github_user_id="77001", github_login="octocat")

        from tests.security.test_web_github_boundary import ASSERTED_EMAIL

        self._install(monkeypatch, resolver=resolver, rows=ASSERTED_EMAIL)
        monkeypatch.setenv(env_var_name("github_jit.multi_org_picker"), "true")
        body = _json(_handle(self._get_event()))
        assert body["count"] == 1 and body["truncated"] is True

    def test_get_requests_flag_off_answers_what_submit_answers(self, asserted_human, monkeypatch):
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        response = _handle(self._get_event())
        assert response["statusCode"] == 409
        assert _json(response)["code"] == "github_confirm_in_slack"
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "false")
        assert _handle(self._get_event())["statusCode"] == 503

    def test_get_requests_unexpected_failure_carries_no_exception_text(self, asserted_human, monkeypatch):
        self._install(monkeypatch)
        monkeypatch.setattr(
            "src.security.github_my_requests.list_my_requests",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret detail")),
        )
        response = _handle(self._get_event())
        assert response["statusCode"] == 503
        assert "secret detail" not in response["body"]


def test_a_control_character_email_is_identity_unresolved_not_a_lambda_error(flags_on, world):
    from src import app_identity_boundary as boundary

    identity = types.SimpleNamespace(email="a\nb@example.test")
    response = boundary._web_github_submit(identity, _body(), {"idempotency-key": KEY})
    assert response["statusCode"] == 409
    assert _json(response)["code"] == "github_identity_unresolved"


# ---------------------------------------------------------------------------
# Task 14b: fixed 400 message, 503 envelope on unexpected failures, bounded name read
# ---------------------------------------------------------------------------


def test_a_parser_valueerror_text_never_reaches_the_400_body(asserted_human, flags_on, world, monkeypatch):
    def boom(body):
        raise ValueError("secret detail from deeper code")

    monkeypatch.setattr(web_github, "parse_submit_body", boom)
    response = _handle(_event())
    assert response["statusCode"] == 400
    body = _json(response)
    assert body["code"] == "invalid_request"
    assert "secret detail" not in response["body"]
    assert body["message"] == "The request body or Idempotency-Key header is invalid."


def _assert_busy_envelope(response):
    assert response["statusCode"] == 503, response
    body = _json(response)
    assert body["code"] == "github_busy"
    assert isinstance(body["message"], str) and body["message"]
    assert "secret detail" not in response["body"]


def test_submit_answers_503_github_busy_when_building_deps_raises(asserted_human, flags_on, monkeypatch, caplog):
    def boom(**_):
        raise KeyError("secret detail")

    monkeypatch.setattr(handler, "web_boundary_deps", boom)
    with caplog.at_level("WARNING"):
        _assert_busy_envelope(_handle(_event()))
    assert "exception_class=KeyError" in caplog.text


def test_submit_answers_503_github_busy_when_the_core_raises(asserted_human, flags_on, world, monkeypatch):
    def boom(*a, **k):
        raise LookupError("secret detail")

    monkeypatch.setattr(core, "submit_email_request", boom)
    _assert_busy_envelope(_handle(_event()))


def test_identity_answers_503_github_busy_when_building_deps_raises(asserted_human, monkeypatch, caplog):
    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
    monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")

    def boom(**_):
        raise KeyError("secret detail")

    monkeypatch.setattr(handler, "web_boundary_deps", boom)
    event = _web_event(method="GET", path="/v1/github/identity", body=b"")
    with caplog.at_level("WARNING"):
        _assert_busy_envelope(_handle(event))
    assert "exception_class=KeyError" in caplog.text


def test_my_requests_answers_503_github_busy_when_building_deps_raises(asserted_human, monkeypatch, caplog):
    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
    monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")

    def boom(**_):
        raise KeyError("secret detail")

    monkeypatch.setattr(handler, "web_boundary_deps", boom)
    event = _web_event(method="GET", path="/v1/github/requests", body=b"")
    with caplog.at_level("WARNING"):
        _assert_busy_envelope(_handle(event))
    assert "exception_class=KeyError" in caplog.text


def test_the_repository_name_read_is_skipped_when_the_deadline_is_spent(asserted_human, flags_on, world, monkeypatch):
    from src.security.deadline import Deadline

    calls = []
    deps = world.install(monkeypatch)
    deps.repository_record = lambda **kw: calls.append(kw) or types.SimpleNamespace(name="orga/repo-one")

    spent = Deadline.start(budget_seconds=0.5)
    from src import app_identity_boundary as boundary

    assert boundary._repository_name(deps, _intent("web"), spent) is None
    assert calls == []
    assert boundary._repository_name(deps, _intent("web"), Deadline.start(budget_seconds=5.0)) == "orga/repo-one"


def test_a_201_still_returns_with_a_null_repository_name_when_the_budget_ran_out_after_the_commit(
    asserted_human, flags_on, world, monkeypatch
):
    from src.security.deadline import Deadline

    calls = []
    deps = world.install(monkeypatch)
    deps.repository_record = lambda **kw: calls.append(kw) or types.SimpleNamespace(name="orga/repo-one")
    real_commit = world._commit

    def commit(**kwargs):
        real_commit(**kwargs)
        monkeypatch.setattr(Deadline, "remaining", lambda self: 0.2)

    world._commit = commit
    response = _handle(_event())
    assert response["statusCode"] == 201, response
    assert _json(response)["repository_name"] is None
    assert calls == []
