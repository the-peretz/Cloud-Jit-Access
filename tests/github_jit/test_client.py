"""Task 12: the bounded GitHub App API transport.

Testing discipline for this file (this feature has produced ~10 tests that
could not fail, via seven mechanisms):

* The fake transport is a callable with urllib's REAL opener signature
  ``(request, timeout)`` and it records the actual
  ``urllib.request.Request`` objects the client built. Assertions are on the
  REQUEST -- method, full URL, ``get_header()`` values, exact body bytes --
  not merely on the canned response we handed back. A fake that only proves
  "the response I injected came back" proves nothing about the client.
* Nothing here patches the function under test, and nothing patches a symbol
  the client does not actually bind.
* The redirect handler is exercised as the REAL
  ``urllib.request.HTTPRedirectHandler`` subclass, called directly with dummy
  arguments -- a fake transport structurally cannot prove redirect behaviour.
* The redaction test drives production's own logging paths with a sentinel
  token that the fake's exception message CONTAINS, rather than injecting a
  pre-redacted value (the "test simulates the fixed state" shape).

No test in this file opens a socket.
"""

from __future__ import annotations

import io
import json
import logging
import urllib.error
import urllib.request

import pytest
from src.github_jit.client import (
    GITHUB_API_HOST,
    GITHUB_API_VERSION,
    GITHUB_REST_BASE,
    MAX_GET_ATTEMPTS,
    ROLE_TO_PERMISSION,
    BuiltInRole,
    CallOutcome,
    GitHubApiClient,
    GraphQLPage,
    _NoRedirectHandler,
    provider_outcome_for,
)
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import ProviderOutcome

SENTINEL_TOKEN = "ghs_SENTINELtokenVALUE0123456789"


# ---------------------------------------------------------------------------
# Fake transport -- records requests, replays scripted responses
# ---------------------------------------------------------------------------


class FakeResponse(io.BytesIO):
    """Minimal stand-in for ``http.client.HTTPResponse`` as urllib returns it:
    a readable file object with ``status`` and a ``headers`` mapping."""

    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        super().__init__(body)
        self.status = status
        self.headers = _Headers(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


class _Headers(dict):
    """Case-insensitive ``.get`` like ``email.message.Message``."""

    def get(self, key, default=None):  # type: ignore[override]
        for existing, value in self.items():
            if existing.lower() == key.lower():
                return value
        return default


class FakeOpener:
    """Callable with urllib's opener signature. ``script`` is a list of
    responses/exceptions consumed in order; the last entry repeats.

    Each scripted response is stored as a FACTORY and re-made per call. A
    single ``FakeResponse`` instance would be a one-shot stream: replaying it
    hands the second caller an exhausted, empty body, which silently turns a
    "the same page keeps coming back" scenario into a "the body went
    malformed" one -- a fake more forgiving (or here, more hostile) than the
    real transport, which is precisely the trap this file is written against.
    """

    def __init__(self, *script):
        self.script = [self._as_factory(item) for item in script]
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float] = []

    @staticmethod
    def _as_factory(item):
        if isinstance(item, BaseException):
            return lambda: (_ for _ in ()).throw(item)
        if isinstance(item, FakeResponse):
            status, body, headers = item.status, item.getvalue(), dict(item.headers)
            return lambda: FakeResponse(status, body, headers)
        return item

    def __call__(self, request, timeout):
        self.requests.append(request)
        self.timeouts.append(timeout)
        factory = self.script[min(len(self.requests) - 1, len(self.script) - 1)]
        return factory()

    @property
    def only_request(self) -> urllib.request.Request:
        assert len(self.requests) == 1, f"expected exactly one request, got {len(self.requests)}"
        return self.requests[0]


def json_response(status: int, payload, headers: dict | None = None) -> FakeResponse:
    body = json.dumps(payload).encode("utf-8")
    all_headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    all_headers.update(headers or {})
    return FakeResponse(status, body, all_headers)


def http_error(status: int, payload=None, headers: dict | None = None) -> urllib.error.HTTPError:
    body = json.dumps(payload if payload is not None else {"message": "err"}).encode("utf-8")
    # HTTPError's own str() embeds the URL; the URL here carries the sentinel
    # so a client that logs str(exc) leaks it.
    return urllib.error.HTTPError(
        f"https://api.github.com/x?token={SENTINEL_TOKEN}",
        status,
        "scripted",
        _Headers(headers or {}),  # type: ignore[arg-type]
        io.BytesIO(body),
    )


@pytest.fixture
def config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def make_client(config, opener, clock=None) -> GitHubApiClient:
    clock = clock or FakeClock()
    return GitHubApiClient(
        config=config,
        token=SENTINEL_TOKEN,
        opener=opener,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
    )


# ---------------------------------------------------------------------------
# 1. The request the client actually builds
# ---------------------------------------------------------------------------


def test_rest_get_builds_a_request_pinned_to_the_fixed_host_and_api_version(config):
    opener = FakeOpener(json_response(200, {"ok": True}))
    client = make_client(config, opener)

    client.get_repository(owner="acme", repo="widgets")

    request = opener.only_request
    assert request.get_method() == "GET"
    assert request.full_url == f"{GITHUB_REST_BASE}/repos/acme/widgets"
    assert request.host == GITHUB_API_HOST
    assert request.type == "https"
    assert request.get_header("Authorization") == f"Bearer {SENTINEL_TOKEN}"
    assert request.get_header("X-github-api-version") == GITHUB_API_VERSION
    assert request.get_header("Accept") == "application/vnd.github+json"
    assert request.data is None


def test_per_attempt_timeout_comes_from_config_not_a_literal(config):
    opener = FakeOpener(json_response(200, {}))
    client = make_client(config, opener)

    client.get_repository(owner="acme", repo="widgets")

    assert opener.timeouts == [float(config.github_http_timeout_seconds)]


def test_path_segments_are_percent_encoded_so_a_crafted_name_cannot_escape_the_path(config):
    opener = FakeOpener(json_response(200, {}))
    client = make_client(config, opener)

    client.get_repository(owner="acme", repo="../../orgs/evil")

    request = opener.only_request
    assert request.host == GITHUB_API_HOST
    assert "/orgs/evil" not in request.selector
    assert "%2F" in request.selector or "%2f" in request.selector


# ---------------------------------------------------------------------------
# 2. Role mapping / the default-push trap
# ---------------------------------------------------------------------------


def test_role_mapping_is_exactly_the_five_specified_pairs():
    assert {role.value: permission for role, permission in ROLE_TO_PERMISSION.items()} == {
        "read": "pull",
        "triage": "triage",
        "write": "push",
        "maintain": "maintain",
        "admin": "admin",
    }


def test_role_mapping_does_not_drift_from_the_task_1_probe():
    from scripts.github_jit_probe import ROLE_TO_PERMISSION as PROBE_MAPPING

    assert {role.value: permission for role, permission in ROLE_TO_PERMISSION.items()} == PROBE_MAPPING


def test_api_version_does_not_drift_from_the_task_1_probe():
    from scripts.github_jit_probe import GITHUB_API_VERSION as PROBE_VERSION

    assert GITHUB_API_VERSION == PROBE_VERSION


def test_api_version_is_the_current_github_rest_version():
    assert GITHUB_API_VERSION == "2026-03-10"


@pytest.mark.parametrize("call", ["delete_collaborator", "get_collaborator_permission"])
def test_gone_410_is_unknown_not_rejected(config, call):
    # A retired API version answers 410 Gone (GitHub api-versions doc, read 2026-12-08).
    client = make_client(config, FakeOpener(http_error(410, {"message": "Gone"})))
    result = getattr(client, call)(owner="acme", repo="widgets", username="dana")
    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "unexpected_status"
    assert provider_outcome_for(result.outcome) is ProviderOutcome.UNKNOWN


@pytest.mark.parametrize(
    ("role", "permission"),
    [
        (BuiltInRole.READ, "pull"),
        (BuiltInRole.TRIAGE, "triage"),
        (BuiltInRole.WRITE, "push"),
        (BuiltInRole.MAINTAIN, "maintain"),
        (BuiltInRole.ADMIN, "admin"),
    ],
)
def test_put_collaborator_sends_exact_body_bytes_with_an_explicit_permission(config, role, permission):
    """GitHub's PUT collaborators endpoint DEFAULTS TO push when the
    ``permission`` field is omitted. Asserting exact bytes -- not just
    ``json.loads(body)["permission"]`` -- is what makes an omitted or empty
    body impossible to ship silently."""
    # 204, NOT 201: a 201 from this endpoint means "invitation created", so
    # scripting one here would make every role case silently exercise the
    # invitation path while asserting nothing about it -- a forgiving fixture
    # that let a Critical hide (see the 201 tests below).
    opener = FakeOpener(FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=role)

    request = opener.only_request
    assert request.get_method() == "PUT"
    assert request.full_url == f"{GITHUB_REST_BASE}/repos/acme/widgets/collaborators/dana"
    assert request.data == json.dumps({"permission": permission}).encode("utf-8")
    assert b'"permission"' in request.data
    assert result.outcome is CallOutcome.SUCCESS


def test_an_unmapped_role_is_refused_before_any_call(config):
    opener = FakeOpener(json_response(201, {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role="superadmin")

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "unsupported_role"
    assert opener.requests == []


# ---------------------------------------------------------------------------
# 3. Outcome mapping -- UNKNOWN vs DEFINITE_REJECTION
# ---------------------------------------------------------------------------


def test_provider_outcome_mapping_is_total_and_matches_the_lifecycle_vocabulary():
    mapped = {outcome: provider_outcome_for(outcome) for outcome in CallOutcome}
    assert mapped == {
        CallOutcome.NOT_ATTEMPTED: ProviderOutcome.NOT_ATTEMPTED,
        CallOutcome.SUCCESS: ProviderOutcome.OBSERVED_SUCCESS,
        CallOutcome.INVITATION: ProviderOutcome.UNKNOWN,
        CallOutcome.REJECTED: ProviderOutcome.DEFINITE_REJECTION,
        CallOutcome.UNKNOWN: ProviderOutcome.UNKNOWN,
    }


def test_an_inaccessible_404_on_delete_is_unknown_not_confirmed_removal(config):
    """Spec section 7: a 404 alone is insufficient proof of effective removal.
    404 covers BOTH 'no such assignment' and 'this installation cannot see the
    repository' -- indistinguishable, so it must never read as absence."""
    opener = FakeOpener(http_error(404, {"message": "Not Found"}))
    client = make_client(config, opener)

    result = client.delete_collaborator(owner="acme", repo="widgets", username="dana")

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "not_found_or_inaccessible"
    assert provider_outcome_for(result.outcome) is ProviderOutcome.UNKNOWN
    assert result.outcome is not CallOutcome.SUCCESS


def test_a_204_delete_is_success_but_does_not_claim_a_managed_grant_was_removed(config):
    """DELETE collaborator is idempotent: GitHub answers 204 whether it
    removed a real assignment or the user was never a direct collaborator.
    Task 18 must not read this as proof a managed grant existed."""
    opener = FakeOpener(FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.delete_collaborator(owner="acme", repo="widgets", username="dana")

    assert result.outcome is CallOutcome.SUCCESS
    assert result.reason == "endpoint_reports_no_direct_collaborator"


@pytest.mark.parametrize(
    ("status", "reason"),
    [(401, "unauthorized"), (403, "forbidden"), (422, "unprocessable")],
)
def test_a_server_refusal_is_a_definite_rejection(config, status, reason):
    opener = FakeOpener(http_error(status))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.REJECTED
    assert result.reason == reason
    assert provider_outcome_for(result.outcome) is ProviderOutcome.DEFINITE_REJECTION


@pytest.mark.parametrize(
    ("status", "headers"),
    [
        (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000000"}),
        (429, {"Retry-After": "42"}),
    ],
)
def test_a_rate_limited_refusal_is_unknown_not_a_definite_rejection(config, status, headers):
    """A secondary-rate-limit 403 is NOT the same as a plain 403: the write
    may or may not have landed, so it cannot be a definite rejection."""
    opener = FakeOpener(http_error(status, headers=headers))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "rate_limited"


@pytest.mark.parametrize(
    "message",
    [
        "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
        "You have triggered an abuse detection mechanism.",
    ],
)
def test_a_header_less_secondary_rate_limit_403_is_unknown_not_terminal(config, message):
    """GitHub's REST troubleshooting docs state a secondary-rate-limit 403 may
    arrive with NO ``retry-after`` header ("Otherwise, wait for at least one
    minute before retrying"). Classifying it as REJECTED maps it to
    DEFINITE_REJECTION, which ``_ALLOWED_OUTCOMES[FAILED]`` accepts -- so a
    documented RETRYABLE throttle would drive a grant to terminal FAILED."""
    opener = FakeOpener(http_error(403, {"message": message}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "rate_limited"
    assert result.provider_outcome is not ProviderOutcome.DEFINITE_REJECTION


def test_a_genuine_permission_403_remains_a_definite_rejection(config):
    """The counterpart: a real authorization failure must stay REJECTED, or
    the throttle fix would make every 403 ambiguous and nothing could ever
    fail definitively."""
    opener = FakeOpener(http_error(403, {"message": "Resource not accessible by integration"}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.REJECTED
    assert result.reason == "forbidden"


def test_rate_limit_guidance_is_surfaced_for_downstream_budgeting(config):
    opener = FakeOpener(
        http_error(429, headers={"Retry-After": "42", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000000"})
    )
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.retry_after_seconds == 42
    assert result.rate_limit_remaining == 0
    assert result.rate_limit_reset == 1700000000


def test_rate_limit_guidance_is_surfaced_ON_A_SUCCESSFUL_CALL_TOO(config):
    """THE CONTRACT THIS MODULE'S OWN SUITE HAD LEFT UNDEFENDED.

    The test above covers a FAILURE response. That is not the same contract,
    and the difference was a real defect: ``_json_call`` originally attached
    the rate-limit signals only via ``_result_from_raw`` -- the failure path --
    so every 2xx reported ``rate_limit_remaining=None``. This module's §9
    handoff nonetheless promised they are "surfaced on every result so Tasks
    19/20 can reserve budget for expiry", which was therefore false for
    exactly the responses carrying the freshest numbers.

    It was found from OUTSIDE this suite (Task 13's revocation reserve reads
    the header on a successful mint, and the reserve was silently inert). The
    pin belongs HERE: a Task 19/20 author editing this module and running
    test_client.py must see the contract break, rather than green.

    A 2xx is the interesting case precisely because a successful call is when
    a caller has the best information about remaining budget and the least
    reason to look.
    """
    opener = FakeOpener(
        FakeResponse(
            200,
            b'{"id": 1}',
            {"X-RateLimit-Remaining": "17", "X-RateLimit-Reset": "1700000000", "Retry-After": "3"},
        )
    )
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.SUCCESS
    assert result.complete is True
    assert result.rate_limit_remaining == 17, "a SUCCESSFUL result must carry the remaining budget"
    assert result.rate_limit_reset == 1700000000
    assert result.retry_after_seconds == 3


def test_every_no_content_success_also_carries_the_rate_limit_signals(config):
    """The 204 branch is a SEPARATE return statement from the parsed-body
    branch, and the original defect was present on all four returns in
    ``_json_call``. Pinning only the 200 path would leave three of them free
    to regress, so the empty-body success is pinned too -- a DELETE is
    exactly the call whose remaining budget a cleanup sweep needs."""
    opener = FakeOpener(FakeResponse(204, b"", {"X-RateLimit-Remaining": "5"}))
    client = make_client(config, opener)

    result = client.delete_collaborator(owner="acme", repo="widgets", username="dana")

    assert result.outcome is CallOutcome.SUCCESS
    assert result.rate_limit_remaining == 5


@pytest.mark.parametrize("status", [500, 502, 503])
def test_a_server_error_is_unknown(config, status):
    opener = FakeOpener(http_error(status))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "server_error"


def test_a_timeout_after_a_mutation_is_unknown_never_rejection(config):
    opener = FakeOpener(TimeoutError("timed out"))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "transport_failure"
    assert provider_outcome_for(result.outcome) is ProviderOutcome.UNKNOWN


def test_a_2xx_whose_body_does_not_parse_is_unknown_not_success(config):
    opener = FakeOpener(FakeResponse(200, b"<html>not json</html>", {"Content-Length": "21"}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "malformed_response"


def test_an_oversized_response_is_unknown_and_is_not_read_wholesale(config):
    huge = json.dumps({"pad": "x" * (2 * 1024 * 1024)}).encode("utf-8")
    opener = FakeOpener(FakeResponse(200, huge, {"Content-Length": str(len(huge))}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "response_too_large"


def test_a_200_read_with_an_empty_body_is_unknown_not_a_complete_answer(config):
    """Minor 4. A 200 promising a representation and delivering nothing is
    malformed. Reporting ``data=None, complete=True`` would tell Task 14/15
    "here is the whole answer: nothing", which is the unknown-as-absent shape
    at the body level."""
    opener = FakeOpener(FakeResponse(200, b"", {}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "empty_response_body"
    assert result.complete is False


def test_a_204_mutation_with_an_empty_body_is_still_success(config):
    """The counterpart: 204 means exactly "no content", so an empty body is
    correct there and must not be swept up by the fix above."""
    opener = FakeOpener(FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.delete_collaborator(owner="acme", repo="widgets", username="dana")

    assert result.outcome is CallOutcome.SUCCESS


def test_pagination_appends_per_page_without_corrupting_an_existing_query(config):
    """Minor 5. ``?per_page=100`` was appended blindly, producing a second
    ``?`` on any path that already carried a query string."""
    opener = FakeOpener(json_response(200, [{"id": 1}]))
    client = make_client(config, opener)

    client.list_paginated(path="/orgs/acme/repos?type=all")

    url = opener.only_request.full_url
    assert url.count("?") == 1, f"malformed query string: {url}"
    assert "type=all" in url
    assert "per_page=100" in url


def test_a_lying_content_length_header_does_not_defeat_the_byte_cap(config):
    """A response that UNDERSTATES its Content-Length must still be capped:
    the guard has to be on bytes actually read, not on the header alone."""
    huge = json.dumps({"pad": "x" * (2 * 1024 * 1024)}).encode("utf-8")
    opener = FakeOpener(FakeResponse(200, huge, {"Content-Length": "12"}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "response_too_large"


# ---------------------------------------------------------------------------
# 4. Unexpected invitation (spec section 7)
# ---------------------------------------------------------------------------


def test_a_put_that_returns_an_invitation_is_not_success(config):
    """Spec section 7: 'A grant returning an invitation is an unexpected
    outcome for this scope: do not mark active; reconcile and cancel the
    created invitation.' Task 17 needs the invitation id to cancel it."""
    opener = FakeOpener(json_response(201, {"id": 987654, "invitee": {"login": "dana"}, "permissions": "push"}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.INVITATION
    assert result.outcome is not CallOutcome.SUCCESS
    assert result.reason == "unexpected_invitation"
    assert result.invitation_id == 987654
    assert provider_outcome_for(result.outcome) is not ProviderOutcome.OBSERVED_SUCCESS


@pytest.mark.parametrize(
    ("label", "body"),
    [
        ("full invitation body", b'{"id": 42, "invitee": {"login": "dana"}}'),
        ("empty object", b"{}"),
        ("no body at all", b""),
        ("a list", b"[]"),
        ("id but no invitee key", b'{"id": 42, "node_id": "MDEy"}'),
        ("a permissions-shaped body", b'{"permissions": {"push": true}}'),
    ],
)
def test_every_201_from_the_collaborator_put_is_an_invitation_whatever_the_body(config, label, body):
    """PER-ENDPOINT CONTRACT, the level above per-status and per-operation.

    ``PUT /repos/{owner}/{repo}/collaborators/{username}`` signals its outcome
    in the STATUS, not the body: ``201`` means an invitation was created and
    the user holds NO ROLE until they accept; ``204`` means an existing
    collaborator was updated in place. Gating on body shape instead let four
    of six real 201 shapes reach Task 17 as ``OBSERVED_SUCCESS`` -- "grant
    active" for a user who has no access -- and stranded the invitation
    uncancellable because ``invitation_id`` was ``None``.
    """
    opener = FakeOpener(FakeResponse(201, body, {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.INVITATION, f"201 with {label} must not be success"
    assert result.reason == "unexpected_invitation"
    assert result.provider_outcome is not ProviderOutcome.OBSERVED_SUCCESS
    assert result.complete is False


def test_a_201_invitation_id_is_extracted_when_the_body_provides_one(config):
    """The body only REFINES the id; it never decides the outcome."""
    opener = FakeOpener(FakeResponse(201, b'{"id": 987654, "invitee": {"login": "dana"}}', {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.INVITATION
    assert result.invitation_id == 987654


def test_a_201_with_no_usable_id_is_still_an_invitation_with_a_null_id(config):
    """An invitation we cannot cancel automatically is still an invitation --
    it must be surfaced for manual reconciliation, never as success."""
    opener = FakeOpener(FakeResponse(201, b"{}", {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.INVITATION
    assert result.invitation_id is None


def test_the_invitation_returned_by_a_put_can_actually_be_cancelled(config):
    """The INVITATION outcome is only actionable if this layer -- the ONLY
    code that talks to github.com -- can cancel it. Spec section 7 requires
    the created invitation be cancelled under the same durable intent, so the
    id surfaced by the PUT must be accepted by a real cancel method."""
    put_opener = FakeOpener(json_response(201, {"id": 987654, "invitee": {"login": "dana"}}))
    put_client = make_client(config, put_opener)
    granted = put_client.put_collaborator_permission(
        owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE
    )

    cancel_opener = FakeOpener(FakeResponse(204, b"", {}))
    cancel_client = make_client(config, cancel_opener)
    cancelled = cancel_client.delete_repository_invitation(
        owner="acme", repo="widgets", invitation_id=granted.invitation_id
    )

    request = cancel_opener.only_request
    assert request.get_method() == "DELETE"
    assert request.full_url == f"{GITHUB_REST_BASE}/repos/acme/widgets/invitations/987654"
    assert cancelled.outcome is CallOutcome.SUCCESS


def test_cancelling_an_invitation_is_attempted_exactly_once(config):
    opener = FakeOpener(http_error(500), FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.delete_repository_invitation(owner="acme", repo="widgets", invitation_id=1)

    assert len(opener.requests) == 1, "invitation cancellation is a mutation: no auto-retry"
    assert result.outcome is CallOutcome.UNKNOWN


def test_a_404_cancelling_an_invitation_is_unknown_not_confirmed_cancellation(config):
    opener = FakeOpener(http_error(404))
    client = make_client(config, opener)

    result = client.delete_repository_invitation(owner="acme", repo="widgets", invitation_id=1)

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "not_found_or_inaccessible"


def test_a_non_integer_invitation_id_is_refused_before_any_call(config):
    opener = FakeOpener(FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.delete_repository_invitation(owner="acme", repo="widgets", invitation_id="1/../../repos/other")

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "invalid_invitation_id"
    assert opener.requests == []


def test_a_put_for_an_existing_collaborator_returns_204_and_is_plain_success(config):
    opener = FakeOpener(FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert result.outcome is CallOutcome.SUCCESS
    assert result.invitation_id is None


# ---------------------------------------------------------------------------
# 5. No automatic mutation retry; GET retries respect the budget
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("failure", ["server_error", "timeout", "rate_limited"])
def test_a_mutation_is_attempted_exactly_once(config, failure):
    """No automatic mutation retry in the HTTP layer -- a timed-out or 5xx
    mutation may still apply remotely. Task 19 decides under quarantine."""
    script = {
        "server_error": http_error(500),
        "timeout": TimeoutError("timed out"),
        "rate_limited": http_error(429, headers={"Retry-After": "1"}),
    }[failure]
    opener = FakeOpener(script, json_response(200, {"ok": True}))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    assert len(opener.requests) == 1
    assert clock.slept == []


def test_a_delete_is_attempted_exactly_once_after_a_timeout(config):
    opener = FakeOpener(TimeoutError("timed out"), FakeResponse(204, b"", {}))
    client = make_client(config, opener)

    result = client.delete_collaborator(owner="acme", repo="widgets", username="dana")

    assert len(opener.requests) == 1
    assert result.outcome is CallOutcome.UNKNOWN


def test_a_get_retries_a_server_error_within_budget(config):
    opener = FakeOpener(http_error(500), json_response(200, {"ok": True}))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    result = client.get_repository(owner="acme", repo="widgets")

    assert len(opener.requests) == 2
    assert result.outcome is CallOutcome.SUCCESS
    assert clock.slept, "a retry must back off, not hot-loop"


def test_a_get_retry_sleep_never_exceeds_the_remaining_budget(config):
    opener = FakeOpener(http_error(429, headers={"Retry-After": "9999"}), json_response(200, {}))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    client.get_repository(owner="acme", repo="widgets")

    assert clock.slept
    assert max(clock.slept) <= float(config.worker_timeout_seconds)


def test_get_retries_are_bounded_by_an_attempt_cap(config):
    """Distinct from the budget test below: with a 30s budget and sub-second
    backoff, it is the ATTEMPT CAP that stops this loop, not the clock."""
    opener = FakeOpener(http_error(500))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    elapsed = clock.now - 1000.0
    assert elapsed <= float(config.worker_timeout_seconds), "must not overrun the worker budget"
    assert len(opener.requests) == MAX_GET_ATTEMPTS


def test_a_get_stops_retrying_once_the_budget_is_actually_exhausted(config):
    """Here the clock, not the attempt cap, is what stops the loop: each
    attempt burns most of the worker budget, so retries must stop before
    MAX_GET_ATTEMPTS is reached."""
    clock = FakeClock()

    def slow_failure():
        clock.now += config.worker_timeout_seconds / 2
        raise http_error(500)

    opener = FakeOpener(slow_failure)
    client = make_client(config, opener, clock)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    assert len(opener.requests) < MAX_GET_ATTEMPTS, "the budget, not the cap, must stop this"
    assert clock.now - 1000.0 <= float(config.worker_timeout_seconds) * 1.5


def test_a_call_started_with_no_remaining_budget_is_not_attempted(config):
    opener = FakeOpener(json_response(200, {}))
    clock = FakeClock()
    client = make_client(config, opener, clock)
    clock.now += config.worker_timeout_seconds + 1

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "deadline_exhausted"
    assert opener.requests == []


def test_a_definite_rejection_on_a_get_is_never_retried(config):
    opener = FakeOpener(http_error(403), json_response(200, {}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert len(opener.requests) == 1
    assert result.outcome is CallOutcome.REJECTED


# ---------------------------------------------------------------------------
# 6. NOT_ATTEMPTED is structurally pre-call
# ---------------------------------------------------------------------------


def test_once_the_transport_is_invoked_the_result_can_never_be_not_attempted(config):
    """Task 3's Critical fix: NOT_ATTEMPTED means no call happened at all. A
    failure AFTER the opener ran must be UNKNOWN, never NOT_ATTEMPTED."""
    failures = [
        TimeoutError("timed out"),
        urllib.error.URLError("dns"),
        ConnectionResetError("reset"),
        http_error(500),
        http_error(404),
    ]
    for failure in failures:
        opener = FakeOpener(failure)
        client = make_client(config, opener)

        result = client.put_collaborator_permission(
            owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE
        )

        assert opener.requests, f"{failure!r} should have reached the transport"
        assert result.outcome is not CallOutcome.NOT_ATTEMPTED, f"{failure!r} produced NOT_ATTEMPTED"


# ---------------------------------------------------------------------------
# 7. Redirects and untrusted hosts
# ---------------------------------------------------------------------------


def test_the_real_redirect_handler_refuses_to_build_a_redirected_request():
    """Exercised against the REAL urllib handler class, not the fake
    transport: a fake cannot prove anything about redirect following, and
    urllib's own cross-host header stripping is not relied upon."""
    handler = _NoRedirectHandler()
    assert isinstance(handler, urllib.request.HTTPRedirectHandler)

    original = urllib.request.Request(
        f"{GITHUB_REST_BASE}/repos/acme/widgets",
        headers={"Authorization": f"Bearer {SENTINEL_TOKEN}"},
    )
    for status in (301, 302, 303, 307, 308):
        redirected = handler.redirect_request(
            original,
            io.BytesIO(b""),
            status,
            "Moved",
            _Headers({"Location": "https://evil.example.com/steal"}),
            "https://evil.example.com/steal",
        )
        assert redirected is None, f"status {status} produced a redirected request"


def test_the_default_opener_has_redirect_following_disabled(config):
    client = GitHubApiClient(config=config, token=SENTINEL_TOKEN)
    handlers = client.default_opener_handlers()

    assert any(isinstance(handler, _NoRedirectHandler) for handler in handlers)
    plain_redirect_handlers = [
        handler
        for handler in handlers
        if isinstance(handler, urllib.request.HTTPRedirectHandler) and not isinstance(handler, _NoRedirectHandler)
    ]
    assert plain_redirect_handlers == []


def test_a_redirect_reaching_the_client_is_unknown_not_followed(config):
    opener = FakeOpener(http_error(301, headers={"Location": "https://evil.example.com/steal"}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "unexpected_redirect"
    assert len(opener.requests) == 1
    assert "evil.example.com" not in opener.requests[0].full_url


def test_an_off_host_pagination_link_is_refused_and_the_walk_is_incomplete(config):
    """An attacker-supplied ``Link`` header must not silently truncate a
    catalog into a 'complete' snapshot, and must never carry the credential
    off api.github.com."""
    opener = FakeOpener(
        json_response(
            200,
            [{"id": 1}],
            {"Link": '<https://evil.example.com/repos?page=2>; rel="next"'},
        )
    )
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert len(opener.requests) == 1
    assert result.complete is False
    # UNKNOWN, not NOT_ATTEMPTED: page 1's request WAS issued, so the walk
    # cannot claim nothing was attempted (see section 7b).
    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "untrusted_host"
    for request in opener.requests:
        assert request.host == GITHUB_API_HOST


@pytest.mark.parametrize(
    "hostile_link",
    [
        "http://api.github.com/orgs/acme/repos?page=2",  # downgraded scheme
        "https://api.github.com.evil.example.com/repos?page=2",  # suffix confusion
        "https://evil.example.com/repos?page=2",
        "https://api.github.com@evil.example.com/repos",  # userinfo confusion
    ],
)
def test_hostile_pagination_links_are_all_refused(config, hostile_link):
    opener = FakeOpener(json_response(200, [{"id": 1}], {"Link": f'<{hostile_link}>; rel="next"'}))
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is False
    assert result.reason == "untrusted_host"
    assert len(opener.requests) == 1


# ---------------------------------------------------------------------------
# 7b. NOT_ATTEMPTED must not escape a walk that already issued a request
# ---------------------------------------------------------------------------
#
# A walk is one logical operation. If page 1 went out and page 2 was refused
# locally, the OPERATION's outcome cannot be NOT_ATTEMPTED: Task 19 reads that
# as "nothing can be in flight", which is false -- page 1's request was made.
# Only UNKNOWN is honest once any request has been issued.


def test_a_mid_walk_local_refusal_is_unknown_not_not_attempted(config):
    opener = FakeOpener(json_response(200, [{"id": 1}], {"Link": '<https://evil.example.com/x>; rel="next"'}))
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert len(opener.requests) == 1, "page 1 must actually have been fetched"
    assert result.outcome is CallOutcome.UNKNOWN
    assert result.outcome is not CallOutcome.NOT_ATTEMPTED
    assert result.reason == "untrusted_host"
    assert result.complete is False


def test_a_pre_walk_local_refusal_is_still_not_attempted(config):
    """The counterpart: when NOTHING was ever fetched, NOT_ATTEMPTED is
    correct and must be preserved -- otherwise the distinction collapses in
    the other direction."""
    opener = FakeOpener(json_response(200, []))
    clock = FakeClock()
    client = make_client(config, opener, clock)
    clock.now += config.worker_timeout_seconds + 1

    result = client.list_paginated(path="/orgs/acme/repos")

    assert opener.requests == []
    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "deadline_exhausted"


def test_a_budget_exhausted_mid_walk_is_unknown_not_not_attempted(config):
    """Page 1 succeeds, then the worker budget runs out before page 2. A
    request WAS issued, so this is UNKNOWN."""
    clock = FakeClock()

    def burn_budget_then_page_one():
        clock.now += config.worker_timeout_seconds + 1
        body = json.dumps([{"id": 1}]).encode("utf-8")
        return FakeResponse(
            200,
            body,
            {"Link": f'<{GITHUB_REST_BASE}/orgs/acme/repos?page=2>; rel="next"'},
        )

    opener = FakeOpener(burn_budget_then_page_one)
    client = make_client(config, opener, clock)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert len(opener.requests) == 1
    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "deadline_exhausted"
    assert result.complete is False
    assert [item["id"] for item in result.items] == [1]


def test_a_budget_exhausted_mid_graphql_walk_is_unknown_not_not_attempted(config):
    clock = FakeClock()

    def burn_budget_then_page_one():
        clock.now += config.worker_timeout_seconds + 1
        body = json.dumps(
            {"data": {"nodes": [{"id": "R_1"}], "pageInfo": {"hasNextPage": True, "endCursor": "c1"}}}
        ).encode("utf-8")
        return FakeResponse(200, body, {})

    opener = FakeOpener(burn_budget_then_page_one)
    client = make_client(config, opener, clock)

    result = client.paginate_graphql(
        query="query($after: String) { nodes }",
        variables={},
        extract=lambda data: GraphQLPage(
            nodes=data["nodes"],
            has_next_page=data["pageInfo"]["hasNextPage"],
            end_cursor=data["pageInfo"]["endCursor"],
        ),
    )

    assert len(opener.requests) == 1
    assert result.outcome is CallOutcome.UNKNOWN
    assert result.outcome is not CallOutcome.NOT_ATTEMPTED
    assert result.complete is False


# ---------------------------------------------------------------------------
# 7c. Mutating GraphQL documents are refused before the wire
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        "mutation { addCollaborator(input: {}) { clientMutationId } }",
        "mutation AddOne($x: ID!) { removeOutsideCollaborator(input: {}) { x } }",
        "query Innocent { viewer { login } } mutation Sneaky { deleteRepo(input: {}) { x } }",
    ],
)
def test_a_mutating_graphql_document_is_refused_before_any_call(config, document):
    """Consistency with Task 1's probe (``assert_read_only_document``): all
    GitHub mutations in this feature go through the REST collaborator
    endpoints, which are individually auditable. A GraphQL mutation would be
    an unaudited second write path, so the document is refused structurally
    BEFORE a socket is opened -- including when it hides behind an innocent
    query in a multi-operation document."""
    opener = FakeOpener(json_response(200, {"data": {}}))
    client = make_client(config, opener)

    result = client.execute_graphql(query=document, variables={})

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "mutation_document_refused"
    assert opener.requests == [], "the document must never reach the transport"


@pytest.mark.parametrize(
    "document",
    [
        # Lowercase, so a naive case-sensitive SUBSTRING guard would match
        # these and wrongly refuse them. Only a word-boundary match lets them
        # through -- which is what pins the guard to the probe's regex rather
        # than to any expression that merely happens to catch mutations.
        "query { repository { mutations_count } }",
        "query { repository { mutation_log } }",
        "query { permutation }",
        "query { clientMutationIdentifier }",
    ],
)
def test_a_read_query_whose_field_name_merely_contains_mutation_is_still_sent(config, document):
    """The guard must refuse mutations without breaking legitimate reads: the
    probe matches the ``mutation`` KEYWORD on a word boundary, so a field
    whose name merely contains those letters is fine."""
    opener = FakeOpener(json_response(200, {"data": {"ok": True}}))
    client = make_client(config, opener)

    result = client.execute_graphql(query=document, variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert len(opener.requests) == 1


def test_a_trusted_next_link_is_followed_to_a_complete_snapshot(config):
    opener = FakeOpener(
        json_response(
            200,
            [{"id": 1}],
            {"Link": f'<{GITHUB_REST_BASE}/orgs/acme/repos?page=2>; rel="next"'},
        ),
        json_response(200, [{"id": 2}]),
    )
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is True
    assert result.outcome is CallOutcome.SUCCESS
    assert [item["id"] for item in result.items] == [1, 2]
    assert [request.full_url for request in opener.requests] == [
        f"{GITHUB_REST_BASE}/orgs/acme/repos?per_page=100",
        f"{GITHUB_REST_BASE}/orgs/acme/repos?page=2",
    ]


def test_a_failed_page_mid_walk_yields_an_incomplete_snapshot_not_a_short_success(config):
    """An unavailable catalog must not become an empty successful sync
    (spec section 7)."""
    opener = FakeOpener(
        json_response(
            200,
            [{"id": 1}],
            {"Link": f'<{GITHUB_REST_BASE}/orgs/acme/repos?page=2>; rel="next"'},
        ),
        http_error(500),
    )
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is False
    assert result.outcome is CallOutcome.UNKNOWN


def test_pagination_is_capped_and_a_capped_walk_is_incomplete(config):
    """A ``next`` link that never terminates must stop, and stopping must
    not be reported as a complete catalog."""
    opener = FakeOpener(
        json_response(
            200,
            [{"id": 1}],
            {"Link": f'<{GITHUB_REST_BASE}/orgs/acme/repos?page=9>; rel="next"'},
        )
    )
    client = make_client(config, opener)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is False
    assert result.reason in {"pagination_cap_exceeded", "deadline_exhausted"}
    assert len(opener.requests) < 200


# ---------------------------------------------------------------------------
# 8. GraphQL: partial responses are not complete catalogs
# ---------------------------------------------------------------------------


def test_a_graphql_partial_response_is_unknown_and_returns_no_data(config):
    """A GraphQL 200 carrying BOTH data and errors is a partial response.
    Returning the partial data would let a caller treat a truncated catalog
    as complete -- the exact 'unknown looks absent' defect."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": {"organization": {"repositories": {"nodes": [{"id": "R_1"}]}}},
                "errors": [{"message": "Something went wrong", "type": "SERVICE_UNAVAILABLE"}],
            },
        )
    )
    client = make_client(config, opener)

    result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "graphql_errors"
    assert result.data is None
    assert result.complete is False


def test_a_graphql_errors_warning_logs_type_path_and_count(config, caplog):
    """The bare warning at the graphql_errors path is undiagnosable: it names
    neither what kind of error occurred nor where. ``type`` (an enum-like
    string) and ``path`` (structural field names) are schema structure, not
    user data, so they are safe to log; the error COUNT lets an operator see
    a single-node failure vs. a wholesale rejection."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": None,
                "errors": [
                    {
                        "type": "FORBIDDEN",
                        "path": ["organization", "samlIdentityProvider"],
                        "message": "LEAKED_nameId_patrick_at_acme should never appear in logs",
                        "locations": [{"line": 1, "column": 5}],
                        "extensions": {"leaked_extension_marker": "LEAKED_EXTENSIONS_MARKER"},
                    }
                ],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "graphql_errors"

    messages = [record.getMessage() for record in caplog.records]
    args_blob = " ".join(str(record.args or "") for record in caplog.records)
    combined = " ".join(messages) + " " + args_blob
    assert "FORBIDDEN" in combined
    assert "organization" in combined
    assert "samlIdentityProvider" in combined
    assert "errors=1" in combined or " 1 " in combined or "count=1" in combined


def test_a_graphql_errors_warning_never_leaks_message_extensions_or_locations(config, caplog):
    """message/extensions/locations are free text from GitHub and are the
    actual leak risk (a message MAY quote the document or echo identity
    data) -- they must never reach the log, in either the rendered message
    or the log record's args."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": None,
                "errors": [
                    {
                        "type": "FORBIDDEN",
                        "path": ["organization", "samlIdentityProvider"],
                        "message": "LEAKED_nameId_patrick_at_acme should never appear in logs",
                        "locations": [{"line": 987654321, "column": 123456789}],
                        "extensions": {"leaked_extension_marker": "LEAKED_EXTENSIONS_MARKER"},
                    }
                ],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        client.execute_graphql(query="query { viewer { login } }", variables={})

    for record in caplog.records:
        message = record.getMessage()
        args_str = str(record.args or "")
        assert "LEAKED_nameId_patrick_at_acme" not in message
        assert "LEAKED_nameId_patrick_at_acme" not in args_str
        assert "LEAKED_EXTENSIONS_MARKER" not in message
        assert "LEAKED_EXTENSIONS_MARKER" not in args_str
        # Distinctive sentinel digits standing in for locations content --
        # not a substring of anything the safe summary legitimately emits
        # (counts, cap sizes, page indices are all small numbers).
        assert "987654321" not in message
        assert "987654321" not in args_str
        assert "123456789" not in message
        assert "123456789" not in args_str


def test_a_graphql_errors_warning_caps_the_number_of_errors_logged(config, caplog):
    """Multiple errors are summarised without unbounded growth: at most
    GRAPHQL_ERROR_LOG_CAP entries are individually logged."""
    from src.github_jit.client import GRAPHQL_ERROR_LOG_CAP

    # ``type`` must be a realistic GitHub-shaped enum string (letters and
    # underscores only) to survive the structural allowlist -- the field
    # path INDEX is the per-entry marker instead, since ints in ``path`` are
    # preserved verbatim.
    many_errors = [{"type": "SERVICE_UNAVAILABLE", "path": ["field", i]} for i in range(GRAPHQL_ERROR_LOG_CAP + 5)]
    opener = FakeOpener(json_response(200, {"data": None, "errors": many_errors}))
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        client.execute_graphql(query="query { viewer { login } }", variables={})

    messages = [record.getMessage() for record in caplog.records]
    args_blob = " ".join(str(record.args or "") for record in caplog.records)
    combined = " ".join(messages) + " " + args_blob

    # Every path index up to the cap should be represented; indices beyond
    # the cap must not appear (that's what "capped" means).
    for i in range(GRAPHQL_ERROR_LOG_CAP):
        assert f"field.{i}" in combined
    for i in range(GRAPHQL_ERROR_LOG_CAP, len(many_errors)):
        assert f"field.{i}" not in combined
    # The total count (beyond the cap) must still be visible somewhere.
    assert str(len(many_errors)) in combined


def test_a_graphql_errors_warning_handles_malformed_error_entries_without_crashing(config, caplog):
    """errors[] entries missing type/path, or not even a dict, must not
    crash the logging path -- the logger itself becomes a new failure mode
    otherwise."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": None,
                "errors": [
                    {},
                    "not-a-dict",
                    None,
                    {"type": None, "path": None},
                    {"path": ["x", 1, None, {"nested": 1}]},
                ],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "graphql_errors"
    warning_records = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warning_records) == 1


def test_a_graphql_error_type_that_does_not_match_the_allowlist_is_redacted(config, caplog):
    """``type`` is matched with ``.fullmatch()``, not an anchored ``^...$``
    regex via ``.match()``: ``$`` matches immediately before a trailing
    newline, so a ``type`` ending in ``\\n`` would otherwise "pass" the
    allowlist and inject a line break into a structured log line. A value
    that fails the allowlist must degrade to ``?``, not be logged verbatim."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": None,
                "errors": [{"type": "FORBIDDEN\nLEAKED_INJECTED_LINE", "path": ["x"]}],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        client.execute_graphql(query="query { viewer { login } }", variables={})

    combined = " ".join(record.getMessage() + " " + str(record.args or "") for record in caplog.records)
    assert "LEAKED_INJECTED_LINE" not in combined
    assert "type=?" in combined


def test_a_graphql_error_path_is_capped_in_element_length_and_segment_count(config, caplog):
    """An over-long path element, or a path with an unbounded number of
    elements, must not grow the log line without limit -- both are
    independent ways a hostile or malformed response could defeat the
    diagnostic's own safety intent."""
    overlong_element = "x" * 500
    many_segments = list(range(50))
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": None,
                "errors": [
                    {"type": "FORBIDDEN", "path": [overlong_element]},
                    {"type": "FORBIDDEN", "path": many_segments},
                ],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        client.execute_graphql(query="query { viewer { login } }", variables={})

    combined = " ".join(record.getMessage() + " " + str(record.args or "") for record in caplog.records)
    assert overlong_element not in combined
    # The truncated many-element path stops at the cap and is marked as such.
    assert "45" not in combined  # an index well beyond the segment cap
    assert "..." in combined


def test_a_paginated_walk_failure_logs_the_page_index_and_nodes_so_far(config, caplog):
    """A walk that fails on page 2 must say WHICH page failed and how many
    nodes were already collected -- 'page 1 of 13 failed' and 'page 9 of 13
    failed' point at different causes (systemic rejection vs. a single bad
    node late in the walk), and neither is visible from the returned
    ``PaginatedResult`` alone."""
    opener = FakeOpener(
        json_response(
            200,
            {"data": {"nodes": [{"id": "R_1"}], "pageInfo": {"hasNextPage": True, "endCursor": "c1"}}},
        ),
        json_response(200, {"data": None, "errors": [{"type": "SERVICE_UNAVAILABLE", "path": ["nodes"]}]}),
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        result = client.paginate_graphql(
            query="query($after: String) { nodes }",
            variables={},
            extract=lambda data: GraphQLPage(
                nodes=data["nodes"],
                has_next_page=data["pageInfo"]["hasNextPage"],
                end_cursor=data["pageInfo"]["endCursor"],
            ),
        )

    assert result.complete is False
    combined = " ".join(record.getMessage() for record in caplog.records)
    assert "page_index=1" in combined
    assert "nodes_so_far=1" in combined
    assert "reason=graphql_errors" in combined


def test_a_graphql_errors_warning_logs_whether_data_was_present(config, caplog):
    """status=200 with a non-empty errors[] AND non-null data is GraphQL's
    partial-response shape; logging whether data was present is what lets an
    operator distinguish a total rejection from a partial one without
    changing how the result is classified."""
    opener = FakeOpener(
        json_response(
            200,
            {
                "data": {"organization": {"repositories": {"nodes": [{"id": "R_1"}]}}},
                "errors": [{"type": "SERVICE_UNAVAILABLE", "path": ["organization", "repositories"]}],
            },
        )
    )
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        client.execute_graphql(query="query { viewer { login } }", variables={})

    combined = " ".join(record.getMessage() + " " + str(record.args or "") for record in caplog.records)
    assert "data_present=True" in combined


def test_a_clean_graphql_response_logs_no_warning(config, caplog):
    """The success path must be untouched: no github_jit_client warning on a
    clean response."""
    opener = FakeOpener(json_response(200, {"data": {"viewer": {"login": "dana"}}}))
    client = make_client(config, opener)

    with caplog.at_level(logging.WARNING):
        result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert not [r for r in caplog.records if "github_jit_client" in r.getMessage()]


def test_a_graphql_response_with_null_data_is_unknown(config):
    opener = FakeOpener(json_response(200, {"data": None}))
    client = make_client(config, opener)

    result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "graphql_no_data"
    assert result.data is None


def test_a_clean_graphql_response_is_success_and_complete(config):
    opener = FakeOpener(json_response(200, {"data": {"viewer": {"login": "dana"}}}))
    client = make_client(config, opener)

    result = client.execute_graphql(query="query { viewer { login } }", variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert result.complete is True
    assert result.data == {"viewer": {"login": "dana"}}

    request = opener.only_request
    assert request.get_method() == "POST"
    assert request.full_url == f"https://{GITHUB_API_HOST}/graphql"
    assert json.loads(request.data)["query"] == "query { viewer { login } }"


def test_a_graphql_cursor_walk_that_cannot_finish_is_incomplete(config):
    """Design section 6: publish only COMPLETE paginated snapshots."""
    page_one = json_response(
        200,
        {
            "data": {
                "nodes": [{"id": "R_1"}],
                "pageInfo": {"hasNextPage": True, "endCursor": "Y3Vyc29yOjE="},
            }
        },
    )
    opener = FakeOpener(page_one, http_error(502))
    client = make_client(config, opener)

    result = client.paginate_graphql(
        query="query($after: String) { nodes }",
        variables={},
        extract=lambda data: GraphQLPage(
            nodes=data["nodes"],
            has_next_page=data["pageInfo"]["hasNextPage"],
            end_cursor=data["pageInfo"]["endCursor"],
        ),
    )

    assert result.complete is False
    assert result.outcome is CallOutcome.UNKNOWN
    # page one, then the failing page and its single bounded retry.
    assert len(opener.requests) == 3


def test_a_graphql_cursor_walk_that_finishes_is_complete(config):
    opener = FakeOpener(
        json_response(
            200,
            {"data": {"nodes": [{"id": "R_1"}], "pageInfo": {"hasNextPage": True, "endCursor": "c1"}}},
        ),
        json_response(
            200,
            {"data": {"nodes": [{"id": "R_2"}], "pageInfo": {"hasNextPage": False, "endCursor": None}}},
        ),
    )
    client = make_client(config, opener)

    result = client.paginate_graphql(
        query="query($after: String) { nodes }",
        variables={},
        extract=lambda data: GraphQLPage(
            nodes=data["nodes"],
            has_next_page=data["pageInfo"]["hasNextPage"],
            end_cursor=data["pageInfo"]["endCursor"],
        ),
    )

    assert result.complete is True
    assert result.outcome is CallOutcome.SUCCESS
    assert [node["id"] for node in result.items] == ["R_1", "R_2"]
    assert json.loads(opener.requests[1].data)["variables"]["after"] == "c1"


def test_an_oversized_graphql_request_body_is_refused_before_the_call(config):
    opener = FakeOpener(json_response(200, {"data": {}}))
    client = make_client(config, opener)

    result = client.execute_graphql(query="query { x }", variables={"pad": "y" * (2 * 1024 * 1024)})

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "request_body_too_large"
    assert opener.requests == []


# ---------------------------------------------------------------------------
# 9. Credential redaction -- driven through production's own paths
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        "http_error_whose_url_carries_the_token",
        "exception_message_carrying_the_token",
        "malformed_body_carrying_the_token",
    ],
)
def test_no_failure_path_ever_logs_or_reprs_the_credential(config, caplog, failure):
    """Drives the REAL failure paths with a sentinel the transport's own
    error CONTAINS -- rather than asserting a redact() helper works on a
    value production never passes it (the 'simulates the fixed state' shape
    this feature has been bitten by three times)."""
    script = {
        "http_error_whose_url_carries_the_token": http_error(500),
        "exception_message_carrying_the_token": urllib.error.URLError(
            f"connection refused while sending Authorization: Bearer {SENTINEL_TOKEN}"
        ),
        "malformed_body_carrying_the_token": FakeResponse(200, f'{{"broken": "{SENTINEL_TOKEN}"'.encode(), {}),
    }[failure]
    opener = FakeOpener(script)
    client = make_client(config, opener)

    with caplog.at_level(logging.DEBUG):
        result = client.put_collaborator_permission(
            owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE
        )

    for record in caplog.records:
        assert SENTINEL_TOKEN not in record.getMessage(), f"token leaked into log: {record.getMessage()}"
        assert SENTINEL_TOKEN not in str(record.args or ""), "token leaked into log args"
    assert SENTINEL_TOKEN not in repr(result)
    assert SENTINEL_TOKEN not in str(result)


def test_the_client_repr_never_exposes_the_token(config):
    client = make_client(config, FakeOpener(json_response(200, {})))

    assert SENTINEL_TOKEN not in repr(client)
    assert SENTINEL_TOKEN not in str(client)


def test_a_success_result_never_carries_the_token(config):
    opener = FakeOpener(json_response(200, {"ok": True}))
    client = make_client(config, opener)

    result = client.get_repository(owner="acme", repo="widgets")

    assert SENTINEL_TOKEN not in repr(result)


def test_no_log_record_contains_a_full_request_url_or_body(config, caplog):
    """HTTPError.str() embeds the URL, and a request body can carry
    caller-supplied data. Neither may be logged (Task 5 discipline:
    structured reasons, echo nothing)."""
    opener = FakeOpener(http_error(500))
    client = make_client(config, opener)

    with caplog.at_level(logging.DEBUG):
        client.put_collaborator_permission(owner="acme", repo="widgets", username="dana", role=BuiltInRole.WRITE)

    for record in caplog.records:
        message = record.getMessage()
        assert "token=" not in message
        assert "Bearer" not in message


# ---------------------------------------------------------------------------
# 7. get_installation: an installation's OWN permissions, App JWT only,
#    exactly one HTTP attempt (Task 1 of the installation-capability plan)
# ---------------------------------------------------------------------------


def test_get_installation_reads_the_app_level_endpoint(config):
    'Test get installation reads the app level endpoint.'
    opener = FakeOpener(json_response(200, {"id": 820000001, "permissions": {"administration": "write"}}))
    client = make_client(config, opener)

    result = client.get_installation(installation_id="820000001", deadline=client._new_deadline())

    assert result.outcome is CallOutcome.SUCCESS
    assert result.data["permissions"] == {"administration": "write"}
    request = opener.only_request
    assert request.full_url == f"{GITHUB_REST_BASE}/app/installations/820000001"
    assert request.get_method() == "GET"


def test_get_installation_surfaces_a_failure_as_a_structured_result_not_an_exception(config):
    """Callers branch on outcome; reason never echoes a response body."""
    opener = FakeOpener(http_error(500, {"message": "boom"}))
    client = make_client(config, opener)

    result = client.get_installation(installation_id="820000001", deadline=client._new_deadline())

    assert result.outcome is not CallOutcome.SUCCESS
    assert result.status == 500
    assert "boom" not in (result.reason or "")


def test_get_installation_makes_EXACTLY_ONE_http_attempt_on_a_retryable_failure(config):
    """THE BLOCKING PROPERTY. A GET through _json_call retries up to
    MAX_GET_ATTEMPTS (4) with backoff -- ~20s against a 30s Lambda. Calling
    the method once is NOT one HTTP attempt. Counted at the OPENER, because
    that is the only place the distinction is visible.

    500/server_error is confirmed retryable (see _RETRYABLE_REASONS and
    test_a_get_retries_a_server_error_within_budget above, which uses the
    same http_error(500) script and observes 2 requests through the normal
    GET path). Proof this test is not vacuous: routing get_installation
    through _json_call instead of _attempt makes this same script yield 2
    requests, not 1 -- see the mutation evidence recorded in the task report.
    """
    opener = FakeOpener(http_error(500), json_response(200, {"ok": True}))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    result = client.get_installation(installation_id="820000001", deadline=client._new_deadline())

    assert len(opener.requests) == 1, f"retried {len(opener.requests)} times; must be exactly 1"
    assert result.outcome is not CallOutcome.SUCCESS


def test_get_installation_never_sleeps_between_attempts(config):
    """No retry means no backoff. Asserted directly (against the client's
    OWN injected clock, matching this file's harness) so a future edit that
    reintroduces the retry loop cannot pass by being fast in tests."""
    opener = FakeOpener(http_error(500), json_response(200, {"ok": True}))
    clock = FakeClock()
    client = make_client(config, opener, clock)

    client.get_installation(installation_id="820000001", deadline=client._new_deadline())

    assert clock.slept == [], f"backed off: {clock.slept}"


def test_get_installation_requires_an_explicit_deadline():
    """The caller owns the bound. A forgotten argument must be a TypeError,
    never a silent full-budget call."""
    import inspect

    parameter = inspect.signature(GitHubApiClient.get_installation).parameters["deadline"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_get_installation_does_not_call_the_opener_when_its_bound_is_already_spent(config):
    """A purely local refusal, matching _attempt_with_safe_retries'
    attempt==0 semantics: NOT_ATTEMPTED means the opener was never reached."""
    opener = FakeOpener(json_response(200, {"permissions": {"administration": "write"}}))
    client = make_client(config, opener)

    result = client.get_installation(installation_id="820000001", deadline=client._monotonic() - 1)

    assert opener.requests == []
    assert result.outcome is CallOutcome.NOT_ATTEMPTED


# ---------------------------------------------------------------------------
# GraphQL read retry: ONE retry on timeout / transient 5xx, never a mutation
# ---------------------------------------------------------------------------

_OK_GQL = {"data": {"viewer": {"login": "x"}}}
_READ_QUERY = "query { viewer { login } }"


def test_a_graphql_read_timeout_is_retried_once_and_then_succeeds(config):
    opener = FakeOpener(TimeoutError("timed out"), json_response(200, _OK_GQL))
    client = make_client(config, opener)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert len(opener.requests) == 2


def test_a_graphql_read_transient_5xx_is_retried_once_and_then_succeeds(config):
    opener = FakeOpener(http_error(502), json_response(200, _OK_GQL))
    client = make_client(config, opener)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert len(opener.requests) == 2


def test_a_graphql_read_retry_is_exhausted_after_exactly_one_retry(config):
    opener = FakeOpener(TimeoutError("timed out"))
    client = make_client(config, opener)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert result.outcome is CallOutcome.UNKNOWN
    assert result.reason == "transport_failure"
    assert len(opener.requests) == 2, "exactly one retry, never more"


def test_a_graphql_read_retry_is_bounded_by_the_remaining_budget(config):
    clock = FakeClock()

    def burn_the_whole_budget_then_time_out():
        clock.now += config.worker_timeout_seconds + 1
        raise TimeoutError("timed out")

    opener = FakeOpener(burn_the_whole_budget_then_time_out)
    client = make_client(config, opener, clock)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert len(opener.requests) == 1, "no budget left, so no retry"
    assert result.outcome is CallOutcome.UNKNOWN


@pytest.mark.parametrize("failure", [http_error(404), http_error(401), json_response(200, {"errors": [{"type": "X"}]})])
def test_a_graphql_read_that_is_not_transient_is_not_retried(config, failure):
    opener = FakeOpener(failure, json_response(200, _OK_GQL))
    client = make_client(config, opener)

    client.execute_graphql(query=_READ_QUERY, variables={})

    assert len(opener.requests) == 1


def test_a_non_graphql_post_is_never_retried(config):
    opener = FakeOpener(TimeoutError("timed out"), json_response(200, {"token": "t"}))
    client = make_client(config, opener)

    raw = client._attempt_with_safe_retries(
        method="POST", url="https://api.github.com/x", body=b"{}", deadline=client._new_deadline()
    )

    assert len(opener.requests) == 1
    assert raw.reason == "transport_failure"


def test_a_graphql_throttle_with_retry_after_inside_the_budget_is_retried_after_waiting(config):
    clock = FakeClock()
    throttle = http_error(429, headers={"Retry-After": "3"})
    opener = FakeOpener(throttle, json_response(200, _OK_GQL))
    client = make_client(config, opener, clock)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert result.outcome is CallOutcome.SUCCESS
    assert len(opener.requests) == 2
    assert clock.slept == [3.0]


def test_a_graphql_throttle_with_retry_after_beyond_the_budget_is_not_retried(config):
    opener = FakeOpener(
        http_error(429, headers={"Retry-After": str(config.worker_timeout_seconds + 5)}), json_response(200, _OK_GQL)
    )
    client = make_client(config, opener)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert len(opener.requests) == 1
    assert result.outcome is not CallOutcome.SUCCESS


def test_a_graphql_throttle_without_retry_after_is_not_retried(config):
    opener = FakeOpener(http_error(429), json_response(200, _OK_GQL))
    client = make_client(config, opener)

    result = client.execute_graphql(query=_READ_QUERY, variables={})

    assert len(opener.requests) == 1
    assert result.outcome is not CallOutcome.SUCCESS


# ---------------------------------------------------------------------------
# 7c. A walk reports its cost
# ---------------------------------------------------------------------------


class _TickingOpener(FakeOpener):
    """A FakeOpener whose every call advances the injected clock."""

    def __init__(self, clock, tick, *script):
        super().__init__(*script)
        self._clock, self._tick = clock, tick

    def __call__(self, request, timeout):
        self._clock.now += self._tick
        return super().__call__(request, timeout)


def test_a_walk_reports_pages_bytes_and_seconds(config):
    clock = FakeClock()
    next_link = {"Link": f'<{GITHUB_REST_BASE}/orgs/acme/repos?page=%d>; rel="next"'}
    page1 = json_response(200, [{"id": 1}], {"Link": next_link["Link"] % 2})
    page2 = json_response(200, [{"id": 2}, {"id": 3}, {"id": 4}], {"Link": next_link["Link"] % 3})
    page3 = json_response(200, [{"id": 5}])
    opener = _TickingOpener(clock, 2.0, page1, page2, page3)
    client = make_client(config, opener, clock)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is True
    assert result.pages == 3
    assert result.max_page_bytes == len(page2.getvalue())
    assert result.max_page_bytes > len(page1.getvalue())
    assert result.elapsed_seconds == pytest.approx(6.0)


def test_an_incomplete_walk_still_reports_its_cost(config):
    clock = FakeClock()
    page1 = json_response(200, [{"id": 1}], {"Link": '<https://evil.example.com/x>; rel="next"'})
    client = make_client(config, _TickingOpener(clock, 1.5, page1), clock)

    result = client.list_paginated(path="/orgs/acme/repos")

    assert result.complete is False
    assert result.pages == 1
    assert result.max_page_bytes == len(page1.getvalue())
    assert result.elapsed_seconds == pytest.approx(1.5)


def test_the_client_exposes_its_budget(config):
    assert make_client(config, FakeOpener(json_response(200, []))).budget_seconds == float(
        config.worker_timeout_seconds
    )
