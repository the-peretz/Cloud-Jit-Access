"""Task 23b: the WEB half of the GitHub JIT boundary.

WHAT THIS FILE EXISTS TO PIN. Task 22 gave the SLACK surface an authority-owned
submission path: ``slack_ingress`` classifies a github ``view_submission`` as
authority-owned, ``app_identity_boundary`` routes it to its own creator, and the
creator runs in the one process holding ``dynamodb:PutItem`` on the authority
table. The web console had no counterpart, so Task 23 shipped its controls
disabled: ``POST /v1/requests`` refuses ``provider=github`` permanently
(``core.requests.refuse_github_provider``), and that refusal is the boundary
rather than a flag.

THE FOUR PROPERTIES THESE TESTS EXIST FOR.

1. THE ROUTE IS SERVED IN THE BOUNDARY AND NEVER FORWARDED. ``handle_web_request``
   was a classifier with three outcomes -- oauth, scim, ``_forward_web``. A
   github request that reached ``_forward_web`` would arrive at the general API
   Lambda, which holds no GitHub grant and refuses the provider anyway. So the
   forwarding seam is asserted EMPTY on every github path, not merely that the
   response looks right.

2. THE IDENTITY COMES FROM THE ASSERTION, NEVER FROM THE REQUEST BODY. The
   boundary mints a KMS-signed web assertion (``WebAssertionSigner``, whose
   ``kms:Sign`` grant no general handler holds) and that assertion's ``email`` is
   the only principal this path reads. Every fixture below therefore sends a
   DIFFERENT email in the body from the one in the assertion --
   ``ASSERTED_EMAIL`` vs ``BODY_EMAIL``, alice vs malice -- because a test whose
   two strings match passes with the override DELETED. This build has paid for
   that exact vacuity four times across three tasks.

3. THE GENERAL REFUSAL IS UNTOUCHED. ``POST /v1/requests`` must keep refusing
   github forever; §5 asserts it still does, so a future edit that "unified" the
   two doors fails here rather than in production.

4. NO NEW EVIDENCE PATH. §4 pins that an unauthenticated or machine-credentialed
   caller reaches no github handler at all -- the console's verified identity is
   the boundary-minted assertion and nothing else.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from src.core.flags import env_var_name
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig

# THE TWO STRINGS MUST DIFFER. ``ASSERTED_EMAIL`` is what the boundary proved by
# authenticating the session; ``BODY_EMAIL`` is what a hand-crafted request body
# claims. Were they equal, every assertion in this file about WHICH source the
# handler read would pass against a handler that read the body -- the four-time
# vacuity mechanism this build has already paid for. alice/malice is the same
# pairing the shipped requester-scope fix used.
ASSERTED_EMAIL = "alice@example.test"
BODY_EMAIL = "malice@example.test"

ORG_ID = "O_kgDOAcmeSec"
REPO_ID = "512400001"
REPO_NAME = "acme-security/cloud-access-bot"
GITHUB_USER_ID = "MDQ6VXNlcjE="
GITHUB_LOGIN = "alice"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _web_event(*, method="POST", path="/v1/github/requests", body: bytes = b"{}", bearer="Bearer mat_abc_def"):
    headers = {"content-type": "application/json"}
    if bearer:
        headers["authorization"] = bearer
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "headers": headers,
        "requestContext": {
            "http": {"method": method, "path": path, "sourceIp": "1.2.3.4"},
            "requestId": "rq-1",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def _submit_body(**overrides) -> bytes:
    """A submission body that CLAIMS a different principal than the assertion.

    ``requester_email`` is present precisely so a handler that reads it can be
    caught. The production handler must ignore it entirely.
    """
    payload = {
        "organization_id": ORG_ID,
        "repository_id": REPO_ID,
        "role": "push",
        "justification": "Shipping the release branch",
        "requested_duration_hours": 4,
        # The claim. Never honoured.
        "requester_email": BODY_EMAIL,
        "email": BODY_EMAIL,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


@pytest.fixture
def asserted_human(monkeypatch):
    """Authenticate every request as ``ASSERTED_EMAIL`` with a REAL assertion.

    The signature is genuine ECDSA P-256 through moto's KMS -- there is
    deliberately no stub returning ``SignatureValid=True``, because a stub would
    make every test in this file prove nothing about the assertion being the
    evidence path.
    """
    from src.security import web_ingress

    from src import app_identity_boundary as boundary
    from tests.support.web_assertions import minting

    # INTAKE OPEN, STATED EXPLICITLY rather than left to a default. The switch
    # fails closed (an unset FLAG_GITHUB_JIT_ACCEPT_REQUESTS refuses), so a fixture
    # that stayed silent would make every submission test below fail for the
    # wrong reason. Setting the REAL environment variable -- never patching the
    # predicate -- keeps the production code path intact, so the gate is still
    # executed on every one of those tests; §9 flips it to prove it bites.
    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(
            web_ingress,
            "authenticate_human",
            lambda credential: minter.identity(email=ASSERTED_EMAIL),
        )
        yield minter


@pytest.fixture
def no_forwarding(monkeypatch):
    """Record every ``_forward_web`` call. A github path must record NONE."""
    from src import app_identity_boundary as boundary

    calls: list = []
    monkeypatch.setattr(boundary, "_forward_web", lambda event: calls.append(event) or {"statusCode": 200})
    return calls


class _Repo:
    def __init__(self, repository_id=REPO_ID, name=REPO_NAME, writable=True, archived=False):
        self.repository_id = repository_id
        self.node_id = f"R_{repository_id}"
        self.name = name
        self.organization_id = ORG_ID
        self.organization_login = "acme-security"
        self.private = True
        self.archived = archived
        self.writable = writable


class _Snapshot:
    def __init__(self, repositories):
        self.generation = 7
        self.published_at = datetime.now(UTC)
        self.item_count = len(repositories)
        self.organization_id = ORG_ID
        self.repositories = tuple(repositories)

    def is_stale(self, *, now, config):
        return False


def _identity(email=ASSERTED_EMAIL):
    from src.github_jit.models import VerifiedGitHubIdentity

    return VerifiedGitHubIdentity(
        actor_id=f"web:{email}",
        github_user_id=GITHUB_USER_ID,
        github_login=GITHUB_LOGIN,
        evidence_ref=f"saml:{email}",
    )


def _absent_baseline():
    from src.github_jit.models import DirectBaseline

    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=datetime.now(UTC),
        evidence_ref="probe:absent",
    )


def _web_deps(**overrides):
    """A deps bundle whose every seam is observable.

    ``resolve_identity`` is a ``MagicMock`` with a ``side_effect`` that INSPECTS
    its keyword rather than a fixed ``return_value``: a mock that ignores its
    arguments cannot pin WHICH argument it was called with, and that is how an
    ``on_behalf_of`` substitution mutant survived 53 tests in this feature.
    """
    from src.handlers import github_jit as handler

    def _resolve(*, corporate_identity, organization_id, surface):
        assert corporate_identity, "the resolver must be given a corporate identity"
        return _identity(corporate_identity)

    record = MagicMock()
    record.intent = MagicMock(
        intent_id="intent-1",
        repository_id=REPO_ID,
        role="push",
        organization_id=ORG_ID,
        requested_duration_hours=4,
    )

    def _create(
        *,
        verified_actor_id,
        identity,
        organization_id,
        repository_id,
        role,
        requested_duration_hours,
        justification,
        inputs,
        now,
        requester_email,
        requester_slack_user_id=None,
    ):
        """A double with the REAL authority signature, so an extra kwarg RAISES.

        A bare ``MagicMock`` accepts any keyword at all, which is the "a mock
        that ignores its arguments cannot pin WHICH argument it was called with"
        mechanism -- it let a ``**fields`` splat mutant survive every test in
        this file, because the mock happily swallowed the six principal claims
        the splat forwarded. ``authority.create_request`` accepts exactly these
        TEN keywords (``requester_email`` added by the requester-email fix
        round -- see ``authority.create_request``'s own fail-closed guard);
        anything else is a TypeError in production, so the double must be a
        TypeError here too.
        """
        del (
            verified_actor_id,
            identity,
            organization_id,
            repository_id,
            role,
            requested_duration_hours,
            justification,
            inputs,
            now,
            requester_email,
            requester_slack_user_id,
        )
        return record

    defaults = {
        "resolve_identity": MagicMock(side_effect=_resolve),
        "read_catalog": MagicMock(return_value=_Snapshot([_Repo()])),
        "load_inputs": MagicMock(return_value=MagicMock()),
        "create_request": MagicMock(side_effect=_create),
        "post_confirmation": MagicMock(),
        "read_entitlement": MagicMock(
            return_value=handler.EntitlementView(baseline=_absent_baseline(), grants=(), state=None)
        ),
        "read_prior": MagicMock(),
        "organization_id": ORG_ID,
        "organizations": OrganizationConfig((GitHubOrganization(ORG_ID, "acmesecurity"),)),
        "now": datetime.now(UTC),
        "repository_record": MagicMock(return_value=_Repo()),
    }
    defaults.update(overrides)
    return handler.Deps(**defaults)


# ---------------------------------------------------------------------------
# 1. The route exists in the WEB half of the boundary
# ---------------------------------------------------------------------------


def test_a_github_console_path_is_recognised_by_the_web_router():
    """The predicate itself, independent of any handler.

    Both directions, because a predicate that answered True for everything
    would satisfy the positive half alone -- and would route every web request
    including /v1/health into the GitHub handler.
    """
    from src.security.web_github import is_github_web_path

    assert is_github_web_path("/v1/github/requests") is True
    assert is_github_web_path("/v1/github/repositories") is True
    assert is_github_web_path("/v1/github/access") is True

    for other in ("/v1/requests", "/v1/grants", "/v1/health", "/oauth/token", "/scim/v2/Users", "/mcp", "/"):
        assert is_github_web_path(other) is False, other


def test_the_github_predicate_matches_a_percent_encoded_spelling():
    """Normalised, following the precedent ``is_oauth_path`` and ``is_scim_path``
    both set in this surface.

    An encoded spelling that slipped past this test would be FORWARDED to the
    general API Lambda -- which holds no GitHub grant and whose core refuses the
    provider -- so the caller would get a policy violation instead of a route.
    """
    from src.security.web_github import is_github_web_path

    assert is_github_web_path("/v1/git%68ub/requests") is True
    assert is_github_web_path("/v1/github/requests/") is True


def test_a_github_request_is_served_in_the_boundary_and_never_forwarded(asserted_human, no_forwarding, monkeypatch):
    """PROPERTY 1. The forwarding seam is asserted EMPTY.

    Asserting only on the response would pass against a handler that forwarded
    and returned the forwarded 200 -- and forwarding is the specific failure
    that would land a github request at the general API Lambda, whose terraform
    pin forbids it carrying a GITHUB_* variable at all.

    Q3 (spec §0, §12, accepted 2026-09-24): with intake OPEN (this fixture's
    default), the create route now refuses with 409
    ``github_confirm_in_slack`` -- there is no web confirm design yet, so a
    console-created request would be inert by construction (no confirm DM,
    no confirmation-kind coordinate, unreachable through SUBMIT). This was a
    201 before Q3; see ``test_create_from_email_boundary_skips_the_slack_
    lookup_entirely`` and its neighbors below for the identity-source
    properties this route used to prove, still true of
    ``create_from_email_boundary`` itself -- the parked function this route no
    longer calls (§12: "without Q3, web intents are inert").
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert no_forwarding == [], "a github request must never reach the general API Lambda"
    assert response["statusCode"] == 409, response
    assert json.loads(response["body"])["code"] == "github_confirm_in_slack", response
    assert reached == [], "Q3 refuses before any authority dep is built -- nothing web_boundary_deps() wires may run"


def test_the_web_create_refusal_says_requests_are_made_in_slack(asserted_human, no_forwarding):
    """The 409 keeps its code, but its text must not promise a "confirm" step:
    a GitHub request is created and submitted in Slack, with nothing to confirm."""
    from src import app_identity_boundary as boundary
    from src.security.web_github import GITHUB_CONFIRM_IN_SLACK_MESSAGE

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 409, response
    assert json.loads(response["body"])["message"] == GITHUB_CONFIRM_IN_SLACK_MESSAGE
    assert "confirmed" not in response["body"]


def test_a_non_github_web_request_is_still_forwarded(asserted_human, no_forwarding):
    """THE CONTROL, and it is not optional.

    A test that only proved github is NOT forwarded would pass against a
    boundary that forwarded NOTHING -- which would break every AWS, Tencent and
    Alicloud console screen in production. This is the other direction.
    """
    from src import app_identity_boundary as boundary

    boundary.handle_web_request(_web_event(path="/v1/requests", body=b'{"provider":"aws"}'))

    assert len(no_forwarding) == 1, "the existing web surface must keep forwarding"


# ---------------------------------------------------------------------------
# 2. The identity comes from the ASSERTION, never the body
#
# Q3 (accepted 2026-09-24) moved this property off the ROUTE: the create route
# refuses every request before building any deps or reading any identity (see
# test_a_github_request_is_served_in_the_boundary_and_never_forwarded above),
# so there is no longer a route-level call to assert resolve_identity/
# create_request against. The property itself did not go away -- it moved to
# the function the route used to call and no longer does:
# create_from_email_boundary is still the one place a web-originated intent's
# actor is decided, and it is still proven directly, with the same
# alice/malice pairing, by:
#   - test_create_from_email_boundary_skips_the_slack_lookup_entirely (the
#     asserted email reaches resolve_identity, not a body claim)
#   - test_the_web_seam_discards_every_principal_shaped_body_key (six
#     body-supplied principal spellings, none reach the authority write)
#   - test_the_two_identity_resolvers_are_not_interchangeable
# All three are below, unchanged by Q3 -- they call the function, not the
# route, and Q3 explicitly leaves create_from_email_boundary intact as the
# parked path (spec §12).
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 3. The email-keyed seam
# ---------------------------------------------------------------------------


def test_create_from_email_boundary_skips_the_slack_lookup_entirely(monkeypatch):
    """The resolver underneath is ALREADY email-keyed, so the web variant
    passes the asserted email straight to it.

    Pinned by the resolver double's SIGNATURE: it accepts ``corporate_identity``
    and nothing else, so a variant that tried the Slack path -- looking an email
    up from a ``slack_user_id`` -- raises ``TypeError`` here rather than quietly
    doing a lookup the web surface has no user id for.
    """
    from src.handlers import github_jit as handler

    seen: dict = {}

    def _resolve(*, corporate_identity, organization_id, surface):
        seen["email"] = corporate_identity
        return _identity(corporate_identity)

    deps = _web_deps(resolve_identity=_resolve)

    handler.create_from_email_boundary(
        fields={
            "organization_id": ORG_ID,
            "repository_id": REPO_ID,
            "role": "push",
            "justification": "Shipping",
            "requested_duration_hours": 4,
            # The claim, ignored.
            "slack_user_id": "U0MALICE",
        },
        verified_email=ASSERTED_EMAIL,
        surface="web",
        shown_subject=None,
        requester_slack_user_id=None,
        deps=deps,
        now=datetime.now(UTC),
        deadline=None,
    )

    assert seen["email"] == ASSERTED_EMAIL


def test_create_from_email_boundary_refuses_a_blank_verified_email():
    """The asserted email is the ONLY principal on this path, so an empty one
    is not a degraded mode -- it is a request with no requester.

    Raises rather than returning: a ``None`` a caller forgot to check would
    present an anonymous request as a created one.
    """
    from src.handlers import github_jit as handler

    for blank in ("", "   ", None):
        with pytest.raises(handler.IdentityUnresolved):
            handler.create_from_email_boundary(
                fields={"organization_id": ORG_ID, "repository_id": REPO_ID, "role": "push", "justification": "x"},
                verified_email=blank,
                surface="web",
                shown_subject=None,
                requester_slack_user_id=None,
                deps=_web_deps(),
                now=datetime.now(UTC),
                deadline=None,
            )


def test_the_web_variant_raises_the_same_preflight_refusals_as_the_slack_one(monkeypatch):
    """The three pre-submission states are shared, not re-derived.

    ``preflight`` decides; the two surfaces differ only in how they report. A
    web variant that skipped preflight would let a requester create a grant on
    an UNRESOLVED baseline -- the collapse ``DirectBaseline`` exists to prevent.
    """
    from src.github_jit.models import DirectBaseline

    from src.handlers import github_jit as handler

    unknown = DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=datetime.now(UTC),
        evidence_ref=None,
        reason="permission_sources_unavailable",
    )
    deps = _web_deps(
        read_entitlement=MagicMock(return_value=handler.EntitlementView(baseline=unknown, grants=(), state=None))
    )

    with pytest.raises(handler.PreflightRefused) as refused:
        handler.create_from_email_boundary(
            fields={
                "organization_id": ORG_ID,
                "repository_id": REPO_ID,
                "role": "push",
                "justification": "Shipping",
            },
            verified_email=ASSERTED_EMAIL,
            surface="web",
            shown_subject=None,
            requester_slack_user_id=None,
            deps=deps,
            now=datetime.now(UTC),
            deadline=None,
        )

    assert refused.value.refusal.reason == "baseline_unresolved"
    # The message must never say "no access": UNKNOWN is the unresolved arm of
    # the tri-state, and rendering it as a known absence is the exact collapse.
    assert "no access" not in refused.value.refusal.message.casefold()
    deps.create_request.assert_not_called()


def test_the_web_variant_does_not_post_a_slack_confirmation(monkeypatch):
    """ITEM 5, DECIDED: the confirmation is RETURNED, not delivered.

    A browser has no channel to post back to. The Slack path's
    ``post_confirmation`` targets a DM channel keyed by Slack user id, which a
    web request does not have -- calling it with an email would either fail at
    the gateway or DM a channel named after an address. So the web deps bind
    ``post_confirmation=None`` and the state travels in the response the console
    is already awaiting.
    """
    from src.handlers import github_jit as handler

    deps = _web_deps(post_confirmation=None)

    result = handler.create_from_email_boundary(
        fields={
            "organization_id": ORG_ID,
            "repository_id": REPO_ID,
            "role": "push",
            "justification": "Shipping",
        },
        verified_email=ASSERTED_EMAIL,
        surface="web",
        shown_subject=None,
        requester_slack_user_id=None,
        deps=deps,
        now=datetime.now(UTC),
        deadline=None,
    )

    # The snapshot the console renders from, returned synchronously.
    assert result.intent.intent_id == "intent-1"
    assert result.intent.repository_id == REPO_ID
    assert result.intent.role == "push"


# ---------------------------------------------------------------------------
# 4. NO NEW EVIDENCE PATH
# ---------------------------------------------------------------------------


def test_an_unauthenticated_github_request_reaches_no_github_handler(monkeypatch, no_forwarding):
    """The console's verified identity is the boundary-minted assertion and
    NOTHING else. No credential means no assertion means no principal.

    Asserted against the DEPS SEAM, not only the status code: a 401 could also
    be produced after a handler had already read the catalog or resolved an
    identity, and "the handler ran and then refused" is a different (weaker)
    property than "the handler was never reached".
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(bearer=None, body=_submit_body()))

    assert response["statusCode"] == 401, response
    assert reached == [], "an unauthenticated caller must not reach the github deps at all"
    assert no_forwarding == [], "nor may it be forwarded to the general API"


def test_a_machine_credential_cannot_request_github(monkeypatch, no_forwarding):
    """An api key is a credential, not a person.

    ``classify_credential`` routes ``cab_``/``scim_`` down the machine path,
    which attaches NO assertion -- so there is no email to resolve. Refused at
    the boundary rather than forwarded, because forwarding would hand a machine
    caller to the general API's own github guard and make that guard the only
    thing standing between an API key and a repository grant.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(bearer="Bearer cab_abc_def", body=_submit_body()))

    assert response["statusCode"] == 403, response
    assert reached == []
    assert no_forwarding == []


def test_a_non_first_party_human_cannot_request_github(monkeypatch, no_forwarding):
    """A DCR/MCP client authenticates as an ``oauth_user`` but is an agent
    runtime, not a person in the console.

    The rule is POSITIVE -- only a first-party, non-agent human -- matching
    ``write_requests._require_github_human`` rather than denylisting the
    principal shapes known today. And it is enforced HERE, at the boundary,
    because this is the door that reaches the authority.
    """
    from src.security import web_ingress

    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler
    from tests.support.web_assertions import minting

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(
            web_ingress,
            "authenticate_human",
            lambda credential: minter.identity(email=ASSERTED_EMAIL, first_party=False),
        )
        response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 403, response
    assert reached == []


def test_an_agent_context_human_cannot_request_github(monkeypatch, no_forwarding):
    """The SECOND conjunct of the positive rule, mutated separately.

    ``first_party`` and ``agent_context`` are independent fields, so a guard
    testing only one would pass the test above. An agent-marked token is a
    self-grant hole this repo has already closed once on the AWS side.
    """
    from src.security import web_ingress

    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler
    from tests.support.web_assertions import minting

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    with minting() as minter:
        monkeypatch.setattr(boundary, "_get_web_signer", lambda: minter.signer)
        monkeypatch.setattr(
            web_ingress,
            "authenticate_human",
            lambda credential: minter.identity(email=ASSERTED_EMAIL, agent_context=True),
        )
        response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 403, response
    assert reached == []


# ---------------------------------------------------------------------------
# 5. The general refusal is UNTOUCHED
# ---------------------------------------------------------------------------


def test_the_general_create_path_still_refuses_github_permanently():
    """``core.requests.create_request`` refuses github as its FIRST act, and
    that refusal "is the boundary itself... must stay after GitHub is fully
    live".

    Pinned here as well as in tests/api because Task 23b adds a SECOND door,
    and the failure mode of a second door is someone later deciding the first
    one may as well be opened too.
    """
    from src.core.errors import PolicyViolation
    from src.core.requests import create_request

    for spelling in ("github", "GitHub", "  GITHUB  "):
        with pytest.raises(PolicyViolation):
            create_request(
                provider=spelling,
                account_id="whatever",
                role="push",
                justification="x",
                requester_email=ASSERTED_EMAIL,
                source="web",
                idempotency_token="tok-1",
            )


def test_the_web_github_door_does_not_call_the_general_create_request(monkeypatch, asserted_human, no_forwarding):
    """The new door reaches the AUTHORITY, not the general request table --
    and, since Q3, reaches NEITHER on the create route (it refuses before any
    dep is touched).

    Task 21's design rests on github rows never entering the general table, so
    ``core.requests.create_request`` is patched to explode: reaching it at all is
    the failure. Before Q3 this also asserted the authority WAS called
    (``deps.create_request.assert_called_once()``); Q3 removed that call from
    the route entirely, so the assertion here is now that the route reaches
    NEITHER write path -- still proving what this test exists to prove
    (general-table isolation), against the route's current, honest behavior.
    ``test_the_web_seam_discards_every_principal_shaped_body_key`` still
    proves the authority write itself never reaches the general table's
    shape, directly against ``create_from_email_boundary``.
    """
    from src import app_identity_boundary as boundary
    from src.core import requests as core_requests
    from src.handlers import github_jit as handler

    def _explode(**kwargs):
        raise AssertionError(f"the general request table was written: {kwargs}")

    monkeypatch.setattr(core_requests, "create_request", _explode)
    deps = _web_deps()
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 409
    deps.create_request.assert_not_called()


# ---------------------------------------------------------------------------
# 6. The catalog read (item 3)
# ---------------------------------------------------------------------------


def test_the_repository_catalog_is_served_from_the_verified_snapshot(asserted_human, no_forwarding, monkeypatch):
    """ITEM 3. The console's repository picker gets CATALOG values.

    Names come from the published snapshot, so a link the console builds is a
    link to a repository the catalog says exists -- never a string the caller
    supplied.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    deps = _web_deps(
        read_catalog=MagicMock(
            return_value=_Snapshot([_Repo(), _Repo("512400002", "acme-security/api", writable=False)])
        )
    )
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    response = boundary.handle_web_request(_web_event(method="GET", path="/v1/github/repositories", body=b""))

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    names = {item["name"] for item in body["items"]}
    assert names == {REPO_NAME, "acme-security/api"}


def test_the_catalog_marks_unwritable_repositories_rather_than_hiding_them(asserted_human, no_forwarding, monkeypatch):
    """``writable`` is carried through, not filtered on.

    A collaborator permission cannot be applied to an archived or unwritable
    repository, so presenting one as requestable produces a grant that fails at
    the provider -- but DROPPING it silently tells a requester the repository
    does not exist. The catalog record marks it explicitly for that reason and
    the route must preserve the distinction.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    deps = _web_deps(
        read_catalog=MagicMock(
            return_value=_Snapshot([_Repo("512400002", "acme-security/api", writable=False, archived=True)])
        )
    )
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    body = json.loads(
        boundary.handle_web_request(_web_event(method="GET", path="/v1/github/repositories", body=b""))["body"]
    )

    assert len(body["items"]) == 1
    assert body["items"][0]["writable"] is False
    assert body["items"][0]["archived"] is True


def test_an_unpublished_catalog_is_a_distinct_state_from_an_empty_one(asserted_human, no_forwarding, monkeypatch):
    """``read_catalog_snapshot`` RAISES ``LookupError`` rather than returning an
    empty snapshot, because "no catalog published yet" is a rollout gate and
    "the catalog is empty" is a legitimate picker state.

    Flattening the two here would undo that: the console would render "no
    repositories" for an un-synced deployment and an operator would look for
    missing repositories rather than a missing sync.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    deps = _web_deps(read_catalog=MagicMock(side_effect=LookupError("no catalog snapshot has been published")))
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    response = boundary.handle_web_request(_web_event(method="GET", path="/v1/github/repositories", body=b""))

    assert response["statusCode"] == 503, response
    assert json.loads(response["body"])["code"] == "github_catalog_unavailable"


# ---------------------------------------------------------------------------
# 7. The projection read (item 4)
# ---------------------------------------------------------------------------


def test_the_access_route_projects_authority_state_for_the_asserted_user(asserted_human, no_forwarding, monkeypatch):
    """ITEM 4. The console's GitHub state comes from the AUTHORITY projection.

    ``projection_from_operation`` takes authority enums, so a caller holding
    only a public status string cannot construct one -- which is what keeps this
    route from laundering a mutable row into an authority-shaped answer.
    """
    from src.github_jit.models import OperationLifecycleState

    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    deps = _web_deps(
        read_entitlement=MagicMock(
            return_value=handler.EntitlementView(
                baseline=_absent_baseline(),
                grants=(),
                state=OperationLifecycleState.ACTIVE,
            )
        ),
    )
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    event = _web_event(method="GET", path="/v1/github/access", body=b"")
    event["rawQueryString"] = f"repository_id={REPO_ID}"
    response = boundary.handle_web_request(event)

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    assert body["repository_id"] == REPO_ID
    assert body["github_login"] == GITHUB_LOGIN
    # The entitlement key was built from the RESOLVED identity's github user id,
    # never from a query parameter -- a caller chooses the repository, not whose
    # access is read.
    assert deps.read_entitlement.call_args.kwargs["github_user_id"] == GITHUB_USER_ID
    assert deps.resolve_identity.call_args.kwargs["corporate_identity"] == ASSERTED_EMAIL
    # The PUBLIC word, not the raw authority enum value.
    assert body["operation_status"] not in (None, OperationLifecycleState.ACTIVE.value)


def test_the_projection_never_reports_an_unknown_baseline_as_no_access(monkeypatch):
    """The tri-state must survive the last step.

    ``baseline_display`` gives UNKNOWN a word of its own precisely because the
    only other honest rendering of an unresolved baseline is an empty role,
    which is byte-identical to a known absence. A route that collapsed them
    would announce "you have no direct access" about a repository where the
    baseline could not be read at all.
    """
    from src.github_jit.models import DirectBaseline
    from src.security.web_github import baseline_payload

    unknown = DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=datetime.now(UTC),
        evidence_ref=None,
        reason="permission_sources_unavailable",
    )
    absent = DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=datetime.now(UTC),
        evidence_ref="probe:absent",
    )

    unknown_payload = baseline_payload(unknown)
    absent_payload = baseline_payload(absent)

    assert unknown_payload["known"] is False
    assert absent_payload["known"] is True
    # The two must be DISTINGUISHABLE on the wire, not merely differently
    # labelled internally.
    assert unknown_payload != absent_payload
    assert "no access" not in json.dumps(unknown_payload).casefold()


def test_a_verified_projection_requires_both_conjuncts(monkeypatch):
    """``verified`` needs an ACTIVE state AND an OBSERVED_SUCCESS outcome.

    Mutated in BOTH directions below because the two are independently
    load-bearing, and the dangerous one is dropping the outcome: a ``granted``
    row whose provider call was never confirmed would be announced as live
    access by a bare state check.
    """
    from src.github_jit.models import OperationLifecycleState, ProviderOutcome
    from src.github_jit.projection import projection_from_operation

    def _build(state, outcome):
        return projection_from_operation(
            entitlement_key=f"{ORG_ID}/{REPO_ID}/{GITHUB_USER_ID}",
            state=state,
            outcome=outcome,
            manual_review=False,
            repository_id=REPO_ID,
            role="push",
            expires_at=None,
        )

    assert _build(OperationLifecycleState.ACTIVE, ProviderOutcome.OBSERVED_SUCCESS).verified is True
    assert _build(OperationLifecycleState.GRANT_PENDING, ProviderOutcome.OBSERVED_SUCCESS).verified is False
    assert _build(OperationLifecycleState.ACTIVE, ProviderOutcome.UNKNOWN).verified is False


# ---------------------------------------------------------------------------
# 8. Two properties whose docstrings claim more than the flow alone proves
# ---------------------------------------------------------------------------
#
# BOTH TESTS WERE ADDED BECAUSE A MUTANT SURVIVED. Neither property is
# observable from the request flow: no production caller reads a principal
# claim, and no production caller passes ``slack_user_id`` to the web resolver,
# so deleting either guard changed no behaviour any other test in this file
# could see. But both guards are described in a docstring as load-bearing --
# and "a comment naming a distinction the code does not act on" is the vacuity
# mechanism this build has hit six times. When a docstring says something is
# load-bearing, that sentence is a test specification.


def test_the_web_seam_discards_every_principal_shaped_body_key():
    """TWO REDUNDANT GUARDS, AND THE MUTATION RESULT STATED HONESTLY.

    A body-supplied principal is blocked TWICE over, independently:

    1. ``create_from_email_boundary`` filters ``_PRINCIPAL_CLAIM_KEYS`` out of
       ``fields`` before doing anything with it.
    2. It then names every argument to ``deps.create_request`` EXPLICITLY and
       never splats ``fields``, so an unlisted key has no path to the write.

    MUTATING EITHER ONE ALONE LEAVES THIS TEST GREEN, and that is a property of
    the code rather than a hole in the test: with guard 2 intact the filter is
    unobservable, and with guard 1 intact a splat forwards nothing to forward.
    Mutating BOTH TOGETHER fails this test and
    ``test_create_from_email_boundary_skips_the_slack_lookup_entirely`` -- verified
    -- because the ``create_request`` double carries the REAL authority signature
    and raises ``TypeError`` on an extra keyword, exactly as production would.

    Recorded this way rather than claiming a kill, because "a mutant survived so
    I added a test" is worthless if the test does not actually kill it. What is
    genuinely pinned: no body-supplied principal claim, under any of six
    spellings, reaches the authority write -- and it takes the removal of both
    guards, not either, to break that.
    """
    from src.handlers import github_jit as handler

    deps = _web_deps(post_confirmation=None)

    handler.create_from_email_boundary(
        fields={
            "organization_id": ORG_ID,
            "repository_id": REPO_ID,
            "role": "push",
            "justification": "Shipping",
            # Every spelling a body might use to name someone else.
            "slack_user_id": "U0MALICE",
            "requester_email": BODY_EMAIL,
            "email": BODY_EMAIL,
            "actor_id": "U0MALICE",
            "on_behalf_of": BODY_EMAIL,
            "github_user_id": "MDQ6VXNlcjk5OQ==",
        },
        verified_email=ASSERTED_EMAIL,
        surface="web",
        shown_subject=None,
        requester_slack_user_id=None,
        deps=deps,
        now=datetime.now(UTC),
        deadline=None,
    )

    handed = json.dumps(deps.create_request.call_args.kwargs, default=str)
    for claim in ("U0MALICE", BODY_EMAIL, "MDQ6VXNlcjk5OQ=="):
        assert claim not in handed, f"a body-supplied principal claim reached the authority: {claim}"


def test_the_two_identity_resolvers_are_not_interchangeable():
    """MUTANT: the web resolver widened to accept ``slack_user_id`` too. IT SURVIVED.

    It survived because no production caller passes that keyword -- so the
    narrow signature changed no observable behaviour. But the narrowness IS the
    documented property: the web resolver's docstring says a caller handing it
    the Slack path's argument must raise ``TypeError`` rather than quietly
    resolving something, and the same reasoning makes
    ``resolve_identity_from_snapshot`` and ``resolve_identity_fresh`` return
    different types so the picker's answer cannot be substituted for the
    create-time one.

    Pinned from the AST rather than by calling it, so the pin describes the
    SIGNATURE -- calling it with a bad keyword would also raise if the body
    happened to fail for an unrelated reason.
    """
    import ast
    import inspect

    from src.handlers import github_jit as handler

    tree = ast.parse(inspect.getsource(handler._web_identity_resolver))
    resolve = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "resolve")

    positional = [arg.arg for arg in resolve.args.args]
    keyword_only = [arg.arg for arg in resolve.args.kwonlyargs]

    assert positional == [], "the web resolver must take no positional argument"
    assert keyword_only == ["corporate_identity", "organization_id", "surface"], (
        f"the web resolver's keywords are {keyword_only}; it must accept "
        "corporate_identity and the organization and NOTHING else. Accepting slack_user_id would make it "
        "silently substitutable for the Slack resolver, which reads a Slack profile "
        "the web surface does not have."
    )
    assert resolve.args.vararg is None and resolve.args.kwarg is None, (
        "*args/**kwargs would re-admit every keyword the explicit signature excludes"
    )


def test_the_slack_resolver_is_still_slack_keyed():
    """THE CONTROL for the test above.

    A pin on the web resolver's signature would pass just as happily if the
    SLACK resolver had also been narrowed to ``corporate_identity`` -- which
    would break every Slack GitHub submission, since a Slack assertion carries a
    user id and no email. This pins that the two really are different doors.
    """
    import ast
    import inspect

    from src.handlers import github_jit as handler

    tree = ast.parse(inspect.getsource(handler._production_identity_resolver))
    resolve = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "resolve")

    assert [arg.arg for arg in resolve.args.kwonlyargs] == ["slack_user_id", "organization_id"], (
        "the Slack resolver must stay keyed on slack_user_id -- a Slack assertion carries a user id, not an email"
    )


# ---------------------------------------------------------------------------
# 9. THE INTAKE KILL SWITCH (fix round 1)
# ---------------------------------------------------------------------------
#
# WHY THIS SECTION EXISTS. ``FLAG_GITHUB_JIT_ACCEPT_REQUESTS`` was set by terraform
# and read NOWHERE in ``src/`` -- a dead kill switch. Terraform pinned that the
# variable reached the boundary's ENVIRONMENT, which is a different claim from
# "anything consumes it", and that gap is how an operator flips a switch during
# an incident, sees no error, and believes intake has stopped.
#
# THE PROPERTY THAT MAKES A KILL SWITCH SAFE rather than a way to strand live
# access: disabling INTAKE must not disable CLEANUP. Task 24's brief calls that
# the single most important functional requirement, and the terraform variable's
# own description says the same. So the tests below vary ONE flag at a time --
# a test that moved two flags together would pin neither.
#
# IT FAILS CLOSED. The terraform default is ``false``, so an UNSET variable must
# mean "accept nothing", not "accept everything". A permissive default would make
# every deployment that forgot the variable an open intake path, which is the
# failure mode this switch exists to prevent.


def _slack_fields() -> dict:
    """The parsed fields a Slack github view_submission yields."""
    return {
        "slack_user_id": "U01ABCDEFGH",
        "organization_id": ORG_ID,
        "repository_id": REPO_ID,
        "role": "push",
        "justification": "Shipping",
        "requested_duration_hours": 4,
    }


def _accepting(monkeypatch, value):
    """Set (or unset) the intake flag as the Lambda environment would."""
    if value is None:
        monkeypatch.delenv(env_var_name("github_jit.accept_requests"), raising=False)
    else:
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), value)


def test_the_intake_flag_is_read_from_the_environment_and_fails_closed(monkeypatch):
    """Every falsey and unset spelling refuses; only an explicit true accepts.

    ``true`` is matched EXACTLY after stripping, since Plan 4 Task 11 routed
    this reader through src.core.flags.is_enabled: terraform emits
    ``tostring(true)`` -> ``"true"`` and one parser now serves all five flags,
    so ``"True"`` and ``"TRUE"`` refuse where they used to accept. Anything
    else -- including the empty string, ``"1"``, and a MISSING variable -- is a
    refusal: an allowlist of one accepting spelling cannot be widened by
    accident, whereas a denylist of known-false spellings admits every new typo
    as permission.
    """
    from src.security.web_github import accepting_requests

    for accepted in ("true", " true ", "true\n"):
        _accepting(monkeypatch, accepted)
        assert accepting_requests() is True, accepted

    for refused in ("false", "FALSE", "", "0", "1", "yes", "no", "maybe", "True", "TRUE"):
        _accepting(monkeypatch, refused)
        assert accepting_requests() is False, refused

    # THE UNSET CASE, which is the terraform default and therefore the one a
    # forgotten variable produces.
    _accepting(monkeypatch, None)
    assert accepting_requests() is False, "an unset intake flag must refuse, not accept"


def test_the_web_intake_path_refuses_when_the_flag_is_off(asserted_human, no_forwarding, monkeypatch):
    """WEB INTAKE, gated. Asserted against the DEPS SEAM, not only the status.

    A 503 could also be produced after the handler had already resolved an
    identity and written an intent, and "it refused afterwards" is a different
    and much weaker property than "no authority write was attempted". So the
    deps factory records whether it was reached at all.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    _accepting(monkeypatch, "false")
    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 503, response
    assert json.loads(response["body"])["code"] == "github_intake_paused"
    assert reached == [], "intake was paused, so no authority deps may be built"
    assert no_forwarding == [], "nor may a paused request be forwarded to the general API"


def test_the_web_intake_path_no_longer_reaches_201_when_the_flag_is_on(asserted_human, no_forwarding, monkeypatch):
    """THE CONTROL, and it is not optional -- UPDATED FOR Q3.

    Before Q3 this was "intake open -> 201", and it existed so the test above
    could not be satisfied by a route that refused everything regardless of
    the flag. Q3 (accepted 2026-09-24) means the create route no longer
    reaches 201 AT ALL: with intake open it now falls through to the SECOND
    refusal, 409 ``github_confirm_in_slack``, rather than the first, 503
    ``github_intake_paused``. The control this test exists to be is now "one
    variable changes WHICH refusal code comes back, not whether the request
    is refused" -- proven by asserting the CODE, not just the status, so a
    route that returned 409 unconditionally (intake check deleted entirely)
    would not silently pass this test even though both tests would show a
    4xx/5xx pair.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    _accepting(monkeypatch, "true")
    deps = _web_deps()
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 409, response
    assert json.loads(response["body"])["code"] == "github_confirm_in_slack"
    deps.create_request.assert_not_called()


def test_q3_refuses_before_parsing_a_garbage_body(asserted_human, no_forwarding, monkeypatch):
    """ORDERING PIN 1: Q3's refusal comes before the body is ever parsed.

    A malformed body (not even JSON) must get the SAME 409
    ``github_confirm_in_slack`` as a well-formed one -- not a 400
    ``invalid_request`` from a parser that ran first. Proves "immediately
    after the intake check, before parsing" as a tested property rather than
    a comment.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(body=b"not json at all {{{"))

    assert response["statusCode"] == 409, response
    assert json.loads(response["body"])["code"] == "github_confirm_in_slack"
    assert reached == []


def test_intake_paused_still_wins_over_q3_on_a_garbage_body(asserted_human, no_forwarding, monkeypatch):
    """ORDERING PIN 2, the mirror: with intake OFF, a garbage body still gets
    503 ``github_intake_paused`` -- not Q3's 409. Proves the intake check
    genuinely runs FIRST rather than the two refusals being unordered (a
    route that checked Q3 before intake would also pass
    ``test_the_web_intake_path_refuses_when_the_flag_is_off`` above, since
    that test sends a well-formed body and either refusal is a plausible
    response to it; a garbage body is what makes the order observable,
    because parsing never runs on the Q3 path).
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    _accepting(monkeypatch, "false")
    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)

    response = boundary.handle_web_request(_web_event(body=b"not json at all {{{"))

    assert response["statusCode"] == 503, response
    assert json.loads(response["body"])["code"] == "github_intake_paused"
    assert reached == []


def test_the_paused_flag_does_not_block_the_github_READ_routes(asserted_human, no_forwarding, monkeypatch):
    """PAUSING INTAKE MUST NOT BLIND THE CONSOLE.

    An operator who pauses intake during an incident still needs to SEE what is
    outstanding -- which repositories exist and what access a person currently
    holds. Gating the reads on the intake flag would turn a "stop new requests"
    switch into a "stop looking at the problem" switch, and it is the same
    conflation the terraform variable's description warns about for cleanup.

    So the gate is on the CREATE route only, and this pins that both read
    routes still answer with intake off.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    _accepting(monkeypatch, "false")
    deps = _web_deps()
    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)

    repos = boundary.handle_web_request(_web_event(method="GET", path="/v1/github/repositories", body=b""))
    assert repos["statusCode"] == 200, repos

    access = _web_event(method="GET", path="/v1/github/access", body=b"")
    access["rawQueryString"] = f"repository_id={REPO_ID}"
    assert boundary.handle_web_request(access)["statusCode"] == 200


def test_the_slack_intake_path_refuses_when_the_flag_is_off(monkeypatch):
    """SLACK INTAKE, gated by the SAME flag and the same predicate.

    Both surfaces or neither: a switch that stopped web intake while Slack kept
    creating requests would be worse than no switch, because an operator would
    believe intake had stopped. The refusal is a MODAL ``response_action: "update"``
    (never ``response_type: "ephemeral"`` -- Slack rejects that shape for a
    ``view_submission`` and shows a generic connection error instead; see
    ``_modal_refusal`` in ``src/app_identity_boundary.py``), so the requester is
    told, rather than the modal failing silently.
    """
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    _accepting(monkeypatch, "false")
    reached: list = []
    monkeypatch.setattr(handler, "boundary_deps", lambda **_: reached.append(True) or _web_deps(), raising=False)
    # A WELL-FORMED payload, so the ONLY thing that can produce a refusal here
    # is the gate. Left unparseable, this test would pass against no gate at
    # all -- the malformed-payload branch returns a refusal too.
    monkeypatch.setattr(boundary, "_submission_document", lambda event: {"ok": True})
    monkeypatch.setattr(handler, "parse_submission", lambda body: dict(_slack_fields()))

    assertion = MagicMock(actor_id="U01ABCDEFGH", is_github_jit=True)
    response = boundary.handle_github_jit_submission({"body": "", "headers": {}}, assertion)

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    assert body["response_action"] == "update"
    assert "response_type" not in body
    text = body["view"]["blocks"][0]["text"]["text"]
    assert "paused" in text.casefold(), text
    assert reached == [], "intake was paused, so no authority deps may be built"


def test_the_slack_intake_path_accepts_when_the_flag_is_on(monkeypatch):
    """THE SLACK CONTROL. One variable different from the test above.

    Runs on the shared submit backend (real stores, the real authority): the
    handler claims, creates and commits, so a stubbed creator no longer
    reaches the end of it.
    """
    from tests.security.test_github_submit_on_create import created_intent_ids, open_backend, signed_submit

    with open_backend(monkeypatch) as backend:
        _accepting(monkeypatch, "true")

        response = signed_submit()

        assert len(created_intent_ids(backend)) == 1, "intake was open, so the authority creator must have run"
        # An empty 200 closes the modal -- NOT an ephemeral refusal.
        assert response["statusCode"] == 200
        assert response["body"] == "", response


def test_pausing_intake_does_not_touch_the_decision_path(monkeypatch):
    """APPROVE AND DENY MUST KEEP WORKING WITH INTAKE OFF.

    A request already in flight when the switch was flipped must still be
    decidable -- and a DENY is itself a cleanup action. If the decision path read
    the intake flag, pausing intake would freeze every pending request in place:
    unapprovable, undeniable, and (once approved earlier) on its way to an expiry
    nobody can bring forward. That is the stranding the two-flag design exists to
    prevent, arrived at through the wrong door.

    Pinned from the SOURCE of the decision handler rather than by driving it,
    because the property is "this code does not consult that flag" -- a
    behavioural test would pass against a handler that read the flag and happened
    to ignore its value.
    """
    import inspect

    from src import app_identity_boundary as boundary

    for function in (
        boundary.handle_github_jit_interaction,
        boundary._get_decision_stores,
    ):
        source = inspect.getsource(function)
        assert "ACCEPT_REQUESTS" not in source, (
            f"{function.__name__} consults the intake kill switch. Pausing intake must "
            "leave every in-flight request decidable -- a deny is a cleanup action."
        )
        assert "accepting_requests" not in source, function.__name__


def test_only_intake_and_its_slack_picker_consult_the_predicate():
    """THE BLAST RADIUS OF THE SWITCH, pinned by enumeration.

    The whole safety argument is that this flag gates INTAKE AND NOTHING ELSE.
    That argument is only as good as the set of places consulting it, so the set
    is derived from the source rather than asserted about one function at a time
    -- a per-function test stays green when a later task adds a consumer
    somewhere new, which is precisely how a flag's scope creeps.

    The revoke worker, revoke broker, reconciliation sweep, expiry scheduling and
    catalog sync must appear NOWHERE in this list.
    """
    import pathlib

    root = pathlib.Path(boundary_module_root())
    consumers = sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*.py")
        if "ACCEPT_REQUESTS" in path.read_text() or "accepting_requests" in path.read_text()
    )

    # The Slack picker hides GitHub when intake is paused. Cleanup must stay active.
    assert consumers == [
        "app_identity_boundary.py",
        "core/flags.py",
        "handlers/commands.py",
        "security/web_github.py",
    ], (
        f"the intake flag is consulted in {consumers}. It must gate intake ONLY: "
        "the revoke lane, reconciliation sweep and expiry scheduling never read it, "
        "or pausing intake would end cleanup for grants already outstanding."
    )


def boundary_module_root() -> str:
    """The ``src/`` directory, located from the package rather than hardcoded."""
    import pathlib

    import src

    return str(pathlib.Path(src.__file__).parent)


# ---------------------------------------------------------------------------
# 9. A POLICY REFUSAL ON THE CONSOLE IS A REFUSAL, NOT A 500
#
# Q3 (accepted 2026-09-24) moved this property off the route too, the same way
# section 2 above did. Before Q3 this section proved three things about the
# ROUTE: a PolicyBlocked reason from deps.load_inputs surfaced as a 409 with
# its own code and message (not a 500), a different reason got a DIFFERENT
# code (not one flattened string), and an unblocked submission still reached
# 201. Q3 means the route never calls load_inputs (or any other dep) at all --
# it refuses with github_confirm_in_slack before web_boundary_deps() is even
# built -- so a PolicyBlocked-shaped deps bundle passed to this route now
# produces the SAME 409 regardless of what it would have raised, which is
# tested directly below rather than kept as three near-duplicate assertions.
#
# The per-reason code/message property itself did not go away: PolicyBlocked
# still propagates from create_from_email_boundary uncaught (it is the parked
# function's caller's job to translate it, and nothing calls that function
# from this route any more to need it). Reproducing the three original tests
# against create_from_email_boundary directly would just re-describe the SAME
# per-reason PolicyBlocked -> distinct message property that
# tests/security/test_slack_boundary.py already pins for the Slack surface
# (test_a_different_policy_reason_gets_its_own_message,
# test_an_invalid_duration_catalog_gets_its_own_message_not_the_fallback) --
# both surfaces reach the SAME policy_blocked_message function, so a second
# copy of that pin here would test the same code path a second time rather
# than a genuinely web-specific one. (Fix round 1, review item 2: this
# comment previously named a helper, "_blocking_deps plumbing", that this
# file does not define as reusable coverage on its own -- corrected to name
# the actual tests the property lives in.)
# ---------------------------------------------------------------------------


def test_a_policy_blocked_deps_bundle_still_gets_q3s_refusal_not_a_500_or_the_old_409(
    asserted_human, no_forwarding, monkeypatch
):
    """THE CURRENT PROPERTY: whatever a not-yet-called deps bundle WOULD have
    raised, the route answers Q3's refusal -- never a 500 (the historical
    defect this section was written for), and never the old per-reason 409
    (the route cannot reach far enough to raise it any more).
    """
    from src.github_jit.policy import PolicyBlocked

    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    blocking_deps = _web_deps(load_inputs=MagicMock(side_effect=PolicyBlocked("requester_inactive", "blocked")))
    reached: list = []
    monkeypatch.setattr(handler, "web_boundary_deps", lambda: reached.append(True) or blocking_deps, raising=False)

    response = boundary.handle_web_request(_web_event(body=_submit_body()))

    assert response["statusCode"] == 409, f"a policy-shaped bundle must not 500: {response}"
    body = json.loads(response["body"])
    assert body["code"] == "github_confirm_in_slack", body
    assert reached == [], "Q3 refuses before the dep that would have raised PolicyBlocked is ever built"


# ---------------------------------------------------------------------------
# 8. The read routes across configured organizations
# ---------------------------------------------------------------------------

PLAY_ID = "100000002"
TWO_ORGS = OrganizationConfig(
    (GitHubOrganization(ORG_ID, "acmesecurity"), GitHubOrganization(PLAY_ID, "acme-playground"))
)


class _OrgRepo(_Repo):
    def __init__(self, organization_id, login, repository_id, name):
        super().__init__(repository_id=repository_id, name=name)
        self.organization_id = organization_id
        self.organization_login = login


class _OrgSnapshot(_Snapshot):
    def __init__(self, organization_id, repositories, generation=7):
        super().__init__(repositories)
        self.organization_id = organization_id
        self.generation = generation


def _list_repositories(monkeypatch, deps):
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)
    return boundary.handle_web_request(_web_event(method="GET", path="/v1/github/repositories", body=b""))


def _read_access(monkeypatch, deps, query):
    from src import app_identity_boundary as boundary
    from src.handlers import github_jit as handler

    monkeypatch.setattr(handler, "web_boundary_deps", lambda **_: deps, raising=False)
    event = _web_event(method="GET", path="/v1/github/access", body=b"")
    event["rawQueryString"] = query
    return boundary.handle_web_request(event)


def _two_org_catalogs(play_error=None):
    primary = _OrgSnapshot(ORG_ID, [_OrgRepo(ORG_ID, "acmesecurity", REPO_ID, "acmesecurity/a")], generation=7)
    play = _OrgSnapshot(PLAY_ID, [_OrgRepo(PLAY_ID, "acme-playground", "900", "acme-playground/b")], generation=3)

    def _read(*, organization_id):
        if organization_id == PLAY_ID:
            if play_error is not None:
                raise play_error
            return play
        return primary

    return MagicMock(side_effect=_read), primary, play


def test_one_org_repository_list_is_byte_identical(asserted_human, no_forwarding, monkeypatch):
    snapshot = _Snapshot([_Repo()])
    deps = _web_deps(read_catalog=MagicMock(return_value=snapshot))

    body = _list_repositories(monkeypatch, deps)["body"]

    assert json.loads(body) == {
        "items": [
            {
                "repository_id": REPO_ID,
                "node_id": f"R_{REPO_ID}",
                "name": REPO_NAME,
                "organization_id": ORG_ID,
                "organization_login": "acme-security",
                "private": True,
                "archived": False,
                "writable": True,
            }
        ],
        "generation": 7,
        "organization_id": ORG_ID,
        "published_at": snapshot.published_at.isoformat(),
    }
    assert list(json.loads(body)) == ["items", "generation", "organization_id", "published_at"]
    deps.read_catalog.assert_called_once_with(organization_id=ORG_ID)


def test_two_orgs_list_both_orgs_items_with_their_logins(asserted_human, no_forwarding, monkeypatch):
    read, primary, play = _two_org_catalogs()
    deps = _web_deps(read_catalog=read, organizations=TWO_ORGS)

    response = _list_repositories(monkeypatch, deps)

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    assert [(i["organization_login"], i["name"]) for i in body["items"]] == [
        ("acmesecurity", "acmesecurity/a"),
        ("acme-playground", "acme-playground/b"),
    ]
    # The top-level fields stay the primary org's.
    assert (body["generation"], body["organization_id"]) == (7, ORG_ID)
    assert body["published_at"] == primary.published_at.isoformat()
    assert body["organizations"] == [
        {
            "organization_id": ORG_ID,
            "organization_login": "acmesecurity",
            "generation": 7,
            "published_at": primary.published_at.isoformat(),
        },
        {
            "organization_id": PLAY_ID,
            "organization_login": "acme-playground",
            "generation": 3,
            "published_at": play.published_at.isoformat(),
        },
    ]


def test_an_unpublished_secondary_org_is_omitted_not_a_503(asserted_human, no_forwarding, monkeypatch, caplog):
    from src.github_jit.catalog import SnapshotNotPublished

    read, _, _ = _two_org_catalogs(play_error=SnapshotNotPublished("not yet"))
    deps = _web_deps(read_catalog=read, organizations=TWO_ORGS)

    with caplog.at_level("WARNING"):
        response = _list_repositories(monkeypatch, deps)

    assert response["statusCode"] == 200, response
    body = json.loads(response["body"])
    assert [i["name"] for i in body["items"]] == ["acmesecurity/a"]
    assert [o["organization_id"] for o in body["organizations"]] == [ORG_ID]
    assert f"github_jit.web.catalog_unavailable organization={PLAY_ID}" in caplog.text


def test_a_damaged_secondary_catalog_fails_closed_not_a_partial_list(
    asserted_human, no_forwarding, monkeypatch, caplog
):
    from src.github_jit.catalog import SnapshotIncomplete

    read, _, _ = _two_org_catalogs(play_error=SnapshotIncomplete("short"))
    deps = _web_deps(read_catalog=read, organizations=TWO_ORGS)

    with caplog.at_level("WARNING"):
        response = _list_repositories(monkeypatch, deps)

    assert response["statusCode"] == 503, response
    assert json.loads(response["body"])["code"] == "github_catalog_unavailable"
    assert f"organization={PLAY_ID}" in caplog.text


def test_an_unpublished_primary_is_still_a_503_with_two_orgs(asserted_human, no_forwarding, monkeypatch):
    deps = _web_deps(read_catalog=MagicMock(side_effect=LookupError("none")), organizations=TWO_ORGS)

    assert _list_repositories(monkeypatch, deps)["statusCode"] == 503


def test_an_unknown_org_param_is_a_400(asserted_human, no_forwarding, monkeypatch):
    deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=MagicMock(return_value=True))

    response = _read_access(monkeypatch, deps, f"repository_id={REPO_ID}&organization_id=555")

    assert response["statusCode"] == 400, response
    body = json.loads(response["body"])
    assert body["code"] == "invalid_request"
    assert "unknown organization" in body["message"]
    deps.read_entitlement.assert_not_called()
    deps.resolve_identity.assert_not_called()


def test_without_an_org_param_the_repositorys_own_org_is_used(asserted_human, no_forwarding, monkeypatch):
    def _in_catalog(*, organization_id, repository_id):
        return (organization_id, repository_id) == (PLAY_ID, "900")

    deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=MagicMock(side_effect=_in_catalog))

    response = _read_access(monkeypatch, deps, "repository_id=900")

    assert response["statusCode"] == 200, response
    assert json.loads(response["body"])["organization_id"] == PLAY_ID
    assert deps.read_entitlement.call_args.kwargs["organization_id"] == PLAY_ID
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == PLAY_ID


def test_a_repository_in_no_catalog_falls_back_to_the_primary_org(asserted_human, no_forwarding, monkeypatch):
    deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=MagicMock(return_value=False))

    response = _read_access(monkeypatch, deps, "repository_id=404")

    assert response["statusCode"] == 200, response
    assert deps.read_entitlement.call_args.kwargs["organization_id"] == ORG_ID
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == ORG_ID


def test_one_org_access_never_consults_the_catalog_membership(asserted_human, no_forwarding, monkeypatch):
    deps = _web_deps(repository_in_catalog=MagicMock(return_value=True))

    response = _read_access(monkeypatch, deps, f"repository_id={REPO_ID}")

    assert response["statusCode"] == 200, response
    deps.repository_in_catalog.assert_not_called()
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == ORG_ID


def test_a_client_org_that_does_not_hold_the_repo_is_ignored_for_the_holder(asserted_human, no_forwarding, monkeypatch):
    holds = MagicMock(side_effect=lambda *, organization_id, repository_id: organization_id == PLAY_ID)
    deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=holds)

    response = _read_access(monkeypatch, deps, f"repository_id=900&organization_id={ORG_ID}")

    assert response["statusCode"] == 200, response
    assert json.loads(response["body"])["organization_id"] == PLAY_ID
    assert deps.read_entitlement.call_args.kwargs["organization_id"] == PLAY_ID
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == PLAY_ID


def test_a_client_org_with_no_holder_anywhere_behaves_as_if_none_was_sent(asserted_human, no_forwarding, monkeypatch):
    results = []
    for query in ("repository_id=404", f"repository_id=404&organization_id={PLAY_ID}"):
        deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=MagicMock(return_value=False))
        response = _read_access(monkeypatch, deps, query)
        results.append((response["statusCode"], response["body"]))
        assert deps.read_entitlement.call_args.kwargs["organization_id"] == ORG_ID
        assert deps.resolve_identity.call_args.kwargs["organization_id"] == ORG_ID
    assert results[0] == results[1]


def test_the_holding_org_sent_by_the_client_is_used(asserted_human, no_forwarding, monkeypatch):
    holds = MagicMock(side_effect=lambda *, organization_id, repository_id: True)
    deps = _web_deps(organizations=TWO_ORGS, repository_in_catalog=holds)

    response = _read_access(monkeypatch, deps, f"repository_id=900&organization_id={PLAY_ID}")

    assert json.loads(response["body"])["organization_id"] == PLAY_ID
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == PLAY_ID
    assert holds.call_count == 1


def test_one_org_with_a_client_org_makes_no_membership_call(asserted_human, no_forwarding, monkeypatch):
    deps = _web_deps(repository_in_catalog=MagicMock(return_value=False))

    response = _read_access(monkeypatch, deps, f"repository_id={REPO_ID}&organization_id={ORG_ID}")

    assert response["statusCode"] == 200, response
    deps.repository_in_catalog.assert_not_called()
    assert deps.resolve_identity.call_args.kwargs["organization_id"] == ORG_ID


# ---------------------------------------------------------------------------
# CORS preflight on /v1/github/* is forwarded anonymously, not refused
# ---------------------------------------------------------------------------


def _github_preflight(*, bearer=None, method="OPTIONS"):
    event = _web_event(method=method, bearer=bearer, body=b"")
    event["headers"].update(
        {
            "origin": "https://console.example.test",
            "access-control-request-method": "POST",
            "access-control-request-headers": "authorization,idempotency-key",
        }
    )
    return event


def test_a_github_preflight_is_forwarded_anonymously(monkeypatch):
    from src import app_identity_boundary as boundary
    from src.security import web_ingress

    forwarded: list = []
    monkeypatch.setattr(boundary, "_forward_web", lambda e: forwarded.append(e) or {"statusCode": 204})
    monkeypatch.setattr(
        web_ingress, "authenticate_human", lambda c: (_ for _ in ()).throw(AssertionError("authenticated a preflight"))
    )

    response = boundary.handle_web_request(_github_preflight())

    assert response == {"statusCode": 204}
    assert len(forwarded) == 1
    assert "authorization" not in {k.lower() for k in forwarded[0]["headers"]}
    assert web_ingress.WEB_ASSERTION_HEADER not in {k.lower() for k in forwarded[0]["headers"]}


def test_a_github_preflight_with_a_bearer_is_still_forwarded_without_it(monkeypatch):
    from src import app_identity_boundary as boundary

    forwarded: list = []
    monkeypatch.setattr(boundary, "_forward_web", lambda e: forwarded.append(e) or {"statusCode": 204})

    response = boundary.handle_web_request(_github_preflight(bearer="Bearer cab_abc_def"))

    assert response == {"statusCode": 204}
    assert len(forwarded) == 1
    assert "authorization" not in {k.lower() for k in forwarded[0]["headers"]}


@pytest.mark.parametrize("method", ["POST", "GET", "PUT", "DELETE", "PATCH"])
def test_a_non_options_github_call_without_credential_is_still_401(method, no_forwarding):
    from src import app_identity_boundary as boundary

    response = boundary.handle_web_request(_github_preflight(method=method))

    assert response["statusCode"] == 401, response
    assert no_forwarding == []
