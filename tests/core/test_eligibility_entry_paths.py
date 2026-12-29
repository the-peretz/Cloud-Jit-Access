"""Task 10: prove ONE core eligibility decision governs slack, web, api and mcp.

This module produces no production code. It is the spec section 9 obligation
("eligibility tests across all four entry paths proving one core check governs
Slack/web/API/MCP") written as an executable claim, plus the structural claim
that the check lives in exactly two *core* call sites and nowhere else.

**Why these tests do NOT patch ``check_eligibility`` to raise.**
Task 9's own tests do that, correctly, because they are testing the ORDERING of
the call inside each seam. These tests are testing something different -- that a
real policy denial actually reaches a real requester through a real adapter --
and patching the decision function would defeat that in two specific ways:

1. Patching a name that happens to exist proves nothing about whether the
   policy machinery behind it was consulted; and
2. it makes the mutation test meaningless. Delete the ``check_eligibility(...)``
   call from ``create_request`` and a test patching
   ``src.core.requests.check_eligibility`` still fails -- but with an
   ``AttributeError`` at patch time, not a denial. Green-to-red would then be
   evidence of nothing.

So every path test here installs a REAL denying ordered-ruleset document
(``denying_policy``, patched on ``policies.get_ruleset``) and lets the real
``evaluate_request``/``check_eligibility`` decide. That also defends against
the autouse ``tests/conftest.py::_stub_role_policy_read`` fixture, which
defaults every test's ruleset document to an open, ruleless one -- i.e. anyone
may request. A path test that forgot to install a denying document would
silently exercise the PERMIT path and pass green while proving the opposite
of its own name.

**Four paths, three routes.** ``POST /v1/requests`` serves both the web SPA and
API-key callers -- ``write_requests.source_for`` returns ``"api"`` for an
``api_key`` principal and ``"web"`` for a human, and there is no separate server
path for the SPA. So the web and api tests drive the same route with different
principals and assert the different recorded ``source``. That is what the plan
intends; it is not a gap.
"""

import json
import pathlib
import re
from unittest.mock import MagicMock, patch

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from src.core import policies
from src.core.errors import PolicyViolation

#: A group the policy allows. Nobody in these tests is a member of it.
GROUP_ALLOWED = "11111111-1111-4111-8111-111111111111"
#: A group the requester IS in, which no policy names.
GROUP_ELSEWHERE = "22222222-2222-4222-8222-222222222222"

PROVIDER = "tencent"
ACCOUNT_ID = "100012345678"
PERMISSION = "AdminPermissions"
REQUESTER = "ineligible@acme.example"


@pytest.fixture
def denying_policy(monkeypatch):
    """Install a REAL ruleset document that genuinely denies the requester.

    No production function is patched -- only the ordered-ruleset document
    read and the two SCIM reads ``src.core.policies`` makes are doubled, so
    all of ``evaluate_ruleset``'s matching and every fail-closed branch in
    ``check_eligibility`` executes for real.

    Patched on the ``src.core.policies`` bindings, NOT ``src.core.policy_store``:
    ``core.policies`` does ``from src.core.policy_store import get_ruleset``, so
    the module-level name is what ``load_ruleset_snapshot`` actually calls and
    patching the source module would be a silent no-op.

    The requester exists, is active, and is in a group -- just not the group the
    rule names. That is a genuine membership denial rather than a
    missing-user/inactive-user fail-closed shortcut, so these tests would still
    be meaningful if the fail-closed branches were removed.

    ``default_action="allow"`` reproduces the platform's open-by-default
    posture: an un-policied permission on the same provider is still open
    (see ``test_the_fixture_really_denies`` below). The named permission is
    closed to everyone except the allowed group by an allow-then-deny pair:
    a member matches the first (earlier) rule and is admitted; anyone else
    falls through to the everyone-deny.
    """
    ruleset = {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "allow",
        "rules": [
            {
                "rule_id": "r_allow_member",
                "providers": [PROVIDER],
                "accounts": ["*"],
                "permissions": [PERMISSION],
                "principal": {"groups": [GROUP_ALLOWED], "users": []},
                "action": "allow",
                "enabled": True,
            },
            {
                "rule_id": "r_deny_rest",
                "providers": [PROVIDER],
                "accounts": ["*"],
                "permissions": [PERMISSION],
                "principal": {"everyone": True},
                "action": "deny",
                "enabled": True,
            },
        ],
    }

    monkeypatch.setattr(policies, "get_ruleset", lambda: ruleset)
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda email: {
            "email": email,
            "active": True,
            "group_ids": [GROUP_ELSEWHERE],
        },
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED, GROUP_ELSEWHERE})
    return ruleset


def test_the_fixture_really_denies(denying_policy):
    """A fence on the fixture itself.

    Every path test below is worthless if this policy silently permits -- which
    is exactly what the autouse ``_stub_role_policy_read`` fixture would produce
    if ``denying_policy`` failed to override it. Assert the denial directly,
    once, so a broken fixture fails HERE with an obvious message instead of
    turning four path tests into four green no-ops.
    """
    with pytest.raises(PolicyViolation):
        policies.check_eligibility(REQUESTER, PROVIDER, ACCOUNT_ID, PERMISSION)
    # ... and it is the policy doing it, not a blanket deny: an un-policied
    # permission on the same provider is still open.
    policies.check_eligibility(REQUESTER, PROVIDER, ACCOUNT_ID, "SomeOtherRole")


# --------------------------------------------------------------------------
# Path 1 + 2: web and api -- POST /v1/requests -> core.requests.create_request
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_current_principal():
    """``tests/api/conftest.py``'s isolation guarantee, re-declared here.

    That conftest is directory-scoped to ``tests/api/`` and does not apply to
    this file, but the MCP test below sets ``src.api.principal``'s ContextVar --
    which is process-global. Without this, a crashing MCP test could leak a
    principal into a LATER test in any directory.
    """
    from src.api.principal import current_principal

    token = current_principal.set(None)
    try:
        yield
    finally:
        current_principal.reset(token)


@pytest.fixture
def make_client(monkeypatch):
    """A TestClient with an injected principal.

    A local re-declaration of ``tests/api/conftest.py::make_client``, narrowed
    to what these tests need. It is duplicated rather than imported or promoted
    because that fixture is deliberately scoped to ``tests/api/``, and widening
    a shipped conftest's scope to serve one new file would change the fixture
    environment of every existing test in the suite -- exactly the kind of
    side effect a verification task must not introduce.

    Token verification is covered in ``tests/api/test_auth.py``; these tests are
    about the eligibility boundary, not crypto.

    ``first_party`` mirrors the identical ADDITIVE parameter on
    ``tests/api/conftest.py::make_client`` (default ``False``): a real console
    human is a first-party ``oauth_user`` (2026-08-14 JWT deletion --
    ``actor_type="user"`` no longer occurs in production), and
    ``write_requests.source_for`` keys ``"web"`` specifically on
    ``first_party``, not merely on "not an api_key".
    """

    def _make(*, email, is_admin=False, actor_type="user", first_party=False):
        from src.api import auth, keys
        from src.api.app import create_app

        monkeypatch.delenv(auth.LOCAL_DEV_BYPASS_ENV, raising=False)
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-api")

        app = create_app()
        principal = auth.Principal(
            email=email, actor_type=actor_type, is_admin=is_admin, claims={"email": email}, first_party=first_party
        )
        app.dependency_overrides[auth.require_principal] = lambda: principal
        client = TestClient(app, raise_server_exceptions=False)
        if actor_type == "api_key":
            from tests.support.web_assertions import authenticate_as_api_key

            authenticate_as_api_key(
                monkeypatch,
                client,
                {
                    "key_id": "a" * 16,
                    "owner_email": email,
                    "scopes": sorted(keys.SCOPES),
                },
            )
        if actor_type == "oauth_user":
            # Mirrors tests/api/conftest.py::make_client's identical branch:
            # require_scope("requests:create") checks the REAL ApiPrincipal
            # ContextVar, not the overridden Principal above -- so an
            # oauth_user caller needs both.
            #
            # GITHUB JIT TASK 7: that ContextVar is populated from a signed
            # boundary assertion now, not a mat_ bearer. Same record, same
            # principal factory, real ECDSA signature.
            from tests.support.web_assertions import authenticate_as_oauth_human

            authenticate_as_oauth_human(
                monkeypatch,
                client,
                {
                    "token_id": "f" * 16,
                    "kind": "access",
                    "email": email,
                    "client_id": "spa-console" if first_party else "mcpc_" + "f" * 32,
                    "session_id": "sess-eligibility-entry-paths",
                    "first_party": first_party,
                },
                admin_emails=[email] if is_admin else [],
            )
        return client

    return _make


@pytest.fixture
def http_env():
    """Stub only what lies BELOW the enforcement point.

    Deliberately does NOT patch ``write_requests.create_request`` (as
    ``tests/api/test_write_requests.py``'s ``core_create`` fixture does) -- that
    would patch away the very function whose boundary is under test. The real
    ``create_request`` runs; the Slack-ID resolver and the durable write beneath
    it are stubbed so that if the check were removed, the request would succeed
    rather than fail for an unrelated infrastructure reason.
    """
    created = MagicMock()
    created.request_id = "r-1"
    created.status = "pending"
    created.source = "web"
    with (
        patch("src.api.routers.write_requests.get_slack_client"),
        patch("src.core.requests.resolve_slack_user_id", return_value="U12345678"),
        patch("src.core.requests.begin_submission") as begin,
        patch("src.core.requests.resume_submission", return_value=created),
        patch("src.core.requests.route_approval", return_value=created),
    ):
        yield begin


BODY = {
    "provider": PROVIDER,
    "account_id": ACCOUNT_ID,
    "role": PERMISSION,
    "justification": "investigating a prod incident",
}


class TestWebPathIsRefused:
    """The SPA has no separate server path -- it is this route with a
    first-party console human principal, which ``source_for`` records as
    ``source="web"`` (2026-08-14 JWT deletion: a human is an ``oauth_user``
    token, and ``source_for`` keys "web" specifically on ``first_party``, not
    merely on "not an api_key" -- see
    tests/api/test_write_requests_source.py for the full matrix)."""

    def test_an_ineligible_web_requester_gets_422_policy_violation(self, make_client, denying_policy, http_env):
        client = make_client(email=REQUESTER, is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "web-tok-1"})
        assert response.status_code == 422
        body = response.json()
        assert body["code"] == "policy_violation"
        # The message is the CORE one -- the router re-words nothing.
        assert PERMISSION in body["message"]
        assert ACCOUNT_ID in body["message"]

    def test_the_refusal_costs_no_durable_write(self, make_client, denying_policy, http_env):
        """The Idempotency-Key stays reusable once an admin widens the policy."""
        client = make_client(email=REQUESTER, is_admin=False, actor_type="oauth_user", first_party=True)
        client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "web-tok-2"})
        http_env.assert_not_called()

    def test_an_eligible_web_requester_is_not_refused(self, make_client, denying_policy, http_env):
        """The permit half. Without this, a route that refused EVERYTHING would
        pass every other test in this class."""
        client = make_client(email=REQUESTER, is_admin=False, actor_type="oauth_user", first_party=True)
        response = client.post(
            "/v1/requests",
            json={**BODY, "role": "SomeUnpoliciedRole"},
            headers={"Idempotency-Key": "web-tok-3"},
        )
        assert response.status_code == 201


class TestApiPathIsRefused:
    def test_an_ineligible_api_key_caller_gets_422_policy_violation(self, make_client, denying_policy, http_env):
        client = make_client(email=REQUESTER, is_admin=False, actor_type="api_key")
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "api-tok-1"})
        assert response.status_code == 422
        assert response.json()["code"] == "policy_violation"

    def test_the_api_source_is_what_would_have_been_recorded(self, make_client, denying_policy, http_env):
        """Pins that this really is the api path and not the web one -- the two
        classes differ in the principal's actor_type/first_party, so without
        this the pair could be testing the same thing twice.

        The web comparator uses ``actor_type="oauth_user", first_party=True``
        -- a first-party console human -- not the bare ``actor_type="user"``
        default: "user" never occurs in production (2026-08-14 JWT deletion)
        and, post request-origin-classification, source_for classifies it
        fail-closed as "mcp", not "web". See
        tests/api/test_write_requests_source.py for the full credential
        matrix this is one slice of.
        """
        from src.api.auth import Principal
        from src.api.routers.write_requests import source_for

        assert source_for(Principal(email=REQUESTER, actor_type="api_key", is_admin=False, claims={})) == "api"
        assert (
            source_for(Principal(email=REQUESTER, actor_type="oauth_user", is_admin=False, claims={}, first_party=True))
            == "web"
        )


# --------------------------------------------------------------------------
# Path 3: mcp -- request_access tool -> core.requests.create_request
# --------------------------------------------------------------------------


class TestMcpPathIsRefused:
    """Phase 5's in-memory Client harness, with a real denying policy.

    Verified against the shipped code rather than assumed: the MCP tool has no
    seam of its own -- ``src/api/mcp_tools.py::request_access`` calls
    ``core.requests.create_request``, the same function the HTTP route calls.

    **The plan asked for an assertion this SDK cannot support.** Its Task 10
    table specifies "the structured error names ``policy_violation``". Probed
    empirically: on a ``ToolError`` this SDK version returns
    ``structured_content is None`` and ``data is None``, and the ``CoreError``
    ``code`` appears nowhere -- the only channel is the text block, which
    carries the tool's ``f"Could not create the request: {error}"`` wrapper
    around the core message. So the refusal is asserted on what is actually
    observable. The discriminating assertion is the ``"internal error"``
    one: the tool's bare-``Exception`` clause emits a FIXED "due to an
    internal error" string, so its absence is what proves the denial arrived
    through the ``CoreError`` clause as a policy decision rather than escaping
    as an unhandled crash.
    """

    @pytest.mark.anyio
    async def test_an_ineligible_mcp_caller_gets_a_tool_error(self, denying_policy, mcp_env):
        from mcp import Client

        from src.api.mcp_server import build_mcp_server
        from src.api.principal import ApiPrincipal, current_principal

        current_principal.set(ApiPrincipal("key123", "api_key", REQUESTER, frozenset({"requests:create"}), False))
        try:
            async with Client(build_mcp_server()) as client:
                result = await client.call_tool(
                    "request_access",
                    {
                        "provider": PROVIDER,
                        "account": ACCOUNT_ID,
                        "role": PERMISSION,
                        "justification": "investigating a prod incident",
                    },
                )
        finally:
            current_principal.set(None)

        assert result.is_error is True
        text = " ".join(getattr(block, "text", "") for block in (result.content or []))
        # A PolicyViolation is a CoreError, so the tool's CoreError clause
        # produces the structured refusal -- NOT the generic internal-error
        # message its bare-Exception clause emits, which would mean the denial
        # escaped as an unhandled crash instead of a policy decision.
        assert "internal error" not in text.lower()
        assert PERMISSION in text


@pytest.fixture
def mcp_env():
    with (
        patch("src.api.mcp_tools.get_slack_client"),
        patch("src.core.requests.resolve_slack_user_id", return_value="U12345678"),
        patch("src.core.requests.begin_submission") as begin,
        patch("src.core.requests.resume_submission"),
        patch("src.core.requests.route_approval"),
    ):
        yield begin


@pytest.fixture
def anyio_backend():
    return "asyncio"


# --------------------------------------------------------------------------
# Path 4: slack -- handle_details_submission_lazy -> resume_submission ->
#         process_submission_request -> _resolve_submission_snapshot
# --------------------------------------------------------------------------


def _slack_body(view_id="V123"):
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "enterprise": None,
        "user": {"id": "U12345"},
        "view": {
            "id": view_id,
            "private_metadata": json.dumps({"cloud_provider": PROVIDER}),
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": ACCOUNT_ID}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": PERMISSION}}},
                    "justification_block": {"justification_input": {"value": "investigating a prod incident"}},
                }
            },
        },
    }


@pytest.fixture
def submission_table():
    """A real (moto) access-requests table.

    Local re-declaration of ``tests/test_submission_delivery.py``'s fixture, for
    the same reason ``make_client`` is duplicated: it is module-scoped there and
    promoting it would alter the fixture environment of the whole suite. A REAL
    table (rather than a mock) is what makes the Slack assertion meaningful --
    the claim is that the durable row genuinely lands in ``rejected``, which a
    mocked writer would assert nothing about.
    """
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "submission_delivery_status", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-index",
                    "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "submission-delivery-status-index",
                    "KeySchema": [
                        {
                            "AttributeName": "submission_delivery_status",
                            "KeyType": "HASH",
                        }
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        import src.services.dynamo as dynamo_service

        dynamo_service.reset_dynamodb()
        yield
        dynamo_service.reset_dynamodb()


@pytest.fixture
def slack_env(monkeypatch, submission_table):
    """A real durable submission row plus doubles for the snapshot's other reads.

    The Slack path is the reason the second call site exists: its provisional
    record hardcodes ``user_email=""``, so the snapshot seam is the FIRST place
    an email exists to check at all. The stubbed ``users_info`` is what supplies
    it, exactly as production does.
    """
    import src.services.submission_delivery as delivery_service

    monkeypatch.setattr(
        delivery_service,
        "get_account",
        MagicMock(
            return_value={
                "account_id": ACCOUNT_ID,
                "account_name": "Production-Main",
                "cloud_provider": PROVIDER,
                # Both the policied and the un-policied role are OFFERED by the
                # account, so validate_role_policy (a different, older check) is
                # never what refuses -- the only variable left is eligibility.
                "available_roles": [
                    {"name": PERMISSION, "time_limited": True, "duration_hours": 1},
                    {
                        "name": "SomeUnpoliciedRole",
                        "time_limited": True,
                        "duration_hours": 1,
                    },
                ],
            }
        ),
    )
    monkeypatch.setattr(
        delivery_service,
        "get_config_value",
        MagicMock(
            side_effect=lambda key, *, consistent=False: {
                "approval_channel": "C12345678",
                "admin_users": ["U87654321"],
            }[key]
        ),
    )
    monkeypatch.setattr(
        "src.core.config.get_config_value",
        MagicMock(side_effect=lambda key, *, consistent=False: {"auto_approve": False}[key]),
    )

    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": REQUESTER}}}
    return client


def _seed_provisional(body):
    """Write the durable provisional row the ack phase would have written."""
    import src.services.dynamo as dynamo_service
    from src.handlers.modals import (
        _build_provisional_submission,
        _parse_details_submission,
    )

    provisional = _build_provisional_submission(_parse_details_submission(body))
    provisional.submission_delivery_status = "initializing"
    provisional.submission_account_name = None
    provisional.submission_approval_channel = None
    provisional.submission_admin_user_ids = None
    dynamo_service.save_access_request(provisional)
    return provisional


class TestSlackPathIsRefused:
    def test_an_ineligible_slack_requester_lands_rejected(self, denying_policy, slack_env):
        """The Slack path's characteristic refusal: the durable row is
        transitioned to ``rejected`` carrying ``eligibility_denied``."""
        import src.services.dynamo as dynamo_service
        from src.handlers.modals import handle_details_submission_lazy

        body = _slack_body()
        provisional = _seed_provisional(body)

        with patch("src.services.submission_delivery.notifications") as notifications:
            handle_details_submission_lazy(body, slack_env)

        stored = dynamo_service.get_access_request(provisional.request_id, consistent=True)
        # ``rejection`` is the recorded outcome; the delivery status then moves
        # on to "delivered" because the outbox successfully DELIVERS the
        # rejection DM. Asserting delivery_status == "rejected" would be wrong:
        # that is the transient state between reject_submission_request and the
        # outbox run, and the end state of a fully-processed refusal is a
        # delivered rejection.
        assert stored.submission_message_kind == "rejection"
        assert stored.submission_rejection_reason == "eligibility_denied"
        assert stored.status == "rejected"
        # ... and the requester was actually told, with that reason code --
        # a request silently parked as rejected is a support ticket.
        assert notifications.send_submission_rejection.called
        assert notifications.send_submission_rejection.call_args.kwargs["reason_code"] == "eligibility_denied"

    def test_the_denial_is_terminal_not_transient(self, denying_policy, slack_env):
        """A redrive must not retry it forever: group membership is an IdP fact
        that will not change between attempts."""
        import src.services.submission_delivery as delivery_service

        body = _slack_body(view_id="V456")
        provisional = _seed_provisional(body)

        with pytest.raises(delivery_service._SubmissionInitializationRejected) as raised:
            delivery_service._resolve_submission_snapshot(slack_env, provisional)
        assert raised.value.reason_code == "eligibility_denied"
        assert not isinstance(raised.value, delivery_service._SubmissionInitializationTransient)

    def test_an_eligible_slack_requester_is_not_refused(self, denying_policy, slack_env):
        """The permit half, for the same reason as the web one."""
        import src.services.submission_delivery as delivery_service

        body = _slack_body(view_id="V789")
        body["view"]["state"]["values"]["permission_block"]["permission_select"]["selected_option"]["value"] = (
            "SomeUnpoliciedRole"
        )
        provisional = _seed_provisional(body)

        snapshot = delivery_service._resolve_submission_snapshot(slack_env, provisional)
        assert snapshot["user_email"] == REQUESTER


# --------------------------------------------------------------------------
# Picker filtering is UX, never the boundary
# --------------------------------------------------------------------------


class TestAHiddenPermissionIsStillRefusedAtSubmit:
    """A hand-crafted submit for a role a picker would have hidden is refused.

    These tests deliberately do NOT run, mock, or reference any picker: no
    ``GET /v1/roles`` call, no ``eligible_permissions``, no dropdown. That is
    the point. The claim is that the core check refuses the submission
    regardless of what any picker did or did not show -- so the assertion must
    hold whether picker filtering exists, is broken, or was never built. It is
    therefore independent of Task 11, which builds the filtering itself.

    The threat model is a caller who never saw a picker at all: a curl against
    ``POST /v1/requests``, an MCP agent constructing arguments from a stale
    catalog, or a replayed Slack payload. Filtering a dropdown does nothing
    about any of them.
    """

    def test_a_hand_crafted_api_submit_for_a_hidden_role_is_refused(self, make_client, denying_policy, http_env):
        client = make_client(email=REQUESTER, is_admin=False)
        # PERMISSION is exactly what a filtered picker would have omitted for
        # this requester -- constructed here by hand, with no picker consulted.
        response = client.post("/v1/requests", json=BODY, headers={"Idempotency-Key": "hidden-tok-1"})
        assert response.status_code == 422
        assert response.json()["code"] == "policy_violation"

    def test_a_hand_crafted_slack_submit_for_a_hidden_role_is_refused(self, denying_policy, slack_env):
        """The Slack half: a modal payload naming a permission the dropdown
        would not have offered. Slack payloads are signed but their CONTENT is
        client-supplied, so a hidden option is not an absent one."""
        import src.services.submission_delivery as delivery_service

        body = _slack_body(view_id="VHIDDEN")
        provisional = _seed_provisional(body)

        with pytest.raises(delivery_service._SubmissionInitializationRejected) as raised:
            delivery_service._resolve_submission_snapshot(slack_env, provisional)
        assert raised.value.reason_code == "eligibility_denied"

    def test_the_core_check_refuses_it_directly_with_no_adapter_involved(self, denying_policy):
        """The same claim reduced to its smallest form: whatever an adapter
        shows or hides, the function itself says no."""
        with pytest.raises(PolicyViolation):
            policies.check_eligibility(REQUESTER, PROVIDER, ACCOUNT_ID, PERMISSION)


# --------------------------------------------------------------------------
# The structural claim: exactly two call sites, both in core
# --------------------------------------------------------------------------


def _src_root():
    return pathlib.Path(__file__).resolve().parents[2]


def _call_sites(pattern: re.Pattern, *, skip: set[str]) -> dict[str, list[int]]:
    """Files containing real CALL syntax for ``pattern``, with line numbers.

    Matches the call form (``name(``) rather than the bare name, because the
    bare name appears throughout this codebase's docstrings and comments --
    ``src/api/scim/store.py`` and ``src/core/requests.py`` both discuss
    ``check_eligibility`` in prose at length. Excluding only lines that START
    with ``#`` (as a naive filter would) does not exclude prose INSIDE a
    docstring, so this narrows to call syntax instead.
    """
    root = _src_root()
    found: dict[str, list[int]] = {}
    for path in sorted((root / "src").rglob("*.py")):
        relative = str(path.relative_to(root))
        if relative in skip:
            continue
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "*", '"', "'")):
                continue
            if pattern.search(line):
                found.setdefault(relative, []).append(number)
    return found


def test_every_path_reaches_the_same_function():
    """The structural claim: exactly two call sites, both in core.

    A grep test, deliberately. It is the only way to assert the NEGATIVE --
    that no adapter added eligibility logic of its own -- and it is what makes
    "enforced once" durable against code that does not exist yet. Every future
    entry path must reach one of these two seams rather than growing a third.
    """
    sites = _call_sites(
        re.compile(r"\bcheck_eligibility\s*\("),
        skip={"src/core/policies.py"},  # the definition and its own internals
    )
    assert set(sites) == {
        "src/core/requests.py",
        "src/services/submission_delivery.py",
    }, (
        "eligibility must be decided in core only; unexpected call sites in "
        f"{set(sites) - {'src/core/requests.py', 'src/services/submission_delivery.py'}}"
    )
    # Exactly ONE call each -- a second call inside the same file would be a
    # third enforcement point that this file-level assertion alone would miss.
    assert [len(lines) for lines in sites.values()] == [1, 1]


def test_no_adapter_resolves_a_policy_directly():
    """Adapters must never call ``resolve_policy`` and act on a row
    themselves -- that would be a second decision, made somewhere the first
    one cannot see.

    Task 7 deleted ``resolve_policy`` along with the rest of the per-row
    resolution engine, so this now passes vacuously (the pattern can match
    nothing that exists). Left in place as a zero-cost regression guard: it
    would immediately catch the name being resurrected as a shortcut around
    the ordered-ruleset boundary.
    """
    sites = _call_sites(
        re.compile(r"\bresolve_policy\s*\("),
        skip={"src/core/policies.py"},  # would have owned the resolution
    )
    assert sites == {}, f"policy resolution leaked into adapters: {set(sites)}"


def test_the_two_call_sites_are_both_in_core():
    """ "Enforced in core" is about WHERE, not just how many. Both sites are
    core modules (``src/core/`` and ``src/services/``, the layers adapters
    depend on) -- neither is a handler, router, or tool."""
    sites = _call_sites(re.compile(r"\bcheck_eligibility\s*\("), skip={"src/core/policies.py"})
    for relative in sites:
        assert relative.startswith(("src/core/", "src/services/")), (
            f"{relative} is an adapter; eligibility must be decided in core"
        )
    for forbidden in ("src/handlers/", "src/api/routers/", "src/api/mcp_tools.py"):
        assert not any(site.startswith(forbidden) for site in sites)


def test_re_request_traverses_an_enforcement_seam():
    """Spec section 5: a user who lost eligibility since the original grant is
    refused when they click "Request again".

    ``src/handlers/re_request.py`` mints a NEW provisional and resumes it
    through the same two-phase Slack machinery, so the click-time recheck is
    the snapshot seam -- there is no separate re-request policy path, and there
    must not be one. Asserted structurally (the handler calls
    ``resume_submission``, whose ``_process`` default is
    ``process_submission_request`` -> ``_resolve_submission_snapshot``) rather
    than by re-driving the whole Slack flow a third time.
    """
    source = (_src_root() / "src/handlers/re_request.py").read_text()
    assert "core_requests.resume_submission(" in source
    assert "check_eligibility" not in source, "re_request must not grow an eligibility check of its own"
