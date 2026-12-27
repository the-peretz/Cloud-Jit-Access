"""GitHub JIT on the EXISTING public API surface (Task 21).

This file is about doors, not about GitHub. Every prior task in this build
created new code under ``src/github_jit/``; this one wires the production
API to it, and the risk is entirely that ONE of the several doors into a
GitHub mutation was left unguarded while every other door was reviewed and
found correct. Task 20's Critical finding was exactly that shape --
``_refuse_reactivation`` was correct, well built, and simply never applied
to the second entry point.

So the tests below are organised BY DOOR, not by feature, and the class
names name the door. The full guards x entry-points matrix is in the task
report; this file is its executable half.

THE FIVE PROPERTIES, and where each is proven:

1. Self-only despite ``requester_email`` substitution -- ``TestSelfOnly``.
   Note this must hold for an ADMIN too: the general API deliberately lets
   an admin file a request on another person's behalf (``_resolve_requester``
   in ``write_requests.py``), and GitHub's spec excludes "requesting for
   another user" outright. An admin is exactly the caller the general rule
   would let through, so the admin case is the one that matters.
2. Non-human principals refused -- ``TestOnlyHumanFirstPartyAccess``, one
   test per principal type, because "the happy path works" proves nothing
   about the others.
3. No mutation-capable ``GitHubProvider`` in the general factory --
   ``TestTheGeneralFactoryHasNoGitHubProvider``, pinned structurally.
4. No reusable credentials forwarded, no new digest signed --
   ``TestTheApiProvesNothingItself``.
5. Reads come from authority-owned projections --
   ``TestTamperedProjectionReads``.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

GITHUB_BODY = {
    "provider": "github",
    "account_id": "R_kgDOAbCdEf",
    "role": "write",
    "justification": "shipping the release branch",
}

AWS_BODY = {
    "provider": "aws",
    "account_id": "123456789012",
    "role": "ReadOnly",
    "justification": "debugging a prod incident",
}

HEADERS = {"Idempotency-Key": "idem-1"}


@pytest.fixture(autouse=True)
def slack_client():
    with patch("src.api.routers.write_requests.get_slack_client") as mock:
        yield mock


@pytest.fixture
def core_create():
    """Patched so a test that reaches core is VISIBLE as having reached it.

    Every refusal test below asserts ``core_create.assert_not_called()`` in
    addition to the status code: a 403 produced for the wrong reason (a
    generic scope denial, say) while the request still reached core would
    otherwise read as a pass.
    """
    with patch("src.api.routers.write_requests.create_request") as mock:
        request = MagicMock()
        request.request_id = "r-1"
        request.status = "pending"
        request.source = "web"
        mock.return_value = request
        yield mock


def _human(make_client, **kwargs):
    """A real console human: first-party oauth_user."""
    kwargs.setdefault("actor_type", "oauth_user")
    kwargs.setdefault("first_party", True)
    return make_client(**kwargs)


class TestSelfOnly:
    """Property 1. The alice/malice class this repo has shipped before."""

    def test_a_github_request_for_another_user_is_refused(self, make_client, core_create):
        client = _human(make_client, email="alice@acme.example")
        response = client.post(
            "/v1/requests",
            json={**GITHUB_BODY, "requester_email": "malice@acme.example"},
            headers=HEADERS,
        )
        assert response.status_code == 403
        assert response.json()["code"] == "github_self_only"
        core_create.assert_not_called()

    def test_an_ADMIN_cannot_substitute_either(self, make_client, core_create):
        """The case the general rule would let through. ``_resolve_requester``
        permits an admin to name another requester for AWS; GitHub's spec
        excludes delegation entirely, so the admin exemption must NOT apply."""
        client = _human(make_client, email="admin@acme.example", is_admin=True)
        response = client.post(
            "/v1/requests",
            json={**GITHUB_BODY, "requester_email": "malice@acme.example"},
            headers=HEADERS,
        )
        assert response.status_code == 403
        assert response.json()["code"] == "github_self_only"
        core_create.assert_not_called()

    def test_an_admin_CAN_still_substitute_for_aws(self, make_client, core_create):
        """The regression half. The self-only rule must be GitHub-scoped, not
        a global tightening of an existing production behavior."""
        client = _human(make_client, email="admin@acme.example", is_admin=True)
        response = client.post(
            "/v1/requests",
            json={**AWS_BODY, "requester_email": "bob@acme.example"},
            headers=HEADERS,
        )
        assert response.status_code == 201
        assert core_create.call_args.kwargs["requester_email"] == "bob@acme.example"

    def test_naming_ONESELF_explicitly_is_not_a_substitution(self, make_client, core_create):
        """A client that helpfully echoes the caller's own email must not be
        refused -- the rule is about targeting ANOTHER person."""
        client = _human(make_client, email="alice@acme.example")
        response = client.post(
            "/v1/requests",
            json={**GITHUB_BODY, "requester_email": "alice@acme.example"},
            headers=HEADERS,
        )
        assert response.status_code != 403

    def test_case_and_whitespace_do_not_defeat_the_self_check(self, make_client, core_create):
        client = _human(make_client, email="alice@acme.example")
        response = client.post(
            "/v1/requests",
            json={**GITHUB_BODY, "requester_email": "  ALICE@Acme.Example  "},
            headers=HEADERS,
        )
        assert response.status_code != 403


class TestOnlyHumanFirstPartyAccess:
    """Property 2. One test per non-human principal type.

    ``assert_not_called`` on core is what makes each of these prove a
    REFUSAL rather than merely a non-201: an unrelated 500 would also fail a
    ``== 201`` assertion.
    """

    def test_an_api_key_cannot_request_github(self, make_client, core_create):
        client = make_client(actor_type="api_key", email="svc@acme.example")
        response = client.post("/v1/requests", json=GITHUB_BODY, headers=HEADERS)
        assert response.status_code == 403
        assert response.json()["code"] == "github_requires_human"
        core_create.assert_not_called()

    def test_an_mcp_client_cannot_request_github(self, make_client, core_create):
        """A non-first-party oauth_user IS an MCP/DCR client -- ``source_for``
        classifies it as ``mcp`` for exactly this reason."""
        client = make_client(actor_type="oauth_user", first_party=False, email="mcp@acme.example")
        response = client.post("/v1/requests", json=GITHUB_BODY, headers=HEADERS)
        assert response.status_code == 403
        assert response.json()["code"] == "github_requires_human"
        core_create.assert_not_called()

    def test_an_agent_context_token_cannot_request_github(self, make_client, core_create):
        """Refused ahead of the GitHub check by the existing agent guard --
        which is fine, as long as it IS refused. Asserted on the effect, not
        on which guard fired, because either answer is correct here."""
        client = make_client(actor_type="oauth_user", first_party=True, agent_context=True, email="agent@acme.example")
        response = client.post("/v1/requests", json=GITHUB_BODY, headers=HEADERS)
        assert response.status_code == 403
        core_create.assert_not_called()

    def test_an_admin_api_key_is_still_refused(self, make_client, core_create):
        """Admin scope is not humanity. An api_key holding approvals:write is
        the most privileged non-human credential in the system and must not
        be the one that slips through."""
        client = make_client(actor_type="api_key", is_admin=True, email="svc@acme.example")
        response = client.post("/v1/requests", json=GITHUB_BODY, headers=HEADERS)
        assert response.status_code == 403
        assert response.json()["code"] == "github_requires_human"
        core_create.assert_not_called()

    def test_an_api_key_can_still_request_aws(self, make_client, core_create):
        """The regression half: the human-only rule is GitHub-scoped."""
        client = make_client(actor_type="api_key", email="svc@acme.example")
        response = client.post("/v1/requests", json=AWS_BODY, headers=HEADERS)
        assert response.status_code == 201
        core_create.assert_called_once()

    def test_the_mcp_request_access_tool_still_refuses_github(self):
        """The OTHER door onto the same core function. Pinned here as well as
        in ``tests/github_jit/test_provider_surface.py`` because this file is
        the guards x doors matrix and a door proven elsewhere is still a door
        this matrix must account for."""
        from src.api.mcp_tools import mcp_requestable_providers

        assert "github" not in mcp_requestable_providers()


class TestTheProviderIsCasePreservedAndExplicit:
    """The brief: 'repository ID may occupy the existing wire ``account_id``
    compatibility slot, with explicit ``provider=github`` and repository
    labels'. So the refusals above must key on the PROVIDER FIELD, and must
    not be defeatable by case or padding."""

    @pytest.mark.parametrize("provider", ["GitHub", "GITHUB", " github ", "GitHub "])
    def test_a_case_variant_provider_is_still_treated_as_github(self, make_client, core_create, provider):
        client = make_client(actor_type="api_key", email="svc@acme.example")
        response = client.post("/v1/requests", json={**GITHUB_BODY, "provider": provider}, headers=HEADERS)
        assert response.status_code == 403, f"{provider!r} bypassed the GitHub guard"
        core_create.assert_not_called()


class TestTheGeneralFactoryHasNoGitHubProvider:
    """Property 3, pinned STRUCTURALLY so a later task cannot add one
    silently. Two independent assertions, because each catches a different
    way the pin could be defeated."""

    def test_get_provider_refuses_github(self):
        from src.services.providers import get_provider

        with pytest.raises(ValueError, match="Unknown cloud provider"):
            get_provider("github")

    def test_no_module_in_the_provider_package_defines_a_github_provider(self):
        """The membership check above passes the instant someone adds an
        ``elif cloud_provider == "github"`` branch AND forgets to update it.
        This one fails on the CLASS existing at all, which is the artifact a
        mutation-capable provider would have to bring with it."""
        import pkgutil

        import src.services.providers as providers_pkg

        names = [module.name for module in pkgutil.iter_modules(providers_pkg.__path__)]
        assert not [name for name in names if "github" in name.lower()], (
            f"a github module appeared in the general provider package: {names}"
        )

    def test_the_factory_source_names_no_github_branch(self):
        import inspect

        import src.services.providers as providers_pkg

        assert "github" not in inspect.getsource(providers_pkg.get_provider).lower()


class TestTheApiProvesNothingItself:
    """Property 4. The API layer carries authority-owned evidence; it never
    holds a reusable credential and never asks the authority to sign a fresh
    digest over caller-supplied content."""

    def test_the_write_router_imports_no_signing_or_broker_surface(self):
        import inspect

        from src.api.routers import write_requests

        source = inspect.getsource(write_requests)
        for forbidden in ("signing", "broker", "kms", "private_key", "installation_token"):
            assert forbidden not in source.lower(), f"write_requests must not reference {forbidden}"

    def test_the_github_guard_module_imports_no_credential_surface(self):
        """Checked on the IMPORT GRAPH, not on the source text.

        A substring scan over the source would match the module's own prose
        (it discusses signing and authority precisely because it is the
        boundary), which is a false positive that would either fail
        spuriously or force the documentation to be written worse. What
        actually matters is what the module can REACH: a guard that imported
        boto3 or the signing module could hold a credential."""
        import ast
        import inspect

        from src.core import github_requests

        tree = ast.parse(inspect.getsource(github_requests))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        for forbidden in ("boto3", "src.github_jit.signing", "src.github_jit.broker", "src.github_jit.client"):
            assert not any(name == forbidden or name.startswith(forbidden + ".") for name in imported), (
                f"the guard must not import {forbidden}; it imports {sorted(imported)}"
            )


class TestCoreRefusesGithubWithoutAuthorityEvidence:
    """The door BELOW the router. A guard that lives only in the router is a
    guard on one of two doors -- ``core.requests.create_request`` is reachable
    from the Slack handlers and from any future adapter."""

    def test_create_request_refuses_a_github_provider(self):
        from src.core.errors import PolicyViolation
        from src.core.requests import create_request

        with pytest.raises(PolicyViolation, match="github_authority_required"):
            create_request(
                requester_email="alice@acme.example",
                provider="github",
                account_id="R_kgDOAbCdEf",
                role="write",
                justification="j",
                source="web",
                idempotency_token="idem-1",
                client=MagicMock(),
            )

    def test_the_refusal_happens_before_any_durable_write(self):
        """Asserts the WORK DID NOT HAPPEN, not merely that it raised.
        ``assert not raised`` proves nothing; neither does a raise on its own
        if the row was written first."""
        from src.core.errors import PolicyViolation
        from src.core.requests import create_request

        with (
            patch("src.core.requests.begin_submission") as begin,
            patch("src.core.requests.check_eligibility") as eligibility,
            patch("src.core.requests.resolve_slack_user_id") as resolve,
            pytest.raises(PolicyViolation, match="github_authority_required"),
        ):
            create_request(
                requester_email="alice@acme.example",
                provider="github",
                account_id="R_kgDOAbCdEf",
                role="write",
                justification="j",
                source="web",
                idempotency_token="idem-2",
                client=MagicMock(),
            )
        begin.assert_not_called()
        resolve.assert_not_called()
        # The GitHub refusal precedes even the eligibility read: a provider
        # this path cannot execute must cost zero round trips.
        eligibility.assert_not_called()

    def test_aws_still_reaches_the_eligibility_gate(self):
        """The regression half, and the mutation-catcher: a guard written as
        an unconditional refusal would pass every test above."""
        from src.core.requests import create_request

        with (
            patch("src.core.requests.check_eligibility") as eligibility,
            patch("src.core.requests.build_idempotency_identity", return_value=("r-1", "sub-1")),
            patch("src.core.requests.pending_request_for_account", return_value=None),
            patch("src.core.requests.resolve_slack_user_id", return_value="U1"),
            patch("src.core.requests.begin_submission") as begin,
            patch("src.core.requests.resume_submission") as resume,
            patch("src.core.requests.route_approval", side_effect=lambda c, r: r),
        ):
            begin.return_value = MagicMock()
            resume.return_value = MagicMock()
            create_request(
                requester_email="alice@acme.example",
                provider="aws",
                account_id="123456789012",
                role="ReadOnly",
                justification="j",
                source="web",
                idempotency_token="idem-3",
                client=MagicMock(),
            )
        eligibility.assert_called_once()


class TestTheAutoApproveSeamCannotReachAGithubMutation:
    """The seam the dispatch brief singled out. ``_auto_approve`` at
    ``core/requests.py`` is a test-injection parameter, so a caller CAN
    supply one; what must be impossible is that path reaching a GitHub
    provider write.

    Note the global toggle is protected storage (``core_config.
    auto_approve_enabled``, fail-closed) and is not settable from any wire
    field -- so the question is not "can a caller set it" but "if it is on,
    can a github row auto-grant". It cannot, because no github row can be
    created at all; this class pins the SECOND line of defence anyway,
    because a defence that depends on an earlier guard staying correct is
    exactly the shape Task 20's Critical had.
    """

    def test_approve_refuses_a_github_request(self):
        from src.core.approvals import approve_for_actor
        from src.core.errors import PolicyViolation

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.status = "pending"
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            pytest.raises(PolicyViolation, match="github_authority_required"),
        ):
            approve_for_actor(
                request_id="r-1",
                approver_id="admin@acme.example",
                client=MagicMock(),
            )

    def test_auto_approve_refuses_a_github_request(self):
        from src.core.approvals import auto_approve

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.approval_mode = "global"
        with patch("src.core.approvals.get_access_request", return_value=request):
            assert auto_approve(MagicMock(), "r-1") is False

    def test_auto_approve_does_not_call_the_grant_engine_for_github(self):
        """Proves the work did NOT happen, not merely that False came back."""
        from src.core.approvals import auto_approve

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.approval_mode = "global"
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.approve") as engine,
        ):
            auto_approve(MagicMock(), "r-1")
        engine.assert_not_called()

    def test_auto_approve_still_runs_for_aws(self):
        """The equivalent-mutant guard: a blanket ``return False`` passes the
        three tests above."""
        from src.core.approvals import auto_approve

        request = MagicMock()
        request.cloud_provider = "aws"
        request.request_id = "r-1"
        request.approval_mode = "global"
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.approve") as engine,
        ):
            auto_approve(MagicMock(), "r-1")
        engine.assert_called_once()


class TestRevokeRoutingRefusesGithub:
    """The third mutation door. GitHub revocation is its own worker (Task 18);
    the general revoke path must never attempt one."""

    def test_core_revoke_refuses_a_github_request(self):
        from src.core.errors import PolicyViolation
        from src.core.grants import revoke

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.status = "granted"
        with (
            patch("src.core.grants.get_access_request", return_value=request),
            pytest.raises(PolicyViolation, match="github_authority_required"),
        ):
            revoke("r-1", "admin@acme.example", "api", client=MagicMock())

    def test_the_admin_revoke_route_surfaces_the_refusal(self, make_client):
        client = _human(make_client, email="admin@acme.example", is_admin=True)
        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.status = "granted"
        with (
            patch("src.core.grants.get_access_request", return_value=request),
            patch("src.api.routers.admin_actions.get_slack_client"),
        ):
            response = client.post("/v1/grants/r-1/revoke", json={})
        # 422 is this API's existing mapping for PolicyViolation (see
        # src/api/errors.py) -- the refusal reuses that type deliberately so
        # every caller's existing CoreError handling routes it; asserting
        # the CODE as well as the status is what makes this prove the GITHUB
        # guard fired rather than some other policy refusal.
        assert response.status_code == 422
        assert response.json()["code"] == "policy_violation"
        assert "github_authority_required" in response.json()["message"]

    def test_the_grant_execution_seam_refuses_a_github_request(self):
        """The lowest door: even holding a provider object, the shared
        execution seam must not carry a github row to a provider call."""
        from src.services.grant_execution import execute_assign_role

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        provider = MagicMock()
        with pytest.raises(ValueError, match="github_authority_required"):
            execute_assign_role(provider, request, {})
        provider.assign_role.assert_not_called()

    def test_the_grant_execution_seam_refuses_a_github_revoke(self):
        from src.services.grant_execution import execute_revoke_role

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        provider = MagicMock()
        with pytest.raises(ValueError, match="github_authority_required"):
            execute_revoke_role(provider, request, {})
        provider.revoke_role.assert_not_called()

    @pytest.mark.parametrize(
        ("helper_name", "call"),
        [
            ("execute_check_role_assignment", lambda fn, provider, request: fn(provider, request)),
            ("execute_verify_role_assignment", lambda fn, provider, request: fn(provider, request)),
        ],
    )
    def test_the_READ_ONLY_execution_seams_refuse_github_too(self, helper_name, call):
        """DOORS 10 AND 11, previously enumerated but untested.

        Both are read-only status/verify queries, so the direct blast radius
        is smaller than the mutating siblings above -- but an untested door
        is a door free to diverge, and ``_refuse_github`` is applied per
        call site, not inherited. Deleting it from either of these passed
        every suite before this test existed.

        ``execute_verify_role_assignment`` matters in its own right: its
        sole caller (``grant_reconciliation.verify_provider_assignment``)
        maps ANY exception to ``None``, so a github row reaching it would be
        silently swallowed rather than surfacing -- the refusal has to
        happen here or nowhere."""
        import src.services.grant_execution as seam

        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        provider = MagicMock()
        with pytest.raises(ValueError, match="github_authority_required"):
            call(getattr(seam, helper_name), provider, request)
        provider.check_role_assignment.assert_not_called()
        assert not provider.verify_role_assignment.called

    def test_the_read_only_seams_still_carry_aws(self):
        """The equivalent-mutant control for the two doors above."""
        from src.services.grant_execution import execute_check_role_assignment

        request = MagicMock()
        request.cloud_provider = "aws"
        request.request_id = "r-1"
        request.provider_operation_id = "op-1"
        provider = MagicMock()
        provider.check_role_assignment.return_value = {"status": "SUCCEEDED"}
        with patch("src.services.grant_execution.grant_worker_enabled", return_value=False):
            assert execute_check_role_assignment(provider, request) == {"status": "SUCCEEDED"}
        provider.check_role_assignment.assert_called_once()

    def test_the_execution_seam_still_carries_aws(self):
        from src.services.grant_execution import execute_assign_role

        request = MagicMock()
        request.cloud_provider = "aws"
        request.request_id = "r-1"
        request.user_email = "alice@acme.example"
        request.account_id = "123456789012"
        request.permission = "ReadOnly"
        request.sandbox_lease_id = None
        provider = MagicMock()
        provider.assign_role.return_value = {"success": True}
        with patch("src.services.grant_execution.grant_worker_enabled", return_value=False):
            assert execute_assign_role(provider, request, {}) == {"success": True}
        provider.assign_role.assert_called_once()


class TestTamperedProjectionReads:
    """Property 6. A security claim ('this access is live') must be read from
    the authority-owned projection, never from the mutable public row."""

    def test_a_tampered_public_status_does_not_make_a_pending_grant_active(self):
        from src.github_jit.models import OperationLifecycleState, ProviderOutcome
        from src.github_jit.projection import ACTIVE_PUBLIC_STATUSES, projection_from_operation

        # The public row CLAIMS granted; the authority says the provider call
        # is still in flight. The projection must follow the authority.
        projection = projection_from_operation(
            entitlement_key="O_1/R_1/U_1",
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=False,
            repository_id="R_1",
            role="write",
            expires_at=None,
        )
        assert projection.status not in ACTIVE_PUBLIC_STATUSES
        assert projection.verified is False

    def test_the_projection_does_not_accept_a_public_status_string(self):
        from src.github_jit.models import ProviderOutcome
        from src.github_jit.projection import projection_from_operation

        with pytest.raises(KeyError, match="OperationLifecycleState"):
            projection_from_operation(
                entitlement_key="O_1/R_1/U_1",
                state="granted",
                outcome=ProviderOutcome.OBSERVED_SUCCESS,
                manual_review=False,
                repository_id="R_1",
                role="write",
                expires_at=None,
            )


class TestReadOnlyBrowsingKeepsExistingAuthorization:
    """The brief's last line: 'read-only browsing can retain existing
    authorization'. The refusals above must not have tightened the pickers."""

    def test_the_roles_picker_still_accepts_github_as_a_filter(self, make_client):
        client = _human(make_client)
        with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[]):
            response = client.get("/v1/roles?provider=github")
        assert response.status_code == 200

    def test_the_accounts_picker_still_accepts_github_as_a_filter(self, make_client):
        client = _human(make_client)
        with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[]):
            response = client.get("/v1/accounts?provider=github")
        assert response.status_code == 200

    def test_an_api_key_can_still_BROWSE_github_reference_data(self, make_client):
        """Refusing an api_key a github WRITE must not refuse it a read."""
        client = make_client(actor_type="api_key")
        with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[]):
            response = client.get("/v1/roles?provider=github")
        assert response.status_code == 200


class TestTheCompatibilitySlotIsLabelled:
    """The brief: 'repository ID may occupy the existing wire ``account_id``
    compatibility slot, with explicit ``provider=github`` and repository
    labels'. The slot reuse is what keeps every existing client working; the
    LABEL is what stops it being a lie."""

    def _request(self, **overrides):
        from src.models.request import AccessRequest

        defaults = {
            "request_id": "r-1",
            "user_email": "alice@acme.example",
            "slack_user_id": "U1",
            "account_id": "R_kgDOAbCdEf",
            "cloud_provider": "github",
            "permission": "write",
            "justification": "j",
            "status": "pending",
            "created_at": "2026-09-08T12:00:00+00:00",
        }
        defaults.update(overrides)
        return AccessRequest(**defaults)

    def test_a_github_row_is_labelled_as_a_repository(self):
        from src.api.schemas import request_summary

        summary = request_summary(self._request())
        assert summary.provider == "github"
        assert summary.account_id == "R_kgDOAbCdEf"
        assert summary.target_kind == "repository"

    def test_an_aws_row_is_still_labelled_as_an_account(self):
        """The regression half: the label must be derived, not hardcoded to
        the new word."""
        from src.api.schemas import request_summary

        summary = request_summary(self._request(cloud_provider="aws", account_id="123456789012"))
        assert summary.target_kind == "account"

    def test_a_legacy_row_with_no_stored_kind_still_labels_correctly(self):
        """``target_kind`` is additive, so every row written before this
        branch has None. Deriving from the provider is what keeps those rows
        labelled rather than blank."""
        from src.api.schemas import request_summary

        summary = request_summary(self._request(target_kind=None))
        assert summary.target_kind == "repository"

    def test_a_stored_kind_wins_over_the_derivation(self):
        from src.api.schemas import request_summary

        summary = request_summary(self._request(target_kind="organization"))
        assert summary.target_kind == "organization"

    def test_the_authority_reference_is_NOT_exposed_on_the_read_surface(self):
        """An authority-owned intent id published on a public read invites a
        client to treat it as something it can act on. It is a pointer for an
        operator, read from the audit row."""
        from src.api.schemas import RequestSummary

        assert "authority_intent_id" not in RequestSummary.model_fields

    def test_the_additive_fields_are_dropped_when_unset(self):
        """``to_item`` drops None, so a row that sets none of them stays
        byte-identical to one written before this branch. Asserted at the
        ITEM level, not through a deserializing reader: a stripped value and
        an absent one deserialize identically, so a round-trip check could
        not tell them apart."""
        item = self._request(cloud_provider="aws").to_item()
        for field in ("target_kind", "target_label", "authority_intent_id"):
            assert field not in item

    def test_the_additive_fields_round_trip_when_set(self):
        from src.models.request import AccessRequest

        original = self._request(
            target_kind="repository",
            target_label="exampleorg/platform",
            authority_intent_id="gh_abc123",
        )
        restored = AccessRequest.from_item(original.to_item())
        assert restored.target_kind == "repository"
        assert restored.target_label == "exampleorg/platform"
        assert restored.authority_intent_id == "gh_abc123"


class TestTheHumanGuardIsAnAllowlistNotADenylist:
    """Unit-level, deliberately: the HTTP tests above cannot reach this.

    Mutating the ``actor_type == "oauth_user"`` conjunct out of
    ``_require_github_human`` survives every route test in this file,
    because every producer of ``first_party=True`` in ``src/api/auth.py``
    today ALSO sets ``actor_type="oauth_user"`` -- so through HTTP the two
    conjuncts are indistinguishable and the mutant is EQUIVALENT. The
    blocking mechanism is the principal factories, not the guard.

    "Equivalent today" is precisely the property that stops being true
    without anyone noticing: a future credential type that carried
    ``first_party`` for its own reasons would inherit GitHub write access
    from a guard nobody re-read. So the conjunct is pinned HERE, against a
    hand-built principal no factory produces -- the only place the
    conjuncts can be varied independently.

    Every assertion below reads ``.code``, never ``match=``: ``str(ApiError)``
    is the human message, and a type-only assertion could not distinguish
    this refusal from the agent guard's, which is also an ApiError 403.
    """

    def _principal(self, **kwargs):
        from src.api.auth import Principal

        defaults = {
            "email": "alice@acme.example",
            "actor_type": "oauth_user",
            "is_admin": False,
            "claims": {},
            "first_party": True,
            "agent_context": False,
        }
        defaults.update(kwargs)
        return Principal(**defaults)

    def _refused(self, principal):
        from src.api.errors import ApiError
        from src.api.routers.write_requests import _require_github_human

        with pytest.raises(ApiError) as raised:
            _require_github_human(principal, "github")
        assert raised.value.code == "github_requires_human"
        assert raised.value.status == 403

    def test_a_first_party_non_oauth_principal_is_still_refused(self):
        """THE CONJUNCT UNDER TEST. ``first_party`` alone must not admit."""
        self._refused(self._principal(actor_type="api_key"))

    def test_an_oauth_non_first_party_principal_is_still_refused(self):
        self._refused(self._principal(first_party=False))

    def test_an_agent_marked_first_party_oauth_principal_is_refused(self):
        """The third conjunct, varied independently of the route-level
        ``_require_not_agent`` guard that would normally fire first."""
        self._refused(self._principal(agent_context=True))

    def test_a_wholly_unknown_actor_type_is_refused_by_default(self):
        """The allowlist property: a principal shape that does not exist
        today must be refused, not admitted."""
        self._refused(self._principal(actor_type="future_credential"))

    def test_the_real_console_human_is_admitted(self):
        """The equivalent-mutant guard for this class: an unconditional raise
        would pass all four tests above."""
        from src.api.routers.write_requests import _require_github_human

        _require_github_human(self._principal(), "github")  # does not raise

    def test_a_non_github_provider_is_never_touched_by_this_guard(self):
        from src.api.routers.write_requests import _require_github_human

        _require_github_human(self._principal(actor_type="api_key"), "aws")  # does not raise


class TestTheProviderPredicateIsTotal:
    """``is_github_provider`` is called on the way INTO validation, at doors
    whose input has not yet been type-checked -- ``refuse_github_request``
    reads ``getattr(request, "cloud_provider", None)`` off a durable record,
    which for a corrupt or partially-hydrated row can be ``None``.

    Removing its non-string branch survives every route test in this file,
    because the wire path is Pydantic-validated to ``str`` before it arrives.
    That mutant is EQUIVALENT ON THE WIRE PATH ONLY; the blocking mechanism
    there is ``CreateRequestBody.provider: str``, not this predicate. The
    RECORD path has no such validator, so the branch is pinned here.
    """

    @pytest.mark.parametrize("value", [None, 123, [], {}, object()])
    def test_a_non_string_provider_is_not_github_and_does_not_raise(self, value):
        """False, not an exception: this predicate runs ahead of the caller's
        own type handling, so raising here would turn a would-be 400 into a
        500."""
        from src.core.github_requests import is_github_provider

        assert is_github_provider(value) is False

    def test_a_record_with_no_cloud_provider_attribute_is_not_refused(self):
        from src.core.github_requests import refuse_github_request

        class Bare:
            pass

        refuse_github_request(Bare())  # does not raise

    def test_a_record_whose_provider_is_none_is_not_refused(self):
        from src.core.github_requests import refuse_github_request

        request = MagicMock()
        request.cloud_provider = None
        refuse_github_request(request)  # does not raise

    def test_the_record_guard_reads_cloud_provider_not_provider(self):
        """The durable field is ``cloud_provider``; the WIRE field is
        ``provider``. A guard that read the wire name off a record would
        silently never fire -- so this pins that a record carrying ONLY a
        ``provider`` attribute is not mistaken for a github row, and that one
        carrying ``cloud_provider`` IS."""
        from src.core.github_requests import refuse_github_request

        from src.core.errors import PolicyViolation

        wire_shaped = MagicMock(spec=["provider"])
        wire_shaped.provider = "github"
        refuse_github_request(wire_shaped)  # no cloud_provider -> not refused

        record_shaped = MagicMock(spec=["cloud_provider"])
        record_shaped.cloud_provider = "github"
        with pytest.raises(PolicyViolation, match="github_authority_required"):
            refuse_github_request(record_shaped)


class TestTheSlackApproveButtonDoorIsGuardedToo:
    """THE THIRD APPROVE DOOR, and the one a review of the other two misses.

    ``core.approvals.approve`` is the grant engine itself -- the door the
    Slack Approve BUTTON comes through, distinct from ``approve_for_actor``
    (the API) and ``auto_approve`` (the toggle). Deleting its guard survived
    every other test in this file and every test in
    ``tests/core/test_approvals_grant_seam.py``, which is precisely the
    Task 20 defect shape: a guard that is correct, well built, and applied
    to two of three entry points.

    The engine is PRESENTER-SHAPED (returns ``None`` unconditionally and
    reports refusals through the presenter), so these tests assert on the
    presenter and on the absence of provider work, never on a raise.
    """

    def _github_request(self):
        request = MagicMock()
        request.cloud_provider = "github"
        request.request_id = "r-1"
        request.status = "pending"
        return request

    def test_the_engine_refuses_a_github_request_through_the_presenter(self):
        from src.core.approvals import approve

        presenter = MagicMock()
        with patch("src.core.approvals.get_access_request", return_value=self._github_request()):
            approve(
                request_id="r-1",
                approver_id="admin@acme.example",
                client=MagicMock(),
                presenter=presenter,
            )
        presenter.notify_actor.assert_called_once()
        assert "GitHub" in presenter.notify_actor.call_args.args[1]

    def test_the_engine_resolves_no_provider_for_a_github_request(self):
        """Proves the WORK DID NOT HAPPEN. A presenter message on its own
        would not prove the engine stopped -- it could notify and continue."""
        from src.core.approvals import approve

        with (
            patch("src.core.approvals.get_access_request", return_value=self._github_request()),
            patch("src.core.approvals.get_provider") as factory,
        ):
            approve(
                request_id="r-1",
                approver_id="admin@acme.example",
                client=MagicMock(),
                presenter=MagicMock(),
            )
        factory.assert_not_called()

    def test_the_engine_refuses_a_github_request_in_EVERY_status(self):
        """The guard sits ahead of the status branches, so a stray github row
        cannot slip through by being in an unusual state -- a
        status-dependent boundary is not a boundary."""
        from src.core.approvals import approve

        for status in ("pending", "granted", "finalizing", "approved", "denied"):
            request = self._github_request()
            request.status = status
            with (
                patch("src.core.approvals.get_access_request", return_value=request),
                patch("src.core.approvals.get_provider") as factory,
            ):
                approve(
                    request_id="r-1",
                    approver_id="admin@acme.example",
                    client=MagicMock(),
                    presenter=MagicMock(),
                )
            factory.assert_not_called(), f"the engine resolved a provider for a github row in {status}"

    def test_the_engine_still_proceeds_PAST_THE_GUARD_for_an_aws_request(self):
        """The equivalent-mutant guard: an unconditional early return would
        pass all three tests above.

        Asserted at the RULES RE-CHECK, not at the provider factory. The
        engine runs a claim/lease sequence between the two that a MagicMock
        row cannot satisfy, so driving all the way to the factory would mean
        stubbing most of the engine -- and a control case held together by
        six stubs proves less about the guard than one assertion placed at
        the first step past it. ``evaluate_request`` is the very next thing
        the engine does after the github branch, so reaching it is exactly
        "the guard let this row through"."""
        from src.core.approvals import approve

        request = MagicMock()
        request.cloud_provider = "aws"
        request.request_id = "r-1"
        request.status = "pending"
        # The rules re-check sits between the github guard and the provider
        # factory and denies a MagicMock row, so it is stubbed to allow --
        # otherwise this control case would "pass" for a reason that has
        # nothing to do with the guard under test.
        allow = MagicMock()
        allow.action = "allow"
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.evaluate_request", return_value=allow) as rules,
        ):
            approve(
                request_id="r-1",
                approver_id="admin@acme.example",
                client=MagicMock(),
                presenter=MagicMock(),
            )
        rules.assert_called_once()


class TestGitHubAuditClaimsComeFromAuthorityOwnedStorage:
    """'GitHub audit/detail reads use authority-owned projections, not
    mutable public copies when making security claims' (brief).

    The public ``GET /v1/audit`` table is written by the general handlers and
    is a mutable public copy by construction -- design section 3: 'Audit
    storage must prevent public roles from rewriting GitHub authority
    events.' So the pin is that the authority's audit trail lives somewhere
    ELSE and that this router cannot reach it.
    """

    def test_the_public_audit_router_cannot_read_authority_storage(self):
        """Pinned on the import graph. A public read path that imported the
        authority stores could serve authority rows through a surface public
        roles can write to."""
        import ast
        import inspect

        from src.api.routers import audit

        tree = ast.parse(inspect.getsource(audit))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        assert not [name for name in imported if name.startswith("src.github_jit")], (
            f"the public audit router must not import authority storage: {sorted(imported)}"
        )

    def test_the_authority_audit_table_is_separate_from_the_public_one(self):
        """Two distinct logical tables, not one with a provider column."""
        from src.services.dynamo import get_table_name

        # audit_log is the PUBLIC audit table's key (src/config.py:17);
        # github_authority_audit is the authority's own (line 35). Two
        # distinct tables, so a public role holding write on the first gains
        # nothing on the second.
        assert get_table_name("github_authority_audit") != get_table_name("audit_log")

    def test_the_authority_owns_a_resolution_recorder_the_public_api_does_not_call(self):
        """``resolve_review`` has exactly one door (Task 20). The public API
        must not be a second one."""
        import ast
        import pathlib

        import src.api as api_pkg

        api_root = pathlib.Path(api_pkg.__file__).parent
        offenders = []
        for path in api_root.rglob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "src.github_jit.audit":
                    offenders.append(str(path))
        assert not offenders, f"the public API must not import the authority audit module: {offenders}"
