"""The GitHub MCP tool bodies, driven through the boundary's own in-memory MCP server."""

from __future__ import annotations

import dataclasses
import types
from datetime import UTC, datetime

import pytest

from src.core import github_mcp_contract as contract
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.security import github_mcp_app, web_ingress
from src.security.github_mcp_app import McpServices
from tests.security.test_github_email_submit import REPO, FakeClaimStore, Harness, _intent, _snapshot

pytestmark = pytest.mark.anyio

ORG_A = "5550001"
ORG_B = "5550002"
ORGS = OrganizationConfig((GitHubOrganization(ORG_A, "acmesecurity"), GitHubOrganization(ORG_B, "acme-playground")))
EMAIL = "alice@example.test"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _record(repo_id, name, org=ORG_A, *, writable=True, archived=False):
    return types.SimpleNamespace(
        repository_id=str(repo_id),
        name=name,
        organization_id=org,
        organization_login=ORGS.login_for(org),
        writable=writable,
        archived=archived,
    )


class FakeDeps:
    unpublished = False

    def __init__(self, records):
        self.organizations = ORGS
        self.records = records

    def _check(self):
        if self.unpublished:
            from src.github_jit.catalog import SnapshotNotPublished

            raise SnapshotNotPublished("not published")

    def read_catalog(self, *, organization_id):
        self._check()
        rows = tuple(r for r in self.records if r.organization_id == organization_id)
        return types.SimpleNamespace(repositories=rows)

    def repository_record(self, *, organization_id, repository_id):
        self._check()
        for r in self.records:
            if r.organization_id == organization_id and r.repository_id == repository_id:
                return r
        return None

    def resolve_identity(self, *, corporate_identity, organization_id, surface):
        return types.SimpleNamespace(github_user_id="77001", github_login="alice-gh")


class StatefulClaims(FakeClaimStore):
    def __init__(self):
        super().__init__()
        self.done = {}

    def begin_claim(self, key, *, claimant, now):
        self.begun.append(key)
        if key in self.done:
            return types.SimpleNamespace(replayed=True, result=self.done[key])
        self.done[key] = {"intent_id": "gh_1", "route": "approval"}
        return types.SimpleNamespace(replayed=False, result=None)


class World:
    def __init__(self, records=None, *, multi_org=True, surface_on=True, route="approval", floor=None):
        self.records = records or [_record(9990001, "Repo-A")]
        self.harness = Harness(surface="mcp", route=route, floor=floor, claims=StatefulClaims())
        self.harness.non_primary_allowed = multi_org
        self.surface_on = surface_on
        self.snapshot_status = "awaiting_approval"
        self.states: dict = {}
        self.listed: list = []

    def services(self) -> McpServices:
        h = self.harness

        def read_snapshot(intent_id):
            if intent_id in self.states:
                return self.states[intent_id]
            from src.github_jit.authority_store import IntentNotFound

            if intent_id != "gh_1" or not h.claims.done:
                raise IntentNotFound(intent_id)
            snap = _snapshot(status=self.snapshot_status, surface="mcp")
            return snap

        def submit_services(deadline):
            return dataclasses.replace(
                h.services(),
                deps=FakeDeps(self.records),
                now=lambda: NOW,
                read_snapshot=read_snapshot,
            )

        return McpServices(
            submit_services=submit_services,
            surface_stores=lambda: {
                "authority_store": types.SimpleNamespace(query_subject_intent_ids=lambda s, limit: self.listed)
            },
            mcp_requests_enabled=lambda: self.surface_on,
        )


def _identity():
    return web_ingress.WebIdentity(
        email=EMAIL,
        session_id="s",
        client_id="mcpc_people",
        actor_type="oauth_user",
        is_admin=False,
        first_party=False,
        agent_context=False,
        scopes=("requests:create",),
    )


async def _call(world, tool, arguments):
    from mcp import Client

    token = github_mcp_app.CURRENT_MCP_IDENTITY.set(_identity())
    services_token = github_mcp_app.CURRENT_MCP_SERVICES.set(world.services())
    try:
        async with Client(github_mcp_app.build_github_mcp_server()) as client:
            return await client.call_tool(tool, arguments)
    finally:
        github_mcp_app.CURRENT_MCP_SERVICES.reset(services_token)
        github_mcp_app.CURRENT_MCP_IDENTITY.reset(token)


def _error_text(result) -> str:
    assert result.is_error
    text = result.content[0].text
    return text.split(": ", 1)[1] if text.startswith("Error executing tool ") else text


def test_every_tool_is_registered():
    assert set(github_mcp_app.TOOL_IMPLEMENTATIONS) == set(contract.TOOL_NAMES)


async def test_list_repositories_returns_writable_unarchived_capped_at_200():
    records = [_record(1000 + i, f"core-{i:03}") for i in range(250)]
    records += [_record(5, "old", archived=True), _record(6, "ro", writable=False)]
    records += [_record(7, "core-x", ORG_B), _record(8, "other", ORG_B)]
    world = World(records)

    result = await _call(world, contract.LIST_REPOSITORIES, {})
    assert result.structured_content["count"] == 200
    assert result.structured_content["truncated"] is True

    result = await _call(world, contract.LIST_REPOSITORIES, {"query": "CORE-X"})
    assert [r["name"] for r in result.structured_content["repositories"]] == ["acme-playground/core-x"]

    result = await _call(world, contract.LIST_REPOSITORIES, {"organization": "acme-playground"})
    content = result.structured_content
    assert content["count"] == 2 and content["truncated"] is False
    assert {r["organization"] for r in content["repositories"]} == {"acme-playground"}


async def test_request_resolves_owner_slash_name_and_submits_on_the_mcp_surface():
    world = World()
    arguments = {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "fix"}
    result = await _call(world, contract.REQUEST_ACCESS, arguments)
    content = result.structured_content
    assert not result.is_error
    assert content["status"] == "awaiting_approval"
    assert content["github_login"] == "octocat"
    assert content["replayed"] is False
    assert content["repository"] == "acmesecurity/Repo-A"
    create = world.harness.creates[0]
    assert world.harness.claims.begun[0].startswith("GHMCP#")
    assert create is not None


async def test_the_core_is_given_the_mcp_surface_request():
    seen = []
    world = World()
    real = github_mcp_app.TOOL_IMPLEMENTATIONS[contract.REQUEST_ACCESS]
    from src.security import github_email_submit as core

    original = core.submit_email_request

    def spy(request, **kwargs):
        seen.append(request)
        return original(request, **kwargs)

    import unittest.mock as mock

    with mock.patch.object(core, "submit_email_request", spy):
        await _call(world, contract.REQUEST_ACCESS, {"repository": "9990001", "role": "read", "justification": "x"})
    assert real is github_mcp_app.TOOL_IMPLEMENTATIONS[contract.REQUEST_ACCESS]
    request = seen[0]
    assert request.surface == "mcp" and request.email == EMAIL and request.shown_subject is None
    assert request.claim_key.startswith("GHMCP#")


async def test_an_approvers_request_reports_the_execute_route():
    world = World(route="execute", floor="skipped_approver")
    result = await _call(
        world, contract.REQUEST_ACCESS, {"repository": "acmesecurity/repo-a", "role": "write", "justification": "fix"}
    )
    assert result.structured_content["status"] == "approved_dispatching"


@pytest.mark.parametrize(
    "arguments",
    [
        {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "   "},
        {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "x" * 1001},
        {"repository": "AcmeSecurity/Repo-A", "role": "owner", "justification": "x"},
        {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "x", "duration_hours": 0},
        {"repository": "  ", "role": "write", "justification": "x"},
    ],
)
async def test_request_validates_arguments(arguments):
    world = World()
    result = await _call(world, contract.REQUEST_ACCESS, arguments)
    assert _error_text(result).startswith("invalid_request:")
    assert world.harness.claims.begun == []


def _request(repository, **extra):
    return {"repository": repository, "role": "read", "justification": "x", **extra}


async def test_owner_slash_name_matches_case_insensitively_against_the_short_name():
    world = World([_record(1, "Repo-A"), _record(2, "Repo-A", ORG_B)])
    result = await _call(world, contract.REQUEST_ACCESS, _request("ACMESECURITY/repo-a"))
    assert not result.is_error


async def test_a_same_named_repo_in_both_orgs_resolves_to_the_owner_given():
    deps = FakeDeps([_record(1, "shared"), _record(2, "shared", ORG_B)])
    assert github_mcp_app.resolve_repository("acme-playground/SHARED", deps=deps, allow_non_primary=True) == (
        ORG_B,
        deps.records[1],
    )
    assert github_mcp_app.resolve_repository("AcmeSecurity/shared", deps=deps, allow_non_primary=True)[0] == ORG_A


async def test_the_right_name_under_the_wrong_owner_is_unavailable():
    world = World([_record(1, "only-in-a")])
    result = await _call(world, contract.REQUEST_ACCESS, _request("acme-playground/only-in-a"))
    assert _error_text(result).startswith("github_repository_unavailable:")


@pytest.mark.parametrize("ref", ["a/b/c", "/name", "owner/", "acmesecurity//x"])
async def test_malformed_repository_refs_are_invalid(ref):
    result = await _call(World(), contract.REQUEST_ACCESS, _request(ref))
    assert _error_text(result).startswith("invalid_request:")


@pytest.mark.parametrize("tool_arguments", [("list", {}), ("name", "acmesecurity/Repo-A"), ("id", "9990001")])
async def test_an_unpublished_catalog_is_catalog_unavailable(tool_arguments):
    world = World()
    original = FakeDeps.unpublished
    FakeDeps.unpublished = True
    try:
        kind, value = tool_arguments
        if kind == "list":
            result = await _call(world, contract.LIST_REPOSITORIES, {})
        else:
            result = await _call(world, contract.REQUEST_ACCESS, _request(value))
    finally:
        FakeDeps.unpublished = original
    assert _error_text(result).startswith("github_catalog_unavailable:")


async def test_unwritable_and_archived_repos_are_not_requestable_or_listed():
    world = World([_record(1, "ro", writable=False), _record(2, "old", archived=True), _record(3, "ok")])
    for ref in ("acmesecurity/ro", "2", "acmesecurity/old", "1"):
        result = await _call(world, contract.REQUEST_ACCESS, _request(ref))
        assert _error_text(result).startswith("github_repository_unavailable:"), ref
    listed = await _call(world, contract.LIST_REPOSITORIES, {})
    assert [r["name"] for r in listed.structured_content["repositories"]] == ["acmesecurity/ok"]


def test_a_boolean_duration_is_invalid():
    world = World()
    from mcp.server.mcpserver.exceptions import ToolError

    body = github_mcp_app.TOOL_IMPLEMENTATIONS[contract.REQUEST_ACCESS]
    with pytest.raises(ToolError, match="invalid_request"):
        body(
            _identity(),
            world.services(),
            {"repository": "AcmeSecurity/Repo-A", "role": "read", "justification": "x", "duration_hours": True},
        )


async def test_a_playground_repo_is_refused_when_multi_org_is_off():
    world = World([_record(7, "p", ORG_B)], multi_org=False)
    result = await _call(
        world, contract.REQUEST_ACCESS, {"repository": "acme-playground/p", "role": "read", "justification": "x"}
    )
    assert _error_text(result).startswith("github_organization_paused:")


async def test_unknown_owner_and_missing_repo_are_refused():
    world = World()
    result = await _call(
        world, contract.REQUEST_ACCESS, {"repository": "nobody/p", "role": "read", "justification": "x"}
    )
    assert _error_text(result).startswith("github_organization_unknown:")
    result = await _call(
        world, contract.REQUEST_ACCESS, {"repository": "acmesecurity/missing", "role": "read", "justification": "x"}
    )
    assert _error_text(result).startswith("github_repository_unavailable:")


async def test_a_retry_in_the_same_hour_replays_the_same_request_id_with_current_status():
    world = World()
    arguments = {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "fix"}
    first = (await _call(world, contract.REQUEST_ACCESS, arguments)).structured_content
    second = (await _call(world, contract.REQUEST_ACCESS, arguments)).structured_content
    assert second["request_id"] == first["request_id"]
    assert second["replayed"] is True
    assert "hint" not in second

    world.snapshot_status = "denied"
    third = (await _call(world, contract.REQUEST_ACCESS, arguments)).structured_content
    assert third["status"] == "denied"
    assert third["hint"] == "This request was already decided. Change the justification to submit a new request."


async def test_a_replay_of_an_unconfirmed_request_carries_no_resubmit_hint():
    """`unconfirmed` is non-terminal: a grant's outcome is unknown, so telling the caller to
    submit a new request would be wrong. `granted` is decided and keeps the hint."""
    world = World()
    arguments = {"repository": "AcmeSecurity/Repo-A", "role": "write", "justification": "fix"}
    await _call(world, contract.REQUEST_ACCESS, arguments)

    world.snapshot_status = "unconfirmed"
    replay = (await _call(world, contract.REQUEST_ACCESS, arguments)).structured_content
    assert replay["replayed"] is True and replay["status"] == "unconfirmed"
    assert "hint" not in replay

    world.snapshot_status = "granted"
    decided = (await _call(world, contract.REQUEST_ACCESS, arguments)).structured_content
    assert decided["hint"] == github_mcp_app.ALREADY_DECIDED_HINT


async def test_an_unknown_login_renders_the_organization_id_not_none():
    class LoginlessOrgs(OrganizationConfig):
        """The configured organizations, except that no login is known."""

        def login_for(self, organization_id):
            return None

    loginless = LoginlessOrgs(ORGS.organizations)

    world = World()
    original = world.services

    def services():
        built = original()

        def submit_services(deadline):
            submit = built.submit_services(deadline)
            submit.deps.organizations = loginless
            return submit

        return dataclasses.replace(built, submit_services=submit_services)

    world.services = services
    result = await _call(
        world, contract.REQUEST_ACCESS, {"repository": "9990001", "role": "read", "justification": "x"}
    )
    assert not result.is_error, result
    assert result.structured_content["repository"] == f"{ORG_A}/Repo-A"
    assert "None" not in result.structured_content["repository"]


async def test_status_of_someone_elses_request_is_not_found():
    world = World()
    other = _snapshot(surface="mcp")
    other.intent = _intent("mcp", intent_id="gh_9", email="bob@example.test")
    other.stored_intent = types.SimpleNamespace(intent=other.intent, grant_deadline=None)
    world.states["gh_9"] = other
    theirs = await _call(world, contract.GET_REQUEST_STATUS, {"request_id": "gh_9"})
    missing = await _call(world, contract.GET_REQUEST_STATUS, {"request_id": "gh_404"})
    assert _error_text(theirs) == _error_text(missing)
    assert "Request not found" in _error_text(theirs)


async def test_status_of_my_own_request_is_the_shared_shape():
    world = World()
    mine = _snapshot(surface="mcp")
    mine.stored_intent = types.SimpleNamespace(intent=mine.intent, grant_deadline=None)
    mine.operation = None
    world.states["gh_1"] = mine
    result = await _call(world, contract.GET_REQUEST_STATUS, {"request_id": "gh_1"})
    assert not result.is_error
    assert result.structured_content["request_id"] == "gh_1"
    assert result.structured_content["source"] == "mcp"


async def test_list_my_requests_returns_the_shared_shape_and_truncated():
    world = World()
    result = await _call(world, contract.LIST_MY_REQUESTS, {})
    assert result.structured_content == {"requests": [], "count": 0, "truncated": False}
    for bad in (0, 51):
        assert _error_text(await _call(world, contract.LIST_MY_REQUESTS, {"limit": bad})).startswith("invalid_request:")


async def test_list_my_requests_returns_rows_through_the_tool():
    world = World([_record(REPO, "Repo-A")])
    mine = _snapshot(surface="mcp")
    mine.stored_intent = types.SimpleNamespace(intent=mine.intent, grant_deadline=None)
    mine.operation = None
    other = _snapshot(surface="mcp")
    other.intent = _intent("mcp", intent_id="gh_2", email="bob@example.test")
    world.states = {"gh_1": mine, "gh_2": other}
    world.listed = [("gh_1", NOW.isoformat()), ("gh_2", NOW.isoformat())]

    result = await _call(world, contract.LIST_MY_REQUESTS, {})

    assert not result.is_error
    body = result.structured_content
    assert set(body) == {"requests", "count", "truncated"}
    assert body["count"] == 1 and body["truncated"] is False
    (row,) = body["requests"]
    assert row["request_id"] == "gh_1"
    assert row["organization_id"] == ORG_A
    assert row["organization_login"] == "acmesecurity"
    assert row["repository_id"] == REPO
    assert row["repository_name"] == "Repo-A"
    assert row["role"] == "write"
    assert row["status"] == "denied"
    assert row["source"] == "mcp"
    assert row["requested_duration_hours"] == 2
    assert row["expires_at"] is None
