"""MCP read-tool tests: get_request_status, list_my_access, list_accounts,
list_roles. Same conventions as test_mcp_request_access.py (Task 10) -- the
SDK's in-memory Client, identity set directly on the ContextVar, no HTTP layer.

Reconciliations made while writing this file (see task-11-report.md for the
full narrative):

* ``core.requests.get_request`` does not exist. The single-record read seam is
  ``core.grants.get_grant(request_id)`` -- a thin wrapper over
  ``dynamo.get_access_request(request_id, consistent=True)`` that raises
  ``NotFound``. It returns the same ``src.models.request.AccessRequest``
  dataclass ``src/api/routers/requests.py``'s ``GET /v1/requests/{id}`` route
  reads, so the ownership field is ``request.user_email`` (NOT
  ``requester_email``).
* The ownership check mirrors ``routers/requests.py::get_request`` exactly:
  ``strip().casefold()`` on both sides, deny when EITHER side is blank. The
  not-found and not-yours branches raise the identical message (this module's
  ``_NOT_FOUND_MESSAGE``) so a scoped key cannot use this tool as an id
  existence oracle.
* ``core.grants.list_active_grants(requester_scope=...)`` returns a 2-tuple
  ``(grants, cursor)``, not a bare list -- verified against
  ``src/api/routers/grants.py`` and ``tests/core/test_grants.py``. Its cursor
  is NOT an exhaustion signal on a short page (see its own docstring: "a short
  page is not proof the listing is exhausted; only a ``None`` cursor means
  that"). ``list_my_access`` has no pagination parameters in its contract, so
  the tool drains the cursor itself in a bounded loop
  (``_MAX_GRANT_DRAIN_PAGES``) rather than silently truncating -- the same
  "truncating while returning a null terminator is a data-loss bug" ruling
  ``routers/accounts.py``'s module docstring already makes for the picker
  endpoints.
* A nested ``TypedDict`` (``list_my_access``'s ``grants: list[GrantEntry]``)
  requires ``typing_extensions.TypedDict``, NOT stdlib ``typing.TypedDict``, on
  this Python (3.11): Task 10's flat ``RequestAccessResult`` never exercised
  this because it has no nested container field, and stdlib TypedDict as a
  nested annotation raises ``pydantic.errors.PydanticUserError`` at
  registration time (verified with a throwaway probe script before writing
  this file). ``Optional[str]`` fields (``granted_at``/``expires_at``) DO
  populate correctly once the TypedDict itself is the typing_extensions one.
* The zero-argument tool's ``input_schema`` is
  ``{"type": "object", "properties": {}, "title": "..."}`` -- ``properties``
  IS present as an empty dict (verified empirically), so
  ``input_schema["properties"] == {}`` is a valid, non-KeyError assertion.
* The provider allowlist is ``src.services.revocation.SUPPORTED_CLOUD_PROVIDERS``
  (a frozenset, no stable order) -- the same constant ``routers/accounts.py``
  validates against. Error messages render it via ``sorted(...)``, mirroring
  that router's own reasoning for why a raw tuple literal must not be
  hand-duplicated here (nothing would keep a third copy in sync).
"""

from unittest.mock import patch

import pytest

from mcp import Client
from src.api.mcp_server import build_mcp_server
from src.api.principal import ApiPrincipal, current_principal
from src.core import policies
from src.core.errors import NotFound

READER = ApiPrincipal("key456", "api_key", "reader@acme.example", frozenset({"requests:read"}), False)
OTHER_READER = ApiPrincipal("key789", "api_key", "other@acme.example", frozenset({"requests:read"}), False)
ADMIN_KEY = ApiPrincipal(
    "keyadmin", "api_key", "admin@acme.example", frozenset({"requests:read", "approvals:write"}), True
)
NO_SCOPE_KEY = ApiPrincipal("keynoscope", "api_key", "noscope@acme.example", frozenset(), False)

ALL_READ_TOOLS = ("get_request_status", "list_my_access", "list_accounts", "list_roles")

# Matches the arguments each read tool needs so the parametrized denial test
# can call any of them uniformly.
_TOOL_ARGS = {
    "get_request_status": {"request_id": "req-abc"},
    "list_my_access": {},
    "list_accounts": {"provider": "aws"},
    "list_roles": {"provider": "aws"},
}


class FakeRequest:
    request_id = "req-abc"
    status = "granted"
    cloud_provider = "aws"
    account_id = "123456789012"
    permission = "ReadOnlyAccess"
    user_email = "reader@acme.example"
    created_at = "2026-08-01T00:00:00+00:00"
    justification = "debugging a prod incident"
    granted_at = "2026-08-01T00:05:00+00:00"
    expires_at = "2026-08-01T08:05:00+00:00"
    # Task 9 (approval-workflows plan): get_request_status now reads these
    # two additive fields off the request. None here matches this fixture's
    # existing behavior (no duration was ever requested/decided for it).
    requested_duration_hours = None
    approved_duration_hours = None


@pytest.fixture
def server():
    return build_mcp_server()


@pytest.fixture
def as_principal():
    """See test_mcp_request_access.py's identical fixture for why this resets
    via ``current_principal.set(None)`` rather than ``reset(token)``."""

    def _set(principal):
        current_principal.set(principal)

    yield _set
    current_principal.set(None)


class TestGetRequestStatus:
    @pytest.mark.anyio
    async def test_mcp_status_carries_the_reason(self, server, as_principal):
        as_principal(READER)
        row = FakeRequest()
        row.status = "failed"
        row.cloud_provider = "azure-dev"
        row.denial_reason = "You have no account in Dev."
        with patch("src.api.mcp_tools.get_grant", return_value=row):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": row.request_id})
        assert result.structured_content["denial_reason"] == row.denial_reason

    @pytest.mark.anyio
    async def test_owner_can_read_their_own_request(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.get_grant", return_value=FakeRequest()) as mock_get:
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "req-abc"})
        assert result.is_error is False
        assert result.structured_content["request_id"] == "req-abc"
        assert result.structured_content["status"] == "granted"
        assert result.structured_content["provider"] == "aws"
        assert result.structured_content["account"] == "123456789012"
        assert result.structured_content["role"] == "ReadOnlyAccess"
        assert result.structured_content["requester"] == "reader@acme.example"
        assert result.structured_content["justification"] == "debugging a prod incident"
        mock_get.assert_called_once_with("req-abc")

    @pytest.mark.anyio
    async def test_get_request_status_hides_other_users_requests(self, server, as_principal):
        """A requests:read key querying another user's request is denied with
        the SAME message as not-found -- no existence oracle."""
        as_principal(OTHER_READER)
        with patch("src.api.mcp_tools.get_grant", return_value=FakeRequest()):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "req-abc"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))

        as_principal(OTHER_READER)
        with patch("src.api.mcp_tools.get_grant", side_effect=NotFound("no such request")):
            async with Client(server) as client:
                not_found_result = await client.call_tool("get_request_status", {"request_id": "req-nonexistent"})
        not_found_text = "".join(block.text for block in not_found_result.content if hasattr(block, "text"))
        assert text == not_found_text

    @pytest.mark.anyio
    async def test_admin_key_may_read_any_request(self, server, as_principal):
        as_principal(ADMIN_KEY)
        with patch("src.api.mcp_tools.get_grant", return_value=FakeRequest()):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "req-abc"})
        assert result.is_error is False
        assert result.structured_content["requester"] == "reader@acme.example"

    @pytest.mark.anyio
    async def test_nonexistent_request_is_denied(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.get_grant", side_effect=NotFound("no such request")):
            async with Client(server) as client:
                result = await client.call_tool("get_request_status", {"request_id": "req-ghost"})
        assert result.is_error is True

    @pytest.mark.anyio
    async def test_does_not_audit(self, server, as_principal):
        as_principal(READER)
        with (
            patch("src.api.mcp_tools.get_grant", return_value=FakeRequest()),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                await client.call_tool("get_request_status", {"request_id": "req-abc"})
        mock_audit.assert_not_called()


class TestListMyAccess:
    @pytest.mark.anyio
    async def test_returns_the_callers_active_grants(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.list_active_grants", return_value=([FakeRequest()], None)):
            async with Client(server) as client:
                result = await client.call_tool("list_my_access", {})
        assert result.is_error is False
        assert result.structured_content["count"] == 1
        grant = result.structured_content["grants"][0]
        assert grant["request_id"] == "req-abc"
        assert grant["provider"] == "aws"
        assert grant["account"] == "123456789012"
        assert grant["role"] == "ReadOnlyAccess"
        assert grant["granted_at"] == "2026-08-01T00:05:00+00:00"
        assert grant["expires_at"] == "2026-08-01T08:05:00+00:00"

    @pytest.mark.anyio
    async def test_list_my_access_takes_no_arguments(self, server):
        async with Client(server) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert tools["list_my_access"].input_schema["properties"] == {}

    @pytest.mark.anyio
    async def test_list_my_access_uses_the_key_owner_email(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.list_active_grants", return_value=([], None)) as mock_list:
            async with Client(server) as client:
                await client.call_tool("list_my_access", {})
        mock_list.assert_called_once_with(requester_scope="reader@acme.example", start_key=None)

    @pytest.mark.anyio
    async def test_drains_every_page_rather_than_truncating(self, server, as_principal):
        """list_active_grants' cursor is NOT an exhaustion signal on a short
        page -- only a None cursor is. A caller with grants spread across
        multiple internal pages must see all of them from one no-argument
        call, since this tool exposes no pagination parameter of its own."""
        as_principal(READER)
        page_one = FakeRequest()
        page_two = FakeRequest()
        cursor = {"status": "granted", "key": {"request_id": "req-abc"}}
        with patch(
            "src.api.mcp_tools.list_active_grants",
            side_effect=[([page_one], cursor), ([page_two], None)],
        ) as mock_list:
            async with Client(server) as client:
                result = await client.call_tool("list_my_access", {})
        assert result.structured_content["count"] == 2
        assert mock_list.call_count == 2
        first_kwargs = mock_list.call_args_list[0].kwargs
        second_kwargs = mock_list.call_args_list[1].kwargs
        assert first_kwargs["requester_scope"] == "reader@acme.example"
        assert second_kwargs["requester_scope"] == "reader@acme.example"
        assert second_kwargs.get("start_key") == cursor

    @pytest.mark.anyio
    async def test_does_not_audit(self, server, as_principal):
        as_principal(READER)
        with (
            patch("src.api.mcp_tools.list_active_grants", return_value=([], None)),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                await client.call_tool("list_my_access", {})
        mock_audit.assert_not_called()

    @pytest.mark.anyio
    async def test_blank_owner_email_sees_nothing_and_never_calls_core(self, server, as_principal):
        """core.grants.list_active_grants treats a FALSY requester_scope as
        "no filter at all" (``wanted_scope = requester_scope.lower() if
        requester_scope else None``), which would return EVERY active grant
        in the table -- not just this key owner's own -- if a blank/whitespace
        owner_email were passed straight through. src/api/routers/grants.py
        guards the identical hazard for the identical reason. A principal
        that normalizes to nothing must see nothing, and core must never even
        be called (asserting only ``count == 0`` would also pass against the
        fail-open bug if the mock happened to return an empty page)."""
        as_principal(ApiPrincipal("keyblank", "api_key", "   ", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.list_active_grants") as mock_list:
            async with Client(server) as client:
                result = await client.call_tool("list_my_access", {})
        assert result.is_error is False
        assert result.structured_content["count"] == 0
        assert result.structured_content["grants"] == []
        mock_list.assert_not_called()


class TestListAccounts:
    @pytest.mark.anyio
    async def test_returns_accounts_for_a_valid_provider(self, server, as_principal):
        as_principal(READER)
        accounts = [
            {"account_id": "123456789012", "account_name": "prod", "available_roles": [{"name": "ReadOnlyAccess"}]},
            {"account_id": "999999999999", "account_name": "dev", "available_roles": [{"name": "AdminPermissions"}]},
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts) as mock_get:
            async with Client(server) as client:
                result = await client.call_tool("list_accounts", {"provider": "aws"})
        assert result.is_error is False
        assert result.structured_content["count"] == 2
        ids = {a["account_id"] for a in result.structured_content["accounts"]}
        assert ids == {"123456789012", "999999999999"}
        mock_get.assert_called_once_with("aws")

    @pytest.mark.anyio
    async def test_excludes_accounts_with_no_usable_role_catalog(self, server, as_principal):
        as_principal(READER)
        accounts = [
            {"account_id": "123456789012", "account_name": "prod", "available_roles": []},
            {"account_id": "999999999999", "account_name": "dev", "available_roles": [{"name": "AdminPermissions"}]},
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts):
            async with Client(server) as client:
                result = await client.call_tool("list_accounts", {"provider": "aws"})
        assert result.structured_content["count"] == 1
        assert result.structured_content["accounts"][0]["account_id"] == "999999999999"

    @pytest.mark.anyio
    async def test_unknown_provider_is_a_tool_error_naming_valid_providers(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.get_accounts_by_provider") as mock_get:
            async with Client(server) as client:
                result = await client.call_tool("list_accounts", {"provider": "il"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "aws" in text and "tencent" in text and "alicloud" in text
        mock_get.assert_not_called()

    @pytest.mark.anyio
    async def test_does_not_audit(self, server, as_principal):
        as_principal(READER)
        with (
            patch("src.api.mcp_tools.get_accounts_by_provider", return_value=[]),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                await client.call_tool("list_accounts", {"provider": "aws"})
        mock_audit.assert_not_called()


class TestListRoles:
    @pytest.mark.anyio
    async def test_returns_the_deduped_union_of_role_names(self, server, as_principal):
        as_principal(READER)
        accounts = [
            {
                "account_id": "1",
                "available_roles": [
                    {"name": "ReadOnlyAccess", "time_limited": False},
                    {"name": "AdminPermissions", "time_limited": True, "duration_hours": 4},
                ],
            },
            {
                "account_id": "2",
                "available_roles": [
                    {"name": "ReadOnlyAccess", "time_limited": False},
                ],
            },
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts) as mock_get:
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert result.structured_content["count"] == 2
        assert sorted(result.structured_content["roles"]) == ["AdminPermissions", "ReadOnlyAccess"]
        mock_get.assert_called_once_with("aws")

    @pytest.mark.anyio
    async def test_unknown_provider_is_a_tool_error_naming_valid_providers(self, server, as_principal):
        as_principal(READER)
        with patch("src.api.mcp_tools.get_accounts_by_provider") as mock_get:
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "il"})
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "aws" in text and "tencent" in text and "alicloud" in text
        mock_get.assert_not_called()

    @pytest.mark.anyio
    async def test_does_not_audit(self, server, as_principal):
        as_principal(READER)
        with (
            patch("src.api.mcp_tools.get_accounts_by_provider", return_value=[]),
            patch("src.api.mcp_tools.emit") as mock_audit,
        ):
            async with Client(server) as client:
                await client.call_tool("list_roles", {"provider": "aws"})
        mock_audit.assert_not_called()


#: Task 11b: the third picker. ``GROUP_ALLOWED``/``GROUP_ELSEWHERE`` and the
#: ``denying_role_policy`` fixture below are deliberately duplicated from
#: ``tests/api/test_accounts_endpoints.py`` (same reasoning, same shape) rather
#: than shared, per that module's own note that these are module-local -- this
#: file must not edit the Task-11 test module to add MCP-specific fixtures.
GROUP_ALLOWED = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
GROUP_ELSEWHERE = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

ROLES_PROVIDER = "aws"
ROLES_PERMISSION = "Admin"


def _install_role_policy_rows(monkeypatch, rows: list[dict]):
    """Install ``rows`` (a legacy-shaped input: ``provider``, ``permission``,
    optional ``account_id``, ``allowed_groups``, plus a caller-chosen
    ``policy_id`` used only to build a unique ``rule_id``) as an equivalent
    ordered-ruleset document on ``policies.get_ruleset``.

    Each row becomes one ``allow`` rule scoped to its own account (or
    ``["*"]`` for a global row, matching the old per-row engine's
    global-when-no-per-account-row fallback), naming its ``allowed_groups``
    as the rule's ``principal.groups`` -- PLUS a same-scope everyone-``deny``
    rule right after it, so a non-member is refused rather than falling
    through to the open ``default_action`` (the OLD per-row semantics: a
    resolved policy with a non-matching group denied outright; it never
    deferred to the un-policied posture). ``default_action="allow"``
    reproduces the platform's open default for candidates no row names at
    all: every test below has an un-policied candidate (``ReadOnlyAccess``)
    that must still be offered.

    Patched on the ``policies`` binding, not ``src.core.policy_store``:
    ``core.policies`` does ``from src.core.policy_store import get_ruleset``,
    so patching the ``policy_store`` module's attribute would be a silent
    no-op against the already-bound reference ``load_ruleset_snapshot``
    actually calls.
    """
    rules = []
    for row in rows:
        scope = {
            "providers": [row["provider"]],
            "accounts": [row["account_id"]] if row.get("account_id") else ["*"],
            "permissions": [row["permission"]],
        }
        rules.append(
            {
                "rule_id": f"{row['policy_id']}-allow",
                **scope,
                "principal": {"groups": list(row.get("allowed_groups") or []), "users": []},
                "action": "allow",
                "enabled": True,
            }
        )
        rules.append(
            {
                "rule_id": f"{row['policy_id']}-deny-rest",
                **scope,
                "principal": {"everyone": True},
                "action": "deny",
                "enabled": True,
            }
        )
    ruleset = {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": rules}
    monkeypatch.setattr(policies, "get_ruleset", lambda: ruleset)


@pytest.fixture
def denying_role_policy(monkeypatch):
    """Install a REAL GLOBAL rule denying ``ROLES_PERMISSION`` on
    ``ROLES_PROVIDER``. Mirrors
    ``tests/api/test_accounts_endpoints.py::denying_role_policy``: only the
    ordered-ruleset document and the two SCIM reads
    ``src.core.policies`` makes are doubled, via :func:`_install_role_policy_rows`
    -- so the real ``evaluate_request``/``eligible_permissions`` resolution
    executes either way. This also overrides the autouse
    ``tests/conftest.py::_stub_role_policy_read`` fixture, which defaults
    every test's ruleset document to an open, ruleless one.
    """
    policy = {
        "policy_id": f"{ROLES_PROVIDER}#{ROLES_PERMISSION}#*",
        "provider": ROLES_PROVIDER,
        "permission": ROLES_PERMISSION,
        "allowed_groups": [GROUP_ALLOWED],
    }
    _install_role_policy_rows(monkeypatch, [policy])
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda email: {
            "email": email,
            "active": True,
            "group_ids": [GROUP_ALLOWED] if email == "member@acme.example" else [GROUP_ELSEWHERE],
        },
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED, GROUP_ELSEWHERE})
    return policy


def _mcp_roles_catalog():
    """Two accounts, both offering the policied role and an un-policied one --
    lets the per-account-union tests prove union (not intersection) behavior.
    """
    return [
        {
            "account_id": "111111111111",
            "available_roles": [
                {"name": ROLES_PERMISSION, "time_limited": True, "duration_hours": 4},
                {"name": "ReadOnlyAccess", "time_limited": False},
            ],
        },
        {
            "account_id": "222222222222",
            "available_roles": [
                {"name": ROLES_PERMISSION, "time_limited": True, "duration_hours": 4},
                {"name": "ReadOnlyAccess", "time_limited": False},
            ],
        },
    ]


class TestListRolesPickerFiltering:
    """Task 11b: the third picker -- ``mcp_tools.list_roles`` -- filtered the
    same way Task 11 filtered ``GET /v1/roles`` and the Slack dropdown. UX
    only, never the boundary: ``core.policies.check_eligibility`` still runs
    at submit (pinned by
    ``tests/core/test_eligibility_entry_paths.py::
    TestAHiddenPermissionIsStillRefusedAtSubmit`` and by Task 10's
    ``test_mcp_request_access.py`` mutation coverage, deliberately not
    duplicated here).

    This tool is provider-WIDE (a deduped union across every account for the
    provider), unlike the REST endpoint which can narrow with `account=`. The
    filter therefore evaluates PER-ACCOUNT and unions the survivors, rather
    than evaluating once with ``account_id=None`` (global policy only): a role
    with no global policy but a denying policy on every account that offers it
    would be "un-policied" (and shown) under the global-only reading, even
    though the caller cannot request it on ANY account -- exactly the
    "unrequestable role" the plan says a picker must never show. Per-account
    union is the only reading of this provider-wide catalog that cannot show
    such a role, and it also does not OVER-hide: a role denied on one account
    but permitted (or un-policied) on another must still appear, because the
    caller genuinely can request it there.
    """

    def test_the_fixture_really_denies(self, denying_role_policy):
        """Fence: every test below is worthless if this policy silently
        permits, which is exactly what the autouse ``_stub_role_policy_read``
        fixture would produce if the override failed to take. Asserts on
        ``policies.is_eligible`` directly -- independent of ``list_roles`` --
        so a fixture that failed to install combined with a filter bug could
        not compensate for each other and both pass.
        """
        assert policies.is_eligible("outsider@acme.example", ROLES_PROVIDER, "111111111111", ROLES_PERMISSION) is False
        assert policies.is_eligible("member@acme.example", ROLES_PROVIDER, "111111111111", ROLES_PERMISSION) is True

    @pytest.mark.anyio
    async def test_an_ineligible_caller_does_not_see_the_policied_role(self, server, as_principal, denying_role_policy):
        as_principal(ApiPrincipal("key1", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        assert "ReadOnlyAccess" in result.structured_content["roles"]

    @pytest.mark.anyio
    async def test_an_eligible_caller_sees_the_policied_role(self, server, as_principal, denying_role_policy):
        as_principal(ApiPrincipal("key2", "api_key", "member@acme.example", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert ROLES_PERMISSION in result.structured_content["roles"]
        assert "ReadOnlyAccess" in result.structured_content["roles"]

    @pytest.mark.anyio
    async def test_roles_output_is_byte_identical_with_no_policies(self, server, as_principal):
        """Open-default regression fence: with no policy rows (the autouse
        ``_stub_role_policy_read`` fixture's default), the output must be
        EXACTLY what Task 11b found before this change -- not merely the same
        set. ``adminAccess``/``ReadOnly`` is chosen because casefold order and
        bare ASCII order DISAGREE on this pair (casefold: adminAccess <
        ReadOnly; bare ASCII: 'R' (0x52) < 'a' (0x61) puts ReadOnly first) --
        a rewrite that re-sorts with bare ``sorted()`` instead of the existing
        ``key=str.casefold`` flips the order and this assertion catches it.
        """
        as_principal(READER)
        accounts = [
            {
                "account_id": "1",
                "available_roles": [
                    {"name": "ReadOnly", "time_limited": True, "duration_hours": 4},
                    {"name": "adminAccess", "time_limited": False},
                ],
            },
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert result.structured_content == {
            "roles": ["adminAccess", "ReadOnly"],
            "count": 2,
        }

    @pytest.mark.anyio
    async def test_zero_audit_rows_are_written_while_hiding_roles(self, server, as_principal, denying_role_policy):
        """``check_eligibility``/``eligible_permissions`` are PURE (Task 8).
        Patches BOTH the module-local binding this file's other audit tests
        use (``src.api.mcp_tools.emit``, which is blind to an emit made from
        inside ``core.policies``) AND the real seam
        (``src.core.audit.emit`` / ``put_audit_event``), so a stray emit
        anywhere in the eligibility path is caught.
        """
        as_principal(ApiPrincipal("key3", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        with (
            patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()),
            patch("src.api.mcp_tools.emit") as local_emit,
            patch("src.core.audit.emit") as core_emit,
            patch("src.core.audit.put_audit_event") as put_event,
        ):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        local_emit.assert_not_called()
        core_emit.assert_not_called()
        put_event.assert_not_called()

    @pytest.mark.anyio
    async def test_an_unresolvable_caller_email_does_not_get_everything(
        self, server, as_principal, denying_role_policy
    ):
        """A blank/unidentifiable requester email must NOT silently become
        'eligible for everything.'

        Finding 3 (2026-08-21 review) made this stricter than the un-policied
        floor it used to land on: spec Sec.4 step 1 ("no active SCIM row, or a
        read failure -> deny") is now decided PRE-WALK by
        ``evaluate_request``, so an unresolvable caller sees NOTHING at all --
        not even the roles that happen to carry no rule. Previously a blank
        email normalized, missed the group-scoped deny (empty group set),
        and fell through to ``default_action`` -- which for an un-policied
        role meant allow. That fall-through was the fail-open this test was
        originally written to fence, and it was reached by the very path
        this test exercises -- so its old assertion (`"ReadOnlyAccess" in
        roles`) pinned the bug it meant to catch. It now asserts the
        corrected, stricter outcome.
        """
        as_principal(ApiPrincipal("key4", "api_key", "", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        assert result.structured_content["roles"] == []

    @pytest.mark.anyio
    async def test_per_account_only_policy_hides_the_role_from_the_provider_union(
        self, server, as_principal, monkeypatch
    ):
        """Discriminates global-only from per-account-union: a policy that
        ONLY exists per-account (never globally) on EVERY account offering the
        role must still hide it from this provider-wide catalog. Under a
        global-only reading (``eligible_permissions(..., account_id=None,
        ...)``), the ruleset walk would never see a matching ``accounts``
        entry for the accountless (global) resolution and would fall through
        to the open ``default_action``, making the role look un-policied --
        exactly the failure mode the module docstring names. This test fails
        under that reading and passes under per-account union.
        """

        rows = [
            {
                "policy_id": f"{ROLES_PROVIDER}#{ROLES_PERMISSION}#{account_id}",
                "provider": ROLES_PROVIDER,
                "permission": ROLES_PERMISSION,
                "account_id": account_id,
                "allowed_groups": [GROUP_ALLOWED],
            }
            for account_id in ("111111111111", "222222222222")
        ]
        _install_role_policy_rows(monkeypatch, rows)
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {"email": email, "active": True, "group_ids": [GROUP_ELSEWHERE]},
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED, GROUP_ELSEWHERE})

        as_principal(ApiPrincipal("key5", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        assert "ReadOnlyAccess" in result.structured_content["roles"]

    @pytest.mark.anyio
    async def test_role_permitted_on_one_account_still_appears_proving_union_not_intersection(
        self, server, as_principal, monkeypatch
    ):
        """Companion to the per-account-only test above: a per-account-only
        policy that denies the role on account 1 but leaves it un-policied
        (open) on account 2 must still show the role -- the caller genuinely
        can request it on account 2. This rules out an intersection reading
        (hide if ANY account denies), which would over-hide.
        """

        rows = [
            {
                "policy_id": f"{ROLES_PROVIDER}#{ROLES_PERMISSION}#111111111111",
                "provider": ROLES_PROVIDER,
                "permission": ROLES_PERMISSION,
                "account_id": "111111111111",
                "allowed_groups": [GROUP_ALLOWED],
            }
        ]
        _install_role_policy_rows(monkeypatch, rows)
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {"email": email, "active": True, "group_ids": [GROUP_ELSEWHERE]},
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_ALLOWED, GROUP_ELSEWHERE})

        as_principal(ApiPrincipal("key6", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=_mcp_roles_catalog()):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert ROLES_PERMISSION in result.structured_content["roles"]

    @pytest.mark.anyio
    async def test_an_id_less_account_still_contributes_its_roles_when_unpolicied(self, server, as_principal):
        """An account row with no usable ``account_id`` (a real shape -- see
        ``tests/api/test_accounts_endpoints.py::
        test_account_without_a_usable_id_is_skipped_not_fatal``) must not
        silently drop its roles from the catalog just because it cannot be
        used as a per-account eligibility key. With no policies installed
        (the autouse open default), its role still appears -- byte-identical
        to pre-filtering behavior, which never read ``account_id`` at all.
        """
        as_principal(READER)
        accounts = [
            {
                "account_id": None,
                "available_roles": [
                    {"name": "OnlyOnThisAccount", "time_limited": False},
                ],
            }
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert result.structured_content["roles"] == ["OnlyOnThisAccount"]

    @pytest.mark.anyio
    async def test_an_id_less_accounts_role_is_still_hidden_by_a_global_policy(
        self, server, as_principal, denying_role_policy
    ):
        """Companion to the test above: an id-less account's roles fall into
        the ``None`` bucket, which is evaluated against the GLOBAL policy only
        (the same reading ``GET /v1/roles`` uses with no ``account=``) -- so a
        denying global policy still hides the role for an ineligible caller,
        proving the id-less bucket is not an accidental bypass of filtering.
        """
        as_principal(ApiPrincipal("key7", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        accounts = [
            {
                "account_id": None,
                "available_roles": [
                    {"name": ROLES_PERMISSION, "time_limited": True, "duration_hours": 4},
                    {"name": "ReadOnlyAccess", "time_limited": False},
                ],
            }
        ]
        with patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        assert "ReadOnlyAccess" in result.structured_content["roles"]


def _large_synthetic_catalog(n_accounts: int, m_roles: int, extra_role_names=()):
    """    ``extra_role_names`` are appended to the generated ``RoleN`` names on
    EVERY account -- used to fold a specific policied permission (e.g.
    ``ROLES_PERMISSION``) into the incident-scale catalog, so a fixture like
    ``denying_role_policy`` actually has a candidate to deny.
    """
    role_names = [f"Role{i}" for i in range(m_roles)] + list(extra_role_names)
    return [
        {
            "account_id": f"111111111{account_index:03d}",
            "available_roles": [{"name": name, "time_limited": False} for name in role_names],
        }
        for account_index in range(n_accounts)
    ]


class TestListRolesReadCount:
    """The 29s-timeout fix itself: ``list_roles(provider="aws")`` must issue
    ONE document read and ZERO per-candidate reads against the policy table,
    regardless of account/role count -- not merely "fast enough in this
    fixture" but structurally O(1) in accounts x roles.
    """

    @pytest.mark.anyio
    async def test_one_read_and_zero_scans_at_incident_scale(self, server, as_principal):
        as_principal(READER)
        accounts = _large_synthetic_catalog(n_accounts=292, m_roles=51)
        open_ruleset = {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": []}
        with (
            patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts),
            patch("src.core.policy_store.dynamo.get_role_policy_item", return_value=open_ruleset) as get_item_spy,
            patch("src.core.policy_store.dynamo.scan_role_policy_items") as scan_spy,
        ):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        assert get_item_spy.call_count == 1
        scan_spy.assert_not_called()

    @pytest.mark.anyio
    async def test_one_read_and_zero_scans_under_a_denying_policy_at_scale(
        self, server, as_principal, denying_role_policy
    ):
        """Companion to the test above under the WORST case the investigation
        identified: a denying rule exists but nothing early-admits, so the
        old per-account loop ran at full candidate width on every account.
        ``denying_role_policy`` patches ``core.policies`` bindings directly
        (not the dynamo seam), so this test asserts through THAT seam instead
        -- the invariant under test is "the document and the live-group set
        are each read once for the whole request", which is equally provable
        one layer up.

        This is also the scenario that discriminates a residual fan-out a
        read-count alone would miss: ``denying_role_policy``'s rule names a
        real group (``GROUP_ALLOWED``), not ``everyone``, and ``outsider`` is
        never a member, so ``ROLES_PERMISSION`` never early-admits and is
        re-evaluated against the live group set on every one of the 292
        accounts. Without ``RulesetSnapshot.live_group_ids`` caching that
        read, each of those calls would re-read ``get_scim_group_ids()`` --
        an UNPROJECTED scan of the ScimGroups table -- once per account, even
        though the document read itself was already down to one call.
        """
        as_principal(ApiPrincipal("key8", "api_key", "outsider@acme.example", frozenset({"requests:read"}), False))
        # Every account must offer ROLES_PERMISSION -- the deny is on that
        # exact name, so it must be a real candidate on every account for the
        # "never early-admits" scenario to be genuine (a catalog that never
        # offers it would trivially never call the live-group read at all,
        # and the assertion below would pass for the wrong reason).
        accounts = _large_synthetic_catalog(n_accounts=292, m_roles=51, extra_role_names=(ROLES_PERMISSION,))
        with (
            patch("src.api.mcp_tools.get_accounts_by_provider", return_value=accounts),
            patch.object(policies, "get_ruleset", wraps=policies.get_ruleset) as read_spy,
            patch.object(policies, "get_scim_group_ids", wraps=policies.get_scim_group_ids) as group_scan_spy,
        ):
            async with Client(server) as client:
                result = await client.call_tool("list_roles", {"provider": "aws"})
        assert result.is_error is False
        # Proves the scenario is genuine: the denied permission really was
        # evaluated against every account and really was denied every time,
        # not skipped because it never appeared as a candidate.
        assert ROLES_PERMISSION not in result.structured_content["roles"]
        assert read_spy.call_count == 1
        assert group_scan_spy.call_count == 1


class TestReadToolsRequireScope:
    @pytest.mark.anyio
    @pytest.mark.parametrize("tool_name", ALL_READ_TOOLS)
    async def test_read_tools_require_requests_read_scope(self, server, as_principal, tool_name):
        as_principal(NO_SCOPE_KEY)
        with (
            patch("src.api.mcp_tools.get_grant") as mock_get_grant,
            patch("src.api.mcp_tools.list_active_grants") as mock_list_grants,
            patch("src.api.mcp_tools.get_accounts_by_provider") as mock_get_accounts,
        ):
            async with Client(server) as client:
                result = await client.call_tool(tool_name, _TOOL_ARGS[tool_name])
        assert result.is_error is True
        text = "".join(block.text for block in result.content if hasattr(block, "text"))
        assert "requests:read" in text
        mock_get_grant.assert_not_called()
        mock_list_grants.assert_not_called()
        mock_get_accounts.assert_not_called()

    @pytest.mark.anyio
    @pytest.mark.parametrize("tool_name", ALL_READ_TOOLS)
    async def test_no_principal_is_denied(self, server, tool_name):
        with (
            patch("src.api.mcp_tools.get_grant") as mock_get_grant,
            patch("src.api.mcp_tools.list_active_grants") as mock_list_grants,
            patch("src.api.mcp_tools.get_accounts_by_provider") as mock_get_accounts,
        ):
            async with Client(server) as client:
                result = await client.call_tool(tool_name, _TOOL_ARGS[tool_name])
        assert result.is_error is True
        mock_get_grant.assert_not_called()
        mock_list_grants.assert_not_called()
        mock_get_accounts.assert_not_called()


class TestEveryToolDocumentsItself:
    @pytest.mark.anyio
    async def test_every_registered_tool_documents_its_parameters(self, server):
        async with Client(server) as client:
            tools = (await client.list_tools()).tools
        assert len(tools) >= len(ALL_READ_TOOLS) + 1  # +1 for request_access
        for tool in tools:
            properties = tool.input_schema.get("properties", {})
            for parameter_name in properties:
                assert parameter_name in tool.description, (
                    f"{tool.name}'s description never mentions its own parameter {parameter_name!r}"
                )
            assert "Example" in tool.description, f"{tool.name}'s description has no worked example"
