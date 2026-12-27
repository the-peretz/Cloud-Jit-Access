"""Admin API for the ordered access ruleset over ``/v1/rules``.

**Patch targets are the ROUTER's module bindings, not the origin modules.**
``src/api/routers/rules.py`` does ``from src.core.policies import
get_ruleset, save_ruleset``, so the name the route actually calls is
``src.api.routers.rules.get_ruleset`` / ``src.api.routers.rules.save_ruleset``
-- the same binding trap ``test_policies_router.py`` documents and this file
mirrors exactly.

**Audit is patched at ``src.core.audit.put_audit_event``, never at ``emit``.**
``emit`` validates the action against the CLOSED ``ACTIONS`` frozenset and
silently drops anything absent from it; patching ``emit`` would let a
typo'd action name pass green while writing nothing in production.

**The actor gate.** ``_require_rules_admin_actor`` is a verbatim port of
``_require_policy_admin_actor`` (policies.py): admits an ``api_key``
principal and an ``oauth_user`` principal ONLY when ``first_party`` is also
true; a non-first-party ``oauth_user`` (a DCR/MCP client) is refused
regardless of ``is_admin``/scope. The actor-matrix cases below are ported
one-to-one from ``test_policies_router.py``'s ``TestCreatePolicy``/
``TestUpdatePolicy`` classes onto ``PUT /v1/rules``.
"""

from unittest.mock import patch

import pytest

from src.api.auth import Principal
from src.api.routers.rules import _require_rules_admin_actor
from src.core.errors import NotAuthorized

GROUP_SEC = "11111111-1111-4111-8111-111111111111"
GROUP_OTHER = "22222222-2222-4222-8222-222222222222"
STALE_GROUP = "99999999-9999-4999-8999-999999999999"

LIVE_GROUPS = [
    {"scim_id": GROUP_SEC, "display_name": "IT-Sec"},
    {"scim_id": GROUP_OTHER, "display_name": "sre"},
]


def _rule(**overrides) -> dict:
    record = {
        "rule_id": "r_abc123def456",
        "description": "SRE admin access",
        "providers": ["tencent"],
        "accounts": ["*"],
        "permissions": ["AdminPermissions"],
        "principal": {"groups": [GROUP_SEC], "users": []},
        "action": "allow",
        "enabled": True,
        "created_at": "2026-08-01T00:00:00+00:00",
        "updated_at": "2026-08-01T00:00:00+00:00",
        "updated_by": "admin@acme.example",
    }
    record.update(overrides)
    return record


def _agent_rule(**overrides) -> dict:
    """A rule carrying ``agent_initiated`` -- overrides is applied last so a
    caller can also unset it (pass ``agent_initiated=None`` and it will
    still be present as a key with value None unless popped)."""
    record = _rule(
        rule_id="agent-admin-deny",
        description="agent-initiated admin deny",
        providers=["*"],
        accounts=["*"],
        permissions=["DevAdministratorAccess", "AdminPermissions", "AdministratorAccess"],
        principal={"everyone": True, "groups": [], "users": []},
        action="deny",
        agent_initiated=True,
    )
    record.update(overrides)
    return record


def _document(**overrides) -> dict:
    doc = {
        "version": 3,
        "default_action": "deny",
        "rules": [_rule()],
        "updated_at": "2026-08-01T00:00:00+00:00",
        "updated_by": "admin@acme.example",
    }
    doc.update(overrides)
    return doc


@pytest.fixture
def groups():
    """The live SCIM group directory the id -> displayName join reads."""
    with patch("src.api.routers.rules.list_group_records", return_value=list(LIVE_GROUPS)):
        yield


@pytest.fixture
def live_group_ids():
    """RETIRED WITH THE PUT. It stubbed ``get_scim_group_ids`` on this module,
    which the route no longer imports -- the live-group guard now runs in the
    boundary's writer, where it is stubbed on ``core.policy_store`` instead
    (tests/github_jit/test_admin_write_boundary.py). Kept as a no-op so the
    remaining GET tests that request it keep working rather than being edited
    in a commit that is about the write path."""
    yield


@pytest.fixture
def admin_client(make_client):
    # Post-JWT-deletion the realistic ruleset-authoring admin is an oauth_user
    # with first_party=True (Ruling 22) -- mirrors test_policies_router.py's
    # "admin" fixture and test_workflows_router.py's "admin" fixture.
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


@pytest.fixture
def non_admin_client(make_client):
    # A live credential shape (api_key), not the dead "user" default -- a
    # non-admin api_key still passes _require_rules_admin_actor's actor-type
    # allowlist and must be rejected by AdminPrincipal's is_admin check.
    return make_client(email="alice@acme.example", is_admin=False, actor_type="api_key")


@pytest.fixture
def mcp_client(make_client):
    """A DCR/MCP client's admin oauth token: oauth_user + is_admin but NOT
    first_party. Holds approvals:write for approve/deny -- must still be
    refused authorship of the rules an approval is judged against."""
    return make_client(email="agent@acme.example", is_admin=True, actor_type="oauth_user", first_party=False)


@pytest.fixture
def api_key_admin_client(make_client):
    return make_client(email="svc@acme.example", is_admin=True, actor_type="api_key")


VALID_PUT_BODY = {
    "version": 3,
    "default_action": "deny",
    "rules": [
        {
            "rule_id": None,
            "description": "SRE admin access",
            "providers": ["tencent"],
            "accounts": ["*"],
            "permissions": ["AdminPermissions"],
            "principal": {"everyone": False, "groups": [GROUP_SEC], "users": []},
            "action": "allow",
            "enabled": True,
        }
    ],
}


class TestRequireRulesAdminActorUnit:
    """Direct, HTTP-independent pins on ``_require_rules_admin_actor``'s two
    checks, in order -- mirrors
    ``test_policies_router.py::TestRequirePolicyAdminActorUnit`` exactly."""

    def test_rejects_an_actor_type_outside_the_allowlist(self):
        principal = Principal(email="u@acme.example", actor_type="scim", is_admin=True)
        with pytest.raises(NotAuthorized, match="cannot manage access rules"):
            _require_rules_admin_actor(principal)

    def test_rejects_a_non_first_party_oauth_user_even_if_admin(self):
        principal = Principal(email="u@acme.example", actor_type="oauth_user", is_admin=True, first_party=False)
        with pytest.raises(NotAuthorized, match="cannot manage access rules"):
            _require_rules_admin_actor(principal)

    def test_admits_a_first_party_oauth_admin(self):
        principal = Principal(email="admin@acme.example", actor_type="oauth_user", is_admin=True, first_party=True)
        assert _require_rules_admin_actor(principal) is None

    def test_admits_an_admin_api_key(self):
        principal = Principal(email="admin@acme.example", actor_type="api_key", is_admin=True)
        assert _require_rules_admin_actor(principal) is None


class TestGetRules:
    def test_returns_the_document_with_group_names_joined(self, admin_client, groups):
        with patch("src.api.routers.rules.get_ruleset", return_value=_document()):
            response = admin_client.get("/v1/rules")
        assert response.status_code == 200
        body = response.json()
        assert body["version"] == 3
        assert body["default_action"] == "deny"
        rule = body["rules"][0]
        assert rule["rule_id"] == "r_abc123def456"
        assert rule["principal"]["groups"] == [
            {"scim_id": GROUP_SEC, "display_name": "IT-Sec", "exists": True},
        ]

    def test_a_dangling_group_reference_is_flagged(self, admin_client, groups):
        with patch(
            "src.api.routers.rules.get_ruleset",
            return_value=_document(rules=[_rule(principal={"groups": [STALE_GROUP], "users": []})]),
        ):
            response = admin_client.get("/v1/rules")
        group = response.json()["rules"][0]["principal"]["groups"][0]
        assert group == {"scim_id": STALE_GROUP, "display_name": None, "exists": False}

    def test_absent_document_returns_an_empty_default_deny_ruleset(self, admin_client, groups):
        """Pre-migration / fresh deployment: version 0 is a SYNTHETIC,
        read-only-by-construction document so the console can still render.
        PUT refuses a version-0 body outright (Finding 2, 2026-08-21 review;
        see TestPutRules.test_a_version_of_zero_is_refused_before_creating) --
        only the migration may create the real document."""
        with patch("src.api.routers.rules.get_ruleset", return_value=None):
            response = admin_client.get("/v1/rules")
        assert response.status_code == 200
        assert response.json() == {
            "version": 0,
            "default_action": "deny",
            "rules": [],
            "updated_at": None,
            "updated_by": None,
        }

    def test_a_non_admin_is_refused(self, non_admin_client, groups):
        with patch("src.api.routers.rules.get_ruleset", return_value=None):
            response = non_admin_client.get("/v1/rules")
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        response = client.get("/v1/rules")
        assert response.status_code == 401

    def test_a_non_first_party_oauth_admin_may_still_read(self, mcp_client, groups):
        """GET carries no ``_require_rules_admin_actor`` dependency -- only
        AdminPrincipal -- mirroring the old GET /v1/policies, which an
        approvals-capable oauth admin could read (approve/deny decisions are
        made against these rules)."""
        with patch("src.api.routers.rules.get_ruleset", return_value=None):
            response = mcp_client.get("/v1/rules")
        assert response.status_code == 200

    def test_agent_initiated_true_is_surfaced(self, admin_client, groups):
        """Task 10 (controller-mandated prerequisite): a rule carrying
        ``agent_initiated`` must round-trip through GET, not be silently
        dropped by the read model."""
        with patch("src.api.routers.rules.get_ruleset", return_value=_document(rules=[_agent_rule()])):
            response = admin_client.get("/v1/rules")
        assert response.status_code == 200
        assert response.json()["rules"][0]["agent_initiated"] is True

    def test_agent_initiated_absent_stays_absent_as_none(self, admin_client, groups):
        """A rule with no ``agent_initiated`` key (the tri-state "matches
        both human and agent" default -- see src/core/policies.py) must read
        back as None/absent, NEVER as False -- False and absent are different
        matching semantics and must not be conflated."""
        with patch("src.api.routers.rules.get_ruleset", return_value=_document(rules=[_rule()])):
            response = admin_client.get("/v1/rules")
        assert response.status_code == 200
        assert response.json()["rules"][0]["agent_initiated"] is None

    def test_agent_initiated_false_is_surfaced_as_false_not_dropped(self, admin_client, groups):
        with patch(
            "src.api.routers.rules.get_ruleset",
            return_value=_document(rules=[_agent_rule(agent_initiated=False)]),
        ):
            response = admin_client.get("/v1/rules")
        assert response.status_code == 200
        assert response.json()["rules"][0]["agent_initiated"] is False


class TestPutRulesIsNoLongerTheWriter:
    """BLOCKER 1 (WRITE SIDE): this endpoint refuses instead of authoring.

    The ordered ruleset moved to PROTECTED storage that only the trusted
    boundary may write, and the boundary intercepts ``PUT /v1/rules`` above
    this Lambda. These two tests replace the twelve below them as the
    behavioural pins for this route.

    THE TWELVE ARE CONVERTED, NOT DELETED. They pin the normalisation contract
    -- everyone-false dropped, emails lowercased, agent_initiated tri-state
    preserved, version 0 refused -- which the boundary's writer now has to
    reproduce through the SHARED ``build_ruleset_document``. Deleting them
    would retire the only executable description of that contract in the same
    commit that made a second caller depend on it. They now drive the retained
    unreachable body directly, so they keep describing the contract without
    claiming the HTTP route still writes.
    """

    def test_the_route_refuses_and_names_where_authoring_moved(self, admin_client):
        response = admin_client.put("/v1/rules", json=VALID_PUT_BODY)
        assert response.status_code == 409, response.text
        assert response.json()["code"] == "authoring_moved"

    def test_this_router_no_longer_IMPORTS_the_public_ruleset_writer(self):
        """The structural half, and it is stronger than a call-count.

        ``save_ruleset`` is not merely unused here -- it is no longer imported,
        so no future edit to this module can reach the public writer without
        adding the import back and failing this test. A ``call_count == 0``
        assertion would pass on a module that still held the reference.
        """
        from src.api.routers import rules as rules_module

        assert not hasattr(rules_module, "save_ruleset")
        assert not hasattr(rules_module, "put_ruleset_record")

    def test_the_refusal_happens_for_an_otherwise_VALID_admin_request(self, admin_client, groups):
        """The control. A refusal that only fired on malformed input, or only
        for a non-admin, would leave the real authoring path open and this
        class would still be green."""
        response = admin_client.put("/v1/rules", json=VALID_PUT_BODY)
        assert response.status_code == 409


# THE TWELVE PUT TESTS THAT STOOD HERE MOVED, THEY WERE NOT DELETED.
#
# They asserted what this route forwarded to ``save_ruleset`` -- every one of
# them reached into ``save_ruleset.call_args`` to inspect the normalised rule
# dict. Blocker 1's write side moved ruleset authoring to the trusted boundary,
# so this route no longer writes; the CONTRACT they pinned did not move, it
# gained a second caller.
#
# Their new homes, by what each actually asserted:
#
#   * the normalisation itself (everyone-false dropped, rule_id/description/
#     agent_initiated nulls dropped, emails lowercased, the tri-state
#     preserved) -> tests/core/test_ruleset_authoring.py, as PURE calls on the
#     shared ``normalise_console_rules``.
#   * the response shape, the audit row, and the real console body end to end
#     -> tests/github_jit/test_admin_write_boundary.py
#     ::test_the_REAL_console_body_is_accepted_end_to_end.
#   * the version-0 / conflict / validation / unknown-group error mappings ->
#     the boundary handler's mapping tests in that same file.
#   * ``test_api_key_actor_is_allowed`` -> a SCOPED BEHAVIOUR CHANGE, pinned
#     below as ``test_an_api_key_can_no_longer_author_the_ruleset``: the
#     boundary authenticates only ``mat_`` console sessions, so an API-key PUT
#     is forwarded here and refused. API-key ruleset authoring is gone.
#   * ``test_a_first_party_oauth_admin_may_write`` -> its INVERSE now matters
#     more, and it caught a real widening: the old route refused a
#     non-first-party oauth_user separately from the admin check. See
#     ::test_a_THIRD_PARTY_oauth_admin_may_not_author.


class TestAnApiKeyCanNoLongerAuthorTheRuleset:
    """A SCOPED BEHAVIOUR CHANGE, pinned rather than left to be discovered.

    ``test_api_key_actor_is_allowed`` used to assert that an ``api_key``
    principal could PUT the ruleset. Blocker 1's write side routes authoring
    through the trusted boundary, which authenticates only ``mat_`` console
    sessions -- so an API-key PUT is forwarded to this Lambda and refused here.

    API-KEY RULESET AUTHORING IS NOT GONE, and the sentence that said it was
    has been corrected rather than deleted, because the correction is the
    point. It read "that is a real reduction in capability... an operator or
    script relying on it needs the console session instead" -- the behaviour
    the owner rejected outright.

    An admin API key holding ``config:write`` authors the ruleset through the
    trusted boundary, which authenticates it and performs the protected write
    (``tests/security/test_admin_apikey_authoring.py::
    test_a_config_write_key_may_author_the_ruleset``). What this class pins is
    the general API's DEFAULT ENDPOINT, which bypasses the boundary and cannot
    perform that write -- so it names where authoring lives instead of failing
    as an opaque AccessDenied 500. An unauthorized caller gets 403 at the
    boundary, not this 409.
    """

    def test_an_api_key_admin_is_refused_with_the_authoring_moved_code(self, make_client):
        client = make_client(email="ops@acme.example", is_admin=True, actor_type="api_key")
        response = client.put("/v1/rules", json=VALID_PUT_BODY)
        assert response.status_code == 409, response.text
        assert response.json()["code"] == "authoring_moved"

    def test_the_GET_half_still_works_for_the_same_credential(self, make_client, groups):
        """The control, and the reason it matters: the change must be scoped to
        AUTHORING. If the same credential lost its READ, this would be a much
        larger break than the one being reported -- and no other test here
        would say so."""
        client = make_client(email="ops@acme.example", is_admin=True, actor_type="api_key")
        with patch("src.api.routers.rules.get_ruleset", return_value=_document(version=3)):
            response = client.get("/v1/rules")
        assert response.status_code == 200, response.text
        assert response.json()["version"] == 3
