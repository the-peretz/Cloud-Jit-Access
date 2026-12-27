"""ADMIN API KEYS MAY AUTHOR PLATFORM CONFIGURATION AGAIN, on a new scope.

THE OWNER'S REJECTION, RESTATED AS EXECUTABLE ASSERTIONS: "Returning 409
authoring_moved is not an acceptable final behavior." The previous slice closed
the api_key authoring path entirely, and it did so by applying the GITHUB rule
("verified human self-access only") to a DIFFERENT permission. Two capabilities
were conflated:

  * REQUESTING GitHub access -- verified human self-access only. Unchanged, and
    ``test_a_config_write_key_still_cannot_request_github_access`` pins that it
    stays unchanged even for a key that now holds the new authoring scope.
  * ADMINISTERING platform configuration -- a capability an admin API key
    legitimately holds, and which has nothing to do with who may RECEIVE GitHub
    access.

THE NEW SCOPE IS THE WHOLE POINT, AND IT IS NOT ``approvals:write``.
``admin_gate``'s own comment records the reasoning the original rules router
had: "authoring the rules approvals are judged against is a larger capability
than ``approvals:write`` alone". A key issued to APPROVE requests must not
silently gain the power to rewrite the policy those approvals are judged
against. So authoring needs ``config:write``, held explicitly, and
``test_an_approvals_write_key_without_config_write_is_refused`` is the test
that makes the scope load-bearing rather than decorative -- without it, adding
the scope would change nothing observable.

THE AWS/TENCENT/ALICLOUD CONTROL IS ON EVERY SUCCESS TEST, for the reason
``test_admin_workflow_write_boundary.py`` states: a change that broke every
cloud path would otherwise pass all the GitHub assertions with full marks. The
public projection is asserted alongside the protected document each time.
"""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws
from src.security.policy_authority import AUTO_APPROVE_KEY, WORKFLOWS_KEY
from tests.github_jit.test_admin_workflow_write_boundary import (
    _approval_mode,
    _body,
    _public_rows,
    _requires_human,
    _ruleset_document,
    _write_body,
)
from tests.github_jit.test_admin_workflow_write_boundary import _env as _authority_env
from tests.github_jit.test_admin_workflow_write_boundary import protected as _sibling_protected

KEY_OWNER = "ops@acme.example"
KEY_ID = "a1b2c3d4e5f60718"


# ---------------------------------------------------------------------------
# THE IDENTITY UNDER TEST: a machine credential, not a console session.
# ---------------------------------------------------------------------------


def _key_identity(
    *,
    scopes: tuple[str, ...] = ("approvals:write", "config:write"),
    first_party: bool = True,
    agent_context: bool = False,
    email: str = KEY_OWNER,
    actor_type: str = "api_key",
):
    """The ``WebIdentity`` the boundary builds for an authenticated ``cab_`` key.

    A REAL ``WebIdentity``, not a stub, for the same reason
    ``test_admin_workflow_write_boundary._admin_identity`` uses one: the guard
    is duck-typed, so a stub with the wrong field set would pass a test the
    real object fails.

    ``is_admin`` is deliberately NOT a parameter with a permissive default --
    it is derived from the scopes exactly as ``principal_from_key_record``
    derives it, so a test cannot accidentally assert over a key whose admin
    flag and scope set disagree in a way no real key can.
    """
    from src.security.web_ingress import WebIdentity

    from src.api.principal import ADMIN_SCOPE

    return WebIdentity(
        email=email,
        session_id="",
        client_id="",
        actor_type=actor_type,
        is_admin=ADMIN_SCOPE in scopes,
        first_party=first_party,
        agent_context=agent_context,
        scopes=tuple(sorted(scopes)),
        # ``ApiPrincipal.actor`` for a key is its key_id, and
        # ``WebIdentity.from_principal`` carries it across -- so a hand-built
        # key identity must too, or the audit assertions would be testing a
        # shape the real boundary never produces.
        audit_actor=KEY_ID,
    )


def _console_identity(email: str = "admin@acme.example"):
    """A HUMAN console admin -- the path that must not regress."""
    from src.security.web_ingress import WebIdentity

    return WebIdentity(
        email=email,
        session_id="sess_test",
        client_id="console",
        actor_type="user",
        is_admin=True,
        first_party=True,
        agent_context=False,
        scopes=("approvals:write",),
    )


# ---------------------------------------------------------------------------
# 1. THE SCOPE EXISTS AND IS GRANTABLE
# ---------------------------------------------------------------------------


def test_config_write_is_a_grantable_api_key_scope():
    """It must go through the SAME validation every other scope does.

    ``validate_scopes`` is the one gate ``create_api_key`` runs, so a scope
    absent from ``SCOPES`` cannot be minted at all -- the feature would be
    unreachable in production while every hand-built-identity test passed.
    """
    from src.api.keys import SCOPES, validate_scopes

    assert "config:write" in SCOPES
    assert validate_scopes(["config:write"]) == ["config:write"]


def test_the_gate_and_the_key_scopes_agree_on_the_literal():
    """``admin_gate`` is a LEAF module and may import nothing from ``src.`` --
    so it spells the scope string itself. Two literals in two files drift; this
    is what notices.
    """
    from src.security.admin_gate import CONFIG_WRITE_SCOPE

    from src.api.keys import SCOPES

    assert CONFIG_WRITE_SCOPE in SCOPES


def test_config_write_alone_does_not_make_a_key_an_approver():
    """The separation runs BOTH ways. ``config:write`` authorizes AUTHORING; it
    must not confer the approve/deny capability ``approvals:write`` names.
    """
    from src.api.principal import principal_from_key_record

    principal = principal_from_key_record({"key_id": KEY_ID, "owner_email": KEY_OWNER, "scopes": ["config:write"]})
    assert principal.has_scope("config:write") is True
    assert principal.has_scope("approvals:write") is False
    assert principal.is_admin is False


# ---------------------------------------------------------------------------
# 2. THE GUARD: who may author
# ---------------------------------------------------------------------------


def test_a_config_write_key_may_author():
    from src.security.admin_gate import require_admin

    assert require_admin(_key_identity()) == KEY_OWNER


def test_a_human_console_admin_still_authors_exactly_as_before():
    """THE PROVEN PATH, AND IT MUST NOT REGRESS. A console admin holds no
    ``config:write`` -- human scopes are computed from the admin allowlist, not
    granted per key -- so a guard rewritten to require the scope UNIVERSALLY
    would lock every administrator out of the console while every api_key test
    above stayed green.
    """
    from src.security.admin_gate import require_admin

    identity = _console_identity()
    assert "config:write" not in identity.scopes
    assert require_admin(identity) == "admin@acme.example"


def test_an_approvals_write_key_without_config_write_is_refused():
    """THE TEST THAT MAKES THE NEW SCOPE LOAD-BEARING.

    This key is ``is_admin=True`` -- ``ADMIN_SCOPE`` is ``approvals:write`` and
    ``principal_from_key_record`` derives admin from exactly that. So every
    check the guard had BEFORE this change passes for it. If the scope were not
    consulted, this call would succeed and the whole slice would be decorative.
    """
    from src.security.admin_gate import AdminWriteRefused, require_admin

    identity = _key_identity(scopes=("approvals:write",))
    assert identity.is_admin is True, "precondition: this key clears the old is_admin gate"
    with pytest.raises(AdminWriteRefused):
        require_admin(identity)


def test_a_third_party_key_is_refused_even_holding_config_write():
    from src.security.admin_gate import AdminWriteRefused, require_admin

    with pytest.raises(AdminWriteRefused):
        require_admin(_key_identity(first_party=False))


def test_an_agent_marked_credential_is_refused_even_holding_config_write():
    from src.security.admin_gate import AdminWriteRefused, require_admin

    with pytest.raises(AdminWriteRefused):
        require_admin(_key_identity(agent_context=True))


def test_a_key_naming_no_owner_is_refused():
    """``updated_by`` must name somebody. An empty owner_email would record an
    anonymous author on a protected document."""
    from src.security.admin_gate import AdminWriteRefused, require_admin

    with pytest.raises(AdminWriteRefused):
        require_admin(_key_identity(email=""))


def test_an_unknown_actor_type_holding_config_write_is_refused():
    """ALLOWLIST, NOT DENYLIST. A future actor type must be refused by default
    rather than inheriting the api_key branch because it happens to carry the
    scope."""
    from src.security.admin_gate import AdminWriteRefused, require_admin

    with pytest.raises(AdminWriteRefused):
        require_admin(_key_identity(actor_type="scim_token"))


def test_a_non_admin_human_is_still_refused():
    """The human branch is unchanged: scopes do not substitute for is_admin."""
    from src.security.admin_gate import AdminWriteRefused, require_admin
    from src.security.web_ingress import WebIdentity

    identity = WebIdentity(
        email="intern@acme.example",
        session_id="sess",
        client_id="console",
        actor_type="user",
        is_admin=False,
        first_party=True,
        agent_context=False,
        scopes=("config:write",),
    )
    with pytest.raises(AdminWriteRefused):
        require_admin(identity)


def test_an_oauth_user_admin_still_authors():
    """The console is an ``oauth_user`` in production (post-JWT-deletion), and
    the ``"user"`` shape above is the local-dev/test one. Both must work."""
    from src.security.admin_gate import require_admin
    from src.security.web_ingress import WebIdentity

    identity = WebIdentity(
        email="admin@acme.example",
        session_id="sess",
        client_id="console",
        actor_type="oauth_user",
        is_admin=True,
        first_party=True,
        agent_context=False,
        scopes=("approvals:write", "audit:read"),
    )
    assert require_admin(identity) == "admin@acme.example"


def test_an_anonymous_caller_is_still_refused():
    from src.security.admin_gate import AdminWriteRefused, require_admin

    with pytest.raises(AdminWriteRefused):
        require_admin(None)


# ---------------------------------------------------------------------------
# 3. THE KEY RECORD carries first_party
# ---------------------------------------------------------------------------


def test_a_minted_key_record_is_first_party():
    """An API key is minted ONLY through the human-only ``POST /v1/api-keys``
    route, so it is first-party by construction -- there is no DCR path that
    produces one. Storing the flag makes that a property of the RECORD rather
    than of a comment, which is what lets the third-party refusal above
    correspond to a shape a real store can hold.
    """
    from src.api.key_store import create_api_key
    from src.config import get_table_name
    from src.services.dynamo import reset_dynamodb

    reset_dynamodb()
    with mock_aws():
        dynamodb = boto3.client("dynamodb", region_name="us-east-1")
        for logical, key in (("api_keys", "key_id"), ("audit_log", "audit_id")):
            dynamodb.create_table(
                TableName=get_table_name(logical),
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        try:
            record, _full = create_api_key(KEY_OWNER, ["config:write"], created_by="admin@acme.example")
        finally:
            reset_dynamodb()

    # THE PUBLIC RECORD, which is what ``authenticate`` returns and therefore
    # the only shape ``principal_from_key_record`` ever sees. Asserting on the
    # raw item instead would pass over a ``_PUBLIC_FIELDS`` that filtered the
    # flag straight back out.
    assert record["first_party"] is True


def test_a_key_principal_carries_first_party_from_the_record():
    from src.api.principal import principal_from_key_record

    principal = principal_from_key_record(
        {
            "key_id": KEY_ID,
            "owner_email": KEY_OWNER,
            "scopes": ["config:write"],
            "first_party": True,
        }
    )
    assert principal.first_party is True


def test_a_key_record_without_the_flag_defaults_to_NOT_first_party():
    """FAIL CLOSED on the pre-existing rows. Keys minted before this change
    carry no flag; defaulting them to first-party would silently widen every
    one of them the moment a ``config:write`` scope could be attached -- and
    scopes are immutable per key, so no existing key can gain one anyway. The
    conservative default costs nothing and is the safe direction to be wrong.
    """
    from src.api.principal import principal_from_key_record

    principal = principal_from_key_record({"key_id": KEY_ID, "owner_email": KEY_OWNER, "scopes": ["config:write"]})
    assert principal.first_party is False


# ---------------------------------------------------------------------------
# 4. THE WRITE PATHS: an authorized key changes what GitHub enforces,
#    and the public projection tracks it.
# ---------------------------------------------------------------------------
#
# THE SCAFFOLDING IS IMPORTED, NOT REBUILT (see the imports at the top of this
# file). ``test_admin_workflow_write_boundary`` already assembles the
# protected store, the four public tables, the GitHub role mapping and the
# REAL ``resolve_approval_mode`` ladder that the authority calls. Re-spelling
# any of it here would be a second set of fixtures to keep in step with the
# first, and a divergence between them would show up as this file passing
# over a system the other file proves broken. What differs here is the
# IDENTITY, which is the whole subject of this file -- so that is the only
# piece spelled locally.


@pytest.fixture(name="protected")
def _protected(monkeypatch):
    """The sibling module's ``protected`` seeding, registered as THIS module's
    own fixture by driving its underlying generator.

    TWO REJECTED ALTERNATIVES, AND THE SECOND FAILED IN A WAY WORTH RECORDING.

    Importing ``protected`` by name works, but shadows it at module scope, so
    every test signature taking it reads to a linter as a redefinition -- one
    suppression per test for a single idea.

    ``pytest_plugins = (...)`` LOOKED CORRECT AND WAS NOT. It passed when this
    file ran alone and produced ``fixture 'protected' not found`` on SIXTEEN
    tests in the full suite: a non-root ``pytest_plugins`` registers the target
    once, and when the sibling has already been collected as a TEST MODULE the
    registration is skipped, so the fixtures never land here. The green run was
    an artifact of module-load ordering -- exactly the "green for the wrong
    reason" shape, caught only by running the whole suite.

    ``__wrapped__`` is the undecorated generator function pytest stored when it
    wrapped the sibling's fixture. Calling it keeps the sibling the SINGLE owner
    of the seeding (no second copy to drift) while making the registration
    unambiguously local.
    """
    generator = _sibling_protected.__wrapped__(monkeypatch)
    store = next(generator)
    try:
        yield store
    finally:
        next(generator, None)


def _drive(handler, *, identity=None, **kwargs):
    """Drive the REAL admin write path with an API-KEY identity.

    ``_drive`` in the sibling module defaults to a console admin. This one has
    no default at all: every test here is ABOUT which credential is presented,
    so an implicit identity would be the one thing a test must never inherit.
    """
    with _authority_env():
        return handler(identity=identity, **kwargs)


def test_a_config_write_key_creating_a_workflow_flips_what_github_enforces(protected):
    """BOTH DIRECTIONS WITH A PRECONDITION GUARD. A handler that wrote nothing
    would leave the seeded state in place and pass a one-direction assertion;
    one that always required a human would pass the other half."""
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_delete

    assert _requires_human() is True, "precondition: no workflow, no auto-approve"

    record = _drive(
        handle_admin_workflow_create,
        identity=_key_identity(),
        body=_body(_write_body("wf-key", priority=10)),
    )
    assert _requires_human() is False, "the key's edit did not change GitHub's decision"
    # THE AWS/TENCENT/ALICLOUD CONTROL: the PUBLIC copy those three read. Without
    # it, a change that broke every cloud path would pass every GitHub assertion.
    assert [row["workflow_id"] for row in _public_rows()] == [record["workflow_id"]]
    # The author recorded on the protected document is the KEY OWNER, taken from
    # the authenticated identity and never from the body.
    assert protected.read(WORKFLOWS_KEY).value[0]["updated_by"] == KEY_OWNER

    _drive(handle_admin_workflow_delete, identity=_key_identity(), workflow_id=record["workflow_id"])
    assert _requires_human() is True, "the flip does not reverse"
    assert _public_rows() == []


def test_a_config_write_key_flipping_auto_approve_changes_what_github_enforces(protected):
    from src.security.admin_workflows import handle_admin_auto_approve_write

    from src.core.config import auto_approve_enabled

    assert _requires_human() is True

    _drive(handle_admin_auto_approve_write, identity=_key_identity(), body=_body({"enabled": True}))
    assert _requires_human() is False
    assert auto_approve_enabled() is True, "the public toggle the AWS/Tencent/Alicloud paths read is stale"

    _drive(handle_admin_auto_approve_write, identity=_key_identity(), body=_body({"enabled": False}))
    assert _requires_human() is True
    assert auto_approve_enabled() is False


def test_a_config_write_key_replacing_and_reordering_workflows_is_authorized(protected):
    """The remaining two write surfaces, so all five are covered by the scope.

    REORDER IS ASSERTED ON THE PRIORITIES, not on the list sequence:
    ``github_jit.inputs`` re-sorts by ``(priority, created_at)`` and ignores the
    stored order, so a permutation alone would change nothing GitHub enforces.
    """
    from src.security.admin_workflows import (
        handle_admin_workflow_create,
        handle_admin_workflow_reorder,
        handle_admin_workflow_replace,
    )

    first = _drive(handle_admin_workflow_create, identity=_key_identity(), body=_body(_write_body("wf-a", priority=10)))
    second = _drive(
        handle_admin_workflow_create, identity=_key_identity(), body=_body(_write_body("wf-b", priority=20))
    )
    replaced = _drive(
        handle_admin_workflow_replace,
        identity=_key_identity(),
        workflow_id=first["workflow_id"],
        body=_body(_write_body("wf-a", priority=99)),
    )
    assert replaced["priority"] == 99

    reordered = _drive(
        handle_admin_workflow_reorder,
        identity=_key_identity(),
        body=_body({"workflow_ids": [second["workflow_id"], first["workflow_id"]]}),
    )
    assert [row["priority"] for row in reordered] == [10, 20]
    # The AWS control again: the PUBLIC rows carry the new priorities.
    assert {row["workflow_id"]: row["priority"] for row in _public_rows()} == {
        second["workflow_id"]: 10,
        first["workflow_id"]: 20,
    }


def test_a_config_write_key_may_author_the_ruleset(protected):
    """The ruleset PUT shares ``require_admin``, so the same scope authorizes it.

    ASSERTED RATHER THAN ASSUMED: the ruleset is the surface whose refusal
    comment the new scope is honouring, so "it comes along for free" is exactly
    the claim that should be executable.
    """
    from unittest.mock import patch

    from src.security.admin_authoring import handle_admin_ruleset_write
    from src.security.policy_authority import RULESET_KEY

    # THE DOCUMENT'S INNER VERSION, NOT THE PROTECTED ROW'S -- the console reads
    # the public projection and submits the version IT saw. The SCIM stubs keep
    # the directory tables out of a fixture whose rules are everyone-scoped, so
    # an empty live-group set is the honest answer. Both are
    # ``test_admin_write_boundary._write_ruleset``'s disciplines, followed rather
    # than reinvented.
    inner = int((protected.read(RULESET_KEY).value or {}).get("version") or 0)
    document = {**_ruleset_document("deny"), "version": inner}
    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
    ):
        written = _drive(handle_admin_ruleset_write, identity=_key_identity(), body=_body(document))
        assert written["rules"][0]["action"] == "deny"
        # The rule floor short-circuits the whole ladder, so a deny means manual.
        assert _requires_human() is True


@pytest.mark.parametrize(
    "identity_kwargs",
    [
        pytest.param({"scopes": ("approvals:write",)}, id="no_config_write"),
        pytest.param({"first_party": False}, id="third_party"),
        pytest.param({"agent_context": True}, id="agent"),
    ],
)
def test_an_unauthorized_key_changes_NOTHING_on_any_write_path(protected, identity_kwargs):
    """Asserting the DOCUMENT IS UNCHANGED, not only that the call raised: a
    handler that wrote first and refused afterwards would pass a raises-only
    assertion having already changed what GitHub enforces."""
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import (
        handle_admin_auto_approve_write,
        handle_admin_workflow_create,
        handle_admin_workflow_delete,
        handle_admin_workflow_reorder,
        handle_admin_workflow_replace,
    )

    seeded = _drive(
        handle_admin_workflow_create, identity=_key_identity(), body=_body(_write_body("wf-a", priority=10))
    )
    before_workflows = protected.read(WORKFLOWS_KEY).version
    before_toggle = protected.read(AUTO_APPROVE_KEY).version
    before_mode = _approval_mode().approval_mode

    identity = _key_identity(**identity_kwargs)
    calls = (
        (handle_admin_workflow_create, {"body": _body(_write_body("wf-b", priority=20))}),
        (
            handle_admin_workflow_replace,
            {"workflow_id": seeded["workflow_id"], "body": _body(_write_body("wf-a", priority=99))},
        ),
        (handle_admin_workflow_reorder, {"body": _body({"workflow_ids": [seeded["workflow_id"]]})}),
        (handle_admin_workflow_delete, {"workflow_id": seeded["workflow_id"]}),
        (handle_admin_auto_approve_write, {"body": _body({"enabled": True})}),
    )
    for handler, kwargs in calls:
        with pytest.raises(AdminWriteRefused):
            _drive(handler, identity=identity, **kwargs)

    assert protected.read(WORKFLOWS_KEY).version == before_workflows
    assert protected.read(AUTO_APPROVE_KEY).version == before_toggle
    assert _approval_mode().approval_mode == before_mode


# ---------------------------------------------------------------------------
# 5. THE SEPARATION THE OWNER INSISTED ON
# ---------------------------------------------------------------------------


def test_a_config_write_key_still_cannot_request_github_access():
    """AUTHORING IS NOW PERMITTED; REQUESTING IS NOT. Pinned explicitly so a
    future edit cannot blur the two permissions back together -- which is
    exactly the conflation that produced the rejected 409.

    Driven through the BOUNDARY's own routing, because that is where the rule
    lives: the check sits above the machine-credential branch, so a ``cab_``
    bearer on a GitHub path is refused before any authoring branch can see it.
    """
    from src.app_identity_boundary import handle_web_request
    from src.security.web_github import GITHUB_REQUIRES_HUMAN

    event = {
        "rawPath": "/v1/github/requests",
        "requestContext": {"http": {"method": "POST", "path": "/v1/github/requests"}},
        "headers": {"authorization": f"Bearer cab_{KEY_ID}_secret"},
        "body": json.dumps({"repository_id": "R_x", "role": "write"}),
    }
    response = handle_web_request(event)

    assert response["statusCode"] == 403
    assert GITHUB_REQUIRES_HUMAN in response["body"]


# ---------------------------------------------------------------------------
# 6. THE BOUNDARY ROUTES THE KEY TO THE AUTHORING PATH
# ---------------------------------------------------------------------------
#
# Every handler test above calls the handler directly, and all of them would
# stay green if the boundary never routed an api_key to them and went on
# FORWARDING it to the general API -- which after stage 2 of the IAM cutover
# cannot write these tables at all, and which answers the rejected 409 until
# then. That is the whole defect, so the dispatch is pinned separately, exactly
# as ``test_admin_workflow_write_boundary`` pins the console's.


def _key_event(method: str, path: str, body: dict | None = None, *, bearer: str | None = None) -> dict:
    return {
        "rawPath": path,
        "requestContext": {"http": {"method": method, "path": path}},
        "headers": {"authorization": bearer or f"Bearer cab_{KEY_ID}_secret"},
        "body": "" if body is None else json.dumps(body),
        "isBase64Encoded": False,
    }


def _serve_as_key(event, *, identity=..., forward_ok: bool = False):
    """Drive the REAL boundary entry point presenting an API-KEY bearer.

    ``_forward_web`` EXPLODES BY DEFAULT. A write that reaches it is going to
    the general API, which is precisely the behaviour this slice exists to
    remove -- so a regression fails loudly rather than passing quietly on a
    response that merely looks plausible. ``forward_ok`` is for the cases whose
    subject IS the forward (a SCIM token, a read route).

    ``classify_credential`` is NOT stubbed: the ``cab_`` prefix must really
    classify as machine and really reach the new branch, or the test would be
    asserting over a route it constructed rather than the one that ships.
    """
    from unittest.mock import patch

    import src.app_identity_boundary as boundary

    resolved = _key_identity() if identity is ... else identity
    forward = (lambda event: {"statusCode": 299, "headers": {}, "body": "forwarded"}) if forward_ok else None
    with (
        patch.object(
            boundary,
            "_forward_web",
            side_effect=(forward or AssertionError("an admin write was FORWARDED to the general API")),
        ),
        patch("src.security.web_ingress.authenticate_api_key", return_value=resolved),
        patch("src.security.api_key_authority.consume_rate_limit", return_value=True),
        patch.object(
            boundary,
            "_get_web_signer",
            return_value=type("Signer", (), {"sign": lambda self, assertion: "test-proof"})(),
        ),
        _authority_env(),
    ):
        return boundary.handle_web_request(event)


def test_the_boundary_serves_an_authorized_keys_write_instead_of_forwarding_it(protected):
    """THE ROUTING FIX ITSELF. Before this branch the key was forwarded and met
    the rejected 409; now it is authenticated and served where the protected
    write can actually happen."""
    response = _serve_as_key(_key_event("POST", "/v1/workflows", _write_body("a", priority=10)))

    assert response["statusCode"] == 201, response
    body = json.loads(response["body"])
    assert body["priority"] == 10, "not the WorkflowSummary shape the console contract defines"
    # The change is real, not merely a 201: GitHub's decision flipped.
    assert _requires_human() is False
    # ...and the AWS/Tencent/Alicloud copy tracked it.
    assert [row["workflow_id"] for row in _public_rows()] == [body["workflow_id"]]


def test_the_boundary_serves_a_keys_auto_approve_flip(protected):
    from src.core.config import auto_approve_enabled

    response = _serve_as_key(_key_event("PUT", "/v1/config/auto-approve", {"enabled": True}))

    assert response["statusCode"] == 200
    assert json.loads(response["body"]) == {"auto_approve": True}
    assert _requires_human() is False
    assert auto_approve_enabled() is True


def test_an_unauthorized_key_is_refused_403_AT_THE_BOUNDARY(protected):
    """403, NOT 409, AND THAT CHOICE IS DELIBERATE.

    A 409 ``authoring_moved`` says "this capability lives elsewhere now", which
    is a statement about the ENDPOINT. It was the wrong answer to an admin API
    key even when authoring had moved, and it is doubly wrong now that the
    capability exists here: the caller's problem is that its credential lacks
    ``config:write``, and the remedy is to mint a key that holds it. That is a
    403 -- the same code a non-admin human gets, from the same
    ``AdminWriteRefused``, through the same mapping. One authorization decision,
    one status.
    """
    before = protected.read(WORKFLOWS_KEY).version

    response = _serve_as_key(
        _key_event("POST", "/v1/workflows", _write_body("a", priority=10)),
        identity=_key_identity(scopes=("approvals:write",)),
    )

    assert response["statusCode"] == 403, response
    assert protected.read(WORKFLOWS_KEY).version == before, "a refused write still moved the document"


def test_an_unauthenticatable_key_is_401_and_is_NOT_forwarded(protected):
    """A credential that failed authentication here would fail it there too, so
    forwarding would spend a Lambda invoke to reach a handler that cannot serve
    the route anyway."""
    response = _serve_as_key(_key_event("POST", "/v1/workflows", _write_body("a", priority=10)), identity=None)

    assert response["statusCode"] == 401, response


def test_a_SCIM_token_on_an_authoring_route_is_still_FORWARDED(protected):
    """``scim_`` IS NOT ``cab_``. A SCIM token speaks for an IdP performing
    directory synchronisation, not for an administrator, and it can hold no
    scope at all -- so the new branch must not claim it. Pinned because both
    families classify as ``CREDENTIAL_MACHINE`` and a prefix check that read
    the family rather than the prefix would swallow it.
    """
    response = _serve_as_key(
        _key_event("POST", "/v1/workflows", _write_body("a", priority=10), bearer="Bearer scim_tok_secret"),
        forward_ok=True,
    )

    assert response["statusCode"] == 299, "a SCIM token was served by the authoring branch"


def test_a_keys_READ_of_the_same_surface_is_still_FORWARDED(protected):
    """The predicate the new branch consults is ``is_admin_authoring_request``,
    which is write-only. Reads keep going to the general API, where the
    console's read model, pagination and filters live."""
    response = _serve_as_key(_key_event("GET", "/v1/workflows"), forward_ok=True)

    assert response["statusCode"] == 299, "a read was swallowed by the authoring branch"


def test_a_key_on_a_NON_authoring_route_is_still_FORWARDED(protected):
    """The branch is scoped to the authoring predicate, not to api_keys in
    general: everything else about API-key behaviour is unchanged by this
    boundary, exactly as ``forward_machine_credential`` documents."""
    response = _serve_as_key(_key_event("POST", "/v1/requests", {"provider": "aws"}), forward_ok=True)

    assert response["statusCode"] == 299


# ---------------------------------------------------------------------------
# 7. THE AUDIT ROW NAMES THE KEY, NOT JUST ITS OWNER
# ---------------------------------------------------------------------------


def test_the_audit_row_for_a_key_edit_names_the_KEY_not_only_its_owner(protected):
    """``ApiPrincipal.actor`` is documented as "key_id for keys, email for
    humans", and ``src/api/audit_identity.py`` records why: auditing the
    owner_email makes TWO DIFFERENT KEYS OWNED BY THE SAME PERSON
    indistinguishable in the trail. That defect was already fixed once on the
    general API; the boundary's authoring path must not reintroduce it now that
    a key can reach it.

    ``updated_by`` on the protected document stays the OWNER EMAIL -- that
    field answers "who is accountable", and a key id is not a person. The audit
    row answers "which credential acted", which is the narrower question.
    """
    from unittest.mock import patch

    from src.security.admin_workflows import handle_admin_workflow_create

    with patch("src.core.audit.emit") as emit:
        record = _drive(
            handle_admin_workflow_create,
            identity=_key_identity(),
            body=_body(_write_body("wf-a", priority=10)),
        )

    assert emit.call_count == 1
    event, actor, actor_type = emit.call_args.args
    assert event == "workflow.created"
    assert actor == KEY_ID, f"the audit row names {actor!r}, so two keys of one owner are indistinguishable"
    assert actor_type == "api_key"
    # The owner is still recoverable -- it is not dropped, only demoted out of
    # the actor slot.
    assert emit.call_args.kwargs["details"]["actor_email"] == KEY_OWNER
    # ACCOUNTABILITY IS UNCHANGED on the document itself.
    assert protected.read(WORKFLOWS_KEY).value[0]["updated_by"] == KEY_OWNER
    assert record["updated_by"] == KEY_OWNER


def test_a_human_edit_still_audits_the_EMAIL_as_the_actor(protected):
    """The human path must not be dragged along by the key fix: a console
    admin's audit actor is their email, exactly as before."""
    from unittest.mock import patch

    from src.security.admin_workflows import handle_admin_workflow_create

    with patch("src.core.audit.emit") as emit:
        _drive(
            handle_admin_workflow_create,
            identity=_console_identity(),
            body=_body(_write_body("wf-a", priority=10)),
        )

    _event, actor, actor_type = emit.call_args.args
    assert actor == "admin@acme.example"
    assert actor_type == "user"
    assert "actor_email" not in emit.call_args.kwargs["details"]


def test_the_REAL_authenticated_key_identity_carries_the_key_id_as_its_audit_actor():
    """THE HAND-BUILT IDENTITIES ABOVE CANNOT SEE THIS, and that gap is the
    reason this test exists.

    Every other test in this file constructs a ``WebIdentity`` directly, so all
    of them stay green if ``from_principal`` drops ``audit_actor`` on the floor
    -- verified by mutation, which is how the gap was found rather than
    reasoned about. This drives the REAL path: a stored key record ->
    ``principal_from_key_record`` -> ``from_principal`` -> the identity the
    boundary actually hands the authoring handlers.
    """
    from unittest.mock import patch

    from src.security.web_ingress import authenticate_api_key

    record = {
        "key_id": KEY_ID,
        "owner_email": KEY_OWNER,
        "scopes": ["config:write"],
        "first_party": True,
    }
    with patch("src.security.api_key_authority.authenticate", return_value=record):
        identity = authenticate_api_key(f"cab_{KEY_ID}_secret")

    assert identity.audit_actor == KEY_ID, "the real identity would audit the owner email, not the key"
    assert identity.email == KEY_OWNER
    assert identity.actor_type == "api_key"
    assert identity.first_party is True
    assert identity.scopes == ("config:write",)


def test_the_REAL_authenticated_key_identity_fails_closed_on_a_store_fault():
    """A storage error during key lookup is an authentication failure, not a
    licence to skip it -- the same posture ``authenticate_human`` takes."""
    from unittest.mock import patch

    from src.security.web_ingress import authenticate_api_key

    with patch("src.security.api_key_authority.authenticate", side_effect=RuntimeError("dynamo down")):
        assert authenticate_api_key(f"cab_{KEY_ID}_secret") is None

    with patch("src.security.api_key_authority.authenticate", return_value=None):
        assert authenticate_api_key(f"cab_{KEY_ID}_secret") is None
