"""BLOCKER 1, WRITE SIDE: an admin edit changes what GitHub actually enforces.

THE DEFECT THIS FILE CLOSES, and it is the OWNER'S stated concern verbatim:
"admin edits could appear successful while GitHub continues enforcing an older
protected policy."

The read side (``d90fa02``) moved every GitHub authorization input into
``PolicyAuthorityStore``. That closed the tampering hole and opened a WORSE
one, because nobody is looking for it: the admin authoring surface still wrote
the PUBLIC tables. So an operator edits the ruleset in the console, gets a
``200``, reloads and sees their edit -- and GitHub goes on enforcing whatever
the protected document said. A silent divergence between what an operator
believes they configured and what is enforced is worse than the original hole,
which at least required an attacker.

WHY THE TESTS DRIVE THE REAL BOUNDARY HANDLER. The whole claim is "the admin
path writes protected storage". A test that called ``store.put`` directly and
then evaluated would prove the STORE works -- which
``test_protected_inputs.py`` already proves -- and would stay green after the
admin path was reverted to writing the public table. So every test below
enters through ``handle_web_request``/``handle_admin_ruleset_write``, the same
entry point the console reaches, and asserts on the verdict a GitHub request
receives afterwards.

THE FIVE ACCEPTANCE TESTS, and which class each belongs to:

  1. ``test_an_authorized_admin_edit_changes_what_github_enforces`` -- the
     anti-divergence test. BOTH directions (allow->deny and deny->allow), so
     it cannot pass against a handler that always denies.
  2. ``test_an_unauthorized_edit_is_rejected`` -- non-admin and machine
     credentials, asserting the document is UNCHANGED afterwards rather than
     only that the status was 403. A handler that refuses the response but
     writes first would pass a status-only assertion.
  3. ``test_public_table_tampering_still_cannot_change_github`` -- the read
     side's guarantee, re-asserted after the write migration, because a
     projection writer is a new way to reintroduce a public read.
  4. ``test_a_missing_protected_document_blocks_without_fallback`` -- no
     fallback survives the write path either.
  5. ``test_the_public_projection_keeps_the_aws_evaluators_working`` -- the
     REGRESSION CONTROL. Without it a migration that broke every admin
     endpoint and every AWS grant would pass tests 1-4 with full marks. AWS,
     Tencent and Alicloud read the public tables in production today.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws
from src.security.policy_authority import (
    AUTO_APPROVE_KEY,
    DURATION_CATALOG_PREFIX,
    RULESET_KEY,
    WORKFLOWS_KEY,
    BaselineMissing,
    PolicyAuthorityStore,
)

AUTHORITY_TABLE = "test-policy-authority"
REPO_ID = "R_kgDOAbCdEf"
REQUESTER = "dana@acme.example"
ADMIN = "admin@acme.example"
NOW = datetime(2026, 9, 9, 12, 0, tzinfo=UTC)


def _ruleset_document(action: str) -> dict:
    """The ruleset body an administrator submits, in the console's shape.

    ``everyone: True`` for the same reason ``test_protected_inputs.py`` gives:
    this file is about WHERE the write landed, and a group-scoped rule adds a
    live-group read whose failure modes belong to ``test_policy.py``.
    """
    return {
        "default_action": "deny",
        "rules": [
            {
                "rule_id": f"gh-{action}",
                "action": action,
                "enabled": True,
                "providers": ["github"],
                "accounts": [REPO_ID],
                "permissions": ["write"],
                "principal": {"everyone": True},
            }
        ],
    }


def _catalog() -> dict:
    """The five-role duration catalog document -- see
    ``tests/github_jit/test_protected_inputs.py``'s fixture of the same
    shape. Every catalog ``resolve_duration_policy`` accepts must carry all
    five roles or it refuses as ``duration_catalog_invalid``."""
    return {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": 12, "default_hours": 4},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }


def _public_tables() -> None:
    """The public tables, in the SAME moto session the fixture opened."""
    from src.config import get_table_name

    dynamodb = boto3.client("dynamodb", region_name="us-east-1")
    for logical, key in (
        ("role_policies", "policy_id"),
        ("workflows", "workflow_id"),
        ("config", "config_key"),
        ("accounts", "account_id"),
    ):
        try:
            dynamodb.create_table(
                TableName=get_table_name(logical),
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )
        except dynamodb.exceptions.ResourceInUseException:
            pass


@pytest.fixture
def protected(monkeypatch):
    """A protected store seeded with every input a GitHub evaluation reads.

    The two isolation measures are the ones ``test_protected_inputs.py``
    documents at length and were found the same way -- these tests passing
    alone and failing in the full suite as ``NoCredentialsError``.
    ``src.services.dynamo`` caches its boto3 resource in a module global, so
    ``reset_dynamodb()`` runs on BOTH sides; and the dummy credentials make the
    file independent of who is logged in.
    """
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
    ):
        monkeypatch.setenv(name, value)

    reset_dynamodb()
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")

        def seed(key, value):
            store.put(key, value, expected_version=None, updated_by="seed", now=NOW)

        seed(RULESET_KEY, {"policy_id": "ruleset", "version": 1, **_ruleset_document("deny")})
        seed(WORKFLOWS_KEY, [])
        seed(AUTO_APPROVE_KEY, False)
        seed(f"{DURATION_CATALOG_PREFIX}github", _catalog())
        _public_tables()
        try:
            yield store
        finally:
            reset_dynamodb()


def _admin_identity(email: str = ADMIN, *, is_admin: bool = True, agent_context: bool = False):
    """The REAL ``WebIdentity`` ``web_ingress.authenticate_human`` returns.

    Built rather than mocked so a field the writer comes to depend on (an agent
    -marked session, say) cannot be silently absent here.
    """
    from src.security.web_ingress import WebIdentity

    return WebIdentity(
        email=email,
        session_id="sess_test",
        client_id="console",
        actor_type="user",
        is_admin=is_admin,
        first_party=True,
        agent_context=agent_context,
        scopes=("approvals:write",),
    )


_DEFAULT_IDENTITY = object()


def _write_ruleset(store, document: dict, *, identity=_DEFAULT_IDENTITY, expected_version: int | None = None):
    """Drive the REAL admin write path the console reaches.

    This is the load-bearing choice of the file. Calling ``store.put`` here
    would prove the store works and would stay green after the admin surface
    was reverted to the public table.
    """
    from src.security.admin_authoring import handle_admin_ruleset_write

    if expected_version is None:
        # THE DOCUMENT'S INNER VERSION, NOT THE PROTECTED ROW'S. The console
        # reads the public projection and submits the version IT saw, which is
        # a copy of the inner one; a helper defaulting to the row counter
        # simulates a console with visibility no console has -- and would have
        # kept every test in this file green through the seeding version split
        # (row=1, inner=47) that made the first real edit impossible.
        # ``int(...)``: DynamoDB returns every number as a ``Decimal``, and the
        # console sends JSON, where a Decimal is not serialisable at all.
        expected_version = int((store.read(RULESET_KEY).value or {}).get("version") or 0)
    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        # The live-group set is validation input, not this file's subject: the
        # rules here are everyone-scoped, so an empty set is the honest answer
        # and stubbing it keeps the SCIM tables out of the fixture.
        patch("src.security.admin_authoring.get_scim_group_ids", return_value=set(), create=True),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        return handle_admin_ruleset_write(
            # A SENTINEL, not ``or``/``is not None``: passing identity=None is a
            # real test case here (the anonymous-caller refusal), and a default
            # that substituted an admin for it would make that test assert
            # nothing while appearing to pass.
            identity=_admin_identity() if identity is _DEFAULT_IDENTITY else identity,
            body=json.dumps({**document, "version": expected_version}).encode(),
        )


def _github_allows(role: str = "write") -> bool:
    """Whether GitHub would ALLOW this request right now."""
    return _github_verdict(role).action == "allow"


def _github_verdict(role: str = "write"):
    """The REAL GitHub decision, loaded through the real loader."""
    from src.github_jit import inputs as inputs_module
    from src.github_jit.policy import evaluate_github_eligibility

    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        resolved = inputs_module.load_policy_inputs(role=role, requester_email=REQUESTER)
        return evaluate_github_eligibility(
            ruleset=resolved.ruleset,
            email=REQUESTER,
            group_ids=resolved.group_ids,
            live_group_ids=resolved.live_group_ids,
            repository_id=REPO_ID,
            role=role,
        )


# ---------------------------------------------------------------------------
# 1. THE ANTI-DIVERGENCE TEST
# ---------------------------------------------------------------------------


def test_an_authorized_admin_edit_changes_what_github_enforces(protected):
    """The owner's concern, stated as an executable assertion.

    BOTH DIRECTIONS, and that is what makes it non-vacuous. A handler that
    wrote nothing at all would leave the seeded ``deny`` in place and pass a
    deny-only assertion; a handler that always denied would pass the first half
    of an allow-only one. The edit must be observed to FLIP the verdict.
    """
    assert not _github_allows(), "fixture must start denied or the flip below proves nothing"

    _write_ruleset(protected, _ruleset_document("allow"))
    assert _github_allows(), (
        "an authorized admin edit did NOT change what GitHub enforces -- the write "
        "landed somewhere the decision does not read. This is the silent divergence "
        "blocker 1's write side exists to close."
    )

    _write_ruleset(protected, _ruleset_document("deny"))
    assert not _github_allows(), "the second edit did not take effect either"


def test_the_admin_edit_lands_in_PROTECTED_storage_and_bumps_its_version(protected):
    """The mechanism behind test 1, pinned separately.

    Test 1 would also pass if the handler wrote the public table AND the loader
    had been quietly reverted to read it. This asserts the protected document
    itself moved, so the two tests cannot both be satisfied by a public write.
    """
    before = protected.read(RULESET_KEY)
    _write_ruleset(protected, _ruleset_document("allow"))
    after = protected.read(RULESET_KEY)

    assert after.version == before.version + 1
    assert after.updated_by == ADMIN, "the protected row must record the AUTHENTICATED administrator"
    assert after.value["rules"][0]["action"] == "allow"


def test_a_stale_version_is_refused_rather_than_silently_overwriting(protected):
    """Optimistic concurrency, end to end through the admin path.

    Two administrators reordering a ruleset must not interleave into an order
    neither authored. The write states the version it believes it replaces.
    """
    from src.security.admin_authoring import AdminWriteConflict

    current = protected.read(RULESET_KEY).version
    _write_ruleset(protected, _ruleset_document("allow"), expected_version=current)

    with pytest.raises(AdminWriteConflict):
        _write_ruleset(protected, _ruleset_document("deny"), expected_version=current)


# ---------------------------------------------------------------------------
# 2. AN UNAUTHORIZED EDIT IS REJECTED
# ---------------------------------------------------------------------------


def test_an_unauthorized_edit_is_rejected(protected):
    """A signed-in NON-ADMIN cannot author policy.

    Asserts the DOCUMENT IS UNCHANGED, not merely that the call raised. A
    handler that wrote first and refused afterwards would pass a
    raises-only assertion while having already changed what GitHub enforces.
    """
    from src.security.admin_authoring import AdminWriteRefused

    before = protected.read(RULESET_KEY)
    with pytest.raises(AdminWriteRefused):
        _write_ruleset(
            protected,
            _ruleset_document("allow"),
            identity=_admin_identity("intern@acme.example", is_admin=False),
        )

    after = protected.read(RULESET_KEY)
    assert after.version == before.version, "a non-admin's refused edit still moved the document"
    assert after.value["rules"][0]["action"] == "deny"
    assert not _github_allows(), "the refused edit changed what GitHub enforces"


def test_an_unauthenticated_or_machine_caller_never_reaches_the_admin_writer(protected):
    """``identity=None`` is a programming error here, not a soft refusal.

    The boundary authenticates before dispatching; a handler that accepted
    ``None`` would be one routing mistake away from anonymous policy authoring.
    """
    from src.security.admin_authoring import AdminWriteRefused

    before = protected.read(RULESET_KEY)
    with pytest.raises(AdminWriteRefused):
        _write_ruleset(protected, _ruleset_document("allow"), identity=None)
    assert protected.read(RULESET_KEY).version == before.version


# ---------------------------------------------------------------------------
# 3. PUBLIC TAMPERING STILL CANNOT CHANGE GITHUB
# ---------------------------------------------------------------------------


def test_public_table_tampering_still_cannot_change_github(protected):
    """The read side's guarantee, re-asserted AFTER the write migration.

    A projection writer is a new opportunity to reintroduce a public read --
    for instance by "reading back what we just projected". Both directions,
    for the reason ``test_protected_inputs.py`` gives: a one-direction test
    passes against a loader that refuses everything.
    """
    _write_ruleset(protected, _ruleset_document("allow"))
    assert _github_allows()

    # The attacker widens... no, NARROWS the public copy: protected says allow.
    with patch(
        "src.core.policy_store.dynamo.get_role_policy_item",
        side_effect=lambda policy_id: (
            {"policy_id": "ruleset", "version": 99, **_ruleset_document("deny")} if policy_id == "ruleset" else None
        ),
    ):
        _tamper_public_ruleset("deny")
        assert _github_allows(), "a public DENY overrode a protected ALLOW -- the fallback is back"

    _write_ruleset(protected, _ruleset_document("deny"))
    with patch(
        "src.core.policy_store.dynamo.get_role_policy_item",
        side_effect=lambda policy_id: (
            {"policy_id": "ruleset", "version": 99, **_ruleset_document("allow")} if policy_id == "ruleset" else None
        ),
    ):
        assert not _github_allows(), "a public ALLOW widened a protected DENY -- the hole is reopened"


# ---------------------------------------------------------------------------
# 4. A MISSING PROTECTED DOCUMENT BLOCKS, WITHOUT FALLBACK
# ---------------------------------------------------------------------------


def test_a_missing_protected_document_blocks_without_fallback(protected):
    """Deleting the protected ruleset must BLOCK, even with a public copy sitting
    there and even after the write path has run.

    Deletion is the attack a protected-first-with-public-fallback read is
    defeated by, so it is a test rather than a comment.
    """
    _write_ruleset(protected, _ruleset_document("allow"))
    assert _github_allows()

    with patch(
        "src.core.policy_store.dynamo.get_role_policy_item",
        side_effect=lambda policy_id: (
            {"policy_id": "ruleset", "version": 99, **_ruleset_document("allow")} if policy_id == "ruleset" else None
        ),
    ):
        _tamper_public_ruleset("allow")
        protected.delete(RULESET_KEY, expected_version=protected.read(RULESET_KEY).version, updated_by="attacker")

        with pytest.raises(BaselineMissing):
            _github_verdict()


# ---------------------------------------------------------------------------
# 5. THE REGRESSION CONTROL -- AWS/Tencent/Alicloud keep working
# ---------------------------------------------------------------------------


def test_the_public_projection_keeps_the_aws_evaluators_working(protected):
    """THE REGRESSION CONTROL, and the reason it exists.

    Without this test a migration that broke every admin endpoint and every AWS
    grant would pass tests 1-4 with full marks: they only assert that GitHub
    enforces the protected copy and that nothing public can override it.

    AWS, Tencent and Alicloud serve production today and read the PUBLIC
    ``role_policies`` document through ``core.policy_store.get_ruleset``. So an
    admin edit must also land there -- as a derived projection, written by the
    boundary because after commit (iv) nothing else may write it.
    """
    _write_ruleset(protected, _ruleset_document("allow"))

    projected = _read_public_ruleset()
    assert projected is not None, (
        "the admin edit never reached the PUBLIC table -- the AWS/Tencent/Alicloud "
        "evaluators, which serve production today, would keep enforcing the old rules"
    )
    assert projected["rules"][0]["action"] == "allow"
    assert projected["default_action"] == "deny"


def test_the_projection_carries_the_same_version_the_protected_document_has(protected):
    """The console GETs the public copy and submits the version it saw.

    If the two versions drift, the next edit's compare-and-swap fails, the
    console reloads, sees the same stale version and fails again -- a stuck
    loop. Pinning equality is what keeps the reload truthful.
    """
    _write_ruleset(protected, _ruleset_document("allow"))
    assert _read_public_ruleset()["version"] == protected.read(RULESET_KEY).version


def _tamper_public_ruleset(action: str) -> None:
    """The attacker's write to the PUBLIC row, through the real table.

    Unconditional, because the projection has already created the row: the
    conditional ``put_ruleset_record`` is create-only and would raise here,
    which would make the test fail for a reason that is not the guard.
    """
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    _get_dynamodb().Table(get_table_name("role_policies")).put_item(
        Item={"policy_id": "ruleset", "version": 99, **_ruleset_document(action)}
    )


def _read_public_ruleset():
    """The projected PUBLIC row, read from the TABLE and not from the stub.

    ``tests/conftest.py``'s autouse ``_stub_role_policy_read`` patches
    ``dynamo.get_role_policy_item`` to a fixed permissive document for every
    test in the suite, so calling the module-level reader here would return the
    STUB -- and every projection assertion below would pass whether or not the
    projection was ever written. That is the exact vacuity mechanism this
    branch has hit four times. Reading the moto table directly is what makes
    these assertions about the real row.
    """
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    got = _get_dynamodb().Table(get_table_name("role_policies")).get_item(Key={"policy_id": "ruleset"})
    item = got.get("Item")
    return None if item is None else _denormalise(item)


def _denormalise(node):
    """DynamoDB returns every number as a ``Decimal``; compare against ints."""
    from decimal import Decimal

    if isinstance(node, list):
        return [_denormalise(entry) for entry in node]
    if isinstance(node, dict):
        return {key: _denormalise(value) for key, value in node.items()}
    if isinstance(node, Decimal):
        return int(node)
    return node


# ---------------------------------------------------------------------------
# INGRESS: the route is INTERCEPTED, not forwarded.
# ---------------------------------------------------------------------------
#
# The handler tests above all call ``handle_admin_ruleset_write`` directly.
# Every one of them would stay green if the boundary never routed to it and the
# console's PUT went on reaching the general API -- which is the whole defect.
# These tests close that gap at the dispatch level.


def _put_rules_event(path: str = "/v1/rules", method: str = "PUT") -> dict:
    return {
        "rawPath": path,
        "requestContext": {"http": {"method": method, "path": path}},
        "headers": {"authorization": "Bearer mat_test"},
        "body": json.dumps({**_ruleset_document("allow"), "version": 1}),
        "isBase64Encoded": False,
    }


def test_the_ruleset_PUT_is_served_by_the_boundary_and_never_forwarded():
    """The dispatch property, asserted on the FORWARDER.

    ``_forward_web`` is patched to explode: if the admin PUT reaches it, the
    request is going to the general API -- which after the IAM revocation
    cannot write these tables -- and the test fails loudly rather than
    silently proving nothing.
    """
    import src.app_identity_boundary as boundary

    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("the admin PUT was FORWARDED")),
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=_admin_identity()),
        patch.object(boundary, "handle_admin_authoring_request", return_value={"statusCode": 200}) as served,
    ):
        assert boundary.handle_web_request(_put_rules_event())["statusCode"] == 200
    assert served.call_count == 1, "the boundary did not serve the admin PUT itself"


def test_a_GET_of_the_same_path_is_still_forwarded():
    """READS stay on the general API, and this is the control for the test above.

    Without it, "intercept ``/v1/rules``" could be implemented as "intercept
    every method on that path", which would break the console's read model --
    and the interception test would still pass. It also keeps the intercept
    narrow: the projection is what makes serving reads from the general API
    correct.
    """
    import src.app_identity_boundary as boundary

    with (
        patch.object(boundary, "_forward_web", return_value={"statusCode": 200, "forwarded": True}) as forwarded,
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=_admin_identity()),
        patch("src.security.web_ingress.bind_request", return_value=object()),
        patch.object(boundary, "_get_web_signer"),
        patch.object(boundary, "handle_admin_authoring_request", side_effect=AssertionError("a GET was intercepted")),
    ):
        boundary.handle_web_request(_put_rules_event(method="GET"))
    assert forwarded.call_count == 1


def test_a_machine_credential_never_reaches_the_admin_authoring_route():
    """An api-key caller is forwarded, exactly as before, and never authors policy.

    The interception sits BELOW authenticate_human, so this is a property of
    the ordering rather than of a second check -- and an ordering is precisely
    the kind of thing a later edit moves without noticing.
    """
    import src.app_identity_boundary as boundary

    with (
        patch.object(boundary, "_forward_web", return_value={"statusCode": 200}) as forwarded,
        patch("src.security.web_ingress.classify_credential", return_value="machine"),
        patch.object(boundary, "handle_admin_authoring_request", side_effect=AssertionError("machine authored policy")),
    ):
        boundary.handle_web_request(_put_rules_event())
    assert forwarded.call_count == 1


# ---------------------------------------------------------------------------
# END TO END: the REAL console body, the REAL handler, the REAL store.
# ---------------------------------------------------------------------------


#: The exact body ``tests/api/test_rules_router.py`` sends -- nulls,
#: ``everyone: false``, mixed-case users and all. Duplicated as a literal
#: rather than imported so that a change to the console's shape shows up as a
#: diff in BOTH files instead of silently retargeting this test.
CONSOLE_PUT_BODY = {
    "version": 1,
    "default_action": "deny",
    "rules": [
        {
            "rule_id": None,
            "description": "SRE admin access",
            "providers": ["github"],
            "accounts": [REPO_ID],
            "permissions": ["write"],
            "principal": {"everyone": True, "groups": [], "users": []},
            "action": "allow",
            "enabled": True,
            "agent_initiated": None,
        }
    ],
}


def test_the_REAL_console_body_is_accepted_end_to_end(protected):
    """THE INTEGRATION TEST, and it is the one that would have caught Gap C.

    Every other test in this file builds a CORE-SHAPED rule, so all of them
    passed while the handler skipped the console normalisation entirely --
    ``agent_initiated: null`` reaching ``validate_ruleset``, which rejects a
    non-boolean. The first real console save would have been a 400.

    So this drives the console's ACTUAL shape through the boundary ingress with
    only the credential stubbed, and asserts four things at once: the write
    succeeds, the stored document is core-shaped, the RESPONSE is
    ``RulesetRead``-shaped (the console cannot render the raw document), and
    the audit row was written.
    """
    import src.app_identity_boundary as boundary

    event = {
        "rawPath": "/v1/rules",
        "requestContext": {"http": {"method": "PUT", "path": "/v1/rules"}},
        "headers": {"authorization": "Bearer mat_test"},
        "body": json.dumps(CONSOLE_PUT_BODY),
        "isBase64Encoded": False,
    }

    with (
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=_admin_identity()),
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
        patch("src.api.routers.rules._live_group_names", return_value={}),
        patch("src.core.audit.put_audit_event") as audit,
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        response = boundary.handle_web_request(event)

    assert response["statusCode"] == 200, response["body"]

    # The RESPONSE the console parses: RulesetRead, not the stored document.
    payload = json.loads(response["body"])
    assert payload["version"] == 2
    assert "rules" in payload and len(payload["rules"]) == 1
    rendered = payload["rules"][0]
    assert rendered["agent_initiated"] is None, "the tri-state collapsed in the response"
    assert rendered["rule_id"], "the response must carry the id the writer assigned"
    assert isinstance(rendered["principal"]["groups"], list)

    # The STORED document is core-shaped: the nulls are gone, not persisted.
    stored = protected.read(RULESET_KEY).value
    assert "agent_initiated" not in stored["rules"][0]
    assert "everyone" in stored["rules"][0]["principal"]
    assert stored["rules"][0]["rule_id"]

    # And GitHub enforces it.
    assert _github_allows()

    # The audit trail moved with the authoring.
    assert audit.call_count == 1, "the ruleset change is not in the audit trail"
    row = audit.call_args.args[0]
    assert row["action"] == "ruleset.updated"
    assert row["actor"] == ADMIN


def test_a_THIRD_PARTY_oauth_admin_may_not_author(protected):
    """The router refused a non-first-party oauth_user SEPARATELY from the
    admin check ("DCR/MCP oauth clients stay excluded"). Omitting that check
    on the new surface would have WIDENED authoring during a migration whose
    entire purpose is to narrow it.

    Asserts the DOCUMENT IS UNCHANGED, not merely that it raised.
    """
    from src.security.admin_authoring import AdminWriteRefused

    before = protected.read(RULESET_KEY)
    identity = _admin_identity()
    third_party = type(identity)(
        **{**{f.name: getattr(identity, f.name) for f in identity.__dataclass_fields__.values()}, "first_party": False}
    )

    with pytest.raises(AdminWriteRefused):
        _write_ruleset(protected, _ruleset_document("allow"), identity=third_party)

    assert protected.read(RULESET_KEY).version == before.version
    assert not _github_allows()


def test_an_agent_marked_session_may_not_author(protected):
    """The design excludes agent credentials from authoring entirely."""
    from src.security.admin_authoring import AdminWriteRefused

    before = protected.read(RULESET_KEY)
    with pytest.raises(AdminWriteRefused):
        _write_ruleset(
            protected,
            _ruleset_document("allow"),
            identity=_admin_identity(agent_context=True),
        )
    assert protected.read(RULESET_KEY).version == before.version


def test_a_failed_projection_is_reported_as_such_not_as_a_generic_500(protected):
    """The production failure mode a missing IAM grant would produce.

    The protected write COMMITS and the projection gets AccessDenied: GitHub
    enforces the new policy while the other three providers are one version
    behind. That state must be named -- the remedy (re-save, or --reproject) is
    specific, and an opaque 500 sends the operator hunting a database fault.

    moto authorizes everything, so the AccessDenied is injected here; the
    GRANT itself is pinned in tests/terraform, which is the only place it can
    be.
    """
    import src.app_identity_boundary as boundary
    from src.security.admin_authoring import ProjectionFailed

    event = {
        "rawPath": "/v1/rules",
        "requestContext": {"http": {"method": "PUT", "path": "/v1/rules"}},
        "headers": {"authorization": "Bearer mat_test"},
        "body": json.dumps(CONSOLE_PUT_BODY),
        "isBase64Encoded": False,
    }

    with (
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=_admin_identity()),
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        patch("src.core.policy_store.get_scim_group_ids", return_value=set()),
        patch("src.core.audit.put_audit_event"),
        patch(
            "src.security.admin_authoring.project_ruleset_to_public",
            side_effect=ProjectionFailed("AccessDeniedException"),
        ),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        response = boundary.handle_web_request(event)

    assert response["statusCode"] == 502, response
    assert json.loads(response["body"])["code"] == "projection_failed"

    # AND THE PROTECTED WRITE STILL COMMITTED. This is the half that makes the
    # error honest: the operator's edit IS live for GitHub, so telling them it
    # failed outright would send them to re-apply a change already in force.
    assert protected.read(RULESET_KEY).value["rules"][0]["action"] == "allow"


# ---------------------------------------------------------------------------
# GAP B: a baseline SEEDED FROM PRODUCTION, where row version != inner version.
# ---------------------------------------------------------------------------


def test_the_first_edit_after_seeding_a_PRODUCTION_ruleset_succeeds(monkeypatch):
    """THE STUCK-LOOP REGRESSION, and no other test in this file can see it.

    Every other fixture here seeds a document whose inner version is 1, so the
    protected ROW version and the document's INNER version coincide by accident
    and any confusion between them is invisible.

    Production does not look like that. ``seed_baseline`` creates the row at
    version 1 WHATEVER the seeded document says, so importing the live ruleset
    -- at v47, say -- gives row=1 / inner=47. The console reads the projection,
    sees 47, and submits 47. A write conditioned on the ROW rejects it; the
    reload shows 47 again; every retry conflicts, forever. Reproduced against
    the real store before the fix was written.

    The fix is two guards, and this test needs BOTH to pass: the submitted
    version is checked against the INNER one (the semantic guard), while the
    DynamoDB condition targets the ROW (the atomic guard). Conditioning only on
    the row would be a lost update instead --
    ``test_a_stale_version_is_refused_rather_than_silently_overwriting``
    covers that direction.
    """
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
    ):
        monkeypatch.setenv(name, value)

    reset_dynamodb()
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")

        def seed(key, value):
            store.put(key, value, expected_version=None, updated_by="seed", now=NOW)

        # A baseline imported from a LONG-LIVED example ruleset.
        production = {"policy_id": "ruleset", "version": 47, **_ruleset_document("deny")}
        seed(RULESET_KEY, production)
        seed(WORKFLOWS_KEY, [])
        seed(AUTO_APPROVE_KEY, False)
        seed(f"{DURATION_CATALOG_PREFIX}github", _catalog())
        _public_tables()

        # The state the seeding tool actually leaves behind.
        assert store.read(RULESET_KEY).version == 1, "row counter"
        assert int(store.read(RULESET_KEY).value["version"]) == 47, "inner version"

        # The console read the projection, saw 47, and submits 47.
        written = _write_ruleset(store, _ruleset_document("allow"), expected_version=47)

        assert written["version"] == 2
        assert int(store.read(RULESET_KEY).value["version"]) == 2
        assert store.read(RULESET_KEY).version == 2
        assert _read_public_ruleset()["version"] == 2, "the projection must follow, or the next edit conflicts"

        # AND THE SECOND EDIT WORKS TOO. The one-time renumber must not leave a
        # new mismatch behind -- that would be the same loop one version later.
        _write_ruleset(store, _ruleset_document("deny"), expected_version=2)
        assert int(store.read(RULESET_KEY).value["version"]) == 3
        assert _read_public_ruleset()["version"] == 3

        reset_dynamodb()
