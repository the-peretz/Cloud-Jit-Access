"""BLOCKER 1, WRITE SIDE: workflow and auto_approve edits change what GitHub enforces.

THE OWNER'S REJECTION, STATED AS EXECUTABLE ASSERTIONS: "#1 is not fully
closed while workflows and auto_approve still write public-only."
``test_admin_write_boundary.py`` proved it for the RULESET. This file proves it
for the four workflow endpoints and the auto-approve toggle, one test per write
path rather than one test overall.

WHAT "THE EFFECTIVE DECISION" IS FOR THESE FIVE, and it is NOT eligibility.
Neither input reaches ``evaluate_github_eligibility``: both feed
``github_jit.policy.resolve_approval_mode``, the ladder that decides whether a
GitHub grant needs a HUMAN --

    the rule floor (action != "allow") -> manual, whatever else says
    a matching workflow                -> workflow:<id>, requires_human=False
    the global auto_approve toggle     -> global,      requires_human=False
    nothing                            -> manual

So each test asserts ``requires_human`` FLIPS, in BOTH directions, with a
precondition guard first. Both directions and a precondition are what make it
non-vacuous: a handler that wrote nothing would leave the seeded state in place
and pass a one-direction assertion, and a handler that always required a human
would pass the other half.

THE AWS CONTROL, ON EVERY ONE OF THEM. After each edit the test also asserts
the PUBLIC copy -- ``list_workflows()`` / ``core.config.auto_approve_enabled()``
-- matches. Without that control, a migration that broke every admin endpoint
and every AWS grant would pass all the GitHub assertions with full marks. AWS,
Tencent and Alicloud read those public tables in production today: workflows
through ``services.submission_delivery._resolve_submission_snapshot``, the
toggle through ``handlers.actions``.

REORDER GETS THE SHARPEST TEST OF THE FIVE. ``github_jit.inputs`` re-sorts the
protected list by ``(priority, created_at)`` and IGNORES the stored sequence,
so a reorder that only permuted the list would write the protected document and
change nothing at all -- passing a "the protected document moved" check while
the verdict stayed put. The test uses two workflows that both match the same
request and asserts WHICH ONE WINS changes.

DELETE GETS THE SECOND SHARPEST. Deleting only the public row leaves the rule
firing in the protected document -- the operator believes they removed an
auto-approval and GitHub goes on auto-approving. So the test asserts the
protected list no longer contains the id AND the public row is gone AND the
approval mode fell back to manual.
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
    PolicyAuthorityStore,
)

AUTHORITY_TABLE = "test-policy-authority"
REPO_ID = "R_kgDOAbCdEf"
REQUESTER = "dana@acme.example"
ADMIN = "admin@acme.example"
NOW = datetime(2026, 9, 9, 12, 0, tzinfo=UTC)


def _ruleset_document(action: str = "allow") -> dict:
    """An ALLOW ruleset, because the rule floor short-circuits the whole ladder.

    ``resolve_approval_mode`` returns manual for anything that is not an
    explicit allow, whatever the workflows or the toggle say. So every test
    here needs eligibility to ALLOW first, or the input under test would be
    unobservable and the tests would pass against a handler that wrote nothing.
    """
    return {
        "policy_id": "ruleset",
        "version": 1,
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


def _workflow(workflow_id: str, *, priority: int, hours: int = 4) -> dict:
    """A workflow row that MATCHES the GitHub request the tests evaluate."""
    return {
        "workflow_id": workflow_id,
        "name": f"auto {workflow_id}",
        "description": None,
        "enabled": True,
        "priority": priority,
        "trigger": "request_created",
        "conditions": {"providers_in": ["github"], "account_ids_in": [REPO_ID]},
        "action": {"auto_approve": True, "duration_hours": hours},
        "created_by": ADMIN,
        "created_at": "2026-09-01T00:00:00+00:00",
        "updated_by": ADMIN,
        "updated_at": "2026-09-01T00:00:00+00:00",
    }


def _write_body(workflow_id: str, *, priority: int, hours: int = 4, name: str | None = None) -> dict:
    """The console's POST/PUT body shape (no version field -- there is none)."""
    return {
        "name": name or f"auto {workflow_id}",
        "description": None,
        "enabled": True,
        "priority": priority,
        "conditions": {"providers_in": ["github"], "account_ids_in": [REPO_ID]},
        "action": {"auto_approve": True, "duration_hours": hours},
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

    The isolation measures are ``test_admin_write_boundary.py``'s, for the
    reasons that file documents: ``src.services.dynamo`` caches its boto3
    resource in a module global, so ``reset_dynamodb()`` runs on BOTH sides,
    and the dummy credentials make the file independent of who is logged in.
    """
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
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

        seed(RULESET_KEY, _ruleset_document("allow"))
        seed(WORKFLOWS_KEY, [])
        seed(AUTO_APPROVE_KEY, False)
        seed(f"{DURATION_CATALOG_PREFIX}github", _catalog())
        _public_tables()
        try:
            yield store
        finally:
            reset_dynamodb()


def _admin_identity(email: str = ADMIN, *, is_admin: bool = True, agent_context: bool = False):
    """The REAL ``WebIdentity`` ``web_ingress.authenticate_human`` returns."""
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


def _env():
    return patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"})


def _drive(handler, *, identity=_DEFAULT_IDENTITY, **kwargs):
    """Drive the REAL admin write path the console reaches.

    The load-bearing choice of this file, exactly as in
    ``test_admin_write_boundary.py``: calling ``store.put`` here would prove
    the store works and would stay green after the admin surface was reverted
    to writing the public table.

    A SENTINEL, not ``or``/``is not None``, because ``identity=None`` is a real
    test case (the anonymous-caller refusal) and a default that substituted an
    admin for it would make that test assert nothing while appearing to pass.
    """
    with _env():
        return handler(
            identity=_admin_identity() if identity is _DEFAULT_IDENTITY else identity,
            **kwargs,
        )


def _body(payload: dict) -> bytes:
    return json.dumps(payload).encode()


def _approval_mode(role: str = "write"):
    """The REAL GitHub approval decision, through the real loader.

    ``resolve_approval_mode`` over inputs assembled by ``load_policy_inputs``
    -- the same function the authority calls -- so the verdict here is the
    verdict GitHub gets.
    """
    from src.github_jit import inputs as inputs_module
    from src.github_jit.policy import (
        evaluate_github_eligibility,
        github_workflow_decision,
        resolve_approval_mode,
    )

    with (
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True, "group_ids": []}),
        _env(),
    ):
        resolved = inputs_module.load_policy_inputs(role=role, requester_email=REQUESTER)
        verdict = evaluate_github_eligibility(
            ruleset=resolved.ruleset,
            email=REQUESTER,
            group_ids=resolved.group_ids,
            live_group_ids=resolved.live_group_ids,
            repository_id=REPO_ID,
            role=role,
        )
        decision = github_workflow_decision(
            workflows=resolved.workflows,
            requester_email=REQUESTER,
            group_ids=resolved.group_ids,
            repository_id=REPO_ID,
            role=role,
            requested_duration_hours=None,
        )
        return resolve_approval_mode(
            rule_action=verdict.action,
            workflow_decision=decision,
            auto_approve_enabled=resolved.auto_approve_enabled,
            manual_floor=False,
        )


def _requires_human() -> bool:
    return _approval_mode().requires_human


def _public_rows() -> list[dict]:
    """The projected PUBLIC rows, read from the TABLE and not from the stub.

    ``tests/conftest.py``'s autouse ``_stub_workflow_scan`` patches
    ``dynamo.scan_workflow_items`` to ``[]`` and ``dynamo.get_workflow_item``
    to ``None`` for EVERY test in the suite. So calling ``list_workflows()`` or
    ``get_workflow()`` here would read the STUB, and every AWS-control
    assertion in this file would pass whether or not the projection was ever
    written -- the exact vacuity mechanism this branch has hit four times, and
    which ``test_admin_write_boundary.py::_read_public_ruleset`` documents for
    the ruleset's own projection. Reading the moto table directly is what makes
    these assertions about the real row.

    Sorted by ``core.workflows``' OWN key, so the order asserted here is the
    order the AWS path would evaluate rather than DynamoDB's scan order.
    """
    from src.config import get_table_name
    from src.core.workflows import sort_workflow_records
    from src.services.dynamo import _get_dynamodb

    scanned = _get_dynamodb().Table(get_table_name("workflows")).scan().get("Items", [])
    return sort_workflow_records([_denormalise(row) for row in scanned])


def _public_row(workflow_id: str) -> dict | None:
    return next((row for row in _public_rows() if row.get("workflow_id") == workflow_id), None)


def _public_workflow_ids() -> set[str]:
    """What the AWS/Tencent/Alicloud path sees -- the REGRESSION CONTROL."""
    return {row.get("workflow_id") for row in _public_rows()}


def _public_auto_approve():
    """The projected PUBLIC toggle, read from the TABLE not the reader.

    ``core.config.auto_approve_enabled`` fails CLOSED on any read exception
    (returning False), so a projection that never wrote would read as False --
    indistinguishable from a real disabled toggle, and an assertion against it
    would be green for the wrong reason in one direction.
    """
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    got = _get_dynamodb().Table(get_table_name("config")).get_item(Key={"config_key": "auto_approve"})
    item = got.get("Item")
    return None if item is None else item.get("config_value")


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


def _protected_ids(store) -> set[str]:
    rows = store.read(WORKFLOWS_KEY).value or []
    return {row.get("workflow_id") for row in rows}


# ---------------------------------------------------------------------------
# 1. POST /v1/workflows
# ---------------------------------------------------------------------------


def test_creating_a_workflow_changes_what_github_enforces(protected):
    """The owner's criterion for the CREATE path.

    Both directions: create makes the grant auto-approve, deleting it back
    restores the human. A handler that wrote nothing would leave the seeded
    empty list and fail the first assertion.
    """
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_delete

    assert _requires_human(), "fixture must start needing a human or the flip below proves nothing"

    record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    assert not _requires_human(), (
        "an authorized workflow CREATE did NOT change what GitHub enforces -- the write "
        "landed somewhere the decision does not read. This is the silent divergence "
        "blocker 1's write side exists to close."
    )
    assert _approval_mode().approval_mode == f"workflow:{record['workflow_id']}"

    # AWS CONTROL: the public copy the other three providers read must match.
    assert _public_workflow_ids() == {record["workflow_id"]}, (
        "the public projection is stale -- AWS/Tencent/Alicloud would not see this rule"
    )

    _drive(handle_admin_workflow_delete, workflow_id=record["workflow_id"])
    assert _requires_human(), "removing the only workflow did not restore the human rung"


def test_a_created_workflow_lands_in_PROTECTED_storage(protected):
    """The mechanism behind test 1, pinned separately.

    Test 1 would also pass if the handler wrote the public table AND the loader
    had been quietly reverted to read it. This asserts the protected document
    itself moved, so the two cannot both be satisfied by a public write.
    """
    from src.security.admin_workflows import handle_admin_workflow_create

    before = protected.read(WORKFLOWS_KEY)
    record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    after = protected.read(WORKFLOWS_KEY)

    assert after.version == before.version + 1
    assert after.updated_by == ADMIN, "the protected row must record the AUTHENTICATED administrator"
    assert record["workflow_id"] in _protected_ids(protected)


# ---------------------------------------------------------------------------
# 2. PUT /v1/workflows/{workflow_id}
# ---------------------------------------------------------------------------


def test_replacing_a_workflow_changes_what_github_enforces(protected):
    """Disabling a rule by PUT must stop it firing for GitHub."""
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_replace

    record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    workflow_id = record["workflow_id"]
    assert not _requires_human(), "precondition: the created rule must be auto-approving"

    disabled = {**_write_body("wf-a", priority=10), "enabled": False}
    _drive(handle_admin_workflow_replace, workflow_id=workflow_id, body=_body(disabled))
    assert _requires_human(), (
        "disabling a workflow did NOT change what GitHub enforces -- the edit landed in a "
        "table the decision does not read, and the rule still auto-approves"
    )

    # AWS CONTROL: the public row must be disabled too, or AWS keeps firing it.
    assert _public_row(workflow_id)["enabled"] is False, "the public projection still has it enabled"

    re_enabled = {**_write_body("wf-a", priority=10), "enabled": True}
    _drive(handle_admin_workflow_replace, workflow_id=workflow_id, body=_body(re_enabled))
    assert not _requires_human(), "re-enabling did not take effect either"
    assert _public_row(workflow_id)["enabled"] is True


def test_replacing_an_absent_workflow_is_not_found_rather_than_a_silent_create(protected):
    """A PUT to an unknown id must NOT quietly create the rule.

    Creating it would mean an admin's typo silently authors a new
    auto-approval, which is the direction that grants access rather than
    withholding it.
    """
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import handle_admin_workflow_replace

    before = protected.read(WORKFLOWS_KEY)
    with pytest.raises(AdminWriteRefused) as caught:
        _drive(handle_admin_workflow_replace, workflow_id="wf-nope", body=_body(_write_body("x", priority=10)))
    assert caught.value.code == "not_found"
    assert protected.read(WORKFLOWS_KEY).version == before.version


# ---------------------------------------------------------------------------
# 3. PUT /v1/workflows/order
# ---------------------------------------------------------------------------


def test_reordering_workflows_changes_WHICH_rule_github_applies(protected):
    """The sharpest of the five, and the one a naive implementation fails.

    ``github_jit.inputs`` re-sorts the protected list by ``(priority,
    created_at)`` and IGNORES the stored sequence. A reorder handler that only
    permuted the list would write the protected document -- passing any "the
    document moved" assertion -- and change NOTHING about which rule wins. So
    this asserts the WINNING WORKFLOW ID flips, in both directions.
    """
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_reorder

    first = _drive(handle_admin_workflow_create, body=_body(_write_body("a", priority=10, hours=4)))
    second = _drive(handle_admin_workflow_create, body=_body(_write_body("b", priority=20, hours=8)))

    assert _approval_mode().approval_mode == f"workflow:{first['workflow_id']}", (
        "precondition: the lower-priority-number rule must win before the reorder"
    )

    _drive(handle_admin_workflow_reorder, body=_body({"workflow_ids": [second["workflow_id"], first["workflow_id"]]}))
    assert _approval_mode().approval_mode == f"workflow:{second['workflow_id']}", (
        "the reorder did NOT change which rule GitHub applies -- a list permutation without "
        "a priority rewrite is invisible to the loader, which re-sorts by priority"
    )

    # AWS CONTROL: the public rows carry the new priorities, so the AWS path
    # picks the same winner. _public_rows() is in evaluation order.
    assert [row["workflow_id"] for row in _public_rows()] == [
        second["workflow_id"],
        first["workflow_id"],
    ], "the public projection kept the old order -- AWS and GitHub would disagree"

    _drive(handle_admin_workflow_reorder, body=_body({"workflow_ids": [first["workflow_id"], second["workflow_id"]]}))
    assert _approval_mode().approval_mode == f"workflow:{first['workflow_id']}", "the reorder back did not take effect"


def test_a_partial_reorder_is_refused_rather_than_colliding_priorities(protected):
    """The full-list contract, kept across the move.

    A partial list would renumber only the named rows and leave the others'
    priorities to collide, which ``created_at`` then resolves arbitrarily --
    a silently wrong winner rather than an error.
    """
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_reorder

    first = _drive(handle_admin_workflow_create, body=_body(_write_body("a", priority=10)))
    _drive(handle_admin_workflow_create, body=_body(_write_body("b", priority=20)))

    before = protected.read(WORKFLOWS_KEY)
    with pytest.raises(AdminWriteRefused):
        _drive(handle_admin_workflow_reorder, body=_body({"workflow_ids": [first["workflow_id"]]}))
    assert protected.read(WORKFLOWS_KEY).version == before.version


# ---------------------------------------------------------------------------
# 4. DELETE /v1/workflows/{workflow_id}
# ---------------------------------------------------------------------------


def test_deleting_a_workflow_stops_github_auto_approving(protected):
    """DELETE is not PUT, and this is its most dangerous failure.

    Deleting only the PUBLIC row leaves the rule in the protected document,
    where it STILL FIRES: the operator believes they removed an auto-approval
    and GitHub goes on granting without a human. So this asserts all three --
    the approval mode fell back to manual, the protected list lost the id, and
    the public row is gone.
    """
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_delete

    record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    workflow_id = record["workflow_id"]
    assert not _requires_human(), "precondition: the rule must be auto-approving before the delete"

    _drive(handle_admin_workflow_delete, workflow_id=workflow_id)

    assert _requires_human(), (
        "the DELETE did NOT change what GitHub enforces -- the rule is still in the "
        "protected document and still auto-approves. This is the delete divergence in "
        "its most dangerous form."
    )
    assert workflow_id not in _protected_ids(protected), "the protected document still contains the deleted rule"
    # AWS CONTROL: the public row must be gone too, or the AWS path keeps
    # auto-approving a rule the operator deleted.
    assert _public_row(workflow_id) is None, "the public row survived the delete -- AWS still fires this rule"
    assert _public_workflow_ids() == set()


def test_deleting_an_absent_workflow_is_not_found_rather_than_a_cheerful_success(protected):
    """A 204 over a no-op would let an admin believe they removed a rule that
    in fact still auto-approves under a different id."""
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import handle_admin_workflow_delete

    before = protected.read(WORKFLOWS_KEY)
    with pytest.raises(AdminWriteRefused) as caught:
        _drive(handle_admin_workflow_delete, workflow_id="wf-nope")
    assert caught.value.code == "not_found"
    assert protected.read(WORKFLOWS_KEY).version == before.version


# ---------------------------------------------------------------------------
# 5. PUT /v1/config/auto-approve
# ---------------------------------------------------------------------------


def test_flipping_auto_approve_changes_what_github_enforces(protected):
    """The toggle removes the human approval rung entirely, so it is the input
    whose divergence matters most -- and it had no protected writer at all."""
    from src.security.admin_workflows import handle_admin_auto_approve_write

    assert _requires_human(), "fixture must start needing a human or the flip below proves nothing"

    _drive(handle_admin_auto_approve_write, body=_body({"enabled": True}))
    assert not _requires_human(), (
        "flipping auto_approve did NOT change what GitHub enforces -- the write landed in "
        "the public config table the GitHub decision does not read"
    )
    assert _approval_mode().approval_mode == "global"
    # AWS CONTROL: handlers.actions and submission_delivery read this copy.
    assert _public_auto_approve() is True, "the public toggle is stale -- the AWS path still requires a human"

    _drive(handle_admin_auto_approve_write, body=_body({"enabled": False}))
    assert _requires_human(), "flipping auto_approve back did not take effect"
    assert _public_auto_approve() is False


def test_the_auto_approve_flip_lands_in_PROTECTED_storage(protected):
    """The mechanism behind test 5, so a public write cannot satisfy both."""
    from src.security.admin_workflows import handle_admin_auto_approve_write

    before = protected.read(AUTO_APPROVE_KEY)
    _drive(handle_admin_auto_approve_write, body=_body({"enabled": True}))
    after = protected.read(AUTO_APPROVE_KEY)

    assert after.version == before.version + 1
    assert after.value is True
    assert after.updated_by == ADMIN


def test_a_non_boolean_auto_approve_is_refused(protected):
    """``"true"`` is truthy and is not True. A string here would be stored and
    read back by a consumer that treats it as a bare truthy value."""
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import handle_admin_auto_approve_write

    before = protected.read(AUTO_APPROVE_KEY)
    with pytest.raises(AdminWriteRefused):
        _drive(handle_admin_auto_approve_write, body=_body({"enabled": "true"}))
    assert protected.read(AUTO_APPROVE_KEY).version == before.version


# ---------------------------------------------------------------------------
# UNAUTHORIZED EDITS, PER ENDPOINT
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("actor", ["non_admin", "anonymous", "agent"])
def test_an_unauthorized_edit_is_rejected_on_every_write_path(protected, actor):
    """Per endpoint, and asserting the DOCUMENT IS UNCHANGED rather than only
    that the call raised. A handler that wrote first and refused afterwards
    would pass a raises-only assertion while having already changed what
    GitHub enforces."""
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import (
        handle_admin_auto_approve_write,
        handle_admin_workflow_create,
        handle_admin_workflow_delete,
        handle_admin_workflow_reorder,
        handle_admin_workflow_replace,
    )

    identity = {
        "non_admin": _admin_identity("intern@acme.example", is_admin=False),
        "anonymous": None,
        "agent": _admin_identity(agent_context=True),
    }[actor]

    # A real rule exists, so a refused DELETE/PUT has something to damage.
    seeded = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    before_workflows = protected.read(WORKFLOWS_KEY)
    before_toggle = protected.read(AUTO_APPROVE_KEY)
    before_mode = _approval_mode().approval_mode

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

    assert protected.read(WORKFLOWS_KEY).version == before_workflows.version, (
        f"a {actor}'s refused edit still moved the protected workflows document"
    )
    assert protected.read(AUTO_APPROVE_KEY).version == before_toggle.version
    assert _approval_mode().approval_mode == before_mode, f"a {actor}'s refused edit changed what GitHub enforces"


# ---------------------------------------------------------------------------
# NO FALLBACK, ON THE WRITE PATH TOO
# ---------------------------------------------------------------------------


def test_authoring_a_workflow_without_a_seeded_document_blocks_rather_than_creating_one(protected):
    """A create-on-first-POST would be this blocker's own failure mode again.

    Protected would hold [the new row] while the public table still held the
    older rows: GitHub silently enforcing a one-rule subset of what the console
    displays. Seeding stays the out-of-band, provenance-recorded act.
    """
    from src.security.admin_workflows import handle_admin_workflow_create
    from src.security.policy_authority import BaselineMissing

    current = protected.read(WORKFLOWS_KEY)
    protected.delete(WORKFLOWS_KEY, expected_version=current.version, updated_by="test")
    with pytest.raises(BaselineMissing):
        _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))


def test_public_workflow_tampering_still_cannot_change_github(protected):
    """The read side's guarantee, re-asserted after the write migration.

    A projection writer is a new opportunity to reintroduce a public read --
    for instance by "reading back what we just projected".
    """
    from src.security.admin_workflows import handle_admin_workflow_create

    _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    assert not _requires_human()

    # The attacker DELETES the public row THROUGH THE REAL TABLE (the stubbed
    # store writer would be a no-op and the test would prove nothing).
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    victim = next(iter(_public_workflow_ids()))
    _get_dynamodb().Table(get_table_name("workflows")).delete_item(Key={"workflow_id": victim})
    assert _public_row(victim) is None, "the tamper did not actually remove the public row"
    assert not _requires_human(), "a public delete disabled a protected rule -- the fallback is back"


# ---------------------------------------------------------------------------
# INGRESS: every write route is INTERCEPTED, every read route is FORWARDED.
# ---------------------------------------------------------------------------
#
# Every handler test above calls the handler directly, and all of them would
# stay green if the boundary never routed to them and the console's requests
# went on reaching the general API -- which after stage 2 of the IAM cutover
# cannot write these tables at all. That is the whole defect, so the dispatch
# is pinned separately.


@pytest.mark.parametrize(
    ("method", "path", "intercepted"),
    [
        # The four workflow write routes and the toggle.
        ("POST", "/v1/workflows", True),
        ("PUT", "/v1/workflows/order", True),
        ("PUT", "/v1/workflows/wf_abc123", True),
        ("DELETE", "/v1/workflows/wf_abc123", True),
        ("PUT", "/v1/config/auto-approve", True),
        # The ruleset PUT keeps working -- the predicate grew, it did not move.
        ("PUT", "/v1/rules", True),
        # READS STAY ON THE GENERAL API, deliberately: the console's read model,
        # pagination and filters live there, and the projection is what makes
        # serving them from the public copy safe.
        ("GET", "/v1/workflows", False),
        ("GET", "/v1/workflows/wf_abc123", False),
        ("GET", "/v1/config/auto-approve", False),
        ("GET", "/v1/rules", False),
        # A method the router does not define must not be swallowed either.
        ("POST", "/v1/workflows/wf_abc123", False),
        # NOT a workflow id: "order" is the reorder route's literal segment.
        # FastAPI resolves this collision by declaration order; a predicate has
        # none, so the segment is excluded by name or a reorder would dispatch
        # as an edit to a workflow whose id is the string "order".
        ("DELETE", "/v1/workflows/order", False),
    ],
)
def test_the_admin_write_routes_are_intercepted_and_the_reads_are_not(method, path, intercepted):
    from src.security.admin_authoring import is_admin_authoring_request

    assert is_admin_authoring_request(method, path) is intercepted, (
        f"{method} {path} should {'be served by the boundary' if intercepted else 'be FORWARDED'}; "
        "a write that slips past this predicate reaches a handler that (after stage 2) "
        "cannot write the table, and answers AccessDenied 500 where a route was intended"
    )


def test_a_trailing_slash_does_not_become_a_blank_workflow_id():
    """``/v1/workflows/`` normalises to the COLLECTION, not to an id of "".

    Dispatching it as a per-workflow route would hand ``workflow_id=""`` to the
    replace handler, which is a 400 where the caller meant the collection.
    """
    from src.security.admin_authoring import _workflow_id_from, is_admin_authoring_request

    assert _workflow_id_from("/v1/workflows") is None
    assert is_admin_authoring_request("PUT", "/v1/workflows/") is False


# ---------------------------------------------------------------------------
# THE AUDIT TRAIL, WHICH MOVED WITH THE AUTHORING.
# ---------------------------------------------------------------------------
#
# ``src/api/routers/workflows.py``'s TestAudit pinned these rows while the
# router authored. Authoring moved to the boundary and the emit call moved
# with it -- but ``_audit`` SWALLOWS failures by design (the write has already
# committed, so raising would tell an operator their edit failed when it did
# not). A swallowed emit is invisible, so without these assertions the audit
# trail could stop recording who changed the rules and every test would stay
# green. That is exactly the gap Task 8 called out when the SCIM routers moved.


def _emitted(calls) -> list[tuple]:
    return [(c.args[0], c.args[1]) for c in calls]


def test_authoring_a_workflow_emits_the_audit_row_with_the_RULE_CONTENT(protected):
    """A row that only says "a workflow was created" cannot answer "what did it
    say" once the rule is edited or deleted -- which is precisely when someone
    asks."""
    from src.security.admin_workflows import handle_admin_workflow_create

    with patch("src.core.audit.emit") as emit:
        record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))

    assert _emitted(emit.mock_calls) == [("workflow.created", ADMIN)]
    details = emit.mock_calls[0].kwargs["details"]
    assert details["workflow_id"] == record["workflow_id"]
    assert details["priority"] == 10
    assert details["conditions"] and details["action"], "the row must carry what the rule SAID"


def test_replacing_and_deleting_emit_their_own_rows(protected):
    from src.security.admin_workflows import (
        handle_admin_workflow_create,
        handle_admin_workflow_delete,
        handle_admin_workflow_replace,
    )

    record = _drive(handle_admin_workflow_create, body=_body(_write_body("wf-a", priority=10)))
    workflow_id = record["workflow_id"]

    with patch("src.core.audit.emit") as emit:
        _drive(handle_admin_workflow_replace, workflow_id=workflow_id, body=_body(_write_body("wf-a", priority=20)))
    assert _emitted(emit.mock_calls) == [("workflow.updated", ADMIN)]

    with patch("src.core.audit.emit") as emit:
        _drive(handle_admin_workflow_delete, workflow_id=workflow_id)
    assert _emitted(emit.mock_calls) == [("workflow.deleted", ADMIN)]
    assert emit.mock_calls[0].kwargs["details"]["workflow_id"] == workflow_id


def test_reordering_emits_ONE_row_per_moved_rule(protected):
    """One row per rule, matching the router's own shape: a single "the order
    changed" row cannot say which rule ended up where."""
    from src.security.admin_workflows import handle_admin_workflow_create, handle_admin_workflow_reorder

    first = _drive(handle_admin_workflow_create, body=_body(_write_body("a", priority=10)))
    second = _drive(handle_admin_workflow_create, body=_body(_write_body("b", priority=20)))

    with patch("src.core.audit.emit") as emit:
        _drive(
            handle_admin_workflow_reorder,
            body=_body({"workflow_ids": [second["workflow_id"], first["workflow_id"]]}),
        )

    assert _emitted(emit.mock_calls) == [("workflow.updated", ADMIN), ("workflow.updated", ADMIN)]
    assert [c.kwargs["details"]["workflow_id"] for c in emit.mock_calls] == [
        second["workflow_id"],
        first["workflow_id"],
    ]


def test_flipping_auto_approve_is_audited_with_the_OLD_and_NEW_values(protected):
    """``from``/``to`` both, because "the toggle was changed" does not say
    which way, and this toggle removes the human approval rung."""
    from src.security.admin_workflows import handle_admin_auto_approve_write

    with patch("src.core.audit.emit") as emit:
        _drive(handle_admin_auto_approve_write, body=_body({"enabled": True}))

    assert _emitted(emit.mock_calls) == [("config.auto_approve_changed", ADMIN)]
    assert emit.mock_calls[0].kwargs["details"] == {"from": False, "to": True}


def test_a_refused_edit_emits_NOTHING(protected):
    """An audit row for a change that never committed is a false record."""
    from src.security.admin_gate import AdminWriteRefused
    from src.security.admin_workflows import handle_admin_workflow_create

    with patch("src.core.audit.emit") as emit, pytest.raises(AdminWriteRefused):
        _drive(
            handle_admin_workflow_create,
            body=_body(_write_body("wf-a", priority=10)),
            identity=_admin_identity("intern@acme.example", is_admin=False),
        )
    assert emit.mock_calls == []


# ---------------------------------------------------------------------------
# THE DISPATCHER ITSELF, EXECUTED.
# ---------------------------------------------------------------------------
#
# Every test above calls a handler directly, and the routing tests exercise
# only the PREDICATE. Nothing had ever run ``_dispatch_admin_authoring``: the
# ``_summary`` import, the 201/200/204 shapes, the response keys the console
# parses, and the ``not_found`` -> 404 mapping added for these routes. A typo
# in any of them is a 500 on every console write while every other test in
# this file stays green -- which is the same "the handler is right, nobody
# reaches it" gap the routing tests close one level up.
#
# ``web/`` is not being changed, so the shapes asserted here are the CONSOLE'S
# EXISTING CONTRACT: a 201 + WorkflowSummary, a 200 + WorkflowListResponse, a
# 204 with no body, a 200 + AutoApproveResponse.


def _event(method: str, path: str, body: dict | None = None) -> dict:
    return {
        "rawPath": path,
        "requestContext": {"http": {"method": method, "path": path}},
        "headers": {"authorization": "Bearer mat_test"},
        "body": "" if body is None else json.dumps(body),
        "isBase64Encoded": False,
    }


def _serve(event):
    """Drive the REAL boundary entry point, with the forwarder set to explode.

    If a write reaches ``_forward_web`` it is going to the general API -- which
    after stage 2 of the IAM cutover cannot write these tables -- so the test
    fails loudly rather than silently proving nothing.
    """
    import src.app_identity_boundary as boundary

    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("an admin write was FORWARDED")),
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch("src.security.web_ingress.authenticate_human", return_value=_admin_identity()),
        _env(),
    ):
        return boundary.handle_web_request(event)


def test_the_dispatcher_serves_every_write_route_in_the_consoles_shape(protected):
    """One pass through all five, in an order that leaves the store consistent."""
    created = _serve(_event("POST", "/v1/workflows", _write_body("a", priority=10)))
    assert created["statusCode"] == 201, created
    body = json.loads(created["body"])
    workflow_id = body["workflow_id"]
    assert body["priority"] == 10 and body["enabled"] is True, "not the WorkflowSummary shape"

    replaced = _serve(_event("PUT", f"/v1/workflows/{workflow_id}", _write_body("a", priority=30)))
    assert replaced["statusCode"] == 200
    assert json.loads(replaced["body"])["priority"] == 30

    reordered = _serve(_event("PUT", "/v1/workflows/order", {"workflow_ids": [workflow_id]}))
    assert reordered["statusCode"] == 200
    listed = json.loads(reordered["body"])
    assert listed["next_token"] is None and [i["workflow_id"] for i in listed["items"]] == [workflow_id], (
        "not the WorkflowListResponse shape the console parses"
    )

    toggled = _serve(_event("PUT", "/v1/config/auto-approve", {"enabled": True}))
    assert toggled["statusCode"] == 200
    assert json.loads(toggled["body"]) == {"auto_approve": True}

    deleted = _serve(_event("DELETE", f"/v1/workflows/{workflow_id}"))
    assert deleted["statusCode"] == 204
    # NO BODY on a 204: a JSON body there is a spec violation some clients
    # reject outright.
    assert deleted["body"] == ""
    assert _protected_ids(protected) == set()


@pytest.mark.parametrize(
    ("method", "path"),
    [("PUT", "/v1/workflows/wf_missing"), ("DELETE", "/v1/workflows/wf_missing")],
)
def test_an_unknown_workflow_id_is_a_404_and_not_a_403(protected, method, path):
    """``not_found`` must not be flattened into the 400/403 split.

    An admin editing a workflow that no longer exists needs "it is gone", not
    "you may not" -- and the mapping that distinguishes them was added for
    these routes, so nothing else covers it.
    """
    body = _write_body("x", priority=10) if method == "PUT" else None
    response = _serve(_event(method, path, body))
    assert response["statusCode"] == 404, response
    assert json.loads(response["body"])["code"] == "not_found"


def test_an_unseeded_workflows_document_answers_503_naming_THAT_document(protected):
    """The baseline-missing branch serves five routes now.

    It used to say "no protected ruleset exists" unconditionally. ``workflows``
    is the document an operator is most likely to be missing -- it became
    required only in this slice -- and telling them the ruleset is absent when
    it is not sends them to re-seed the wrong thing.
    """
    current = protected.read(WORKFLOWS_KEY)
    protected.delete(WORKFLOWS_KEY, expected_version=current.version, updated_by="test")

    response = _serve(_event("POST", "/v1/workflows", _write_body("a", priority=10)))
    assert response["statusCode"] == 503
    payload = json.loads(response["body"])
    assert payload["code"] == "baseline_missing"
    assert "workflows" in payload["message"], f"the 503 does not name the missing document: {payload['message']}"


def test_a_non_admin_reaches_the_dispatcher_and_is_refused_403(protected):
    """The gate runs inside the served path, not only in the general API's
    dependencies -- this route never reaches those."""
    import src.app_identity_boundary as boundary

    before = protected.read(WORKFLOWS_KEY).version
    with (
        patch.object(boundary, "_forward_web", side_effect=AssertionError("forwarded")),
        patch("src.security.web_ingress.classify_credential", return_value="human"),
        patch(
            "src.security.web_ingress.authenticate_human",
            return_value=_admin_identity("intern@acme.example", is_admin=False),
        ),
        _env(),
    ):
        response = boundary.handle_web_request(_event("POST", "/v1/workflows", _write_body("a", priority=10)))

    assert response["statusCode"] == 403
    assert protected.read(WORKFLOWS_KEY).version == before, "a refused write still moved the document"
