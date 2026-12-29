"""BLOCKER 1: every GitHub authorization input comes from PROTECTED storage.

THE DEFECT THIS FILE CLOSES. ``load_policy_inputs`` used to read the ordered
ruleset, the workflow rows, the ``auto_approve`` toggle and the AWS reference
account from the PUBLIC tables (``role_policies``, ``workflows``, ``config``,
``accounts``) that the general, internet-facing API role holds ``PutItem`` and
``DeleteItem`` on (``iam.tf``'s ``api_policy``). Only the GitHub role mapping
was protected. So GitHub's authorization DECISION consumed inputs a public
handler could rewrite -- which defeats the independent authorization boundary
for the inputs even though the request path's boundary holds. Spec section 3:
"Public handlers cannot write authorization, baseline, expiry, lease,
revocation, or identity-mapping state."

WHAT "TAMPERING CANNOT CHANGE AUTHORIZATION" MEANS HERE, AND WHY IT IS NOT
VACUOUS. The recurring vacuity mechanism on this branch is "a test asserting a
value that would be correct anyway without the guard" -- four occurrences. So
every test below writes a public value that WOULD change the verdict if it
were read, and asserts BOTH directions:

  * protected DENIES + public ALLOWS  -> denied  (the attack: widening)
  * protected ALLOWS + public DENIES  -> allowed (the control: proves the
    decision is actually being made, and made from the protected copy, rather
    than denied for some unrelated reason)

A one-direction test passes against a loader that refuses everything.

AND THE PUBLIC WRITES GO THROUGH THE REAL WRITERS -- ``put_ruleset_record``,
``put_workflow_record``, ``dynamo.set_config_value`` and the accounts table
itself -- not through a fabricated double. A mocked "public table" proves only
that a mock was not consulted.

TWO OF THOSE WRITES ALSO NEED THE SUITE'S AUTOUSE READ STUBS OVERRIDDEN, and
that is not a shortcut -- it is what makes them observable at all.
``tests/conftest.py`` pins ``get_role_policy_item`` to a fixed permissive
document and ``scan_workflow_items`` to ``[]`` for every test in the suite, so
a real row written to either public table is never read back. Without the
overrides in ``_PublicRuleset``/``_PublicWorkflows`` the "public copy is
ignored" assertions would pass with nothing there to ignore. Both were caught
by mutation, not by review.

NO FALLBACK, ASSERTED AS ITS OWN CONJUNCT. ``read``, never ``read_optional``,
for the ruleset and ``auto_approve``: a protected-first-with-public-fallback
read is defeated by DELETING the protected row, so the deletion case is a test
here rather than a comment.
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import ClassVar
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
ACCOUNT_ID = "900000001002"
PERMISSION = "AWSReadOnlyAccess"
NOW = datetime(2026, 9, 9, 12, 0, tzinfo=UTC)


def _ruleset(action: str, *, version: int = 8) -> dict:
    """A ruleset whose single everyone-scoped rule ``action``s this request.

    ``everyone: True`` deliberately: this file is about WHERE the document was
    read from, and a group-scoped rule would add a live-group read whose own
    failure modes are covered in ``test_policy.py``.
    """
    return {
        "policy_id": "ruleset",
        "version": version,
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


def _catalog(write_default: int = 4, write_maximum: int = 12) -> dict:
    return {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": write_maximum, "default_hours": write_default},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }


@pytest.fixture
def protected(monkeypatch):
    """A protected store seeded with EVERY input a GitHub evaluation reads.

    Seeded with ``put`` rather than ``seed_baseline`` so a test can rewrite a
    document without tripping the one-time-seed refusal; the seeding SEMANTICS
    are ``test_policy_authority.py``'s subject, not this file's.

    TWO ISOLATION MEASURES, BOTH FOUND BY THESE TESTS PASSING ALONE AND FAILING
    IN THE FULL SUITE -- six security assertions going red as
    ``NoCredentialsError``, which is an ordering artifact wearing the costume
    of a real failure.

    1. ``src.services.dynamo`` CACHES its boto3 resource in a module global
       (``_get_dynamodb``). A ``tests/core/`` test builds it OUTSIDE any
       ``mock_aws``, and the cached, unmocked resource then survives into this
       file -- so the public writers here signed real requests with no
       credentials. ``reset_dynamodb()`` exists for exactly this and is what
       the other suites call; it is invoked on BOTH sides so this file neither
       inherits a stale resource nor leaves one behind.
    2. ``tests/conftest.py`` pins no AWS credentials, so the suite runs on
       whatever is ambient. moto intercepts the CALL but botocore still
       resolves a credential to sign with, so the dummies make this file
       independent of who is logged in.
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

        seed(f"{DURATION_CATALOG_PREFIX}github", _catalog())
        seed(RULESET_KEY, _ruleset("allow"))
        seed(WORKFLOWS_KEY, [])
        seed(AUTO_APPROVE_KEY, False)
        try:
            yield store
        finally:
            # Never leave a moto-bound resource cached for the next file.
            reset_dynamodb()


def _load(role: str = "write"):
    """The REAL loader, with only the environment and the identity stubbed.

    The identity patch is the conftest override ``test_policy.py`` documents:
    the autouse stub pins ``group_ids=[]``, and an unresolvable requester short
    -circuits the walk before any document is read -- which would make every
    assertion below pass for the wrong reason.
    """
    from src.github_jit import inputs as inputs_module

    with (
        patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": True, "group_ids": []},
        ),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        return inputs_module.load_policy_inputs(role=role, requester_email=REQUESTER)


def _verdict(resolved):
    """The real eligibility decision, from the loaded bundle."""
    from src.github_jit.policy import evaluate_github_eligibility

    return evaluate_github_eligibility(
        ruleset=resolved.ruleset,
        email=REQUESTER,
        group_ids=resolved.group_ids,
        live_group_ids=resolved.live_group_ids,
        repository_id=REPO_ID,
        role="write",
    )


# ---------------------------------------------------------------------------
# The PUBLIC writers, called exactly as the general API calls them.
# ---------------------------------------------------------------------------


def _public_tables():
    """The four public tables, created in the SAME moto session the fixture
    opened. Created here rather than in the fixture so a test that never
    tampers proves the read does not need them to exist at all."""
    from src.config import get_table_name

    dynamodb = boto3.client("dynamodb", region_name="us-east-1")
    for logical, key in (
        ("role_policies", "policy_id"),
        ("workflows", "workflow_id"),
        ("config", "config_key"),
        ("accounts", "account_id"),
    ):
        name = get_table_name(logical)
        try:
            dynamodb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )
        except dynamodb.exceptions.ResourceInUseException:
            pass


class _PublicRuleset:
    """The PUBLIC ruleset document, tampered with and ACTUALLY READABLE.

    THE SAME VACUITY THE WORKFLOW HELPER EXISTS FOR, on a second input.
    ``tests/conftest.py``'s autouse ``_stub_role_policy_read`` patches
    ``dynamo.get_role_policy_item`` to answer a FIXED permissive
    ``default_action: allow`` document for every test in the suite. So a row
    written to the public table with ``put_ruleset_record`` is never read back
    -- the public reader keeps returning the stub.

    That made the ruleset tamper tests non-vacuous only BY ACCIDENT: the
    mutation caught them because the stub's ``allow`` happened to differ from
    the protected ``deny``. Change the stub to deny and
    ``test_a_public_ALLOW_cannot_widen_a_protected_DENY`` would pass while
    proving nothing, with no test going red.

    Used as a context manager, this OVERRIDES the stub for its duration -- the
    documented way to give a test a specific ruleset -- so the public reader
    genuinely returns the attacker's document. It writes the real table row
    too, so the write path is still exercised rather than merely simulated.
    """

    def __init__(self, document: dict) -> None:
        self._document = dict(document)

        def _get(policy_id):
            return dict(self._document) if policy_id == "ruleset" else None

        self._patch = patch("src.core.policy_store.dynamo.get_role_policy_item", side_effect=_get)

    def __enter__(self):
        from src.core import policy_store

        _public_tables()
        policy_store.put_ruleset_record(dict(self._document), expected_version=None)
        return self._patch.__enter__()

    def __exit__(self, *exc):
        return self._patch.__exit__(*exc)


def _tamper_public_auto_approve(enabled: bool) -> None:
    from src.services.dynamo import set_config_value

    _public_tables()
    set_config_value("auto_approve", bool(enabled))


class _PublicWorkflows:
    """The public workflow rows, tampered with and ACTUALLY READABLE.

    THE VACUITY THIS EXISTS TO KILL, caught by mutation. ``tests/conftest.py``
    has an autouse ``_stub_workflow_scan`` that pins
    ``dynamo.scan_workflow_items`` to ``[]`` for every test in the suite. So a
    row written to the public table with ``put_workflow_record`` is invisible
    to ``list_workflows`` -- and "the public row is not seen" then passes
    against a loader reading the public table, because there is nothing there
    to see. That is mechanism #1 on this branch: a test asserting a value that
    would be correct anyway without the guard.

    Used as a context manager, this OVERRIDES the autouse stub for its
    duration, so the public reader really does return the attacker's row and
    the assertion has something to fail against. Verified by mutation: with
    the loader reverted to ``list_workflows()``, all three workflow tests go
    red.
    """

    def __init__(self, *records: dict) -> None:
        self._patch = patch(
            "src.core.workflow_store.dynamo.scan_workflow_items", return_value=[dict(r) for r in records]
        )

    def __enter__(self):
        _public_tables()
        return self._patch.__enter__()

    def __exit__(self, *exc):
        return self._patch.__exit__(*exc)


def _tamper_public_account(hours: int) -> None:
    from src.config import get_table_name

    _public_tables()
    boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("accounts")).put_item(
        Item={
            "account_id": ACCOUNT_ID,
            "cloud_provider": "aws",
            "available_roles": [{"name": PERMISSION, "time_limited": True, "duration_hours": Decimal(str(hours))}],
        }
    )


# ===========================================================================
# 1. THE ORDERED RULESET
# ===========================================================================


class TestTheRulesetComesFromProtectedStorage:
    def test_a_public_ALLOW_cannot_widen_a_protected_DENY(self, protected):
        """THE ATTACK. The general API role rewrites the public ruleset to
        allow, and the protected copy still denies. The public value is one
        that WOULD flip the verdict if it were read -- which is what makes
        this assertion non-vacuous."""
        protected.put(RULESET_KEY, _ruleset("deny"), expected_version=1, updated_by="admin", now=NOW)

        with _PublicRuleset(_ruleset("allow", version=99)):
            assert _verdict(_load()).action == "deny"

    def test_a_public_DENY_cannot_narrow_a_protected_ALLOW(self, protected):
        """THE CONTROL, and it is load-bearing. Without it a loader that
        refused every request -- or one that read an empty ruleset -- would
        pass the test above."""
        with _PublicRuleset(_ruleset("deny", version=99)):
            decision = _verdict(_load())
        assert (decision.action, decision.rule_id) == ("allow", "gh-allow")

    def test_the_public_table_is_never_read_at_all(self, protected):
        """Not merely "the protected copy wins": the public table is not
        consulted. Asserted by making the public reader RAISE -- a loader that
        read it and preferred the protected value would still call it, and a
        preference-only test cannot tell the two apart."""
        with patch("src.core.policy_store.get_ruleset", side_effect=AssertionError("public ruleset was read")):
            assert _verdict(_load()).action == "allow"

    def test_deleting_the_protected_ruleset_RAISES_rather_than_falling_back(self, protected):
        """NO FALLBACK, stated as the deletion case. A protected-first read
        with a public fallback is defeated by deleting the protected row, so a
        seeded public copy must NOT rescue the decision."""
        protected.delete(RULESET_KEY, expected_version=1, updated_by="attacker")

        with _PublicRuleset(_ruleset("allow", version=99)), pytest.raises(BaselineMissing):
            _load()


# ===========================================================================
# 2. THE auto_approve TOGGLE
# ===========================================================================


class TestAutoApproveComesFromProtectedStorage:
    """``auto_approve`` removes the human approval rung entirely -- with
    ``policy_default=deny`` it makes eligibility the ONLY gate. It is already
    named in ``PROTECTED_CONFIG_KEYS``; this proves the READ matches the
    declaration."""

    def test_a_public_TRUE_cannot_switch_off_the_approval_rung(self, protected):
        _tamper_public_auto_approve(True)

        assert _load().auto_approve_enabled is False

    def test_a_public_FALSE_cannot_switch_it_on_either(self, protected):
        """The other direction, so the assertion above is not simply "the
        loader always reports False"."""
        protected.put(AUTO_APPROVE_KEY, True, expected_version=1, updated_by="admin", now=NOW)
        _tamper_public_auto_approve(False)

        assert _load().auto_approve_enabled is True

    def test_deleting_the_protected_toggle_RAISES(self, protected):
        _tamper_public_auto_approve(True)
        protected.delete(AUTO_APPROVE_KEY, expected_version=1, updated_by="attacker")

        with pytest.raises(BaselineMissing):
            _load()


class TestApproverSlackIdsComeFromTheProtectedAdminDocument:
    def test_approver_slack_ids_come_from_the_protected_admin_users_document(self, protected):
        from src.security.policy_authority import ADMIN_USERS_KEY

        existing = protected.read_optional(ADMIN_USERS_KEY)
        if existing is not None:
            protected.delete(ADMIN_USERS_KEY, expected_version=existing.version, updated_by="admin")
        assert _load().approver_slack_ids == frozenset()

        protected.put(ADMIN_USERS_KEY, ["U1", "", 3], expected_version=None, updated_by="admin", now=NOW)
        assert _load().approver_slack_ids == frozenset({"U1"})

    def test_a_non_list_document_is_an_empty_set(self, protected):
        from src.security.policy_authority import ADMIN_USERS_KEY

        existing = protected.read_optional(ADMIN_USERS_KEY)
        if existing is None:
            protected.put(ADMIN_USERS_KEY, "U1", expected_version=None, updated_by="admin", now=NOW)
        else:
            protected.put(ADMIN_USERS_KEY, "U1", expected_version=existing.version, updated_by="admin", now=NOW)
        assert _load().approver_slack_ids == frozenset()


# ===========================================================================
# 3. THE WORKFLOW ROWS
# ===========================================================================


class TestWorkflowsComeFromProtectedStorage:
    """A workflow row decides ROUTING -- including whether a request
    auto-approves. A public row that could inject an auto-approving workflow
    is the same hole as the toggle, reached by a different key."""

    AUTO_ROW: ClassVar[dict] = {
        "workflow_id": "wf-attacker",
        "name": "attacker",
        "priority": 1,
        "enabled": True,
        "conditions": {"providers": ["github"]},
        "action": "auto_approve",
    }

    def test_a_public_auto_approving_workflow_is_not_seen(self, protected):
        with _PublicWorkflows(self.AUTO_ROW):
            assert _load().workflows == []

    def test_the_protected_rows_ARE_seen(self, protected):
        """The control: an empty list above must mean "the public row was
        ignored", not "workflows are always empty"."""
        protected.put(WORKFLOWS_KEY, [dict(self.AUTO_ROW)], expected_version=1, updated_by="admin", now=NOW)

        with _PublicWorkflows({**self.AUTO_ROW, "workflow_id": "wf-other", "name": "other"}):
            loaded = _load().workflows
        assert [row["workflow_id"] for row in loaded] == ["wf-attacker"]

    def test_absent_protected_workflows_read_as_none_configured(self, protected):
        """``read_optional`` is legitimate for THIS document only: "no
        workflows configured" is a real state, and the store's own docstring
        sanctions it. It must still not fall back to the public rows."""
        protected.delete(WORKFLOWS_KEY, expected_version=1, updated_by="admin")

        with _PublicWorkflows(self.AUTO_ROW):
            assert _load().workflows == []


# ===========================================================================
# 4. THE PROVIDER DURATION CATALOG -- the DURATION CEILING
# ===========================================================================


class TestTheDurationCeilingComesFromProtectedStorage:
    """The duration ceiling for every GitHub role comes from the single
    protected ``duration_catalog#github`` row, never from the public accounts
    table that ``lambda_exec``/``revoke_exec`` write for AWS."""

    def _ceiling(self, resolved) -> int:
        from src.github_jit.policy import resolve_duration_policy

        return resolve_duration_policy(role="write", catalog_document=resolved.duration_catalog).maximum_hours

    def test_a_public_row_cannot_RAISE_the_ceiling(self, protected):
        """RAISED, not lowered. An earlier version of the sibling test in
        ``test_github_authority_attack_paths.py`` lowered it and asserted the
        grant was unchanged -- which is true whether the public row was read
        or not. Raising it means the assertion fails if the public row wins."""
        _tamper_public_account(8760)

        assert self._ceiling(_load()) == 12

    def test_the_protected_row_is_what_actually_sets_it(self, protected):
        """The control: 12 above must come from the protected document, not
        from a constant. Change the protected row and the ceiling follows."""
        current = protected.read(f"{DURATION_CATALOG_PREFIX}github")
        protected.put(
            f"{DURATION_CATALOG_PREFIX}github",
            _catalog(write_default=4, write_maximum=4),
            expected_version=current.version,
            updated_by="admin",
            now=NOW,
        )
        _tamper_public_account(8760)

        assert self._ceiling(_load()) == 4

    def test_an_absent_protected_catalog_blocks_rather_than_reading_the_public_row(self, protected):
        """No fallback on the ceiling either. With the protected catalog row
        gone the request must be BLOCKED, even though a perfectly valid public
        row exists -- which is precisely the row an attacker would plant."""
        from src.github_jit.policy import PolicyBlocked

        _tamper_public_account(8760)
        current = protected.read(f"{DURATION_CATALOG_PREFIX}github")
        protected.delete(f"{DURATION_CATALOG_PREFIX}github", expected_version=current.version, updated_by="attacker")

        resolved = _load()
        assert resolved.duration_catalog is None
        with pytest.raises(PolicyBlocked) as raised:
            self._ceiling(resolved)
        assert raised.value.reason == "duration_catalog_unconfigured"


class TestTheDurationCatalogSurvivesDynamo:
    """DynamoDB returns every number as a ``Decimal``. The loader must hand the
    consumer plain ``int``s -- asserted THROUGH the consumer, because
    ``Decimal(4) == 4`` is True and a stored-value assertion cannot see the bug."""

    def _resolve(self, resolved, *, role: str = "write"):
        from src.github_jit.policy import resolve_duration_policy

        return resolve_duration_policy(role=role, catalog_document=resolved.duration_catalog)

    def test_the_seeded_default_is_honoured_not_the_ceiling(self, protected):
        policy = self._resolve(_load())
        assert policy.maximum_hours == 12
        assert policy.default_hours == 4, (
            "default_hours came back as the ceiling; the loader is handing the consumer a Decimal"
        )

    def test_the_values_are_ints_after_loading(self, protected):
        resolved = _load()
        entry = resolved.duration_catalog.value["write"]
        assert type(entry["maximum_hours"]) is int and type(entry["default_hours"]) is int

    def test_an_absent_catalog_row_loads_as_none_and_blocks_at_resolution(self, protected):
        from src.github_jit.policy import PolicyBlocked

        current = protected.read(f"{DURATION_CATALOG_PREFIX}github")
        protected.delete(f"{DURATION_CATALOG_PREFIX}github", expected_version=current.version, updated_by="test")
        resolved = _load()
        assert resolved.duration_catalog is None
        with pytest.raises(PolicyBlocked) as raised:
            self._resolve(resolved)
        assert raised.value.reason == "duration_catalog_unconfigured"

    def test_an_invalid_stored_catalog_blocks_at_load_not_silently(self, protected):
        from src.github_jit.policy import PolicyBlocked

        key = f"{DURATION_CATALOG_PREFIX}github"
        current = protected.read(key)
        protected.put(key, _catalog(write_default=13), expected_version=current.version, updated_by="admin", now=NOW)
        with pytest.raises(PolicyBlocked) as raised:
            self._resolve(_load())
        assert raised.value.reason == "duration_catalog_invalid"


# ===========================================================================
# 5. THE Decimal ROUND TRIP -- ordering must survive protected storage
# ===========================================================================


class TestProtectedWorkflowOrderingSurvivesDynamo:
    """Workflow rows are PRIORITY-ORDERED, and the order decides which rule
    wins. DynamoDB returns every number as a ``Decimal``, and
    ``core.workflows._sort_key`` tests ``isinstance(priority, int)`` -- a
    ``Decimal`` is NOT an int, so it falls to the ``inf`` sentinel and sorts
    LAST.

    So a protected document whose priorities round-tripped through DynamoDB
    would come back with EVERY row at priority-missing, collapsing the order to
    the ``workflow_id`` tie-break. That is the "my rule does nothing" shape
    rather than an error -- and it is invisible to a test that seeds a single
    row, because one row is trivially in order.

    ``core.policy_store.get_ruleset`` coerces its ``version`` for exactly this
    reason; this is the same discipline applied to the priorities.
    """

    def _row(self, workflow_id: str, priority: int) -> dict:
        return {
            "workflow_id": workflow_id,
            "name": workflow_id,
            "priority": priority,
            "enabled": True,
            "conditions": {"providers": ["github"]},
            "action": "auto_approve",
        }

    def test_two_protected_rows_come_back_in_PRIORITY_order(self, protected):
        """TWO rows, seeded in the WRONG order, with the lower priority second.

        Both halves are load-bearing. Two rows, because one cannot be
        mis-ordered. Seeded high-then-low, because a document already in the
        right order would come back right even if the sort never ran.
        """
        protected.put(
            WORKFLOWS_KEY,
            [self._row("wf-second", 2), self._row("wf-first", 1)],
            expected_version=1,
            updated_by="admin",
            now=NOW,
        )

        loaded = _load().workflows

        assert [row["workflow_id"] for row in loaded] == ["wf-first", "wf-second"], (
            "the protected workflow rows came back out of priority order -- most likely every "
            "priority is a Decimal and _sort_key dropped them all to the missing-priority sentinel"
        )

    def test_the_priorities_are_ints_and_not_Decimals(self, protected):
        """The cause, asserted directly beside the consequence.

        The ordering test above would also pass if the rows happened to sort
        correctly by their id tie-break, so the type itself is pinned: a
        ``Decimal`` here is what makes ``_sort_key`` blind.
        """
        protected.put(
            WORKFLOWS_KEY,
            [self._row("wf-second", 2), self._row("wf-first", 1)],
            expected_version=1,
            updated_by="admin",
            now=NOW,
        )

        priorities = [row["priority"] for row in _load().workflows]

        assert priorities == [1, 2]
        assert all(isinstance(value, int) and not isinstance(value, bool) for value in priorities), (
            f"a workflow priority survived as {[type(v).__name__ for v in priorities]}; "
            "core.workflows._sort_key tests isinstance(priority, int) and sorts anything else LAST"
        )



SCIM_USERS_TABLE = "test-scim-users-protected-inputs"
SCIM_GROUPS_TABLE = "test-scim-groups-protected-inputs"
SCIM_EMAIL_INDEX = "email-index"
#: The same requester email this file already uses (``REQUESTER``, module
#: level, above) -- reused rather than a second literal so a real, seeded
#: SCIM row and the loader's default requester never drift apart by accident.
ACTIVE_REQUESTER_EMAIL = REQUESTER
ACTIVE_REQUESTER_GROUP = "grp-eng"
REAL_SCIM_ORG_ID = "O_kgDOAcmeSec"


@pytest.fixture
def real_scim(monkeypatch):
    """A REAL ``CloudAccess-ScimUsers``/``CloudAccess-ScimGroups`` pair,
    seeded with exactly one ACTIVE user at ``ACTIVE_REQUESTER_EMAIL``.

    Bracketed with ``reset_dynamodb()`` on both sides for the same reason
    ``protected`` above is: ``src.services.dynamo`` caches its boto3 resource
    in a module global, and a resource built outside this ``mock_aws`` must
    never leak in either direction.
    """
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
        ("SCIM_USERS_TABLE", SCIM_USERS_TABLE),
        ("SCIM_GROUPS_TABLE", SCIM_GROUPS_TABLE),
    ):
        monkeypatch.setenv(name, value)

    reset_dynamodb()
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName=SCIM_USERS_TABLE,
            KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "scim_id", "AttributeType": "S"},
                {"AttributeName": "email", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": SCIM_EMAIL_INDEX,
                    "KeySchema": [{"AttributeName": "email", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamodb.create_table(
            TableName=SCIM_GROUPS_TABLE,
            KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "scim_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamodb.Table(SCIM_USERS_TABLE).put_item(
            Item={
                "scim_id": "u-dana",
                "email": ACTIVE_REQUESTER_EMAIL,
                "active": True,
                "group_ids": [ACTIVE_REQUESTER_GROUP],
            }
        )
        dynamodb.Table(SCIM_GROUPS_TABLE).put_item(Item={"scim_id": ACTIVE_REQUESTER_GROUP})
        try:
            yield
        finally:
            reset_dynamodb()


def _load_against_real_scim(*, requester_email: str, role: str = "write"):
    """The REAL ``load_policy_inputs``, with NOTHING patched on the SCIM
    read path -- unlike ``_load()`` above, which pins
    ``core.policies.get_scim_user_by_email`` to a fixture that answers
    ``active: True`` for ANY string. This is the whole point of this class:
    the email argument must reach the REAL ``email-index`` Query.

    ``tests/conftest.py``'s autouse ``_stub_scim_user_read`` patches
    ``src.core.policies.get_scim_user_by_email`` suite-wide to that same
    permissive ``active: True`` fixture, so it is UN-patched here, back onto
    the real ``core.policy_store.get_scim_user_by_email`` -- restoring the
    binding the autouse fixture overrode, for the duration of this one call.
    """
    from src.core import policies as policies_module
    from src.core import policy_store
    from src.github_jit import inputs as inputs_module

    with (
        patch.object(policies_module, "get_scim_user_by_email", policy_store.get_scim_user_by_email),
        patch.dict("os.environ", {"POLICY_AUTHORITY_TABLE": AUTHORITY_TABLE, "AWS_REGION": "us-east-1"}),
    ):
        return inputs_module.load_policy_inputs(role=role, requester_email=requester_email)


class TestLoadPolicyInputsAgainstARealDirectory:
    """Bug 1's exact mechanism, proven against real SCIM storage rather than
    a permissive stub."""

    def test_the_saml_prefixed_evidence_ref_resolves_to_no_active_identity(self, protected, real_scim):
        """THE FENCE. ``"saml:dana@acme.example"`` -- what ``identity.
        evidence_ref`` actually looks like -- must resolve to
        ``group_ids is None``: a clean SCIM read that found no ROW at that
        (wrong) key, which ``authority._evaluate`` turns into
        ``PolicyBlocked("requester_inactive", ...)`` for a genuinely ACTIVE
        person. This is the live bug, reproduced directly."""
        resolved = _load_against_real_scim(requester_email=f"saml:{ACTIVE_REQUESTER_EMAIL}")
        assert resolved.group_ids is None, (
            "a saml:-prefixed lookup key must miss the real directory row -- if this is not "
            "None, the fixture (not the fix) is doing something wrong"
        )

    def test_the_plain_email_resolves_to_the_real_active_groups(self, protected, real_scim):
        """THE CONTROL AND THE FIX'S TARGET STATE. The bare email must reach
        the real row and come back with its real, non-empty group set."""
        resolved = _load_against_real_scim(requester_email=ACTIVE_REQUESTER_EMAIL)
        assert resolved.group_ids == {ACTIVE_REQUESTER_GROUP}

    def test_an_empty_requester_email_also_resolves_to_no_active_identity(self, protected, real_scim):
        """Bug 2's exact shape: ``requester_email or ""`` stored on the
        evaluation row, later re-read at SUBMIT. An empty string must not
        coincidentally match anything."""
        resolved = _load_against_real_scim(requester_email="")
        assert resolved.group_ids is None

    def test_a_request_from_the_real_active_user_is_not_refused_as_requester_inactive_at_create(
        self, protected, real_scim
    ):
        """Bug 1/2, at the CREATE choke point (``authority.create_request``),
        against the REAL directory. An everyone-scoped ALLOW rule is seeded so
        the only thing standing between this request and success is the
        offboarding gate ``_evaluate`` runs first -- exactly what
        ``requester_inactive`` guards.
        """
        from src.github_jit.authority import create_request
        from src.github_jit.authority_store import AuthorityStore
        from src.github_jit.models import VerifiedGitHubIdentity
        from src.security.store import EvidenceReplayStore

        # No re-seed needed: the ``protected`` fixture already seeds
        # ``RULESET_KEY`` with ``_ruleset("allow")`` for ``write``/``REPO_ID``.

        with mock_aws():
            # A second, independent mock_aws for the authority/replay tables:
            # ``protected``/``real_scim`` already opened their own around the
            # policy-authority and SCIM tables respectively, and moto layers
            # cleanly.
            authority_table = "test-gh-authority-real-scim"
            audit_table = "test-gh-authority-audit-real-scim"
            replay_table = "test-evidence-replay-real-scim"
            client = boto3.client("dynamodb", region_name="us-east-1")
            for name in (authority_table, audit_table):
                client.create_table(
                    TableName=name,
                    BillingMode="PAY_PER_REQUEST",
                    KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                    AttributeDefinitions=[
                        {"AttributeName": "pk", "AttributeType": "S"},
                        {"AttributeName": "sk", "AttributeType": "S"},
                    ],
                )
            client.create_table(
                TableName=replay_table,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
            )
            from src.github_jit.authority import GitHubRequestPolicy

            store = AuthorityStore(table_name=authority_table, audit_table_name=audit_table, region_name="us-east-1")
            replay = EvidenceReplayStore(table_name=replay_table, region_name="us-east-1")

            identity = VerifiedGitHubIdentity(
                actor_id="U0REQUESTER",
                github_user_id="MDQ6VXNlcjE=",
                github_login="dana",
                evidence_ref=f"saml:{ACTIVE_REQUESTER_EMAIL}",
            )
            inputs = _load_against_real_scim(requester_email=ACTIVE_REQUESTER_EMAIL)

            record = create_request(
                store=store,
                verified_actor_id="U0REQUESTER",
                identity=identity,
                organization_id=REAL_SCIM_ORG_ID,
                repository_id=REPO_ID,
                role="write",
                requested_duration_hours=4,
                justification="investigating incident 4821",
                inputs=inputs,
                now=NOW,
                requester_email=ACTIVE_REQUESTER_EMAIL,
                replay_store=replay,
            )
            assert record.evaluation["rule_action"] == "allow"
            assert record.evaluation["requester_email"] == ACTIVE_REQUESTER_EMAIL

            # THE BUG-2 REGRESSION: SUBMIT re-evaluation must ALSO succeed,
            # reading the SAME stored email back through the real directory --
            # not merely "creation happened to allow it".
            policy = GitHubRequestPolicy(store=store, load_inputs=_load_against_real_scim_for_policy)
            authorized, detail = policy.authorize_request(record.intent)
            assert authorized is True, detail
            assert detail.get("reason") != "requester_inactive"

            # And the SAML-prefixed shape must still be refused -- but now at
            # a STRONGER, EARLIER gate than requester_inactive: passing
            # `requester_email=f"saml:{...}"` alongside
            # `evidence_ref=f"saml:{...}"` means
            # `evidence_ref != f"saml:{requester_email}"` (the identity's
            # evidence_ref is "saml:dana@...", but the guard compares it
            # against "saml:saml:dana@...") -- so `create_request`'s own
            # identity-consistency guard raises BEFORE `_evaluate`/SCIM is
            # ever consulted, a stronger regression pin than the policy-level
            # `requester_inactive` this test previously exercised.
            from src.github_jit.authority import RequesterIdentityInconsistent

            attacker_shape_intent_id = "gh_attacker_shape_probe"
            with pytest.raises(RequesterIdentityInconsistent):
                create_request(
                    store=store,
                    verified_actor_id="U0ATTACKER_SHAPE",
                    identity=VerifiedGitHubIdentity(
                        actor_id="U0ATTACKER_SHAPE",
                        github_user_id="MDQ6VXNlcjI=",
                        github_login="someone-else",
                        evidence_ref=f"saml:{ACTIVE_REQUESTER_EMAIL}",
                    ),
                    organization_id=REAL_SCIM_ORG_ID,
                    repository_id=REPO_ID,
                    role="write",
                    requested_duration_hours=4,
                    justification="investigating incident 4821",
                    inputs=_load_against_real_scim(requester_email=f"saml:{ACTIVE_REQUESTER_EMAIL}"),
                    now=NOW,
                    requester_email=f"saml:{ACTIVE_REQUESTER_EMAIL}",
                    replay_store=replay,
                    intent_id=attacker_shape_intent_id,
                )
            assert store.read_intent_for_action(attacker_shape_intent_id) is None


def _load_against_real_scim_for_policy(*, role, requester_email):
    """``GitHubRequestPolicy``'s own call shape (``role=``, ``requester_email=``
    only) -- a thin adapter so the SAME real-SCIM loader above can be handed
    to ``GitHubRequestPolicy(load_inputs=...)`` without a lambda that
    silently swallows a keyword mismatch."""
    return _load_against_real_scim(requester_email=requester_email, role=role)
