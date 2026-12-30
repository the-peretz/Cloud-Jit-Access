"""Task 18: expiry, manual revoke, and departure cleanup.

THE CENTRAL RULE THIS FILE EXISTS TO PIN: recompute the strongest remaining
unexpired direct role and PUT it; DELETE only when the baseline was proven
ABSENT and the recomputed target is None. Never delete on the strength of a
missing membership, a ``204``, or a ``404``.

Two disciplines are visible throughout and are deliberate:

1. **An assertion that nothing went wrong proves nothing unless it also
   proves the work happened.** Task 17's success test passed while GitHub was
   never contacted, because it asserted only an empty failure list -- which a
   REFUSAL also produces. So every success test here asserts the PUT or the
   DELETE actually appears in the recorded calls, and every refusal test
   asserts that NO mutation appears.
2. **The stub is not more permissive than production.** ``RouteOpener``
   raises on an unrouted call, exactly as the real transport would fail, so a
   test cannot pass by silently answering a request nobody declared.
"""

import io
import json
import logging
import urllib.parse
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws
from src.github_jit.entitlement_store import (
    EntitlementStore,
    GrantConflict,
    InvalidOperationState,
    StaleGeneration,
)
from src.github_jit.models import (
    DirectBaseline,
    ManagedGrant,
    OperationLifecycleState,
    ProviderOutcome,
)

ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
KEY = "org-1/repo-1/gh-1"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)


def _aware(hours: float) -> datetime:
    return NOW + timedelta(hours=hours)


# ---------------------------------------------------------------------------
# The transport double. STRICT BY CONSTRUCTION.
# ---------------------------------------------------------------------------
#
# Keyed on "<METHOD> <path>", so each test states what each ENDPOINT returns
# and an UNROUTED call RAISES. That is the single most important signal in
# this file: an unrouted call means the worker reached GitHub somewhere the
# test did not authorize -- which, for a DELETE, is the whole hazard under
# test. A stub that answered anything would be A FORGIVING FIXTURE.


class _Headers(dict):
    def get(self, key, default=None):  # type: ignore[override]
        for existing, value in self.items():
            if existing.lower() == key.lower():
                return value
        return default


class _Response(io.BytesIO):
    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        super().__init__(body)
        self.status = status
        self.headers = _Headers(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


def _json(status: int, payload) -> tuple[int, bytes]:
    return status, json.dumps(payload).encode("utf-8")


class _RouteOpener:
    """``routes`` maps "<METHOD> <path>" to a scripted response; ``graphql``
    is a positional list, since every GraphQL call shares one path."""

    def __init__(self, routes: dict, *, graphql=None):
        self.routes = dict(routes)
        self.graphql = list(graphql or [])
        self.calls: list[str] = []
        self.requests: list = []

    def __call__(self, request, timeout):
        parsed = urllib.parse.urlsplit(request.full_url)
        key = f"{request.method} {parsed.path}"
        self.requests.append(request)

        if parsed.path == "/graphql":
            self.calls.append("POST /graphql")
            if not self.graphql:
                raise AssertionError("unrouted GraphQL call -- the test scripted no response for it")
            status, body = self.graphql.pop(0)
            return _Response(status, body)

        self.calls.append(key)
        if key not in self.routes:
            raise AssertionError(
                f"UNROUTED CALL {key!r}. The worker reached GitHub on an endpoint this test did not "
                f"authorize; routed endpoints were {sorted(self.routes)}"
            )
        entry = self.routes[key]
        if isinstance(entry, list):
            if not entry:
                raise AssertionError(f"route {key!r} was called more times than the test scripted")
            entry = entry.pop(0)
        if isinstance(entry, BaseException):
            raise entry
        status, body = entry
        return _Response(status, body)

    def count(self, key: str) -> int:
        return self.calls.count(key)


@pytest.fixture
def dynamodb():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=ENTITLEMENT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        yield client


@pytest.fixture
def entitlements(dynamodb):
    return EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1", due_shard_count=4)


def _land_grant(
    entitlements: EntitlementStore,
    *,
    grant_id: str,
    role: str,
    expires_in_hours: float,
    nonce: str,
    now: datetime = NOW,
) -> ManagedGrant:
    """Land one ACTIVE managed grant THROUGH THE REAL STORE PATH.

    Never by poking attributes onto the item: the reservation's own
    conditional logic is what makes ``record_active_grant`` legal, and a test
    that injected the attributes directly would be the "test injects what
    production omits" disease -- it would also leave this store's central
    invariant (ACTIVE <=> a grant row is in the due index) unexercised.

    The generation is READ BACK from ``begin_operation`` rather than passed
    in. Hardcoding it made two of these tests fail on the fixture's own
    arithmetic instead of on the assertion they name -- a red for the wrong
    reason, and the same class of brittleness a caller would hit.
    """
    grant = ManagedGrant(
        grant_id=grant_id,
        role=role,
        granted_at=now,
        expires_at=now + timedelta(hours=expires_in_hours),
        revoked=False,
    )
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{nonce}",
        nonce=nonce,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
    )
    generation = begun.operation.generation
    entitlements.reserve_expiry(
        KEY,
        grant_id=grant.grant_id,
        intent_id=f"intent-{grant_id}",
        organization_id="org-1",
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=generation,
        expected_generation=generation,
        now=now,
    )
    entitlements.mark_expiry_delivery_ready(
        KEY,
        grant_id=grant.grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-{grant_id}",
        schedule_arn=(f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-{grant_id}"),
        now=now,
    )
    entitlements.record_active_grant(KEY, grant, expected_generation=generation, now=now)
    return grant


def _enter_revocation_pending(entitlements: EntitlementStore, *, now: datetime, operation_id: str = "op_r1") -> int:
    """Put the operation into REVOCATION_PENDING and return the generation a
    caller must then fence on.

    Reads the CURRENT generation rather than assuming one, for the same
    reason ``_land_grant`` does: the arithmetic is the store's, and a test
    that restates it fails on its own bookkeeping instead of on its subject.
    """
    entitlements.advance_generation(
        KEY,
        operation_id=operation_id,
        expected_generation=entitlements.read_operation_for_action(KEY).generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=now,
    )
    return entitlements.read_operation_for_action(KEY).generation


# ---------------------------------------------------------------------------
# EntitlementStore.cancel_grant -- the manual-cancellation mark
# ---------------------------------------------------------------------------
#
# WHY THIS METHOD EXISTS AT ALL, since revoke_grant already sets revoked=True.
# The brief requires cancellation to be marked IRREVOCABLY BEFORE cleanup, and
# to stay re-findable if that cleanup dies. revoke_grant cannot serve:
#
#   * it REMOVEs the due attributes, so a cancel that died mid-cleanup would
#     leave a grant nothing sweeps -- managed access live forever; and
#   * its replay branch returns early on revoked=True, so it would never drop
#     those attributes later either.
#
# cancel_grant instead TRUNCATES the grant: expires_at := now. That is the one
# edit that removes it from desired_direct_role's "unexpired" set (the shared
# authority on precedence) while LEAVING it in the due index, due NOW. Every
# path downstream of it is then the ordinary expiry path.


def test_cancel_grant_truncates_the_grant_so_the_shared_precedence_helper_drops_it(entitlements):
    """THE POINT OF THE WHOLE METHOD. Not "an attribute changed" -- that the
    grant leaves the set ``desired_direct_role`` computes over, which is the
    only thing that makes a cancellation take effect."""
    from src.github_jit.models import desired_direct_role

    grant = _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")
    baseline = DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role="read",
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref="evidence://github/permission-sources",
    )
    # BEFORE: the live admin lease dominates the read baseline.
    assert desired_direct_role(baseline, entitlements.read_active_grants_for_action(KEY), NOW) == "admin"

    entitlements.cancel_grant(KEY, "g-1", now=NOW, reason="manual_revoke")

    after = entitlements.read_active_grants_for_action(KEY)
    assert desired_direct_role(baseline, after, NOW) == "read"
    assert grant.expires_at > NOW  # the ORIGINAL deadline really was in the future


def test_cancel_grant_leaves_the_row_in_the_due_index_so_a_dead_cleanup_is_re_found(entitlements):
    """The brief: a cleanup error stays revocation-pending WITH A DUE-INDEX
    ENTRY. Truncation must therefore make the row due NOW, not remove it --
    the exact behaviour revoke_grant cannot provide."""
    from src.github_jit.entitlement_store import DueKind

    _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")
    assert entitlements.find_due(DueKind.EXPIRY, now=NOW) == []

    entitlements.cancel_grant(KEY, "g-1", now=NOW, reason="manual_revoke")

    due = entitlements.find_due(DueKind.EXPIRY, now=NOW)
    assert [(item.entitlement_key, item.grant_id) for item in due] == [(KEY, "g-1")]


def test_cancel_grant_does_not_set_revoked_because_no_github_call_has_happened(entitlements):
    """``revoked=True`` is a claim that the provider state was put back. At
    cancellation time nothing has been said to GitHub, so asserting it here
    would be the same lie as marking expiry on a missing membership."""
    _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")

    entitlements.cancel_grant(KEY, "g-1", now=NOW, reason="manual_revoke")

    (stored,) = entitlements.read_active_grants_for_action(KEY)
    assert stored.revoked is False


def test_cancel_grant_is_idempotent_on_an_already_cancelled_grant(entitlements):
    """A redelivered cancellation must not push the deadline forward on each
    attempt -- ``expires_at`` is already <= now, and the condition refuses."""
    _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")
    entitlements.cancel_grant(KEY, "g-1", now=NOW, reason="manual_revoke")

    entitlements.cancel_grant(KEY, "g-1", now=_aware(1), reason="manual_revoke")

    (stored,) = entitlements.read_active_grants_for_action(KEY)
    assert stored.expires_at == NOW


def test_cancel_grant_refuses_an_unknown_grant_rather_than_creating_one(entitlements):
    """``match=`` NOT a bare type: a bare ``pytest.raises(GrantConflict)``
    cannot tell an unknown grant from a state refusal, and both are reachable
    here."""
    _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")

    with pytest.raises(GrantConflict, match="no grant g-missing"):
        entitlements.cancel_grant(KEY, "g-missing", now=NOW, reason="manual_revoke")


def test_cancel_grant_refuses_a_grant_already_revoked(entitlements):
    """A revoked grant's access is already back at baseline. Truncating it
    would re-enter it into the due index and re-drive cleanup forever."""
    _land_grant(entitlements, grant_id="g-1", role="admin", expires_in_hours=4, nonce="n1")
    generation = _enter_revocation_pending(entitlements, now=NOW)
    entitlements.revoke_grant(KEY, "g-1", expected_generation=generation, now=NOW)

    with pytest.raises(GrantConflict, match="already revoked"):
        entitlements.cancel_grant(KEY, "g-1", now=NOW, reason="manual_revoke")


# ---------------------------------------------------------------------------
# EntitlementStore.revoke_grant -- the completion transaction
# ---------------------------------------------------------------------------
#
# The store's own advance_generation comment names this task's shape:
# "Task 18 owns the return-to-ACTIVE path after a partial revoke of
# overlapping grants; the correct shape there is a transaction carrying a
# ConditionCheck on a caller-named surviving grant."
#
# TWO WRITES WOULD NOT DO. Between them the operation would read REVOKED while
# a live grant sat outside the due index -- silent permanent access, which is
# the precise invariant advance_generation refuses ACTIVE to protect.


def test_revoke_grant_can_return_the_operation_to_active_under_a_surviving_grant(entitlements):
    """The overlapping-lease completion. The survivor is named and
    CONDITION-CHECKED in the same transaction, so ACTIVE cannot be asserted
    over a survivor that was concurrently revoked."""
    _land_grant(entitlements, grant_id="g-admin", role="admin", expires_in_hours=2, nonce="n1")
    _land_grant(entitlements, grant_id="g-write", role="write", expires_in_hours=8, nonce="n2")
    generation = _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r1")

    operation = entitlements.revoke_grant(
        KEY,
        "g-admin",
        expected_generation=generation,
        now=_aware(3),
        resolve_to=OperationLifecycleState.ACTIVE,
        surviving_grant_id="g-write",
    )

    assert operation.state is OperationLifecycleState.ACTIVE
    assert operation.outcome is ProviderOutcome.OBSERVED_SUCCESS
    revoked = {grant.grant_id: grant.revoked for grant in entitlements.read_active_grants_for_action(KEY)}
    assert revoked == {"g-admin": True, "g-write": False}


def test_returning_to_active_refuses_when_the_named_survivor_is_already_revoked(entitlements):
    """THE CONDITION-CHECK, exercised on its FAILURE path. Without it this
    call would assert ACTIVE with no grant left in the due index -- an
    entitlement no sweep can ever see again."""
    _land_grant(entitlements, grant_id="g-admin", role="admin", expires_in_hours=2, nonce="n1")
    _land_grant(entitlements, grant_id="g-write", role="write", expires_in_hours=8, nonce="n2")
    generation = _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r1")
    entitlements.revoke_grant(KEY, "g-write", expected_generation=generation, now=_aware(3))
    generation = _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r2")

    with pytest.raises(InvalidOperationState, match="surviving grant"):
        entitlements.revoke_grant(
            KEY,
            "g-admin",
            expected_generation=generation,
            now=_aware(3),
            resolve_to=OperationLifecycleState.ACTIVE,
            surviving_grant_id="g-write",
        )


def test_returning_to_active_refuses_when_the_named_survivor_was_cancelled(entitlements):
    """THE CONJUNCT THE OTHER THREE CANNOT COVER.

    A grant truncated by ``cancel_grant`` keeps ``revoked = False`` AND its
    ``due_at`` -- so "exists", "not revoked" and "still indexed" all hold --
    while ``desired_direct_role`` already excludes it. Without the
    ``expires_at > :now`` conjunct this cancelled survivor would justify
    ACTIVE for access that is over. Found by mutation testing: dropping
    either of the other conjuncts left every test green.
    """
    _land_grant(entitlements, grant_id="g-admin", role="admin", expires_in_hours=2, nonce="n1")
    _land_grant(entitlements, grant_id="g-write", role="write", expires_in_hours=8, nonce="n2")
    entitlements.cancel_grant(KEY, "g-write", now=NOW, reason="manual_revoke")
    generation = _enter_revocation_pending(entitlements, now=NOW)

    with pytest.raises(InvalidOperationState, match="surviving grant"):
        entitlements.revoke_grant(
            KEY,
            "g-admin",
            expected_generation=generation,
            now=NOW,
            resolve_to=OperationLifecycleState.ACTIVE,
            surviving_grant_id="g-write",
        )

    # AND THE TARGET GRANT IS UNTOUCHED. A refused transaction must not have
    # flagged g-admin revoked -- that would be access removed with the
    # operation still claiming it failed.
    revoked = {grant.grant_id: grant.revoked for grant in entitlements.read_active_grants_for_action(KEY)}
    assert revoked == {"g-admin": False, "g-write": False}


def test_revoke_grant_can_resolve_the_operation_terminally_in_one_transaction(entitlements):
    """The last-grant completion: the grant is flagged, its due attributes go,
    and the operation reaches EXPIRED -- atomically, so no window exists in
    which the operation is terminal while the grant is still indexed."""
    from src.github_jit.entitlement_store import DueKind

    _land_grant(entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    generation = _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r1")

    operation = entitlements.revoke_grant(
        KEY,
        "g-1",
        expected_generation=generation,
        now=_aware(3),
        resolve_to=OperationLifecycleState.EXPIRED,
    )

    assert operation.state is OperationLifecycleState.EXPIRED
    assert operation.outcome is ProviderOutcome.OBSERVED_SUCCESS
    assert operation.manual_review is False
    # BOTH streams, because they live on DIFFERENT ITEM TYPES (see DueKind):
    # EXPIRY on the GRANT# row, LEASE on the OPERATION row. Asserting only
    # EXPIRY passed even when the operation kept its lease due-attributes --
    # a resolved operation that every lease sweep would re-alert on forever.
    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(9)) == []
    assert entitlements.find_due(DueKind.LEASE, now=_aware(9)) == []
    assert operation.lease_owner is None
    assert operation.lease_expires_at is None


def test_revoke_grant_without_a_resolution_keeps_todays_behaviour(entitlements):
    """THE DEFAULT IS UNCHANGED. ``resolve_to`` is additive: with no kwargs
    this is exactly Task 16's method, which is why no test in test_stores.py
    needed modifying."""
    _land_grant(entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    generation = _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r1")

    operation = entitlements.revoke_grant(KEY, "g-1", expected_generation=generation, now=_aware(3))

    assert operation.state is OperationLifecycleState.REVOCATION_PENDING
    (stored,) = entitlements.read_active_grants_for_action(KEY)
    assert stored.revoked is True


def test_resolving_terminally_is_fenced_on_the_generation(entitlements):
    """A stale writer must be refused BY DYNAMODB, not by application code --
    the same fencing every other mutation in this store carries."""
    _land_grant(entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    # The real generation is deliberately DISCARDED here: 99 below is a
    # stale writer's number, and the point is that DynamoDB refuses it.
    _enter_revocation_pending(entitlements, now=_aware(3), operation_id="op_r1")

    with pytest.raises(StaleGeneration):
        entitlements.revoke_grant(
            KEY,
            "g-1",
            expected_generation=99,
            now=_aware(3),
            resolve_to=OperationLifecycleState.EXPIRED,
        )




def test_get_user_by_id_resolves_the_current_login_for_a_saved_numeric_id():
    """The whole point: a renamed user is still reachable through the
    immutable id this system stored at grant time."""
    from src.github_jit.client import CallOutcome, GitHubApiClient
    from src.github_jit.config import GitHubJitConfig

    opener = _RouteOpener({"GET /user/77001": _json(200, {"id": 77001, "login": "renamed-octocat"})})
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token="t",
        opener=opener,
    )

    result = client.get_user_by_id(user_id="77001")

    assert result.outcome is CallOutcome.SUCCESS
    assert result.data["login"] == "renamed-octocat"
    assert opener.calls == ["GET /user/77001"]


def test_get_user_by_id_refuses_a_non_numeric_id_before_the_wire():
    """Pre-call refusal, mirroring delete_repository_invitation's
    ``invalid_invitation_id``: an id that is not a plain integer must never be
    interpolated into a path. The opener is never reached, so the outcome is
    NOT_ATTEMPTED rather than a rejection."""
    from src.github_jit.client import CallOutcome, GitHubApiClient
    from src.github_jit.config import GitHubJitConfig

    opener = _RouteOpener({})
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token="t",
        opener=opener,
    )

    result = client.get_user_by_id(user_id="77001/../../admin")

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "invalid_user_id"
    assert opener.calls == []


def test_get_repository_by_id_refuses_a_non_numeric_id_before_the_wire():
    from src.github_jit.client import CallOutcome, GitHubApiClient
    from src.github_jit.config import GitHubJitConfig

    opener = _RouteOpener({})
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token="t",
        opener=opener,
    )

    result = client.get_repository_by_id(repository_id="9990001/../../orgs")

    assert result.outcome is CallOutcome.NOT_ATTEMPTED
    assert result.reason == "invalid_repository_id"
    assert opener.calls == []


def test_get_user_by_id_treats_a_404_as_unknown_never_as_a_deleted_account():
    """A 404 is UNKNOWN (Task 12), and here that matters more than usual: read
    as "the account is gone" it would justify skipping cleanup entirely."""
    from src.github_jit.client import CallOutcome, GitHubApiClient
    from src.github_jit.config import GitHubJitConfig

    opener = _RouteOpener({"GET /user/77001": _json(404, {"message": "Not Found"})})
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token="t",
        opener=opener,
    )

    result = client.get_user_by_id(user_id="77001")

    assert result.outcome is CallOutcome.UNKNOWN


# ---------------------------------------------------------------------------
# execute_revoke -- THE DECISION THIS WHOLE TASK EXISTS FOR
# ---------------------------------------------------------------------------
#
# Every test below asserts BOTH halves: what was decided, and what actually
# reached GitHub. Asserting only the returned outcome would repeat Task 17's
# spurious all-clear, where a success test passed while GitHub was never
# contacted.

CFG = {"clock_allowance_seconds": 5, "ambiguous_call_quarantine_seconds": 180}
ORG_LOGIN = "acme"
REPO_NAME = "payments"
REPO_NODE_ID = "R_repo1"
ORG_ID = "5550001"
REPO_ID = "9990001"
GH_USER_ID = "77001"
GH_LOGIN = "octocat"
RKEY = f"{ORG_ID}/{REPO_ID}/{GH_USER_ID}"


def _config():
    from src.github_jit.config import GitHubJitConfig

    return GitHubJitConfig(**CFG)


def _collaborators_page(role: str | None, *, login: str = GH_LOGIN):
    """The GraphQL shape ``observe_direct_baseline`` parses.

    ``role=None`` means a COMPLETE walk in which the user never appeared --
    the one solid ABSENT. A Team-typed source instead of a Repository-typed
    one is INHERITED access, which is also absent DIRECTLY.
    """
    edges = []
    if role is not None:
        edges = [
            {
                "permission": role.upper(),
                "permissionSources": [
                    {"permission": role.upper(), "roleName": role, "source": {"__typename": "Repository"}}
                ],
                "node": {"id": "U_1", "databaseId": int(GH_USER_ID), "login": login},
            }
        ]
    return _json(
        200,
        {
            "data": {
                "repository": {"collaborators": {"edges": edges, "pageInfo": {"hasNextPage": False, "endCursor": None}}}
            }
        },
    )


def _inherited_page(role: str = "write", *, login: str = GH_LOGIN):
    """The user IS a collaborator, but every source is a TEAM. Direct access
    is ABSENT; effective access remains -- and that is NOT a failure."""
    return _json(
        200,
        {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [
                            {
                                "permission": role.upper(),
                                "permissionSources": [
                                    {
                                        "permission": role.upper(),
                                        "roleName": role,
                                        "source": {"__typename": "Team"},
                                    }
                                ],
                                "node": {"id": "U_1", "databaseId": int(GH_USER_ID), "login": login},
                            }
                        ],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        },
    )


def _user_route(login: str = GH_LOGIN):
    """The id->login lookup, plus the repository read the direct-role walk
    needs a node id from. Both are ``metadata: read``, which the REVOKE lane
    holds."""
    return {
        f"GET /user/{GH_USER_ID}": _json(200, {"id": int(GH_USER_ID), "login": login}),
        _repo_by_id_route(): _repo_by_id_payload(),
    }


def _repo_by_id_route() -> str:
    """The revoke worker knows the repository only by the immutable id in its
    entitlement key, so it resolves the CURRENT name through this route."""
    return f"GET /repositories/{REPO_ID}"


def _repo_by_id_payload(**overrides) -> tuple[int, bytes]:
    """The real shape: numeric ``id`` and ``owner.id``, current ``name``."""
    payload = {
        "id": int(REPO_ID),
        "node_id": REPO_NODE_ID,
        "name": REPO_NAME,
        "owner": {"id": int(ORG_ID), "login": ORG_LOGIN},
    }
    payload.update(overrides)
    return _json(200, payload)


def _put_route(login: str = GH_LOGIN) -> str:
    return f"PUT /repos/{ORG_LOGIN}/{REPO_NAME}/collaborators/{login}"


def _delete_route(login: str = GH_LOGIN) -> str:
    return f"DELETE /repos/{ORG_LOGIN}/{REPO_NAME}/collaborators/{login}"


def _put_body(opener, login: str = GH_LOGIN) -> dict:
    """The body of the PUT, found BY ROUTE rather than by position.

    Indexing ``requests`` positionally made these tests fail the moment an
    unrelated read was added ahead of the write -- a red for the wrong reason,
    and one that would recur on every future change to the call order.
    """
    route = _put_route(login)
    for call, request in zip(opener.calls, opener.requests, strict=True):
        if call == route:
            return json.loads(request.data)
    raise AssertionError(f"no {route!r} was issued; calls were {opener.calls}")


@pytest.fixture
def revoke_env(entitlements, dynamodb):
    """Everything ``execute_revoke`` needs, wired to real moto storage.

    A helper rather than six fixtures so a test can swap the whole set at one
    seam, matching src/app_github_grant.py's ``_build_clients`` shape.
    """

    class _Lambda:
        def __init__(self):
            self.invocations = []
            self.response = {"outcome": "issued", "token": "ghs_scoped", "installation_id": "inst-1"}

        def invoke(self, **kwargs):
            self.invocations.append(kwargs)
            return {"Payload": io.BytesIO(json.dumps(self.response).encode("utf-8"))}

    class _Env:
        def __init__(self):
            self.entitlements = entitlements
            self.lambda_client = _Lambda()
            self.alerts = []

        def alert(self, **kwargs):
            self.alerts.append(kwargs)

    return _Env()


def _save_baseline(entitlements, *, state, role=None, reason=None):
    from src.github_jit.models import DirectBaseline as DB

    baseline = DB(
        state=state,
        direct_role=role,
        source=None if state is DB.State.UNKNOWN else DB.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref=None if state is DB.State.UNKNOWN else "evidence://github/permission-sources",
        reason=reason,
    )
    entitlements.save_first_baseline(RKEY, baseline, now=_aware(-1))
    return baseline


def _land(entitlements, *, grant_id, role, expires_in_hours, nonce, now=NOW):
    """``_land_grant`` against the REVOKE key (RKEY), whose three segments are
    the org/repo/user ids the broker decomposes a scope from."""
    from src.github_jit.models import ManagedGrant as MG

    grant = MG(
        grant_id=grant_id,
        role=role,
        granted_at=now,
        expires_at=now + timedelta(hours=expires_in_hours),
        revoked=False,
    )
    begun = entitlements.begin_operation(
        RKEY,
        operation_id=f"op_{nonce}",
        nonce=nonce,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
    )
    gen = begun.operation.generation
    entitlements.reserve_expiry(
        RKEY,
        grant_id=grant_id,
        intent_id=f"intent-{grant_id}",
        organization_id=ORG_ID,
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=gen,
        expected_generation=gen,
        now=now,
    )
    entitlements.mark_expiry_delivery_ready(
        RKEY,
        grant_id=grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-{grant_id}",
        schedule_arn=f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-{grant_id}",
        now=now,
    )
    entitlements.record_active_grant(RKEY, grant, expected_generation=gen, now=now)
    return grant


def _run(env, opener, *, grant_id="g-1", now, **overrides):
    from src.github_jit.revoke import execute_revoke

    kwargs = {
        "entitlement_key": RKEY,
        "grant_id": grant_id,
        "entitlement_store": env.entitlements,
        "lambda_client": env.lambda_client,
        "broker_function_name": "cloud-access-bot-github-broker-revoke",
        "organization_logins": {ORG_ID: ORG_LOGIN},
        "config": _config(),
        "worker_id": "worker-1",
        "invocation_deadline": now + timedelta(seconds=30),
        "now": now,
        "opener": opener,
        "alert": env.alert,
    }
    kwargs.update(overrides)
    return execute_revoke(**kwargs)


# -- THE RESTORE PATH -------------------------------------------------------


def test_expiry_restores_the_present_baseline_with_a_put_and_never_a_delete(revoke_env):
    """THE CENTRAL CASE. Baseline PRESENT ``read``; one ``admin`` lease
    expires. The recomputed target is ``read``, so the managed elevation is
    PUT BACK DOWN -- the user keeps the permanent role this system never
    granted."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(env.entitlements, grant_id="g-1", role="admin", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_collaborators_page("admin"), _collaborators_page("read")],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    # THE WORK HAPPENED, and it was a PUT of the BASELINE role.
    assert _put_route() in opener.calls
    assert _delete_route() not in opener.calls
    assert _put_body(opener)["permission"] == "pull"


def test_expiry_deletes_only_when_the_baseline_was_proven_absent(revoke_env):
    """The ONLY route to a DELETE: a KNOWN-ABSENT baseline and no surviving
    lease, so the recomputed target is None."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls
    assert _put_route() not in opener.calls


def test_an_unknown_baseline_refuses_and_touches_nothing(revoke_env):
    """``desired_direct_role`` raises ``baseline_unresolved`` on an UNKNOWN
    baseline, and that refusal must reach GitHub as SILENCE. Deleting here
    would destroy a role nobody established."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.UNKNOWN, reason="transport_failure")
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "baseline_unresolved"
    assert _delete_route() not in opener.calls
    assert _put_route() not in opener.calls
    assert env.alerts


def test_a_missing_baseline_row_refuses_rather_than_assuming_absence(revoke_env):
    """``read_baseline_for_action`` returns None when NOTHING is saved. That
    is not an absence -- it is no history at all, and it is the single most
    dangerous input to collapse."""
    env = revoke_env
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "baseline_missing"
    assert _delete_route() not in opener.calls


# -- OVERLAPPING LEASES -----------------------------------------------------


def test_the_stronger_lease_expiring_downgrades_to_the_surviving_one(revoke_env):
    """Admin (2h) + Write (8h). At the admin deadline the recomputed target is
    ``write`` -- NOT the baseline, and emphatically not a delete. The
    entitlement returns to ACTIVE because a managed lease still runs."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-admin", role="admin", expires_in_hours=2, nonce="n1")
    _land(env.entitlements, grant_id="g-write", role="write", expires_in_hours=8, nonce="n2")
    opener = _RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_collaborators_page("admin"), _collaborators_page("write")],
    )

    result = _run(env, opener, grant_id="g-admin", now=_aware(3))

    assert result.outcome == "revoked"
    assert _put_body(opener)["permission"] == "push"
    assert _delete_route() not in opener.calls
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.ACTIVE


def test_the_weaker_lease_expiring_under_a_stronger_one_leaves_the_role_alone(revoke_env):
    """Write (2h) + Admin (8h). The target is still ``admin`` and the live
    role ALREADY equals it, so there is nothing to write -- but the lease is
    still retired. A PUT here would be a no-op; a DELETE would be a
    catastrophe."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-write", role="write", expires_in_hours=2, nonce="n1")
    _land(env.entitlements, grant_id="g-admin", role="admin", expires_in_hours=8, nonce="n2")
    opener = _RouteOpener({**_user_route()}, graphql=[_collaborators_page("admin")])

    result = _run(env, opener, grant_id="g-write", now=_aware(3))

    assert result.outcome == "revoked"
    assert result.reason == "already_at_target"
    assert _put_route() not in opener.calls
    assert _delete_route() not in opener.calls
    revoked = {g.grant_id: g.revoked for g in env.entitlements.read_active_grants_for_action(RKEY)}
    assert revoked == {"g-write": True, "g-admin": False}


# -- THE PRE-WRITE COMPARISON (Task 17's Critical, symmetrically) -----------


def test_an_out_of_band_elevation_refuses_instead_of_destroying_it(revoke_env):
    """TASK 17'S CRITICAL, FROM THE OTHER SIDE. Baseline ``read``, a ``write``
    lease expiring -- but somebody granted ``admin`` BY HAND. Expected-live is
    ``write``; the pre-read says ``admin``. Restoring ``read`` would
    PERMANENTLY DESTROY an admin role this system never granted."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[_collaborators_page("admin")])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "pre_write_state_drifted"
    assert _put_route() not in opener.calls
    assert _delete_route() not in opener.calls
    assert env.alerts
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.REVOCATION_PENDING


def test_a_membership_already_stripped_by_hand_refuses_rather_than_confirming(revoke_env):
    """ "NEVER MARK EXPIRED ON A MISSING MEMBERSHIP ALONE." The user is gone
    from the collaborator list, so the pre-read is ABSENT while expected-live
    was ``write``. That is drift, not success: something we do not understand
    happened, and confirming it would close the operation on a guess."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[_collaborators_page(None)])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "pre_write_state_drifted"
    assert _delete_route() not in opener.calls


def test_an_unreadable_pre_write_state_refuses(revoke_env):
    """An UNKNOWN live read is not permission to act. A partial GraphQL walk
    is UNKNOWN, never an absence."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[_json(500, {"message": "boom"})])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "pre_write_state_unknown"
    assert _delete_route() not in opener.calls


# -- INHERITED ACCESS IS NOT A FAILURE --------------------------------------


def test_inherited_team_access_surviving_the_delete_is_success(revoke_env):
    """EXPIRY REMOVES THE MANAGED DIRECT ASSIGNMENT, NOT EVERY SOURCE OF
    EFFECTIVE ACCESS. After the DELETE the user still appears as a
    collaborator through a TEAM. Verification reads the DIRECT view, which is
    ABSENT -- the target. Requiring effective access to drop would make every
    team member permanently un-expirable."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _inherited_page("write")],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls
    # THE EFFECTIVE-ROLE ENDPOINT IS NEVER CALLED. It returns the HIGHEST
    # effective role, so it can only ever produce a false failure here.
    assert not [call for call in opener.calls if call.endswith("/permission")]


# -- THE DEPARTED MEMBER ----------------------------------------------------


def test_a_departed_member_is_cleaned_up_through_the_saved_numeric_id(revoke_env):
    """THE BRIEF: "a departed user's login may be gone but their numeric id is
    what you stored." The login RENAMED since the grant. Every GitHub address
    -- the GraphQL filter and the REST path -- uses the FRESHLY RESOLVED
    login, so the walk finds the user and the delete lands.

    The unrouted-call guard is what proves it: a route for the OLD login is
    not declared, so reaching for it fails the test loudly.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route("departed-renamed"), _delete_route("departed-renamed"): (204, b"")},
        graphql=[
            _collaborators_page("write", login="departed-renamed"),
            _collaborators_page(None, login="departed-renamed"),
        ],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    assert _delete_route("departed-renamed") in opener.calls
    assert _delete_route(GH_LOGIN) not in opener.calls


def test_an_unresolvable_user_id_refuses_rather_than_deleting_by_a_stale_login(revoke_env):
    """A 404 from the id lookup is UNKNOWN. Falling back to the stored login
    would address whoever holds that name TODAY -- possibly a different
    person -- so the only safe move is to refuse."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({f"GET /user/{GH_USER_ID}": _json(404, {"message": "Not Found"})})

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "identity_unresolvable"
    assert not [call for call in opener.calls if call.startswith(("PUT", "DELETE"))]
    assert env.alerts


# -- DUPLICATE EXPIRY -------------------------------------------------------


def test_a_duplicate_expiry_delivery_is_a_replay_and_writes_nothing(revoke_env):
    """The schedule can fire twice, and a manual cancellation's schedule fires
    LATER regardless. The grant row's own ``revoked`` flag is the idempotency
    key -- checked BEFORE any operation is opened, so a stale fire cannot
    disturb a follow-on grant."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    first = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )
    assert _run(env, first, now=_aware(3)).outcome == "revoked"

    # THE SECOND DELIVERY. No routes at all: ANY GitHub call fails the test.
    second = _RouteOpener({})
    result = _run(env, second, now=_aware(4))

    assert result.outcome == "already_revoked"
    assert second.calls == []


# -- VERIFICATION -----------------------------------------------------------


def test_a_204_alone_never_confirms_the_revocation(revoke_env):
    """A ``204`` from DELETE is IDEMPOTENCY, not proof -- the endpoint answers
    the same way when the user was never a direct collaborator. When the
    independent re-read disagrees with the target, the operation stays
    pending."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        # The post-write read still shows a DIRECT write role.
        graphql=[_collaborators_page("write"), _collaborators_page("write")],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "verification_mismatch"
    assert env.alerts
    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is False


def test_an_unverifiable_post_write_read_stays_pending_with_a_due_entry(revoke_env):
    """A cleanup error stays revocation-pending WITH A DUE-INDEX ENTRY and an
    operator alert -- so the sweep re-finds it rather than the lease being
    silently abandoned."""
    from src.github_jit.entitlement_store import DueKind

    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _json(500, {"message": "boom"})],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "verification_unresolved"
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.REVOCATION_PENDING
    due = env.entitlements.find_due(DueKind.EXPIRY, now=_aware(9))
    assert [item.grant_id for item in due] == ["g-1"]
    assert env.alerts


def test_a_definite_rejection_on_the_write_stays_pending_and_never_terminal(revoke_env):
    """A failed revocation leaves managed access LIVE, so it must never become
    terminal FAILED -- the model itself refuses that pairing. It stays
    REVOCATION_PENDING with manual_review for an operator."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): _json(403, {"message": "Forbidden"})},
        graphql=[_collaborators_page("write")],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "forbidden"
    # NO VERIFICATION READ HAPPENED. Exactly ONE GraphQL call -- the pre-write
    # one -- because the refusal is returned at the write, not discovered
    # later by the re-read. Without this the test passed even when the
    # non-SUCCESS branch was deleted entirely: verification caught it
    # downstream and produced a pending for a DIFFERENT reason.
    assert opener.calls.count("POST /graphql") == 1
    operation = env.entitlements.read_operation_for_action(RKEY)
    assert operation.state is OperationLifecycleState.REVOCATION_PENDING
    assert operation.manual_review is True
    assert env.alerts


def test_the_broker_refusing_a_token_refuses_before_any_github_call(revoke_env):
    """Branch on ``outcome``; the broker never raises. And the response is
    NEVER logged wholesale -- it carries the token."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.lambda_client.response = {"outcome": "refused", "reason": "operation_not_pending_cleanup"}
    opener = _RouteOpener({})

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "broker_operation_not_pending_cleanup"
    assert opener.calls == []


def test_the_delete_branch_requires_a_known_absent_baseline_not_merely_a_falsy_target(revoke_env):
    """``target is None`` is an IDENTITY check, deliberately not ``not
    target``. Mutation testing showed ``not target`` passing every other test
    -- no reachable role is falsy today -- so this pins the guard directly:
    a DELETE is issued only when the stored baseline is KNOWN ABSENT.

    Here the baseline is PRESENT ``read``, so the target is ``read`` and the
    only legal write is a PUT. If the branch ever widened, the DELETE route is
    unrouted and the opener raises.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_collaborators_page("write"), _collaborators_page("read")],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    assert result.target_role == "read"
    assert _put_body(opener)["permission"] == "pull"
    assert _delete_route() not in opener.calls


# ---------------------------------------------------------------------------
# src/app_github_revoke.py -- the SQS handler
# ---------------------------------------------------------------------------
#
# TASK 17'S HANDLER LESSON: ``failures = []`` returned an empty list for every
# record, so a pre-claim failure was ACKed and the delivery silently lost.
# NOTHING IS RETRIED UNLESS IT IS REPORTED. The split here:
#
#   REPORTED -- a malformed body, and any exception escaping execute_revoke.
#   ACKED    -- every RevokeResult, including "pending". A pending revocation
#               is already durable (REVOCATION_PENDING + due-index entry +
#               alert) and the sweep owns it; redriving would re-attempt a
#               mutation that may already have applied.


def _sqs(*bodies):
    return {"Records": [{"messageId": f"m{i}", "body": body} for i, body in enumerate(bodies)]}


class _Context:
    aws_request_id = "req-1"

    def get_remaining_time_in_millis(self):
        return 30_000


def test_the_handler_reports_a_malformed_body_rather_than_acking_it(monkeypatch):
    """ACKing DELETES the message: the DLQ never sees it and the failure is
    invisible. Reporting lets maxReceiveCount carry it to the DLQ."""
    import src.app_github_revoke as handler

    monkeypatch.setattr(handler, "_build_clients", dict)
    response = handler.lambda_handler(_sqs("not json at all"), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}


def test_the_handler_reports_a_body_missing_the_entitlement_key(monkeypatch):
    """The payload names an entitlement and a grant. A body without them can
    never succeed, but it must still reach the DLQ rather than vanish."""
    import src.app_github_revoke as handler

    monkeypatch.setattr(handler, "_build_clients", dict)
    response = handler.lambda_handler(_sqs(json.dumps({"action": "expire_github_grant"})), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}


def test_the_handler_reports_a_body_whose_identity_fields_are_empty(monkeypatch):
    """PRESENT BUT BLANK is a distinct failure from ABSENT, and only the
    explicit emptiness guard catches it: ``body["grant_id"]`` succeeds for
    ``""``, and an empty key would then be handed to the worker, which would
    query ``ENT#`` and find nothing. Mutation testing found this: deleting the
    guard left every other test green."""
    import src.app_github_revoke as handler

    called = []
    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: called.append(kwargs))
    body = json.dumps({"entitlement_key": "", "grant_id": ""})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}
    # AND THE WORKER WAS NEVER REACHED. Without this the test passed even
    # with the guard deleted: execute_revoke raised TypeError on the stubbed
    # empty client set and the escape branch reported it -- the right answer
    # for the wrong reason, which would stop being the right answer the
    # moment the clients were real.
    assert called == []


def test_the_handler_acks_a_pending_revocation_because_the_sweep_owns_it(monkeypatch):
    """A ``pending`` result is a fully processed delivery with durable state
    behind it. Redriving would re-attempt a mutation that may already have
    applied -- and it is the LEASE, not the queue, that surfaces it."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(
        handler, "execute_revoke", lambda **kwargs: RevokeResult("pending", reason="verification_unresolved")
    )
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-1"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": []}


def test_the_handler_reports_an_exception_escaping_the_worker(monkeypatch):
    """An escape is overwhelmingly infrastructure (a DynamoDB throttle) from
    BEFORE the operation row was written -- nothing durable, so ACKing would
    lose the delivery and the lease would never expire."""
    import src.app_github_revoke as handler

    def _boom(**kwargs):
        raise RuntimeError("dynamodb throttled")

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", _boom)
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-1"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}


def test_one_bad_record_does_not_take_down_its_batch(monkeypatch):
    """Per-record isolation: only the malformed record is reported."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: RevokeResult("revoked", grant_id="g-1"))
    good = json.dumps({"entitlement_key": RKEY, "grant_id": "g-1"})

    response = handler.lambda_handler(_sqs(good, "{{{"), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m1"}]}


def test_the_handler_passes_the_lambda_deadline_not_a_computed_one(monkeypatch):
    """The lease must describe when THIS INVOCATION actually stops. ``now +
    worker_timeout_seconds`` would ignore the budget already spent, and a
    lease that expires while its holder still runs is how one decision gets
    executed twice."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    seen = {}

    def _capture(**kwargs):
        seen.update(kwargs)
        return RevokeResult("revoked", grant_id="g-1")

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", _capture)
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-1"})

    handler.lambda_handler(_sqs(body), _Context())

    assert (seen["invocation_deadline"] - seen["now"]).total_seconds() == pytest.approx(30, abs=1)
    assert seen["worker_id"] == "req-1"


# ---------------------------------------------------------------------------
# TASK 21 (Q10): nudge F after a revocation/expiry SETTLES.
# ---------------------------------------------------------------------------
#
# "SETTLES" MEANS ``outcome in {"revoked", "already_revoked"}`` -- access has
# ACTUALLY ended for THIS grant, which is the one case F has something to
# render (the marker-guarded access-ended DM). FINAL WAVE, GROUP C (Task 21):
# ``already_revoked`` is nudged too, not only ``"revoked"`` -- a prior
# delivery could have crashed between the durable revoke write and its own
# nudge, and a redelivery of that SAME message replays into
# ``already_revoked`` (the durable state is unchanged, nothing is said to
# GitHub again), never back into ``"revoked"``. Without this fix that replay
# was the only remaining chance to nudge F for a settled revocation, and it
# never did -- leaving the access-ended DM unsent forever. Nudging on a
# replay is safe: F's own at-most-once notification markers (design 5.4)
# already prevent a duplicate DM, so the worst this costs is one harmless,
# no-op re-render. ``pending`` means nothing changed yet (the sweep owns
# recovery and will nudge again once it resolves), so it alone stays
# un-nudged.
#
# THE INTENT ID IS DERIVED FROM THE GRANT ID, per the brief:
# ``grant_id.removeprefix("g-")`` -- and ONLY when the grant id actually
# starts with ``"g-"`` (``grant_id_for`` in ``src/github_jit/grant.py``
# mints every grant id that way). A grant id that does not start with
# ``"g-"`` has no derivable intent, so it must NOT nudge at all rather than
# nudge with a wrong or truncated id.


@pytest.mark.parametrize("outcome", ["revoked", "already_revoked"])
def test_a_settled_revocation_nudges_the_intent_derived_from_the_grant_id(monkeypatch, outcome):
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: RevokeResult(outcome, grant_id="g-intent-9"))
    nudged = []
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-intent-9"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": []}
    assert nudged == [("intent-9",)]


def test_a_grant_id_with_no_g_dash_prefix_never_nudges(monkeypatch):
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: RevokeResult("revoked", grant_id="not-prefixed"))
    nudged = []
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "not-prefixed"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": []}
    assert nudged == []


def test_pending_does_not_nudge(monkeypatch):
    """``pending`` is the one outcome that stays un-nudged: cleanup did not
    complete, the operation stays due, and the sweep owns re-driving it once
    it resolves -- nudging F now would be premature, not merely harmless."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: RevokeResult("pending", grant_id="g-x"))
    nudged = []
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-x"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": []}
    assert nudged == []


def test_a_nudge_failure_after_a_settled_revocation_changes_nothing(monkeypatch):
    """Best effort, exactly like the grant worker: a nudge that raises must
    never alter the batch response or retry the (already durable) revoke."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: RevokeResult("revoked", grant_id="g-intent-9"))

    def _boom(*a, **k):
        raise RuntimeError("lambda down")

    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", _boom)
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-intent-9"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": []}


def test_a_pre_claim_exception_still_reports_the_message_and_never_nudges(monkeypatch):
    """An exception escaping execute_revoke is reported (Task 17's lesson)
    and there is no RevokeResult to derive an intent from, so no nudge."""
    import src.app_github_revoke as handler

    def _boom(**kwargs):
        raise RuntimeError("dynamodb throttled")

    nudged = []
    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", _boom)
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))
    body = json.dumps({"entitlement_key": RKEY, "grant_id": "g-1"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}
    assert nudged == []


def test_a_malformed_body_never_nudges(monkeypatch):
    import src.app_github_revoke as handler

    nudged = []
    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))

    response = handler.lambda_handler(_sqs("not json at all"), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}
    assert nudged == []


def test_a_grant_that_is_not_yet_due_is_refused_before_any_operation_opens(revoke_env):
    """THE MESSAGE IS NOT THE AUTHORITY -- the durable mark is.

    Nothing else in this path checks that the grant is actually over. A
    delivery naming an unexpired, uncancelled grant would revoke it EARLY, and
    the revoke queue is reachable by anything holding SendMessage on it. With
    this guard, ``cancel_grant``'s truncation is the ONLY route to early
    revocation -- which is exactly "mark irrevocably before cleanup".

    Refused BEFORE ``begin_operation`` so a spurious delivery cannot take an
    ACTIVE entitlement's operation row hostage.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=8, nonce="n1")
    opener = _RouteOpener({})

    result = _run(env, opener, now=_aware(1))

    assert result.outcome == "pending"
    assert result.reason == "grant_not_due"
    assert opener.calls == []
    # THE OPERATION IS UNTOUCHED -- still ACTIVE, not REVOCATION_PENDING.
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.ACTIVE


def test_a_cancelled_grant_is_due_immediately_even_before_its_original_deadline(revoke_env):
    """The other side of the same guard: ``cancel_grant`` truncates
    ``expires_at`` to now, so a manual revocation passes the due check at once
    while an untouched grant with the same original deadline does not."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=8, nonce="n1")
    env.entitlements.cancel_grant(RKEY, "g-1", now=_aware(1), reason="manual_revoke")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(1))

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls


def test_a_schedule_firing_fractionally_early_still_revokes(revoke_env):
    """EventBridge may fire slightly before the deadline, and refusing over
    sub-second skew would strand the lease until a sweep found it. The due
    check carries the same ``clock_allowance_seconds`` every other deadline
    comparison in this feature uses -- pinned here because dropping the
    allowance left every other test green."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    grant = _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    # THREE SECONDS EARLY, inside the five-second allowance.
    result = _run(env, opener, now=grant.expires_at - timedelta(seconds=3))

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls


# ---------------------------------------------------------------------------
# DEPARTURE CLEANUP -- the deprovision action on the revoke worker
# ---------------------------------------------------------------------------
#
# A departure and an expiry converge on ONE cleanup implementation: the
# deprovision action CANCELS the lease (truncating expires_at to now, the
# durable mark) and then runs the ordinary revoke path. Two implementations
# would be two chances to get the restore-vs-delete decision wrong.


def test_the_deprovision_action_cancels_a_live_lease_then_cleans_it_up(revoke_env):
    """A departing employee's lease is NOT yet due, so the ordinary path would
    refuse it as ``grant_not_due``. The cancellation is what makes it due --
    marked irrevocably BEFORE any GitHub call."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=8, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(1), cancel_first=True, cancellation_reason="deprovisioned")

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls
    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is True


def test_the_cancellation_survives_a_cleanup_that_fails(revoke_env):
    """MARKED IRREVOCABLY BEFORE CLEANUP. The GitHub call fails, so the lease
    is NOT revoked -- but the cancellation stands: the grant is truncated, out
    of ``desired_direct_role``'s unexpired set, and DUE NOW in the index, so
    the sweep re-drives it. Without the mark-first ordering a failed departure
    cleanup would leave the lease running to its original deadline."""
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import desired_direct_role

    env = revoke_env
    baseline = _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=8, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): _json(403, {"message": "Forbidden"})},
        graphql=[_collaborators_page("write")],
    )

    result = _run(env, opener, now=_aware(1), cancel_first=True, cancellation_reason="deprovisioned")

    assert result.outcome == "pending"
    grants = env.entitlements.read_active_grants_for_action(RKEY)
    assert desired_direct_role(baseline, grants, _aware(1)) is None
    due = env.entitlements.find_due(DueKind.EXPIRY, now=_aware(1))
    assert [item.grant_id for item in due] == ["g-1"]
    assert env.alerts


def test_a_deprovision_for_an_already_revoked_lease_is_a_replay(revoke_env):
    """Departure and expiry can race. The grant row's ``revoked`` flag still
    decides, and no cancellation is attempted on a finished lease."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    first = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )
    assert _run(env, first, now=_aware(3)).outcome == "revoked"

    second = _RouteOpener({})
    result = _run(env, second, now=_aware(4), cancel_first=True, cancellation_reason="deprovisioned")

    assert result.outcome == "already_revoked"
    assert second.calls == []


def test_the_handler_routes_the_deprovision_action_to_a_cancelling_revoke(monkeypatch):
    """The action is read from the MESSAGE, but it can only ever select
    ``cancel_first`` -- there is no action a public SCIM event can name that
    grants, extends or uncancels anything."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    seen = {}

    def _capture(**kwargs):
        seen.update(kwargs)
        return RevokeResult("revoked", grant_id="g-1")

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", _capture)
    body = json.dumps({"action": "deprovision_github_grant", "entitlement_key": RKEY, "grant_id": "g-1"})

    handler.lambda_handler(_sqs(body), _Context())

    assert seen["cancel_first"] is True
    assert seen["cancellation_reason"] == "deprovisioned"


def test_an_expiry_delivery_never_cancels_first(monkeypatch):
    """THE DEFAULT IS THE SAFE ONE. An ordinary expiry must not be able to
    truncate a lease -- the deadline is the authority there, and cancelling
    would let a replayed expiry message end a DIFFERENT, still-valid lease
    early."""
    import src.app_github_revoke as handler
    from src.github_jit.revoke import RevokeResult

    seen = {}

    def _capture(**kwargs):
        seen.update(kwargs)
        return RevokeResult("revoked", grant_id="g-1")

    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", _capture)
    body = json.dumps({"action": "expire_github_grant", "entitlement_key": RKEY, "grant_id": "g-1"})

    handler.lambda_handler(_sqs(body), _Context())

    assert seen["cancel_first"] is False


def test_an_unknown_action_is_refused_rather_than_defaulting_to_cleanup(monkeypatch):
    """A message naming an action this worker does not implement is reported,
    not silently treated as an expiry."""
    import src.app_github_revoke as handler

    called = []
    monkeypatch.setattr(handler, "_build_clients", dict)
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: called.append(kwargs))
    body = json.dumps({"action": "grant_github_admin", "entitlement_key": RKEY, "grant_id": "g-1"})

    response = handler.lambda_handler(_sqs(body), _Context())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m0"}]}
    assert called == []


def test_two_overdue_siblings_both_reach_a_clean_end(revoke_env):
    """THE SWEEP CATCH-UP CASE, and it is not exotic: a deprovision cancels
    BOTH leases at once, and any backlog produces it too.

    Both grants are overdue. The first delivery deletes (target is None, the
    baseline is ABSENT). The second then finds the live state ALREADY at its
    target -- because one user has ONE direct role, so the first DELETE
    removed this grant's GitHub effect too.

    That must be recognised as "nothing left to do" rather than as drift. If
    the target check sits BELOW the drift check, the second lease is refused
    forever, re-drives to the same answer, and stays unrevoked while its
    access is in fact already gone.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-admin", role="admin", expires_in_hours=1, nonce="n1")
    _land(env.entitlements, grant_id="g-write", role="write", expires_in_hours=2, nonce="n2")

    first = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("admin"), _collaborators_page(None)],
    )
    assert _run(env, first, grant_id="g-admin", now=_aware(3)).outcome == "revoked"

    second = _RouteOpener({**_user_route()}, graphql=[_collaborators_page(None)])
    result = _run(env, second, grant_id="g-write", now=_aware(3))

    assert result.outcome == "revoked"
    assert result.reason == "already_at_target"
    # NOTHING WAS WRITTEN, and nothing was ALERTED -- this is a clean end, not
    # a stuck cleanup an operator has to look at.
    assert not [call for call in second.calls if call.startswith(("PUT", "DELETE"))]
    assert env.alerts == []
    revoked = {g.grant_id: g.revoked for g in env.entitlements.read_active_grants_for_action(RKEY)}
    assert revoked == {"g-admin": True, "g-write": True}


def test_a_refusal_before_any_call_records_not_attempted_not_unknown(revoke_env):
    """TASK 3'S CRITICAL 1, FROM THE STUCK-CLEANUP SIDE.

    ``NOT_ATTEMPTED`` and ``UNKNOWN`` are deliberately distinct: the first
    means no provider call happened AT ALL, the second that one was made and
    its result is ambiguous. Recording UNKNOWN for a refusal that never
    reached GitHub would tell Task 19 to quarantine a mutation that provably
    never occurred.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.UNKNOWN, reason="transport_failure")
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[])

    assert _run(env, opener, now=_aware(3)).reason == "baseline_unresolved"

    operation = env.entitlements.read_operation_for_action(RKEY)
    assert operation.outcome is ProviderOutcome.NOT_ATTEMPTED
    assert operation.manual_review is True


def test_an_ambiguous_post_write_state_records_unknown(revoke_env):
    """The other half: the DELETE went out and its effect is not established,
    so the outcome IS ambiguous and Task 19 must treat it as such."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _json(500, {"message": "boom"})],
    )

    assert _run(env, opener, now=_aware(3)).reason == "verification_unresolved"

    assert env.entitlements.read_operation_for_action(RKEY).outcome is ProviderOutcome.UNKNOWN


def test_a_stuck_revocation_can_actually_be_re_driven(revoke_env):
    """WITHOUT THIS, "STAYS PENDING FOR THE SWEEP" IS AN EMPTY PROMISE.

    A pending revocation is ACKed, so its SQS message is gone. The operation
    is left REVOCATION_PENDING with ``manual_review`` and NO LEASE. Every
    later delivery then hits one of two dead ends:

      * the SAME deterministic nonce -> ``begin_operation`` replays ->
        ``redelivery_observed``;
      * a DIFFERENT nonce -> REVOCATION_PENDING is an in-flight state ->
        ``operation_in_flight``.

    Task 19 would have no entry point at all, and no role holds DeleteItem to
    clear the nonce marker. So a replay onto a PROVABLY ABANDONED attempt --
    manual_review set AND no lease owner -- resumes instead of observing.

    A live concurrent worker still HOLDS its lease, so it is not resumable and
    the serialization this feature depends on is untouched.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")

    stuck = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _json(500, {"message": "boom"})],
    )
    assert _run(env, stuck, now=_aware(3)).reason == "verification_unresolved"

    # THE RE-DRIVE. The direct role is in fact already gone (the DELETE did
    # land); only the verification read had failed.
    retry = _RouteOpener({**_user_route()}, graphql=[_collaborators_page(None)])
    result = _run(env, retry, now=_aware(4))

    assert result.outcome == "revoked"
    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is True


def test_a_fresh_in_flight_operation_without_a_lease_is_not_resumed(revoke_env):
    """ISOLATES THE ``manual_review`` CONJUNCT.

    An operation can be REVOCATION_PENDING with no lease WITHOUT any attempt
    having given up -- ``begin_operation`` writes no lease when the caller
    passes none. Resuming on "no lease" alone would treat a freshly-claimed
    operation as abandoned. ``manual_review`` is the fact that distinguishes
    "a previous attempt reached a verdict and stopped" from "nobody has run
    yet", and only the pair is evidence of abandonment.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
    )
    opener = _RouteOpener({})

    result = _run(env, opener, now=_aware(3))

    assert result.reason == "redelivery_observed"
    assert opener.calls == []
    # NO LEASE EXISTED, so there is no holder to disturb and this row DOES
    # take the flag-and-alert path -- the split is on lease liveness, not on
    # the refusal. What must never appear is a lease this delivery invented.
    after = _operation_row(env.entitlements)
    assert after["manual_review"] is True
    assert "lease_owner" not in after
    assert env.alerts


def test_an_abandoned_attempt_that_still_holds_a_lease_is_not_resumed(revoke_env):
    """ISOLATES THE ``lease_owner`` CONJUNCT.

    ``manual_review`` alone is not enough: a worker can flag review and STILL
    be running (the flag is written before the verdict is returned, and the
    invocation continues). Resuming on the flag alone would put a second
    worker onto a lease a live one is still cleaning up -- the exact
    double-execution the nonce exists to prevent.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-live",
        lease_expires_at=_aware(3.01),
    )
    current = env.entitlements.read_operation_for_action(RKEY)
    env.entitlements.advance_generation(
        RKEY,
        operation_id=current.operation_id,
        expected_generation=current.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=_aware(3),
        manual_review=True,
        lease_owner="worker-live",
        lease_expires_at=_aware(3.01),
    )
    opener = _RouteOpener({})

    before = _operation_row(env.entitlements)
    result = _run(env, opener, now=_aware(3))

    assert result.reason == "redelivery_observed"
    assert opener.calls == []
    # THE LIVE LEASE SURVIVES, byte for byte.
    assert _operation_row(env.entitlements) == before


def test_a_worker_still_holding_its_lease_is_not_resumed(revoke_env):
    """THE OTHER SIDE OF THE SAME CONDITION. A live worker holds a lease, so a
    concurrent delivery must still observe rather than act -- two workers
    cleaning up one lease is exactly what the nonce exists to prevent."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-live",
        lease_expires_at=_aware(3.01),
    )
    opener = _RouteOpener({})

    before = _operation_row(env.entitlements)
    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "redelivery_observed"
    assert opener.calls == []
    # THE LIVE LEASE SURVIVES, byte for byte.
    assert _operation_row(env.entitlements) == before


def test_an_invitation_only_entitlement_is_refused_because_no_grant_exists(revoke_env):
    """INVITATION CLEANUP IS NOT THIS MODULE'S, AND THE BRIEF LISTED IT.

    Task 17 leaves an invitation as GRANT_PENDING + ``manual_review`` with NO
    managed grant row -- so no expiry schedule and no revoke delivery ever
    names it, and its cancellation happens inline in the grant path (with
    ``invitation-*`` evidence rows on the AUTHORITY table recording whether it
    succeeded).

    This test proves the structural claim rather than asserting it in prose:
    even handed such an entitlement directly, this worker finds no grant to
    revoke and touches GitHub not at all. It cannot cancel an invitation, and
    it cannot mistake one for a lease.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_inv",
        nonce="inv-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
    )
    opener = _RouteOpener({})

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "grant_not_found"
    assert opener.calls == []
    # AND THE INVITATION'S OWN OPERATION IS UNTOUCHED -- still GRANT_PENDING
    # for Task 19, not converted into a revocation.
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.GRANT_PENDING


def test_a_crashed_worker_leaves_a_resumable_operation_not_a_silent_dead_end(revoke_env):
    """REVIEW IMPORTANT 1. THE CRASH WINDOW THE RESUMABLE PREDICATE MISSED.

    A worker that dies AFTER ``begin_operation`` but BEFORE any verdict leaves
    the operation REVOCATION_PENDING with ``manual_review`` STILL FALSE and a
    ``lease_owner`` nothing ever clears. The redelivery then took the
    not-resumable branch and returned ``redelivery_observed`` DIRECTLY --
    bypassing ``_pending``, so no review flag and NO OPERATOR ALERT. The
    delivery is ACKed and the message is gone.

    That is the worst shape in this module: managed access lingering past
    expiry with nothing anywhere pointing at it. ``manual_review`` cannot be
    the only evidence of abandonment, because a crash never gets to set it.

    ``lease_expires_at`` is what distinguishes a dead holder from a live one,
    and until this fix it was WRITTEN on every claim and never once READ.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    # THE CRASH: the operation is claimed with a lease and the worker dies.
    # No manual_review, no verdict, nothing released.
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-crashed",
        lease_expires_at=_aware(3.01),
    )

    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )
    # WELL PAST the dead worker's deadline.
    result = _run(env, opener, now=_aware(4))

    assert result.outcome == "revoked"
    assert _delete_route() in opener.calls
    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is True


def test_a_redelivery_that_cannot_be_resumed_alerts_rather_than_vanishing(revoke_env):
    """THE OTHER HALF OF IMPORTANT 1. Whatever stays un-resumable must not
    also be un-alerted.

    A live worker's lease is still in the future, so this redelivery correctly
    declines to act -- but it must leave an operator signal rather than
    returning silently and being ACKed. ``redelivery_observed`` previously
    returned before ``_pending`` and produced neither.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-live",
        lease_expires_at=_aware(9),
    )
    opener = _RouteOpener({})

    before = _operation_row(env.entitlements)
    result = _run(env, opener, now=_aware(4))

    assert result.reason == "redelivery_observed"
    assert opener.calls == []
    # THE SIGNAL. A live holder is not an emergency, but a delivery that is
    # ACKed while access is still live must be visible somewhere. The REASON
    # is asserted, not merely truthiness -- an alert for the wrong condition
    # would satisfy a bare ``assert env.alerts``.
    assert [alert["reason"] for alert in env.alerts] == ["redelivery_observed"]
    # AND THE LIVE LEASE SURVIVES. Asserting only "no GitHub call happened"
    # is an assertion that nothing went wrong; it does not prove the row was
    # left intact, and a stripped lease here is what lets the NEXT delivery
    # write to GitHub alongside the live worker.
    assert _operation_row(env.entitlements) == before


def _operation_row(entitlements):
    """The RAW operation item, so a test can prove a row was not touched.

    Reading through ``read_operation_for_action`` would hide exactly the
    attributes at issue here -- a stripped lease deserializes to ``None``
    just as an absent one does.
    """
    return entitlements._table.get_item(Key={"pk": f"ENT#{RKEY}", "sk": "OPERATION"}, ConsistentRead=True)["Item"]


def test_a_redelivery_against_a_LIVE_lease_leaves_the_row_byte_identical(revoke_env):
    """THE REGRESSION FIX-ROUND-1 INTRODUCED, AND THE BLIND SPOT THAT HID IT.

    Routing the non-resumable path through ``_pending`` made it call
    ``_flag_for_review`` -> ``advance_generation`` with NO lease argument,
    which takes the store's "no lease held" branch and REMOVEs
    ``lease_owner``/``lease_expires_at`` while bumping the generation. Against
    a redelivery arriving while a worker is STILL ALIVE, that strips a live
    lease -- and the NEXT delivery then matches the gave-up signature and
    executes GitHub writes alongside that worker. Precisely the
    double-execution the nonce exists to prevent.

    THE BLIND SPOT MATTERS MORE THAN THE BUG. Every live-lease test asserted
    only ``opener.calls == []``. "No GitHub call happened" is an assertion
    that nothing went wrong; it does not prove the ROW was left intact. So
    this asserts the operation item is UNCHANGED, attribute for attribute.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-live",
        lease_expires_at=_aware(9),
    )
    before = _operation_row(env.entitlements)

    opener = _RouteOpener({})
    result = _run(env, opener, now=_aware(4))

    assert result.reason == "redelivery_observed"
    assert opener.calls == []
    # THE OPERATOR STILL LEARNS ABOUT IT -- visibility was the point of
    # routing this path anywhere at all.
    assert [alert["reason"] for alert in env.alerts] == ["redelivery_observed"]
    # AND NOTHING WAS WRITTEN. Byte-identical, not merely "lease still set":
    # a generation bump alone would fence the live worker's own settle.
    assert _operation_row(env.entitlements) == before


def test_a_live_worker_can_still_finish_after_a_redelivery_observed_it(revoke_env):
    """THE CONSEQUENCE, END TO END. The row surviving intact is only
    interesting because it means the live worker is still able to complete.

    A second delivery arrives mid-flight and observes. The original worker
    then settles -- and must NOT be fenced out by a generation its observer
    bumped, nor find its lease gone and its work redone by a third party.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    begun = env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
        lease_owner="worker-live",
        lease_expires_at=_aware(9),
    )

    _run(env, _RouteOpener({}), now=_aware(4))

    # THE LIVE WORKER'S OWN SETTLE, fenced on the generation it holds.
    env.entitlements.revoke_grant(
        RKEY,
        "g-1",
        expected_generation=begun.operation.generation,
        now=_aware(4),
        resolve_to=OperationLifecycleState.EXPIRED,
    )

    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is True
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.EXPIRED


def test_losing_a_resume_race_reports_a_distinct_reason_from_observing_a_live_lease(revoke_env):
    """ONE REASON STRING WITH TWO ALERTING BEHAVIOURS IS A DEBUGGING TRAP.

    Both conditions decline to act, but they are opposites: observing a LIVE
    lease means a worker is already on it and the delivery is redundant, while
    losing a RESUME RACE means an abandoned attempt is being picked up by
    someone else right now. An operator reading one shared reason could not
    tell which -- and only the first alerts.
    """
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    # An ABANDONED attempt: flagged, lease released. Resumable.
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_revoke-g-1",
        nonce="revoke-g-1",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=_aware(3),
    )
    current = env.entitlements.read_operation_for_action(RKEY)
    env.entitlements.advance_generation(
        RKEY,
        operation_id=current.operation_id,
        expected_generation=current.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=_aware(3),
        manual_review=True,
    )

    # THE RACE: a competitor advances the generation between this worker's
    # read and its own re-take, so the fenced write loses.
    raced = env.entitlements.read_operation_for_action(RKEY)
    original_advance = env.entitlements.advance_generation
    calls = {"n": 0}

    def _steal(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            original_advance(
                RKEY,
                operation_id=raced.operation_id,
                expected_generation=raced.generation,
                state=OperationLifecycleState.REVOCATION_PENDING,
                outcome=ProviderOutcome.UNKNOWN,
                now=_aware(3),
                manual_review=True,
            )
        return original_advance(*args, **kwargs)

    env.entitlements.advance_generation = _steal
    opener = _RouteOpener({})

    result = _run(env, opener, now=_aware(4))

    assert result.reason == "resume_race_lost"
    assert opener.calls == []
    # NO ALERT: the race WINNER is running, so nothing is stuck.
    assert env.alerts == []


# ---------------------------------------------------------------------------
# TASK 19. CONVERGING AN ADOPTED GRANT -- the end of the uncertain-call story
# ---------------------------------------------------------------------------
#
# THE CLAIM UNDER TEST, stated so it cannot be quietly weakened: when a grant
# worker dies mid-PUT, the reconciliation sweep adopts the grant its uncertain
# call may have created, and THIS MODULE converges it with no code written for
# that case. Every earlier Task 19 test stops at "the sweep enqueued the right
# message"; a message nobody can process is not convergence, and asserting on
# the message alone would pass against a revoke lane that refuses it.
#
# Both real outcomes are exercised, because they take DIFFERENT branches:
# the late write landed (restore/delete runs) and it never landed
# (``already_at_target`` settles without touching GitHub).


def _adopt_uncertain_grant(entitlements, *, role="write", grant_id="g-uncertain", now=NOW):
    """Drive the store exactly as a dying grant worker plus one sweep pass
    would: claim, announce the call, then hand off with adoption."""
    begun = entitlements.begin_operation(
        RKEY,
        operation_id="op_nonce-u",
        nonce="nonce-u",
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-dead",
        lease_expires_at=now + timedelta(seconds=30),
    )
    announced = entitlements.record_call_in_flight(
        RKEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id=grant_id,
        role=role,
        now=now,
        lease_owner="worker-dead",
        lease_expires_at=now + timedelta(seconds=30),
    )
    dead = now + timedelta(minutes=5)
    entitlements.hand_off_to_revocation(
        RKEY,
        grant_id=grant_id,
        expected_generation=announced.generation,
        now=dead,
        quarantine_until=dead + timedelta(seconds=180),
        owner="reconcile:sweep-1",
        adopt_role=role,
    )
    # PAST THE QUARANTINE: the window has closed, so the lease is dead and
    # the operation is resumable -- the state the sweep enqueues from.
    return dead + timedelta(seconds=181)


def test_a_late_write_that_DID_land_is_removed_by_the_ordinary_revoke_path(revoke_env):
    """The uncertain PUT actually applied. The pre-write read sees the
    granted role -- which is exactly ``expected_live`` for the adopted grant
    -- so the ordinary proven-absence DELETE runs and is verified."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    after_quarantine = _adopt_uncertain_grant(env.entitlements)

    opener = _RouteOpener(
        {**_user_route(), _delete_route(): _json(204, {})},
        # 1. pre-write read: the late write DID land, so the user holds it.
        # 2. post-write verification: it is gone.
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, grant_id="g-uncertain", now=after_quarantine)

    assert result.outcome == "revoked", (
        f"the adopted grant could not be converged by the ordinary revoke path: {result.reason}"
    )
    assert _delete_route() in opener.calls, "the late write was left in place"

    raw = env.entitlements._client.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{RKEY}"}, "sk": {"S": "GRANT#g-uncertain"}},
        ConsistentRead=True,
    )["Item"]
    assert raw["revoked"] == {"BOOL": True}
    # PROVENANCE SURVIVES THE CONVERGENCE. The resume path resets the
    # operation's outcome to NOT_ATTEMPTED, so this attribute is the only
    # remaining record that the access it describes may never have existed.
    assert raw["adopted_from_uncertain_call"] == {"BOOL": True}

    operation = env.entitlements.read_operation_for_action(RKEY)
    assert operation.state is OperationLifecycleState.EXPIRED
    assert operation.lease_owner is None


def test_a_late_write_that_NEVER_landed_settles_without_touching_github(revoke_env):
    """The other real outcome, and it must NOT produce a write. The adopted
    grant's target is the ABSENT baseline, the pre-read already shows absent,
    so ``already_at_target`` settles it -- a DELETE here would be a mutation
    justified by nothing, against a user who may hold inherited access."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    after_quarantine = _adopt_uncertain_grant(env.entitlements)

    opener = _RouteOpener(
        {**_user_route()},
        graphql=[_collaborators_page(None)],
    )

    result = _run(env, opener, grant_id="g-uncertain", now=after_quarantine)

    assert result.outcome == "revoked"
    assert result.reason == "already_at_target"
    assert _delete_route() not in opener.calls, "a call that provably never landed produced a DELETE anyway"
    assert _put_route() not in opener.calls
    assert env.entitlements.read_operation_for_action(RKEY).state is OperationLifecycleState.EXPIRED


def test_converging_an_adopted_grant_never_marks_the_entitlement_ACTIVE(revoke_env):
    """ "Repeated late changes continue cleanup, do not reopen an expired
    lease." An adopted grant is already past its deadline, so no survivor can
    exist and the settle must go terminal -- never back to ACTIVE, which
    would re-admit the access under a fresh deadline."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    after_quarantine = _adopt_uncertain_grant(env.entitlements)

    opener = _RouteOpener(
        {**_user_route(), _delete_route(): _json(204, {})},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )
    _run(env, opener, grant_id="g-uncertain", now=after_quarantine)

    raw = env.entitlements._client.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{RKEY}"}, "sk": {"S": "OPERATION"}},
        ConsistentRead=True,
    )["Item"]
    assert raw["state"] == {"S": "expired"}
    # The lease and its due row are GONE, read raw: an absent attribute and a
    # REMOVEd one both deserialize to None, so only this distinguishes
    # "released" from "never set".
    assert "lease_owner" not in raw
    assert "due_at" not in raw


def test_pre_write_drift_during_cleanup_suspends_new_grants_but_not_cleanup(revoke_env):
    """TASK 19. The REVOKE lane's half of spec section 6's "suspend new
    grants for the entitlement and enter urgent manual reconciliation".

    Drift found during cleanup was already refused; refusing is not
    suspending. Without the freeze, a new grant lands happily on an
    entitlement whose live role nobody can explain -- and the grant lane's own
    pre-write check compares against the STORED baseline, which the drift has
    made wrong, so it may not catch it either.

    AND THE CONJUNCT: cleanup itself must stay re-drivable. Freezing
    revocations would strand exactly the access the drift makes worrying.
    """
    from src.github_jit.entitlement_store import EntitlementFrozen

    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")

    opener = _RouteOpener(
        {**_user_route()},
        # Expected live role is "write"; somebody made it admin by hand.
        graphql=[_collaborators_page("admin")],
    )
    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "pre_write_state_drifted"
    assert _put_route() not in opener.calls
    assert _delete_route() not in opener.calls

    operation = env.entitlements.read_operation_for_action(RKEY)
    assert operation.frozen is True, "the unexplained drift did not suspend new grants"

    # THE CLEANUP IS STILL RE-DRIVABLE: revocation-pending, with its
    # due-index entry intact, so the sweep re-finds it.
    assert operation.state is OperationLifecycleState.REVOCATION_PENDING

    # NEW GRANTS ARE REFUSED *AS FROZEN*, and the resolution below is what
    # makes that assertion mean anything: while the revocation is still in
    # flight, EVERY new operation is refused on serialization grounds, so a
    # ``pytest.raises`` here would pass whether or not the freeze existed.
    # The cleanup is settled first, leaving the freeze as the ONLY remaining
    # reason to refuse.
    env.entitlements.advance_generation(
        RKEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=_aware(4),
    )

    with pytest.raises(EntitlementFrozen, match="frozen"):
        env.entitlements.begin_operation(
            RKEY,
            operation_id="op_n2",
            nonce="n2",
            state=OperationLifecycleState.GRANT_PENDING,
            now=_aware(4),
            lease_owner="w2",
            lease_expires_at=_aware(5),
        )


class TestTheDefaultRevokeAlertPostsToSlack:
    """Log FIRST (the alarm's metric filter keys on that line), Slack SECOND,
    and a Slack failure never escapes -- the log line is the guaranteed channel."""

    FIELDS = {"entitlement_key": "81000001/840000002/850000002", "grant_id": "g-1", "reason": "retries_exhausted"}
    CONFIG = "src.services.ops_notify.get_config_value"

    def _config(self, key):
        return {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key]

    def test_it_logs_the_alarm_line_before_posting(self, caplog, monkeypatch):
        from src.github_jit import revoke

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        seen_before_post = []
        client = MagicMock()

        def post(*, channel, text):
            seen_before_post.append("github_jit.revoke.cleanup_alert" in caplog.text)

        client.chat_postMessage.side_effect = post
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.slack_client.get_slack_client", return_value=client),
            patch(self.CONFIG, side_effect=self._config),
        ):
            revoke._default_alert(**self.FIELDS)

        assert seen_before_post == [True, True], "Slack was posted before the alarm log line existed"
        assert "entitlement_key=81000001/840000002/850000002 grant_id=g-1 reason=retries_exhausted" in caplog.text
        texts = {c.kwargs["channel"]: c.kwargs["text"] for c in client.chat_postMessage.call_args_list}
        assert "Managed access may still be live" in texts["C_OPS"]
        assert "840000002" not in texts["C_OPS"]
        assert "grant_id=g-1" in texts["U_ADMIN"] and "reason=retries_exhausted" in texts["U_ADMIN"]

    def test_a_notifier_exception_is_logged_and_never_escapes(self, caplog, monkeypatch):
        from src.github_jit import revoke

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.slack_client.get_slack_client", side_effect=RuntimeError("boundary down secret-token")),
        ):
            revoke._default_alert(**self.FIELDS)
        assert "github_jit.revoke.cleanup_alert" in caplog.text
        assert "github_jit.revoke.ops_slack_failed" in caplog.text
        assert "RuntimeError" in caplog.text
        assert "secret-token" not in caplog.text

    def test_a_false_notifier_result_is_logged(self, caplog, monkeypatch):
        from src.github_jit import revoke

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        with (
            caplog.at_level(logging.ERROR),
            patch("src.services.slack_client.get_slack_client", return_value=MagicMock()),
            patch(self.CONFIG, side_effect=lambda key: {"ops_channel": None, "admin_users": []}[key]),
        ):
            revoke._default_alert(**self.FIELDS)
        assert "github_jit.revoke.ops_slack_failed" in caplog.text

    def test_a_missing_gateway_variable_fails_at_alert_time_without_a_token_fallback(self, caplog, monkeypatch):
        from src.github_jit import revoke

        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "test-fn")
        monkeypatch.delenv("SLACK_GATEWAY_FUNCTION_NAME", raising=False)
        with caplog.at_level(logging.ERROR), patch("src.services.slack_client._get_ssm_secret") as ssm:
            revoke._default_alert(**self.FIELDS)
        ssm.assert_not_called()
        assert "github_jit.revoke.cleanup_alert" in caplog.text
        assert "ops_slack_failed" in caplog.text and "KeyError" in caplog.text




def _handler_env(monkeypatch):
    for name, value in {
        "AWS_REGION": "us-east-1",
        "GITHUB_REVOKE_BROKER_FUNCTION_NAME": "cloud-access-bot-github-broker-revoke",
        "GITHUB_ORGANIZATIONS": f"{ORG_ID}:{ORG_LOGIN}",
    }.items():
        monkeypatch.setenv(name, value)


def _scheduler_payload(**overrides) -> str:
    """The message EventBridge Scheduler delivers, built from the fields
    ``scheduling._create_and_verify`` actually puts in ``Input``."""
    payload = {
        "schema_version": 1,
        "action": "expire_github_grant",
        "organization_id": ORG_ID,
        "intent_id": "gh_" + "ab" * 16,
        "entitlement_key": RKEY,
        "grant_id": "g-1",
        "authorization_generation": 1,
        "expires_at": _aware(2).isoformat(),
    }
    payload.update(overrides)
    return json.dumps(payload, sort_keys=True)


def test_the_real_handler_wiring_supplies_every_required_parameter_of_execute_revoke(monkeypatch):
    """Not a stub of ``execute_revoke`` and not a substituted
    ``_build_clients``: the REAL clients plus whatever the handler passes are
    bound against the REAL signature, which raises ``TypeError`` for any
    required parameter nobody supplies."""
    import inspect

    import src.app_github_revoke as handler

    _handler_env(monkeypatch)
    real_signature = inspect.signature(handler.execute_revoke)
    captured: list[dict] = []
    monkeypatch.setattr(handler, "execute_revoke", lambda **kwargs: captured.append(kwargs) or MagicMock())

    response = handler.lambda_handler(_sqs(_scheduler_payload()), _Context())

    assert response == {"batchItemFailures": []}
    assert len(captured) == 1
    real_signature.bind(**captured[0])  # TypeError: missing a required keyword-only argument


@pytest.fixture
def handler_env(revoke_env, monkeypatch):
    """The REAL handler and the REAL ``_build_clients``; only the process
    boundaries are replaced: the broker invoke (``lambda_client``) and the
    HTTP layer. ``execute_revoke`` runs unstubbed."""
    import src.app_github_revoke as handler
    from src.github_jit.client import GitHubApiClient

    _handler_env(monkeypatch)
    real_build_clients = handler._build_clients

    def build_clients():
        clients = real_build_clients()
        clients["lambda_client"] = revoke_env.lambda_client
        return clients

    monkeypatch.setattr(handler, "_build_clients", build_clients)

    class _Http:
        opener = None

    monkeypatch.setattr(GitHubApiClient, "_build_default_opener", lambda self: _Http.opener)
    revoke_env.handler = handler
    revoke_env.http = _Http
    return revoke_env


def test_a_production_shaped_expiry_message_reaches_the_delete_through_the_real_handler(handler_env):
    env = handler_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.http.opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    response = env.handler.lambda_handler(_sqs(_scheduler_payload()), _Context())

    assert response == {"batchItemFailures": []}
    assert _delete_route() in env.http.opener.calls
    (stored,) = env.entitlements.read_active_grants_for_action(RKEY)
    assert stored.revoked is True


def test_a_renamed_repository_is_addressed_by_its_current_name(revoke_env):
    """Resolved by id, so a rename since grant time changes nothing: the
    write goes to the CURRENT name."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    renamed = f"DELETE /repos/{ORG_LOGIN}/payments-v2/collaborators/{GH_LOGIN}"
    opener = _RouteOpener(
        {**_user_route(), _repo_by_id_route(): _repo_by_id_payload(name="payments-v2"), renamed: (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"
    assert renamed in opener.calls
    assert _delete_route() not in opener.calls


@pytest.mark.parametrize(
    "response",
    [
        _json(404, {"message": "Not Found"}),
        _json(500, {"message": "boom"}),
        _repo_by_id_payload(id=424242),
        _repo_by_id_payload(owner={"id": 31337, "login": "someone-else"}),
        _repo_by_id_payload(owner=None),
        _repo_by_id_payload(name=""),
        _repo_by_id_payload(name="../../orgs/acme"),
        _repo_by_id_payload(name="."),
        _repo_by_id_payload(name=".."),
        _repo_by_id_payload(node_id=None),
        _repo_by_id_payload(owner={"id": int(ORG_ID), "login": "someone-else"}),
        _repo_by_id_payload(owner={"id": int(ORG_ID)}),
        _json(200, ["not", "an", "object"]),
    ],
    ids=[
        "404",
        "5xx",
        "other_repository_id",
        "other_organization",
        "no_owner",
        "empty_name",
        "path_traversal_name",
        "dot_name",
        "dotdot_name",
        "no_node_id",
        "other_owner_login",
        "no_owner_login",
        "not_an_object",
    ],
)
def test_a_repository_that_cannot_be_resolved_and_validated_is_pending_and_writes_nothing(revoke_env, response):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route(), _repo_by_id_route(): response}, graphql=[])

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "repository_unresolvable"
    assert not [call for call in opener.calls if call.startswith(("DELETE", "PUT"))]
    assert env.alerts


@pytest.mark.parametrize(
    ("response", "check"),
    [
        (_repo_by_id_payload(id=424242), "id"),
        (_repo_by_id_payload(owner={"id": 31337, "login": ORG_LOGIN}), "owner"),
        (_repo_by_id_payload(owner={"id": int(ORG_ID), "login": "someone-else"}), "owner_login"),
        (_repo_by_id_payload(node_id=None), "node_id"),
        (_repo_by_id_payload(name=".."), "name"),
    ],
    ids=["id", "owner", "owner_login", "node_id", "name"],
)
def test_a_failed_repository_binding_names_the_check_that_failed(revoke_env, caplog, response, check):
    """``repository_unresolvable`` alone does not say whether the id, the
    owner, the owner login, the node id or the name was wrong. The log names
    the check and carries nothing from the response."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route(), _repo_by_id_route(): response}, graphql=[])

    with caplog.at_level(logging.ERROR, logger="src.github_jit.revoke"):
        result = _run(env, opener, now=_aware(3))

    assert result.reason == "repository_unresolvable"
    lines = [r.getMessage() for r in caplog.records if "repository_binding_failed" in r.getMessage()]
    assert lines == [f"github_jit.revoke.repository_binding_failed check={check} entitlement_key={RKEY}"]


def test_the_owner_login_comparison_is_case_insensitive(revoke_env):
    """GitHub logins are case-insensitive, so a differently cased login is
    the same organization and must not strand a revocation."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {
            **_user_route(),
            _repo_by_id_route(): _repo_by_id_payload(owner={"id": int(ORG_ID), "login": ORG_LOGIN.upper()}),
            _delete_route(): (204, b""),
        },
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(3))

    assert result.outcome == "revoked"


# -- THE ORG LOGIN COMES FROM CONFIG, PER KEY ---------------------------------

PLAY_ORG_ID = "100000002"
PLAY_ORG_LOGIN = "acme-playground"
BOTH_ORGS = {ORG_ID: ORG_LOGIN, PLAY_ORG_ID: PLAY_ORG_LOGIN}


@pytest.fixture
def playground_key(monkeypatch):
    """Re-point the module's org constants at the playground, so the shared
    helpers (_land, _user_route, the route builders) address its key."""
    import sys

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ORG_ID", PLAY_ORG_ID)
    monkeypatch.setattr(module, "ORG_LOGIN", PLAY_ORG_LOGIN)
    monkeypatch.setattr(module, "RKEY", f"{PLAY_ORG_ID}/{REPO_ID}/{GH_USER_ID}")


def test_the_revoke_uses_the_keys_org_login(revoke_env, playground_key):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _collaborators_page(None)],
    )

    result = _run(env, opener, now=_aware(3), organization_logins=BOTH_ORGS)

    assert result.outcome == "revoked"
    assert f"DELETE /repos/{PLAY_ORG_LOGIN}/{REPO_NAME}/collaborators/{GH_LOGIN}" in opener.calls
    assert not any("/repos/acme/" in call for call in opener.calls)


def test_a_revoke_for_an_unconfigured_org_stays_pending(revoke_env, playground_key):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({}, graphql=[])

    result = _run(env, opener, now=_aware(3), organization_logins={"5550001": "acme"})

    assert result.outcome == "pending"
    assert result.reason == "organization_not_configured"
    operation = env.entitlements.read_operation_for_action(RKEY)
    assert operation.state is OperationLifecycleState.REVOCATION_PENDING
    assert operation.manual_review is True
    assert env.lambda_client.invocations == [], "no token may be minted for an unconfigured org"
    assert opener.calls == []
    assert env.alerts


def test_the_revoke_owner_login_check_is_per_org(revoke_env, playground_key, caplog):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {
            **_user_route(),
            _repo_by_id_route(): _repo_by_id_payload(owner={"id": int(PLAY_ORG_ID), "login": "acmesecurity"}),
        },
        graphql=[],
    )

    with caplog.at_level(logging.ERROR, logger="src.github_jit.revoke"):
        result = _run(env, opener, now=_aware(3), organization_logins=BOTH_ORGS)

    assert result.reason == "repository_unresolvable"
    lines = [r.getMessage() for r in caplog.records if "repository_binding_failed" in r.getMessage()]
    assert lines == [f"github_jit.revoke.repository_binding_failed check=owner_login entitlement_key={RKEY}"]


# -- DIAGNOSTICS: WHY an unreadable state refused ---------------------------
#
# 2026-10-08: every live revoke returned ``pre_write_state_unknown`` with no
# log naming the cause (an empty ``permissionSources`` from an under-scoped
# token). The reason code is now on the line; reason only, no payloads.


def _empty_sources_page():
    return _json(
        200,
        {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [
                            {
                                "permission": "WRITE",
                                "permissionSources": [],
                                "node": {"id": "U_1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
                            }
                        ],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        },
    )


def test_pre_write_state_unknown_logs_the_baseline_reason_and_still_refuses_to_delete(revoke_env, caplog):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener({**_user_route()}, graphql=[_empty_sources_page()])

    with caplog.at_level(logging.WARNING, logger="src.github_jit.revoke"):
        result = _run(env, opener, now=_aware(3))

    assert result.reason == "pre_write_state_unknown"
    assert _delete_route() not in opener.calls, "an UNKNOWN baseline must never delete"
    lines = [r.getMessage() for r in caplog.records if "revoke.pre_write_state_unknown" in r.getMessage()]
    assert lines == [
        f"github_jit.revoke.pre_write_state_unknown entitlement_key={RKEY} reason=permission_sources_empty"
    ]


def test_verification_unresolved_logs_the_baseline_reason(revoke_env, caplog):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    opener = _RouteOpener(
        {**_user_route(), _delete_route(): (204, b"")},
        graphql=[_collaborators_page("write"), _empty_sources_page()],
    )

    with caplog.at_level(logging.WARNING, logger="src.github_jit.revoke"):
        result = _run(env, opener, now=_aware(3))

    assert result.reason == "verification_unresolved"
    lines = [r.getMessage() for r in caplog.records if "revoke.verification_unresolved" in r.getMessage()]
    assert lines == [
        f"github_jit.revoke.verification_unresolved entitlement_key={RKEY} reason=permission_sources_empty"
    ]


def test_a_revoke_blocked_by_a_stale_grant_row_logs_the_token(revoke_env, caplog):
    """The access-past-expiry path: a stranded lease-less GRANT_PENDING row on
    the entitlement refuses the expiry revoke of an overdue, still-live grant
    on every delivery. The refusal is unchanged; the ERROR token is new."""
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_n_stranded",
        nonce="stranded",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW + timedelta(minutes=1),
    )
    opener = _RouteOpener({})

    with caplog.at_level(logging.WARNING, logger="src.github_jit.revoke"):
        result = _run(env, opener, now=_aware(3))

    assert result.outcome == "pending"
    assert result.reason == "operation_in_flight"
    assert opener.calls == []
    (record,) = [r for r in caplog.records if "github_jit.revoke.blocked_by_stale_operation" in r.getMessage()]
    assert record.levelno == logging.ERROR
    assert f"entitlement_key={RKEY}" in record.getMessage()
    assert "blocking_operation_id=op_n_stranded" in record.getMessage()


def test_a_revoke_behind_a_live_lease_does_not_alert(revoke_env, caplog):
    env = revoke_env
    _save_baseline(env.entitlements, state=DirectBaseline.State.ABSENT)
    _land(env.entitlements, grant_id="g-1", role="write", expires_in_hours=2, nonce="n1")
    env.entitlements.begin_operation(
        RKEY,
        operation_id="op_n_live",
        nonce="live",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW + timedelta(minutes=1),
        lease_owner="worker-live",
        lease_expires_at=_aware(3) + timedelta(seconds=20),
    )

    with caplog.at_level(logging.WARNING, logger="src.github_jit.revoke"):
        result = _run(env, _RouteOpener({}), now=_aware(3))

    assert result.reason == "operation_in_flight"
    assert not [r for r in caplog.records if "blocked_by_stale_operation" in r.getMessage()]


# -- a deleted account, and one page per incident -----------------------------


_COLLABORATORS = f"GET /repos/{ORG_LOGIN}/{REPO_NAME}/collaborators"


def _deleted_account(listing, *, user=404):
    return _RouteOpener(
        {
            f"GET /user/{GH_USER_ID}": [_json(user, {"message": "Not Found"}), _json(user, {"message": "Not Found"})],
            _repo_by_id_route(): [_repo_by_id_payload()],
            _COLLABORATORS: [listing],
        }
    )


def test_a_deleted_account_missing_from_the_collaborator_list_closes_the_grant(revoke_env):
    _save_baseline(revoke_env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(revoke_env.entitlements, grant_id="g-1", role="write", expires_in_hours=1, nonce="n1")
    opener = _deleted_account(_json(200, [{"id": 1, "login": "owner"}]))

    result = _run(revoke_env, opener, now=_aware(2))

    assert result.outcome == "revoked"
    assert revoke_env.entitlements.read_active_grants_for_action(RKEY)[0].revoked
    assert revoke_env.alerts == []


@pytest.mark.parametrize(
    ("listing", "user"),
    [
        pytest.param(_json(200, [{"id": int(GH_USER_ID)}]), 404, id="still-listed"),
        pytest.param(_json(200, []), 404, id="empty-list"),
        pytest.param(_json(200, [{"login": "owner"}]), 404, id="no-ids"),
        pytest.param(_json(500, {}), 404, id="list-unread"),
        pytest.param(_json(200, [{"id": 1}]), 500, id="account-unread"),
    ],
)
def test_without_proof_that_an_account_is_gone_the_grant_stays_open(revoke_env, listing, user):
    _save_baseline(revoke_env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(revoke_env.entitlements, grant_id="g-1", role="write", expires_in_hours=1, nonce="n1")

    result = _run(revoke_env, _deleted_account(listing, user=user), now=_aware(2))

    assert (result.outcome, result.reason) == ("pending", "identity_unresolvable")
    assert not revoke_env.entitlements.read_active_grants_for_action(RKEY)[0].revoked


def test_repeated_attempts_post_to_operators_once_and_log_every_time(revoke_env, caplog, monkeypatch):
    from src.github_jit import revoke

    _save_baseline(revoke_env.entitlements, state=DirectBaseline.State.PRESENT, role="read")
    _land(revoke_env.entitlements, grant_id="g-1", role="write", expires_in_hours=1, nonce="n1")
    posts = []
    outcomes = iter([RuntimeError("down")])

    def post(**fields):
        error = next(outcomes, None)
        if error:
            raise revoke._OperatorsNotNotified
        posts.append(fields)

    monkeypatch.setattr(revoke, "_post_to_operators", post)
    with caplog.at_level(logging.ERROR):
        for attempt in range(4):
            _run(revoke_env, _deleted_account(_json(500, {}), user=500), now=_aware(2 + attempt), alert=None)

    # The first post failed, so the second attempt posts it; the rest are quiet.
    assert len(posts) == 1
    assert caplog.text.count("github_jit.revoke.cleanup_alert") == 4
