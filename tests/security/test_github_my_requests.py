"""The "my GitHub requests" core: ordering, ownership, per-org identity, bounds, truncation."""

from __future__ import annotations

import types
from datetime import UTC, datetime, timedelta

import pytest

from src.github_jit.authority_store import IntentNotFound, UnsupportedTargetKind
from src.github_jit.models import GrantIntent, OperationLifecycleState, VerifiedGitHubIdentity
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.security import github_my_requests as core
from src.security.deadline import Deadline

ORG_A = "5550001"
ORG_B = "5550002"
ORGS = OrganizationConfig((GitHubOrganization(ORG_A, "orga"), GitHubOrganization(ORG_B, "orgb")))
ALICE = "alice@example.test"
BOB = "bob@example.test"
BASE = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def _stamp(minutes: int) -> str:
    return (BASE + timedelta(minutes=minutes)).isoformat()


def _intent(intent_id, *, actor, evidence_email, minutes, org=ORG_A, subject="77001"):
    return GrantIntent(
        intent_id=intent_id,
        identity=VerifiedGitHubIdentity(
            actor_id=actor, github_user_id=subject, github_login="octocat", evidence_ref=f"saml:{evidence_email}"
        ),
        actor_id=actor,
        organization_id=org,
        repository_id="9990001",
        role="write",
        requested_duration_hours=2,
        justification="why",
        requested_at=BASE + timedelta(minutes=minutes),
    )


def _state(intent, *, status=("awaiting_approval", None), operation=None, deadline=None, evaluation=None):
    return types.SimpleNamespace(
        intent=intent,
        stored_intent=types.SimpleNamespace(intent=intent, grant_deadline=deadline),
        evaluation=evaluation if evaluation is not None else {"approved_duration_hours": 2},
        status=status,
        operation=operation,
    )


class World:
    def __init__(self, states, *, index=None, clock=None):
        self.states = {s.intent.intent_id: s for s in states}
        self.index = index or {"77001": [(s.intent.intent_id, s.intent.requested_at.isoformat()) for s in states]}
        self.read: list[str] = []
        self.unreadable: set[str] = set()
        self.subjects = {ORG_A: "77001", ORG_B: "77001"}
        self.clock = clock or types.SimpleNamespace(t=0.0)

    def resolve(self, email, org_id):
        value = self.subjects[org_id]
        if isinstance(value, Exception):
            raise value
        return value

    def query(self, subject, limit):
        return sorted(self.index.get(subject, []), key=lambda pair: pair[1], reverse=True)[:limit]

    def read_state(self, intent_id):
        self.read.append(intent_id)
        if intent_id in self.unreadable:
            raise RuntimeError("boom")
        if intent_id not in self.states:
            raise IntentNotFound(intent_id)
        return self.states[intent_id]

    def deadline(self):
        return Deadline.start(clock=lambda: self.clock.t, budget_seconds=12.0)

    def call(self, email=ALICE, *, limit=20, organizations=ORGS):
        return core.list_my_requests(
            email,
            limit=limit,
            deadline=self.deadline(),
            organizations=organizations,
            resolve_subject=self.resolve,
            query_subject=self.query,
            read_state=self.read_state,
            login_for=ORGS.login_for,
            repository_name=lambda org, repo: "orga/repo-one",
        )


def test_lists_newest_first_across_slack_web_and_mcp():
    states = [
        _state(_intent("gh_slack", actor="U01ABC", evidence_email=ALICE, minutes=1)),
        _state(_intent("gh_web", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=3)),
        _state(_intent("gh_mcp", actor=f"mcp:{ALICE}", evidence_email=ALICE, minutes=2)),
    ]
    page = World(states).call()
    assert [r.request_id for r in page.requests] == ["gh_web", "gh_mcp", "gh_slack"]
    assert [r.source for r in page.requests] == ["web", "mcp", "slack"]
    assert page.truncated is False
    first = page.requests[0].as_dict()
    assert first["organization_login"] == "orga" and first["repository_name"] == "orga/repo-one"
    assert first["requested_at"] == _stamp(3)
    assert first["status"] == "awaiting_approval" and first["approved_duration_hours"] == 2


def test_merges_two_subjects_from_two_orgs_and_cuts_to_limit():
    a1 = _state(_intent("gh_a1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1, subject="77001"))
    a2 = _state(_intent("gh_a2", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=4, subject="77001"))
    b1 = _state(_intent("gh_b1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=3, org=ORG_B, subject="88002"))
    b2 = _state(_intent("gh_b2", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=2, org=ORG_B, subject="88002"))
    world = World(
        [a1, a2, b1, b2],
        index={
            "77001": [("gh_a1", _stamp(1)), ("gh_a2", _stamp(4))],
            "88002": [("gh_b1", _stamp(3)), ("gh_b2", _stamp(2))],
        },
    )
    world.subjects = {ORG_A: "77001", ORG_B: "88002"}
    page = world.call(limit=3)
    assert [r.request_id for r in page.requests] == ["gh_a2", "gh_b1", "gh_b2"]
    assert "gh_a1" not in world.read


def test_a_relinked_github_account_does_not_leak_the_previous_owners_requests():
    mine = _state(_intent("gh_bob", actor=f"web:{BOB}", evidence_email=BOB, minutes=2))
    theirs = _state(_intent("gh_alice", actor="U01ALICE", evidence_email=ALICE, minutes=1))
    world = World([mine, theirs])
    page = world.call(BOB)
    assert [r.request_id for r in page.requests] == ["gh_bob"]
    assert (
        core.get_my_request(
            BOB,
            "gh_alice",
            read_state=world.read_state,
            login_for=ORGS.login_for,
            repository_name=lambda *_: None,
        )
        is None
    )
    assert (
        core.get_my_request(
            BOB, "gh_missing", read_state=world.read_state, login_for=ORGS.login_for, repository_name=lambda *_: None
        )
        is None
    )


def test_ownership_is_case_insensitive_on_the_email():
    world = World([_state(_intent("gh_1", actor=f"mcp:{ALICE.upper()}", evidence_email=ALICE.upper(), minutes=1))])
    assert [r.request_id for r in world.call(ALICE).requests] == ["gh_1"]


def test_an_unresolved_org_is_skipped_without_marking_the_page_truncated():
    world = World([_state(_intent("gh_1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1))])
    world.subjects[ORG_B] = core.IdentityUnresolved("no_saml_link")
    page = world.call()
    assert [r.request_id for r in page.requests] == ["gh_1"]
    assert page.truncated is False


def test_a_transient_identity_fault_skips_that_orgs_rows_and_marks_the_page_truncated():
    world = World([_state(_intent("gh_1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1))])
    world.subjects[ORG_B] = RuntimeError("throttled")
    page = world.call()
    assert [r.request_id for r in page.requests] == ["gh_1"]
    assert page.truncated is True


def test_all_orgs_unresolved_raises_identity_unresolved_with_the_first_reason():
    world = World([])
    world.subjects = {ORG_A: core.IdentityUnresolved("first_reason"), ORG_B: core.IdentityUnresolved("second_reason")}
    with pytest.raises(core.IdentityUnresolved) as raised:
        world.call()
    assert raised.value.reason == "first_reason"


def test_no_org_readable_because_of_transient_faults_raises_unavailable_not_unresolved():
    world = World([])
    world.subjects = {ORG_A: RuntimeError("secret detail"), ORG_B: RuntimeError("x")}
    with pytest.raises(core.IdentityLookupUnavailable):
        world.call()


def test_a_transient_fault_beside_an_unresolved_org_is_unavailable():
    world = World([])
    world.subjects = {ORG_A: core.IdentityUnresolved("no_saml_link"), ORG_B: RuntimeError("x")}
    with pytest.raises(core.IdentityLookupUnavailable):
        world.call()


def test_get_my_request_returns_the_callers_own_request():
    deadline = BASE + timedelta(hours=2)
    intent = _intent("gh_mine", actor=f"mcp:{ALICE}", evidence_email=ALICE, minutes=5)
    active = types.SimpleNamespace(state=OperationLifecycleState.ACTIVE)
    world = World([_state(intent, status=("granted", None), operation=active, deadline=deadline)])
    row = core.get_my_request(
        ALICE,
        "gh_mine",
        read_state=world.read_state,
        login_for=ORGS.login_for,
        repository_name=lambda org, repo: "orga/repo-one",
    )
    assert row is not None
    assert row.as_dict() == {
        "request_id": "gh_mine",
        "organization_id": ORG_A,
        "organization_login": "orga",
        "repository_id": "9990001",
        "repository_name": "orga/repo-one",
        "role": "write",
        "status": "granted",
        "status_reason": None,
        "source": "mcp",
        "requested_at": _stamp(5),
        "requested_duration_hours": 2,
        "approved_duration_hours": 2,
        "expires_at": deadline.isoformat(),
    }


@pytest.mark.parametrize("limit", [0, 51, -1])
def test_limit_is_bounded(limit):
    with pytest.raises(ValueError):
        World([]).call(limit=limit)


def test_expires_at_comes_from_the_granted_operation():
    intent = _intent("gh_1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1)
    deadline = BASE + timedelta(hours=2)
    active = types.SimpleNamespace(state=OperationLifecycleState.ACTIVE)
    ended = types.SimpleNamespace(state=OperationLifecycleState.EXPIRED)
    granted = World([_state(intent, status=("granted", None), operation=active, deadline=deadline)]).call()
    assert granted.requests[0].expires_at == deadline.isoformat()
    for operation in (None, ended):
        page = World([_state(intent, operation=operation, deadline=deadline)]).call()
        assert page.requests[0].expires_at is None


def test_a_spent_deadline_returns_partial_rows_marked_truncated():
    states = [_state(_intent(f"gh_{n}", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=n)) for n in (1, 2, 3)]
    world = World(states)
    original = world.read_state

    def spending(intent_id):
        result = original(intent_id)
        world.clock.t = 12.0
        return result

    world.read_state = spending
    page = world.call()
    assert [r.request_id for r in page.requests] == ["gh_3"]
    assert page.truncated is True


def test_an_unreadable_row_is_skipped_and_marks_the_page_truncated():
    states = [_state(_intent(f"gh_{n}", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=n)) for n in (1, 2)]
    world = World(states)
    world.unreadable.add("gh_2")
    page = world.call()
    assert [r.request_id for r in page.requests] == ["gh_1"]
    assert page.truncated is True


def test_a_failed_repository_name_read_leaves_the_name_empty():
    world = World([_state(_intent("gh_1", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1))])

    def boom(org, repo):
        raise RuntimeError("x")

    page = core.list_my_requests(
        ALICE,
        limit=5,
        deadline=world.deadline(),
        organizations=ORGS,
        resolve_subject=world.resolve,
        query_subject=world.query,
        read_state=world.read_state,
        login_for=ORGS.login_for,
        repository_name=boom,
    )
    assert page.requests[0].repository_name is None


def _read_state_refusing(world, refused_id):
    real = world.read_state  # captured: the caller may replace ``world.read_state`` with the result

    def read_state(intent_id):
        if intent_id == refused_id:
            raise UnsupportedTargetKind(intent_id, "team")
        return real(intent_id)

    return read_state


def test_a_request_of_another_kind_is_left_out_without_marking_the_page_truncated():
    older = _state(_intent("gh_repo", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=1))
    newest = _state(_intent("gh_team", actor=f"web:{ALICE}", evidence_email=ALICE, minutes=2))
    world = World([older, newest])
    world.read_state = _read_state_refusing(world, "gh_team")
    page = world.call()
    assert [r.request_id for r in page.requests] == ["gh_repo"]
    assert page.truncated is False


def test_get_my_request_treats_another_kind_as_not_found():
    world = World([])
    found = core.get_my_request(
        ALICE,
        "gh_team",
        read_state=_read_state_refusing(world, "gh_team"),
        login_for=ORGS.login_for,
        repository_name=lambda *_: None,
    )
    assert found is None
