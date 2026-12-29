"""The SUBMIT path's checks and refusals, all BEFORE any claim (Task 13).

Mirrors ``test_decision_dispatch.py``'s ordering discipline: every check in
``dispatch_submission`` runs on a plain read, so a refused click leaves no
claim behind and does not lock out a later genuine one. See
``src/security/submission_dispatch.py``'s module docstring for the full
ordering rationale, carried from ``decision_dispatch.py:16-22``.
"""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from moto import mock_aws
from src.github_jit import pending as pending_mod
from src.github_jit.team_authority import TeamRefused
from src.github_jit.team_models import TEMPORARY, TeamIntent
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.security.evidence import Action, intent_digest
from src.security.store import ClaimLost, CoCommitConflict, CoCommitRejected
from src.security.submission_dispatch import (
    SUBMISSION_EVIDENCE_ID,
    SubmissionRefused,
    commit_submission,
    dispatch_submission,
    route_from_stored,
    submit_replay_key,
)

from tests.security.test_decision_dispatch import (
    INTENT_ID,
    NOW,
    REQUESTER,
    _evidence,
    _Harness,
)

DM = "D_REQUESTER"
DM_TS = "333.444"


class _Allow:
    def __init__(self, requires_human=True):
        self.requires_human = requires_human
        self.calls = 0

    def authorize_request(self, intent):
        self.calls += 1
        return True, {"requires_human": self.requires_human, "approved_duration_hours": 2, "policy_versions": {}}


class _Refuse:
    def __init__(self, reason, classification):
        self.reason, self.classification = reason, classification

    def authorize_request(self, intent):
        return False, {"reason": self.reason, "classification": self.classification}


class _SubmitHarness(_Harness):
    def __init__(self, *, requires_human=True, auto_decision=False):
        super().__init__()
        # _Harness seeds a PENDING approval row for decision tests; a SUBMIT
        # test starts BEFORE any submission, so remove it.
        self.authority._table.delete_item(Key={"pk": f"INTENT#{INTENT_ID}", "sk": "PENDING"})
        self.protected.record(DM, DM_TS, INTENT_ID, kind="confirmation")
        self.authority.save_evidence(
            INTENT_ID,
            evidence_id="evaluation",
            payload={"requires_human": requires_human, "requester_email": "r@x", "approved_duration_hours": 2},
            now=NOW,
        )
        if auto_decision:
            self.authority.save_evidence(
                INTENT_ID,
                evidence_id="decision",
                payload={
                    "decision": "approve",
                    "approver_id": "authority:auto",
                    "approved_duration_hours": 2,
                    "policy_version": "1",
                },
                now=NOW,
            )

    def submit(self, evidence=None, *, policy=None, accepting=True, now=NOW, **kwargs):
        return dispatch_submission(
            evidence or _submit_evidence(),
            authority_store=self.authority,
            replay_store=self.replay,
            gateway=self.gateway,
            request_policy=policy or _Allow(),
            accepting=lambda: accepting,
            now=now,
            **kwargs,
        )

    def submit_row(self):
        return self.replay.read_claim(submit_replay_key(INTENT_ID))


def _submit_evidence(**overrides):
    base = {"action": Action.SUBMIT, "actor_id": REQUESTER, "channel_id": DM, "message_ts": DM_TS}
    base.update(overrides)
    return _evidence(**base)


@pytest.fixture
def h():
    with mock_aws():
        yield _SubmitHarness()


REFUSALS = [
    ("intake_paused", dict(accepting=False)),
    ("unknown_intent", dict(evidence=_submit_evidence(intent_id="nope"))),
    ("unrecognised_approval_message", dict(evidence=_submit_evidence(channel_id="D_OTHER"))),
    ("not_requester", dict(evidence=_submit_evidence(actor_id="U_SOMEONE_ELSE"))),
]


@pytest.mark.parametrize(("reason", "kwargs"), REFUSALS)
def test_every_pre_claim_refusal_leaves_no_claim_and_no_write(h, reason, kwargs):
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(**kwargs)
    assert refused.value.reason == reason
    assert refused.value.cancelled is False
    assert h.submit_row() is None
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.authority.read_pending(INTENT_ID) is None


@pytest.mark.parametrize("action", [Action.APPROVE, Action.DENY, Action.REVOKE])
def test_only_a_submit_may_reach_this_dispatcher(h, action):
    """Step 0, mirroring ``decision_dispatch.py``'s own gate on APPROVE/DENY.

    Every check below (actor/coordinate/binding) is action-agnostic, so
    without this gate a boundary bug routing a non-SUBMIT evidence object
    here would be silently treated as a submission."""
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(action=action))
    assert refused.value.reason == "not_a_submission"
    assert h.submit_row() is None
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None


def test_the_kind_check_matters_an_approval_coordinate_cannot_submit(h):
    """R3, one half: remove the kind check and this click would be accepted,
    because the coordinate IS recorded for this intent."""
    h.protected.record("C_APPROVALS", "8.000100", INTENT_ID, kind="approval")
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(channel_id="C_APPROVALS", message_ts="8.000100"))
    assert refused.value.reason == "wrong_message_kind"
    assert h.submit_row() is None


def test_the_requester_check_matters_an_admin_on_the_real_dm_cannot_submit(h):
    """R3, other half: every other check passes for this click."""
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(actor_id="U_APPROVER"))
    assert refused.value.reason == "not_requester"


def test_a_web_actor_can_never_submit(h):
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(actor_id="web:alice@acme.example"))
    assert refused.value.reason == "not_requester"


def test_an_expired_confirmation_cancels(h):
    late = NOW + timedelta(hours=24, seconds=1)
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(signed_at=late - timedelta(seconds=1)), now=late)
    assert (refused.value.reason, refused.value.cancelled) == ("confirmation_expired", True)
    assert h.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "confirmation_expired"
    assert h.submit_row() is None


@pytest.mark.parametrize(
    ("reason", "cancel_reason"),
    [
        ("ineligible_request", "ineligible_request"),
        ("requester_inactive", "requester_inactive"),
    ],
)
def test_terminal_refusals_cancel_with_the_mapped_reason(h, reason, cancel_reason):
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse(reason, "terminal"))
    assert refused.value.cancelled is True
    assert h.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == cancel_reason
    assert h.submit_row() is None


@pytest.mark.parametrize(
    ("reason", "text"),
    [
        (
            "ineligible_request",
            "You are not eligible for this repository access under the current access rules. "
            "If you need it, ask an administrator to review the GitHub access rules.",
        ),
        (
            "requester_inactive",
            "Your directory account is no longer active, so repository access cannot be "
            "requested or granted. If you believe this is wrong, ask an operator to check "
            "your account status in the identity provider.",
        ),
    ],
)
def test_a_terminal_refusal_of_a_repository_request_keeps_its_text(h, reason, text):
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse(reason, "terminal"))

    assert refused.value.message == text


def _stored_team_intent(h):
    """A team request beside the harness's repository one, and its SUBMIT click."""
    intent = TeamIntent(
        intent_id="gh_team",
        identity=h.authority.read_intent_for_action(INTENT_ID).intent.identity,
        actor_id=REQUESTER,
        organization_id=TEAM_ORGANIZATION_ID,
        team_id="16000001",
        grant_mode=TEMPORARY,
        requested_duration_hours=2,
        justification="on call",
        requested_at=NOW,
    )
    h.authority._accept_teams = True
    h.authority.save_intent(intent, now=NOW)
    h.authority.save_evidence(
        intent.intent_id,
        evidence_id="evaluation",
        payload={"requires_human": True, "requester_email": "r@x", "approved_duration_hours": 2},
        now=NOW,
    )
    h.protected.record(DM, "555.666", intent.intent_id, kind="confirmation")
    return dataclasses.replace(
        _submit_evidence(),
        intent_id=intent.intent_id,
        message_ts="555.666",
        claimed_intent_digest=intent_digest(intent),
    )


@pytest.mark.parametrize(
    ("reason", "text"),
    [
        (
            "ineligible_request",
            "You are not eligible for membership of this team under the current access rules. "
            "If you need it, ask an administrator to review the GitHub access rules.",
        ),
        (
            "requester_inactive",
            "Your directory account is no longer active, so team membership cannot be requested or "
            "granted. If you believe this is wrong, ask an operator to check your account status in "
            "the identity provider.",
        ),
        ("team_blocked", "This team can't be requested through the bot."),
    ],
)
def test_a_terminal_refusal_of_a_team_request_speaks_of_the_team(h, reason, text):
    evidence = _stored_team_intent(h)

    with pytest.raises(SubmissionRefused) as refused:
        h.submit(evidence, policy=_Refuse(reason, "terminal"))

    assert refused.value.reason == reason
    assert refused.value.cancelled is True
    assert refused.value.message == text
    if reason == "team_blocked":
        assert refused.value.message == TeamRefused("team_blocked").message


@pytest.mark.parametrize(
    "reason",
    [
        "duration_catalog_unconfigured",
        "duration_catalog_invalid",
        "baseline_missing",
        # T10-R1: NOT terminal here even when the caller's policy CLAIMS
        # "terminal" for them. authority.SUBMIT_CANCELLATION_REASON is the
        # single source of truth and deliberately excludes both -- a stored
        # intent's duration was already validated at creation, so either
        # reason firing at SUBMIT can only mean the duration catalog was
        # edited between submission and confirmation (an operator action),
        # never something wrong with the request itself.
        "duration_above_maximum",
        "invalid_duration",
    ],
)
def test_configuration_refusals_write_nothing_and_keep_the_button(h, reason, caplog):
    """I1: an operator's mistake must not cancel the requester's request."""
    classification = "terminal" if reason in ("duration_above_maximum", "invalid_duration") else "configuration"
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse(reason, classification))
    assert refused.value.config_blocked is True
    assert refused.value.cancelled is False
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.submit_row() is None
    assert f"github_jit.submission.config_blocked reason={reason}" in caplog.text


def test_routing_that_tightened_since_an_auto_decision_cancels():
    with mock_aws():
        h = _SubmitHarness(requires_human=False, auto_decision=True)
        with pytest.raises(SubmissionRefused) as refused:
            h.submit(policy=_Allow(requires_human=True))
        assert (refused.value.reason, refused.value.cancelled) == ("routing_tightened", True)
        assert h.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "routing_tightened"


def test_a_late_retry_click_on_a_submitted_request_writes_nothing_and_does_not_cancel(h):
    """PF4 (R22). The requester submitted, the request is in its 48 h approval
    window, and they click Submit again 25 h after requesting. That click must
    replay, never cancel with confirmation_expired."""
    h.submit()
    late = NOW + timedelta(hours=25)
    policy = _Refuse("ineligible_request", "terminal")  # would cancel if the check ran
    outcome = h.submit(_submit_evidence(signed_at=late - timedelta(seconds=1)), now=late, policy=policy)
    assert outcome.replayed is True
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.authority.read_pending(INTENT_ID)["phase"] == "approval"


def test_5b_short_circuits_on_existing_submission_evidence_before_any_cancelling_check(h):
    """PF4, proven WITHOUT the claim Task 14 owns: seed ``EVIDENCE#submission``
    directly (as Task 14's commit would have left it), click 25 h after
    requesting (past the 24 h confirm window) with a policy that WOULD cancel
    if steps 6-8 ran, and assert the hand-off point is reached (``already_
    submitted`` is True, so the function raises the part-(b) placeholder)
    rather than any cancelling check firing first.

    MUTATION-PROVING: hard-coding ``already_submitted = False`` in the
    ``if authority_store.read_evidence(...)`` branch makes this test fail --
    it would instead raise ``SubmissionRefused("confirmation_expired", ...,
    cancelled=True)`` rather than the ``inconsistent_state`` refusal asserted
    below (evidence exists here with no COMPLETE ``SUBMIT#`` claim to replay
    from -- there is nothing safe to commit either, since steps 6-8 that
    would have computed ``route`` were skipped).
    """
    h.authority.save_evidence(
        INTENT_ID,
        evidence_id=SUBMISSION_EVIDENCE_ID,
        payload={"route": "approval", "actor_id": REQUESTER},
        now=NOW,
    )
    late = NOW + timedelta(hours=25)
    policy = _Refuse("ineligible_request", "terminal")  # would cancel if 6-8 ran
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(_submit_evidence(signed_at=late - timedelta(seconds=1)), now=late, policy=policy)
    assert refused.value.reason == "inconsistent_state"
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None


def test_5b_short_circuits_on_a_complete_claim_before_any_cancelling_check(h):
    """PF4's other trigger: no ``EVIDENCE#submission`` row (Task 14 commits
    it in the SAME transaction as ``complete_claim``, after this module's own
    concern), but the ``SUBMIT#`` claim itself is already COMPLETE. Same
    mutation-proving shape as the test above, with the claim row rather than
    the evidence row as the trigger -- and here there IS a completed claim to
    replay from, so the outcome is a genuine replay, not a refusal."""
    replay_key = submit_replay_key(INTENT_ID)
    h.replay.begin_claim(replay_key, claimant="w1", now=NOW)
    h.replay.complete_claim(replay_key, claimant="w1", result={"route": "approval"}, now=NOW)

    late = NOW + timedelta(hours=25)
    policy = _Refuse("ineligible_request", "terminal")  # would cancel if 6-8 ran
    outcome = h.submit(_submit_evidence(signed_at=late - timedelta(seconds=1)), now=late, policy=policy)
    assert outcome.replayed is True
    assert outcome.route == "approval"
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None


def test_a_click_while_another_submit_is_committing_writes_nothing(h):
    h.replay.begin_claim(submit_replay_key(INTENT_ID), claimant="other", now=NOW)
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse("ineligible_request", "terminal"), now=NOW + timedelta(seconds=60))
    assert refused.value.reason == "submission_in_progress"
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None


def test_a_pending_claim_with_an_expired_lease_runs_steps_6_to_8_normally(h):
    """A crashed worker's PENDING claim, past its own lease -- nothing durable
    happened (no ``EVIDENCE#submission``), so this is indistinguishable from
    a fresh click and must run the cancelling checks, not be treated as an
    in-flight duplicate forever.

    MUTATION-PROVING: replacing the lease-liveness check with "any PENDING
    claim means submission_in_progress" (ignoring whether the lease has
    expired) makes this test fail -- it would raise ``submission_in_progress``
    instead of writing the terminal cancellation asserted below.
    """
    replay_key = submit_replay_key(INTENT_ID)
    lease_start = NOW - timedelta(seconds=200)
    h.replay.begin_claim(replay_key, claimant="crashed-worker", now=lease_start)
    claim = h.replay.read_claim(replay_key)
    assert claim["lease_expires_at"] < NOW.isoformat(), "the seeded lease must actually be expired for this test"

    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse("ineligible_request", "terminal"), now=NOW)

    assert refused.value.reason == "ineligible_request"
    assert refused.value.cancelled is True
    assert h.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "ineligible_request"


def test_an_unexpected_request_policy_exception_refuses_as_configuration(h, caplog):
    """TASK 10 CARRY: a policy raising something OTHER than the (allowed,
    detail) contract -- a raw ``ClientError`` from a SCIM read is the
    motivating example -- must not propagate out of ``dispatch_submission``
    as an unhandled 500. Refuses cleanly as configuration, with the ops log
    token Task 24's metric filter matches.

    MUTATION-PROVING: narrowing the ``except Exception`` to
    ``except ZeroDivisionError`` makes this test fail with the raised
    ``RuntimeError`` propagating unhandled instead of being caught.
    """

    class _Crasher:
        def __init__(self):
            self.calls = []

        def authorize_request(self, intent):
            self.calls.append(intent.intent_id)
            raise RuntimeError("boom")

    policy = _Crasher()
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=policy)

    assert refused.value.reason == "request_policy_unavailable"
    assert refused.value.config_blocked is True
    assert refused.value.cancelled is False
    assert policy.calls == [INTENT_ID], "the request policy must actually have been consulted"
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.submit_row() is None
    assert "github_jit.submission.config_blocked reason=request_policy_unavailable" in caplog.text


def test_the_confirm_window_boundary_is_exclusive_not_inclusive(h):
    """Minor: the check is ``now - requested_at > CONFIRM_WINDOW``, not
    ``>=``. Exactly at the 24 h mark the requester is still within their
    window -- the hand-off point is reached and actually commits (proven by
    ``replayed is False`` and the PENDING row landing in the approval phase,
    rather than a ``confirmation_expired`` cancellation).

    MUTATION-PROVING: flipping ``>`` to ``>=`` makes this test fail -- it
    would cancel at exactly the boundary instead of committing.
    """
    at_boundary = NOW + timedelta(hours=24)
    outcome = h.submit(_submit_evidence(signed_at=at_boundary - timedelta(seconds=1)), now=at_boundary)
    assert outcome.replayed is False
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.authority.read_pending(INTENT_ID)["phase"] == "approval"


def test_a_slow_start_refuses_before_the_request_policy_runs(h):
    from src.security.deadline import Deadline

    policy = _Allow()
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=policy, deadline=Deadline.start(100.0, clock=lambda: 101.2))
    assert refused.value.reason == "busy"
    assert policy.calls == 0 and h.submit_row() is None


def test_a_cancelled_intent_is_already_closed_and_asks_for_a_re_render(h):
    h.authority.save_evidence(
        INTENT_ID, evidence_id="cancellation", payload={"reason": "denied", "actor_id": "x"}, now=NOW
    )
    with pytest.raises(SubmissionRefused) as refused:
        h.submit()
    assert (refused.value.reason, refused.value.rerender) == ("intent_cancelled", True)


# ---------------------------------------------------------------------------
# Additional coverage found during implementation (not in the brief's
# verbatim test list).
# ---------------------------------------------------------------------------


def test_an_unmapped_terminal_reason_refuses_as_configuration_not_a_crash(h):
    """T10-R1's fail-safe direction: a policy that labels a NOVEL reason
    "terminal" must not reach ``_cancel``/``cancellation_payload`` with a
    reason ``authority.SUBMIT_CANCELLATION_REASON`` does not recognise --
    that would raise ``AuthorityRefused`` out of the ack path as an
    unhandled 500. Only a reason IN that dict may cancel; everything else,
    whatever its claimed classification, refuses as configuration."""
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(policy=_Refuse("some_future_reason", "terminal"))
    assert refused.value.config_blocked is True
    assert refused.value.cancelled is False
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.submit_row() is None


def test_a_terminal_cancellation_goes_through_the_one_cancellation_payload_helper(h, monkeypatch):
    """TASK 1 CARRY: variable-reason cancellation writers must route through
    ``cancellation_payload``, the ONE place membership in
    ``CANCELLATION_REASONS`` is checked -- not construct the payload dict by
    hand and bypass it. Pinned exactly as
    ``test_decision_dispatch.py::test_a_deny_goes_through_the_one_cancellation_payload_helper``
    does: by removing the reason from the vocabulary the helper actually
    consults and asserting the write never lands, rather than only checking
    the stored payload's shape (which would still pass against a hand-built
    dict that happens to agree with the helper today)."""
    from src.github_jit.authority import AuthorityRefused

    monkeypatch.setattr("src.github_jit.authority.CANCELLATION_REASONS", frozenset())

    with pytest.raises(AuthorityRefused) as refused:
        h.submit(policy=_Refuse("ineligible_request", "terminal"))

    assert refused.value.reason == "unknown_cancellation_reason"
    assert h.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert h.submit_row() is None


# ---------------------------------------------------------------------------
# Task 14: claim, commit, replay
# ---------------------------------------------------------------------------


def test_an_approval_route_submit_commits_submission_and_the_approval_row(h):
    outcome = h.submit()
    assert (outcome.route, outcome.replayed) == ("approval", False)
    submission = h.authority.read_evidence(INTENT_ID, "submission")
    assert submission["route"] == "approval"
    assert (submission["confirm_channel"], submission["confirm_ts"]) == (DM, DM_TS)
    row = h.authority.read_pending(INTENT_ID)
    assert row["phase"] == "approval"
    assert row["approval_deadline"] == pending_mod.iso(NOW + timedelta(hours=48))
    assert h.submit_row()["state"] == "complete"


def test_an_auto_approved_submit_takes_the_execute_route():
    with mock_aws():
        h = _SubmitHarness(requires_human=False, auto_decision=True)
        outcome = h.submit(policy=_Allow(requires_human=False))
        assert outcome.route == "execute"
        row = h.authority.read_pending(INTENT_ID)
        assert row["phase"] == "dispatch"
        assert row["pending_due_at"] == pending_mod.iso(NOW + timedelta(minutes=10))


def test_a_second_click_replays_without_a_second_write(h, monkeypatch):
    """Load-bearing: count the writes the replay path issues. Reading a
    fixed-key row back can only ever return one row, so it proves nothing."""
    first = h.submit()
    writes = []
    real_transact = h.replay._client.transact_write_items
    monkeypatch.setattr(
        h.replay._client, "transact_write_items", lambda **kw: writes.append(("replay", kw)) or real_transact(**kw)
    )
    monkeypatch.setattr(h.authority, "save_evidence", lambda *a, **k: writes.append(("evidence", a, k)))
    again = h.submit()
    assert again.replayed is True and again.route == first.route == "approval"
    begin_claim_only = [
        w
        for w in writes
        if w[0] == "replay"
        and "Put" in w[1]["TransactItems"][0]
        and w[1]["TransactItems"][0]["Put"].get("ConditionExpression") == "attribute_not_exists(replay_key)"
    ]
    assert writes == begin_claim_only, f"the replay path wrote {writes}"
    assert len(begin_claim_only) <= 1, "only begin_claim's conditional Put, which fails and resolves to replay"


def test_a_concurrent_click_is_told_submission_in_progress(h):
    h.replay.begin_claim(submit_replay_key(INTENT_ID), claimant="other", now=NOW)
    with pytest.raises(SubmissionRefused) as refused:
        h.submit()
    assert refused.value.reason == "submission_in_progress"
    assert h.authority.read_evidence(INTENT_ID, "submission") is None


def test_a_crash_between_claim_and_commit_is_recovered_after_the_lease(h):
    """(Fix round 1) Strengthened: the takeover must actually RE-RUN the
    checks (the request-policy re-check included), not merely resume from
    wherever the crashed worker left off -- ``policy.calls == 1`` proves the
    policy was consulted exactly once by the RECOVERING call, since nothing
    upstream of the crashed worker's abandoned claim ever ran it."""
    h.replay.begin_claim(submit_replay_key(INTENT_ID), claimant="crashed", now=NOW)
    policy = _Allow()
    outcome = h.submit(now=NOW + timedelta(seconds=121), policy=policy)
    assert outcome.replayed is False
    assert h.authority.read_evidence(INTENT_ID, "submission") is not None
    assert policy.calls == 1


def test_a_short_budget_refuses_without_claiming(h):
    from src.security.deadline import Deadline

    tight = Deadline.start(100.0, clock=lambda: 101.9)
    with pytest.raises(SubmissionRefused) as refused:
        h.submit(deadline=tight)
    assert refused.value.reason == "busy"
    assert h.submit_row() is None


def test_a_replay_never_re_runs_the_request_policy(h):
    """PF4: a submitted request skips every cancelling check, including the
    eligibility re-check, so a replay cannot cancel what is already in flight."""
    policy = _Allow()
    h.submit(policy=policy)
    h.submit(policy=policy)
    assert policy.calls == 1




def _patch_complete_claim_transact(h, *, exc):
    """Patch the low-level client so ``begin_claim``'s single-item
    transaction passes through untouched and ``complete_claim``'s
    co-committed transaction raises ``exc`` instead -- mirrors
    ``test_decision_dispatch.py``'s helper of the same name/shape."""
    real_transact_write_items = h.replay._client.transact_write_items
    calls = {"n": 0}

    def _patched(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_transact_write_items(**kwargs)
        raise exc

    h.replay._client.transact_write_items = _patched
    return real_transact_write_items


def test_a_genuine_transaction_conflict_refuses_busy_and_releases_the_claim(h):
    """Item 1: ``CoCommitConflict`` around ``complete_claim`` -- a genuinely
    concurrent writer, not a condition evaluated and found false. Unlike
    ``decision_dispatch.py``'s equivalent handler there is no re-read: no
    PENDING row exists before a SUBMIT ever commits, so there is nothing to
    distinguish. Refuses busy and releases so a later click takes over
    immediately.

    MUTATION-PROVING: removing the ``except CoCommitConflict`` branch
    entirely would let this raw ``ClientError`` propagate unhandled instead
    of the ``SubmissionRefused("busy", ...)`` asserted below; removing only
    the release would leave ``released_reason`` unset and the very next
    click would be told ``submission_in_progress`` instead of being allowed
    to take over (proven by the second ``h.submit()`` below succeeding).
    """
    from botocore.exceptions import ClientError

    real_transact_write_items = _patch_complete_claim_transact(
        h,
        exc=ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
                "CancellationReasons": [{"Code": "None"}, {"Code": "TransactionConflict"}],
            },
            "TransactWriteItems",
        ),
    )

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()

    assert refused.value.reason == "busy"
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    claim = h.submit_row()
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "co_commit_conflict"

    # THE PROOF the release actually freed the key: unpatched, the very next
    # click on the same intent commits cleanly rather than being told
    # "submission_in_progress".
    h.replay._client.transact_write_items = real_transact_write_items
    outcome = h.submit()
    assert outcome.replayed is False
    assert outcome.route == "approval"


def test_a_co_commit_rejected_releases_and_refuses_inconsistent_state(h):
    """Item 3: ``CoCommitRejected`` around ``complete_claim`` -- unreachable
    through every CURRENT writer (both PENDING puts are conditioned on
    ``attribute_not_exists(pk)``), but still handled defensively. Forced via
    a raw ``ClientError`` shaped exactly as ``store.py`` documents: index 0
    (the claim's own condition) unset/None, a later index a genuine
    ``ConditionalCheckFailed``.

    MUTATION-PROVING: removing the ``except CoCommitRejected`` branch would
    let this ``ClientError`` propagate as an unhandled 500 instead of the
    ``inconsistent_state`` refusal asserted below; removing the release
    would leave the claim held for its full lease instead of freed
    immediately (proven by the immediate takeover below).
    """
    from botocore.exceptions import ClientError

    real_transact_write_items = _patch_complete_claim_transact(
        h,
        exc=ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
                "CancellationReasons": [{"Code": "None"}, {"Code": "ConditionalCheckFailed"}],
            },
            "TransactWriteItems",
        ),
    )

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()

    assert refused.value.reason == "inconsistent_state"
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    claim = h.submit_row()
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "co_commit_rejected"

    h.replay._client.transact_write_items = real_transact_write_items


def test_complete_claim_transport_failure_refuses_busy_and_releases_for_takeover(h):
    """Item 3: a plain transport failure (never a co-commit exception) from
    ``complete_claim`` refuses busy, releases the claim, and -- the load-
    bearing assertion -- a LATER click takes it over immediately rather than
    being told the claim is still held.

    MUTATION-PROVING: removing the release call in the ``(ClientError,
    BotoCoreError)`` branch would make the second ``h.submit()`` below raise
    ``submission_in_progress`` instead of committing.
    """
    from botocore.exceptions import ReadTimeoutError

    real_transact_write_items = _patch_complete_claim_transact(h, exc=ReadTimeoutError(endpoint_url="https://dynamodb"))

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()

    assert refused.value.reason == "busy"
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    claim = h.submit_row()
    assert claim["state"] == "pending"
    assert claim["released_reason"] == "complete_claim_transport"

    h.replay._client.transact_write_items = real_transact_write_items
    outcome = h.submit()
    assert outcome.replayed is False
    assert outcome.route == "approval"


def test_an_unrecognised_stored_route_on_replay_refuses_inconsistent_state(h):
    """Item 3: a COMPLETE claim whose stored result names a route this
    dispatcher does not recognise must never be guessed at -- refuses
    ``inconsistent_state`` rather than silently defaulting to "approval".

    MUTATION-PROVING: replacing the ``stored_route not in (...)`` guard with
    an unconditional ``SubmissionOutcome(route=stored_result.get("route",
    "approval"), ...)`` would make this test fail -- it would return a
    replayed outcome with ``route == "approval"`` instead of raising.
    """
    replay_key = submit_replay_key(INTENT_ID)
    h.replay.begin_claim(replay_key, claimant="w1", now=NOW)
    h.replay.complete_claim(replay_key, claimant="w1", result={"route": "some_future_route"}, now=NOW)

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()
    assert refused.value.reason == "inconsistent_state"


def test_a_plain_claim_lost_refuses_busy_without_releasing(h, monkeypatch):
    """Item 4 (T14-R2): a PLAIN ``ClaimLost`` (this claimant's own lease
    expired mid-commit and another worker already took over) must refuse
    busy WITHOUT releasing -- the claim is not ours any more to release.

    MUTATION-PROVING: adding a ``release_best_effort(...)`` call to the
    ``except ClaimLost`` branch would not fail on its OWN fenced no-op
    (``release_claim`` conditions on ``claimant``, so it silently does
    nothing against a claim we no longer hold) -- the real proof is that the
    claim's ``released_reason`` stays UNSET and its ``claimant`` stays the
    winner's, exactly as if this losing call had never touched it at all.
    """
    from src.security.store import ClaimLost

    def _raise_claim_lost(*args, **kwargs):
        raise ClaimLost("claimant lost the race")

    monkeypatch.setattr(h.replay, "complete_claim", _raise_claim_lost)

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()

    assert refused.value.reason == "busy"
    assert h.authority.read_evidence(INTENT_ID, "submission") is None
    claim = h.submit_row()
    # begin_claim (unpatched) still ran and left an ordinary live PENDING
    # claim behind -- proving this handler never called release_claim.
    assert claim["state"] == "pending"
    assert "released_reason" not in claim


def test_evidence_without_a_claim_row_refuses_before_any_claim_is_taken(h):
    """Item 6 (minor): the replay table's claim rows carry only a 7-day TTL
    while ``EVIDENCE#submission`` is retained forever, so "evidence exists,
    no claim row" is the ORDINARY shape of a claim row that aged out -- not
    corruption. Refused in 5b, BEFORE ``begin_claim`` is ever called: no
    claim is taken for this click at all.

    MUTATION-PROVING: reordering 5b back to "only read_claim when evidence
    is absent" would skip this branch entirely and fall through to
    ``begin_claim`` taking a FRESH claim, which this test's assertion that
    ``h.submit_row() is None`` (no claim was ever created) catches.
    """
    h.authority.save_evidence(
        INTENT_ID,
        evidence_id=SUBMISSION_EVIDENCE_ID,
        payload={"route": "approval", "actor_id": REQUESTER},
        now=NOW,
    )
    assert h.submit_row() is None, "precondition: no claim row exists yet"

    with pytest.raises(SubmissionRefused) as refused:
        h.submit()

    assert refused.value.reason == "inconsistent_state"
    assert h.submit_row() is None, "no claim may be taken for this click at all"


def test_route_from_stored_execute_approval_and_inconsistent():
    assert route_from_stored(intent_id="i", decision={"decision": "approve"}, evaluation={}) == "execute"
    assert route_from_stored(intent_id="i", decision=None, evaluation={"requires_human": True}) == "approval"
    with pytest.raises(SubmissionRefused) as e:
        route_from_stored(intent_id="i", decision={"decision": "deny"}, evaluation={})
    assert e.value.reason == "inconsistent_state"
    assert e.value.outcome_unknown is False


def _commit(h, *, route="approval"):
    key = submit_replay_key(INTENT_ID)
    h.replay.begin_claim(key, claimant="w1", now=NOW)
    return commit_submission(
        authority_store=h.authority,
        replay_store=h.replay,
        claim_key=key,
        claimant="w1",
        intent_id=INTENT_ID,
        route=route,
        submission_payload={"actor_id": REQUESTER, "route": route},
        now=NOW,
    )


@pytest.mark.parametrize("route", ["approval", "execute"])
def test_commit_submission_writes_submission_pending_and_completes_the_claim(h, route):
    result = _commit(h, route=route)

    assert result == {"route": route, "intent_id": INTENT_ID}
    assert h.authority.read_evidence(INTENT_ID, SUBMISSION_EVIDENCE_ID)["route"] == route
    assert h.authority.read_pending(INTENT_ID) is not None
    claim = h.submit_row()
    assert claim["state"] == "complete"
    assert claim["result"] == result


@pytest.mark.parametrize("route", ["", "Execute", "dispatch", None])
def test_commit_submission_refuses_an_unrecognised_route_before_any_write(h, route):
    with pytest.raises(ValueError, match="route"):
        _commit(h, route=route)

    assert h.authority.read_evidence(INTENT_ID, SUBMISSION_EVIDENCE_ID) is None
    assert h.authority.read_pending(INTENT_ID) is None
    assert h.submit_row()["state"] == "pending", "the claim must be left untouched"


def test_a_transport_failure_is_busy_with_outcome_unknown(h, monkeypatch):
    from botocore.exceptions import ClientError

    def _boom(*args, **kwargs):
        raise ClientError({"Error": {"Code": "InternalServerError", "Message": "x"}}, "TransactWriteItems")

    monkeypatch.setattr(h.replay, "complete_claim", _boom)

    with pytest.raises(SubmissionRefused) as refused:
        _commit(h)

    assert refused.value.reason == "busy"
    assert refused.value.outcome_unknown is True
    assert h.submit_row()["released_reason"] == "complete_claim_transport"


@pytest.mark.parametrize(
    ("exc", "reason", "released"),
    [
        (CoCommitRejected("rejected", failed_indices=(1,)), "inconsistent_state", True),
        (CoCommitConflict("conflict"), "busy", True),
        (ClaimLost("lost"), "busy", False),
    ],
    ids=["co_commit_rejected", "co_commit_conflict", "claim_lost"],
)
def test_known_commit_failures_are_not_outcome_unknown(h, monkeypatch, exc, reason, released):
    def _raise(*args, **kwargs):
        raise exc

    monkeypatch.setattr(h.replay, "complete_claim", _raise)

    with pytest.raises(SubmissionRefused) as refused:
        _commit(h)

    assert refused.value.reason == reason
    assert refused.value.outcome_unknown is False
    assert ("released_reason" in h.submit_row()) is released
