"""Tests for the pure classification/derivation layer (Task 9).

``classify_operation`` and ``derive_status`` are pure: no I/O, no storage,
imports only ``src.github_jit.models`` enums,
``src.github_jit.cancellation_reasons.CANCELLATION_REASONS`` and stdlib --
NOT ``src.github_jit.authority`` (T9-R2: that module's chain pulls in
authority_store/policy/signing, which a pure classification module must
never need). This file is exhaustive over the full (state, outcome) enum
product via an explicit expectation table (T9-R1: the prior "exhaustive"
test only iterated CURRENT enum members and stayed green after a fake
catch-all silently absorbed a new state) and over every cancellation reason
(PF7), and pins the precedence table from the brief verbatim.
"""

import itertools
import sys
from datetime import UTC, datetime

import pytest

from src.github_jit.cancellation_reasons import CANCELLATION_REASONS
from src.github_jit.decision_status import (
    DispatchStatus,
    DecisionSnapshot,
    classify_operation,
    derive_status,
    operation_belongs_to_intent,
)
from src.github_jit.models import _ALLOWED_OUTCOMES
from src.github_jit.models import OperationLifecycleState as S
from src.github_jit.models import ProviderOutcome as O
from src.security.slack_rendering import REASON_TEXT, STATUS_TEXT

NOW = datetime(2026, 9, 24, 12, 0, tzinfo=UTC)

LEGAL = [(s, o) for s in S for o in O if o in _ALLOWED_OUTCOMES[s]]

#: T9-R1: the FULL explicit classification, one entry per (state, outcome)
#: pair, legal or not -- not derived by calling classify_operation itself
#: (that would just echo the implementation back), and not a generic
#: "anything in this set" assertion. A new OperationLifecycleState or
#: ProviderOutcome member changes ``set(itertools.product(S, O))`` without
#: changing this table, so the set-equality assertion below fails loudly
#: instead of silently passing 85/85.
#:
#: GRANT_PENDING: unknown for every outcome (spec 7.1 -- unresolved is never
#: a failure). ACTIVE/REVOCATION_PENDING/EXPIRED/REVOKED (the "confirmed
#: grant" states): success for EVERY outcome, legal or not (T9-R2 -- the
#: outcome at REVOCATION_PENDING describes the revoke call, never the
#: original grant; ACTIVE/EXPIRED/REVOKED legally only ever carry
#: OBSERVED_SUCCESS, but classify_operation must not special-case that --
#: it must read success from the state alone). REQUESTED/PENDING_APPROVAL/
#: AUTHORIZED/DENIED (the "pre-grant" states): not_this_grant for every
#: outcome, legal or not (no provider call could have happened at these
#: states regardless of what outcome value a caller passes in). FAILED:
#: definitive_failure for NOT_ATTEMPTED (any reason) and
#: DEFINITE_REJECTION; unknown for the illegal UNKNOWN outcome (never
#: definitive).
EXPECTED: dict[tuple[S, O], str] = {}
for _outcome in O:
    EXPECTED[(S.GRANT_PENDING, _outcome)] = "unknown"
    for _confirmed_state in (S.ACTIVE, S.REVOCATION_PENDING, S.EXPIRED, S.REVOKED):
        EXPECTED[(_confirmed_state, _outcome)] = "success"
    for _pre_grant_state in (S.REQUESTED, S.PENDING_APPROVAL, S.AUTHORIZED, S.DENIED):
        EXPECTED[(_pre_grant_state, _outcome)] = "not_this_grant"
EXPECTED[(S.FAILED, O.NOT_ATTEMPTED)] = "definitive_failure"  # (without already_sufficient)
EXPECTED[(S.FAILED, O.DEFINITE_REJECTION)] = "definitive_failure"
EXPECTED[(S.FAILED, O.OBSERVED_SUCCESS)] = "unknown"  # illegal pair; never definitive
EXPECTED[(S.FAILED, O.UNKNOWN)] = "unknown"  # illegal pair; never definitive

assert set(EXPECTED) == set(itertools.product(S, O)), (
    "EXPECTED must cover the full (state, outcome) product -- a new enum "
    f"member changed the product without updating this table. Missing: "
    f"{set(itertools.product(S, O)) - set(EXPECTED)}; stale: {set(EXPECTED) - set(itertools.product(S, O))}"
)


@pytest.mark.parametrize(("state", "outcome"), sorted(EXPECTED, key=lambda pair: (pair[0].value, pair[1].value)))
def test_classify_operation_matches_the_full_product_table(state, outcome):
    assert classify_operation(state, outcome, None) == EXPECTED[(state, outcome)]


# ---------------------------------------------------------------------------
# classify_operation -- targeted tests kept from the brief / earlier round
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("outcome", list(O))
def test_grant_pending_is_unknown_for_every_outcome_never_a_failure(outcome):
    """Spec 7.1: an unknown outcome is never a failure."""
    assert classify_operation(S.GRANT_PENDING, outcome, "baseline_unresolved") == "unknown"


def test_failed_unknown_cannot_be_constructed():
    """The existing invariant, re-asserted from this call site (spec 7.1)."""
    assert O.UNKNOWN not in _ALLOWED_OUTCOMES[S.FAILED]


def test_failed_unknown_classifies_as_unknown_never_definitive():
    """Mutation target: a mutant collapsing FAILED's else-branch to
    definitive_failure must die here even though the pair is illegal."""
    assert classify_operation(S.FAILED, O.UNKNOWN, None) == "unknown"


def test_already_sufficient_is_no_change_not_a_failure():
    assert classify_operation(S.FAILED, O.NOT_ATTEMPTED, "already_sufficient") == "no_change"


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        (O.NOT_ATTEMPTED, None),
        (O.NOT_ATTEMPTED, "baseline_unresolved"),
        (O.DEFINITE_REJECTION, "github_rejected"),
    ],
)
def test_definitive_failures(outcome, reason):
    assert classify_operation(S.FAILED, outcome, reason) == "definitive_failure"


@pytest.mark.parametrize("outcome", list(O))
def test_revocation_pending_is_success_for_every_outcome(outcome):
    """T9-R2: the outcome at REVOCATION_PENDING describes the REVOKE call,
    not the original grant -- a confirmed grant being revoked must never
    read as anything but success for dispatch-classification purposes,
    regardless of how the revoke call itself is going."""
    assert classify_operation(S.REVOCATION_PENDING, outcome, None) == "success"


def test_expired_and_revoked_are_success_not_definitive_failure():
    """Mutation target: a mutant reading a non-success outcome at
    EXPIRED/REVOKED as definitive_failure must die -- these states legally
    only ever carry OBSERVED_SUCCESS (_ALLOWED_OUTCOMES), so the only
    reachable case is success, and it must classify as such."""
    assert classify_operation(S.EXPIRED, O.OBSERVED_SUCCESS, None) == "success"
    assert classify_operation(S.REVOKED, O.OBSERVED_SUCCESS, None) == "success"


@pytest.mark.parametrize("state", [S.REQUESTED, S.PENDING_APPROVAL, S.AUTHORIZED, S.DENIED])
def test_pre_grant_states_are_not_this_grant(state):
    assert classify_operation(state, O.NOT_ATTEMPTED, None) == "not_this_grant"


def test_classify_operation_raises_on_an_unmapped_state():
    """T9-R1: the pre-fix version fell through to a catch-all
    'not_this_grant' for anything unrecognised, which would have misread an
    in-flight future state as 'no operation for this intent'. The fixed
    version raises instead. Simulated with a stand-in that is not a real
    OperationLifecycleState member, since we cannot add a real enum member
    from a test -- this proves classify_operation does not special-case
    membership away, it dispatches on identity against the four named
    buckets and falls through to raise for anything else."""

    class _NotARealState:
        """Deliberately NOT an OperationLifecycleState member, and not `is`
        any of GRANT_PENDING/FAILED/the confirmed-grant states/the
        pre-grant states -- simulates a new enum member classify_operation
        has not been taught about."""

    with pytest.raises(ValueError, match="unmapped OperationLifecycleState"):
        classify_operation(_NotARealState(), O.NOT_ATTEMPTED, None)


def test_the_classification_is_total_and_raises_only_for_unmapped_states():
    """Exhaustive over the real S x O (legal or not): every real state is
    mapped, so this must never raise for any real enum pair."""
    for state, outcome in itertools.product(S, O):
        classify_operation(state, outcome, None)  # must not raise


# ---------------------------------------------------------------------------
# derive_status
# ---------------------------------------------------------------------------


def _snapshot(**overrides):
    defaults = dict(
        submitted=False,
        decision=None,
        cancellation=None,
        operation=None,
        now=NOW,
    )
    defaults.update(overrides)
    return DecisionSnapshot(**defaults)


#: PF7 + brief precedence table, expressed as one parametrized table so a
#: change to precedence order shows up as a single diff here instead of
#: scattered individual tests.
_TABLE = [
    pytest.param(
        _snapshot(operation=(S.EXPIRED, O.OBSERVED_SUCCESS, None)),
        ("access_ended", None),
        id="access_ended_from_correlated_operation_expired",
    ),
    pytest.param(
        _snapshot(operation=(S.REVOKED, O.OBSERVED_SUCCESS, None)),
        ("access_ended", None),
        id="access_ended_from_correlated_operation_revoked",
    ),
    pytest.param(
        _snapshot(
            operation=(S.ACTIVE, O.OBSERVED_SUCCESS, None),
            cancellation={"reason": "dispatch_expired"},
        ),
        ("granted", None),
        id="operation_success_outranks_stale_cancellation",
    ),
    pytest.param(
        _snapshot(operation=(S.FAILED, O.NOT_ATTEMPTED, "already_sufficient")),
        ("no_change", None),
        id="operation_no_change",
    ),
    pytest.param(
        _snapshot(operation=(S.FAILED, O.NOT_ATTEMPTED, "baseline_unresolved")),
        ("not_granted", "baseline_unresolved"),
        id="operation_definitive_failure",
    ),
    pytest.param(
        _snapshot(
            operation=(S.GRANT_PENDING, O.UNKNOWN, None),
            cancellation={"reason": "dispatch_expired"},
        ),
        ("unconfirmed", None),
        id="operation_unknown_beats_cancellation",
    ),
    pytest.param(
        _snapshot(submitted=True, decision={"decision": "approve"}, cancellation={"reason": "denied"}),
        ("denied", None),
        id="cancellation_denied",
    ),
    pytest.param(
        _snapshot(submitted=True, cancellation={"reason": "approval_expired"}),
        ("expired", "approval_expired"),
        id="cancellation_approval_expired",
    ),
    pytest.param(
        _snapshot(submitted=True, cancellation={"reason": "withdrawn"}),
        ("not_granted", "withdrawn"),
        id="cancellation_withdrawn",
    ),
    pytest.param(
        _snapshot(submitted=True, cancellation={"reason": "manual_revoke"}),
        ("not_granted", "manual_revoke"),
        id="cancellation_manual_revoke",
    ),
    pytest.param(
        _snapshot(submitted=True, decision={"decision": "approve"}),
        ("approved_dispatching", None),
        id="decision_approve",
    ),
    pytest.param(
        # M1 (final wave, group A): the auto-approve route records
        # EVIDENCE#decision=approve at create_request time, BEFORE the
        # requester ever clicks Submit -- `submitted` must be checked before
        # `decision`, or this pre-submit window misreports
        # approved_dispatching while the buttoned Submit-request confirm DM
        # is still the live, un-clicked message.
        _snapshot(submitted=False, decision={"decision": "approve"}),
        ("awaiting_submit", None),
        id="decision_approve_before_submit_is_still_awaiting_submit",
    ),
    pytest.param(
        _snapshot(submitted=True),
        ("awaiting_approval", None),
        id="submitted_no_decision",
    ),
    pytest.param(
        _snapshot(),
        ("awaiting_submit", None),
        id="nothing",
    ),
]


@pytest.mark.parametrize(("snapshot", "expected"), _TABLE)
def test_precedence_table(snapshot, expected):
    assert derive_status(snapshot) == expected


def test_access_ended_requires_a_correlated_operation_not_just_a_timestamp():
    """T9-R2: access_ended derives from the correlated operation's own raw
    state (EXPIRED/REVOKED), never from a bare timestamp with no
    correlated operation. DecisionSnapshot no longer even accepts an
    access_ended_at field -- there is nothing but the operation to derive
    it from."""
    assert "access_ended_at" not in {f.name for f in __import__("dataclasses").fields(DecisionSnapshot)}
    snap = _snapshot()  # no operation at all
    assert derive_status(snap)[0] != "access_ended"


@pytest.mark.parametrize("reason", sorted(CANCELLATION_REASONS))
def test_every_cancellation_reason_maps_to_a_closed_status(reason):
    """PF7: exhaustive over CANCELLATION_REASONS. A new reason added to the
    vocabulary without a corresponding derive_status mapping fails at
    import time (the module-level RuntimeError check) and here.
    """
    status = derive_status(_snapshot(submitted=True, decision={"decision": "approve"}, cancellation={"reason": reason}))
    assert status[0] in {"denied", "expired", "not_granted"}, (reason, status)
    assert status[0] not in {"awaiting_submit", "awaiting_approval", "approved_dispatching"}


# ---------------------------------------------------------------------------
# Vocabulary pins (minors): DispatchStatus <-> STATUS_TEXT, and every
# cancellation/extra reason lands in REASON_TEXT.
# ---------------------------------------------------------------------------


def test_dispatch_status_matches_status_text_keys_exactly():
    assert set(DispatchStatus) == set(STATUS_TEXT)


@pytest.mark.parametrize(
    "reason",
    sorted((CANCELLATION_REASONS - {"denied"}) | {"baseline_unresolved", "entitlement_frozen"}),
)
def test_every_reason_has_render_text(reason):
    """ "denied" is excluded: derive_status maps it to ("denied", None) --
    the status name alone (STATUS_TEXT["denied"]) carries the meaning, and
    the reason is never surfaced, so REASON_TEXT has no "denied" entry."""
    assert reason in REASON_TEXT


# ---------------------------------------------------------------------------
# operation_belongs_to_intent
# ---------------------------------------------------------------------------


def test_operation_belongs_to_intent_matching_nonce():
    assert operation_belongs_to_intent("nonce-1", "nonce-1") is True


def test_operation_belongs_to_intent_mismatched_nonce_is_someone_elses():
    assert operation_belongs_to_intent("nonce-1", "nonce-2") is False


@pytest.mark.parametrize(
    ("operation_nonce", "authorization_nonce"),
    [(None, "nonce-1"), ("nonce-1", None), (None, None)],
)
def test_operation_belongs_to_intent_missing_nonce_is_false(operation_nonce, authorization_nonce):
    assert operation_belongs_to_intent(operation_nonce, authorization_nonce) is False




def test_decision_status_import_in_a_fresh_subprocess_does_not_load_authority():
    """The authoritative version of the import-boundary check: a brand new
    interpreter, importing ONLY decision_status, must not have
    src.github_jit.authority in sys.modules afterwards.

    ``cwd`` is derived from this test file's own path, never hardcoded --
    a hardcoded absolute path only works on the machine/worktree it was
    written in and raises FileNotFoundError anywhere else (CI, a different
    worktree, a fresh clone). ``Path(__file__).resolve()`` is
    .../tests/github_jit/test_decision_status.py, so ``parents[2]`` is the
    repo root (parents[0]=github_jit, [1]=tests, [2]=root) -- the directory
    from which ``import src.github_jit...`` resolves regardless of where
    the tree is checked out.
    """
    import subprocess
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import src.github_jit.decision_status; import sys; "
            "assert 'src.github_jit.authority' not in sys.modules, sorted(sys.modules)",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
