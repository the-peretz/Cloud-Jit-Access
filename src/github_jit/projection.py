"""Authority state -> public-screen vocabulary (design section 6; plan Task 21).

The existing web console and Slack screens speak the AWS status vocabulary
("pending", "granted", "expired", ...). GitHub access is described by the
authority's own lifecycle enums, which are strictly richer. This module is
the one-way translation between them, and it is PURE: it reads no store,
holds no credential, and can write nothing. That is deliberate and pinned by
``tests/github_jit/test_projection.py`` -- a projection module that could
write would be a second door into authority state, and the whole point of
the projection is that a public screen never becomes a source of truth.

**THE INVARIANT: pending verification is not active.**

Design section 6 is explicit that "unknown provider outcomes remain
pending", and ``models._ALLOWED_OUTCOMES`` makes that structural -- ACTIVE
permits only ``OBSERVED_SUCCESS``. The public vocabulary has no word for
"we asked GitHub and do not yet know", and the nearest available words are
both wrong in a dangerous direction: "granted" tells the requester their
access is live when the call may have failed, and "expired" tells an
operator the cleanup succeeded when it may not have. So GRANT_PENDING and
REVOCATION_PENDING both project to statuses OUTSIDE
``ACTIVE_PUBLIC_STATUSES``, and the projection carries a separate
``verified`` boolean that is True only for a CONFIRMED mutation. A screen
that wants to say "you have access" must consult ``verified``, not the
status string.

**Totality over ad hoc branches.** ``_PUBLIC_STATUS`` is an exhaustive
per-state table read with a no-default dict lookup, the same technique
``models._ALLOWED_OUTCOMES`` uses and for the same reason: a lifecycle
state added by a later task fails LOUDLY here rather than silently
rendering as whatever a ``.get()`` default happened to be. Task 19 chose
this shape over local branches for ``provider_outcome_for``; this module
follows it.

**The baseline tri-state survives the projection.** ``DirectBaseline``
distinguishes PRESENT / ABSENT / UNKNOWN and its ``.direct_role`` property
RAISES ``ValueError("baseline_unresolved")`` on UNKNOWN rather than
returning ``None``, precisely so that a consumer cannot mistake "not
established" for "no access". A projection that flattened that to a boolean
would undo the protection at the last step. ``BaselineDisplay`` therefore
carries ``known`` AND a ``label``, and an UNKNOWN display is not equal to an
ABSENT one -- pinned by a test that asserts the two are DISTINGUISHABLE,
not merely that each field has the expected value.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime

from src.github_jit.models import (
    DirectBaseline,
    OperationLifecycleState,
    ProviderOutcome,
)

#: The public statuses that mean "this access is LIVE right now". A screen
#: deciding whether to show a grant as usable, or to offer a revoke button,
#: must test membership here rather than string-matching a status it
#: recognises -- the set is the contract, the individual strings are not.
#:
#: Deliberately a single-element set today. It is a SET rather than a bare
#: constant because the question callers ask is "is this status active?",
#: and a set makes the answer a membership test that stays correct if the
#: authority ever distinguishes two live shapes; an ``== "granted"`` check
#: scattered across screens would not.
ACTIVE_PUBLIC_STATUSES = frozenset({"granted"})

#: Exhaustive state -> public status. No defaults: see the module docstring.
#:
#: Why each non-obvious mapping is what it is:
#:
#: - GRANT_PENDING -> "grant_pending", NOT "granted". The provider call is
#:   or was in flight. This is the mapping the whole module exists for.
#: - AUTHORIZED -> "approved". The authority approved it; GitHub has not
#:   been touched. "approved" is the existing vocabulary's word for exactly
#:   that and is not in ACTIVE_PUBLIC_STATUSES.
#: - REVOCATION_PENDING -> "revoking", NOT "expired". Cleanup in flight is
#:   not proof cleanup happened; design section 7 is explicit that a 204 is
#:   insufficient proof of effective removal.
#: - FAILED -> "failed", never "denied": a denial is a policy decision a
#:   requester can act on, a failure is an operational condition they cannot.
_PUBLIC_STATUS: dict[OperationLifecycleState, str] = {
    OperationLifecycleState.REQUESTED: "pending",
    OperationLifecycleState.PENDING_APPROVAL: "pending",
    OperationLifecycleState.AUTHORIZED: "approved",
    OperationLifecycleState.GRANT_PENDING: "grant_pending",
    OperationLifecycleState.ACTIVE: "granted",
    OperationLifecycleState.REVOCATION_PENDING: "revoking",
    OperationLifecycleState.EXPIRED: "expired",
    OperationLifecycleState.REVOKED: "revoked",
    OperationLifecycleState.DENIED: "denied",
    OperationLifecycleState.FAILED: "failed",
}

# Import-time totality assert, mirroring models._ALLOWED_OUTCOMES. A state
# added later without an entry here would otherwise only fail on the one
# request that happened to reach it.
assert set(_PUBLIC_STATUS) == set(OperationLifecycleState), (
    "_PUBLIC_STATUS must map every OperationLifecycleState: missing "
    f"{sorted(state.value for state in set(OperationLifecycleState) - set(_PUBLIC_STATUS))}"
)


def project_status(state: OperationLifecycleState) -> str:
    """The public status for one authority lifecycle state.

    **The isinstance check is load-bearing, not defensive noise.**
    ``OperationLifecycleState`` is a ``str`` enum, so
    ``"grant_pending" == OperationLifecycleState.GRANT_PENDING`` is True and
    the two hash identically -- a bare ``_PUBLIC_STATUS[state]`` therefore
    ACCEPTS the raw string and returns a mapping for it. That is precisely
    the laundering this function must refuse: a caller holding a mutable
    public row's status field could otherwise feed it in and receive an
    authority-shaped answer. The no-default lookup alone does not close
    that; the type check does.

    Raises ``KeyError`` either way -- for a wrong-typed input as well as an
    unmapped member -- so a caller has one failure mode to handle, and an
    unmapped state added by a later task still fails LOUDLY.
    """
    if not isinstance(state, OperationLifecycleState):
        raise KeyError(
            f"project_status requires an OperationLifecycleState member, got {type(state).__name__} "
            f"{state!r} -- a public status string is not an authority fact"
        )
    return _PUBLIC_STATUS[state]


@dataclasses.dataclass(frozen=True)
class GitHubAccessProjection:
    """One entitlement, rendered for an existing screen.

    ``account_id`` carries the REPOSITORY id: the brief permits the
    repository to occupy the existing wire ``account_id`` compatibility slot
    so the console's list rendering keeps working unchanged. ``provider`` is
    always the explicit string ``"github"`` and ``repository_id`` repeats the
    value under its true name, so a screen that wants a repository label has
    one and nothing has to infer the meaning of ``account_id`` from context.

    ``verified`` is the security-bearing field. ``status`` is for display;
    ``verified`` is what a caller must test before asserting that access
    exists. They are separate because the public vocabulary cannot express
    "pending verification" and this class must not force that distinction to
    be re-derived by every screen.
    """

    entitlement_key: str
    provider: str
    account_id: str
    repository_id: str
    role: str
    status: str
    verified: bool
    manual_review: bool
    expires_at: datetime | None


def projection_from_operation(
    *,
    entitlement_key: str,
    state: OperationLifecycleState,
    outcome: ProviderOutcome,
    manual_review: bool,
    repository_id: str,
    role: str,
    expires_at: datetime | None,
) -> GitHubAccessProjection:
    """Build the public projection from AUTHORITY-OWNED facts only.

    Every parameter is either an authority enum or a value read from an
    authority-owned record. Nothing here is derived from a public request
    row -- and ``state`` being typed as an enum is what enforces that: a
    caller holding only a public status string cannot construct one.

    ``verified`` requires BOTH an ACTIVE state and an OBSERVED_SUCCESS
    outcome. The conjunction is deliberate even though
    ``models._ALLOWED_OUTCOMES`` already forbids the other combination at
    construction: this function may be handed values that never passed
    through an ``Operation``, and a claim that access is live is exactly the
    claim that should not depend on a validator elsewhere having run.
    """
    return GitHubAccessProjection(
        entitlement_key=entitlement_key,
        provider="github",
        account_id=repository_id,
        repository_id=repository_id,
        role=role,
        status=project_status(state),
        verified=(state is OperationLifecycleState.ACTIVE and outcome is ProviderOutcome.OBSERVED_SUCCESS),
        manual_review=bool(manual_review),
        expires_at=expires_at,
    )


@dataclasses.dataclass(frozen=True)
class BaselineDisplay:
    """A baseline rendered for a screen, with the tri-state intact.

    ``label`` exists so UNKNOWN has a word of its own. Without it the only
    honest rendering of an unresolved baseline would be an empty role, which
    is byte-identical to a known absence -- the exact collapse
    ``DirectBaseline`` was built to prevent, reintroduced at the last step.
    """

    known: bool
    direct_role: str | None
    label: str


def baseline_display(baseline: DirectBaseline) -> BaselineDisplay:
    """Render a baseline WITHOUT letting ``baseline_unresolved`` escape.

    ``.direct_role`` raises on an UNKNOWN baseline. That raise is correct at
    the model layer -- it stops a consumer deleting a permanent role -- but
    letting it reach a screen render would turn an unresolved baseline into
    a 500. So ``.known`` is checked FIRST and the unknown branch never reads
    the property at all.
    """
    if not baseline.known:
        return BaselineDisplay(known=False, direct_role=None, label="unknown")
    role = baseline.direct_role
    if role is None:
        return BaselineDisplay(known=True, direct_role=None, label="no direct access")
    return BaselineDisplay(known=True, direct_role=role, label=role)
