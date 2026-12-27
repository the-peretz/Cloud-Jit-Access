"""Immutable domain models and lifecycle contracts for GitHub JIT access
(design doc section 6; plan Task 3).

Pure domain models only -- no I/O, no boto3, no network, no storage. Every
model is ``@dataclass(frozen=True)``, the established convention in this
codebase (see src/core/workflows.py, src/core/policies.py,
src/api/principal.py). Task 4 adds the stores; nothing here anticipates
persistence.

THE CENTRAL INVARIANT: ``DirectBaseline`` has three distinguishable states,
not two -- PRESENT (known, with a role), ABSENT (known, no direct role), and
UNKNOWN. An unresolved baseline must never collapse into "no access": that
collapse would let a later expiry delete a user's permanent GitHub role.
This is enforced structurally (``__post_init__`` refuses ABSENT/UNKNOWN with
a role, and PRESENT without one), not just documented -- mirroring Task 1's
``scripts/github_jit_probe.py::DirectBaseline``/``BaselineState``, which
solved the same problem for the read-only probe. See the module docstring
end for how the two relate.
"""

from __future__ import annotations

import dataclasses
import enum
from datetime import datetime

ROLE_ORDER = ("read", "triage", "write", "maintain", "admin")


def desired_direct_role(baseline, grants, now):
    if not baseline.known:
        raise ValueError("baseline_unresolved")
    roles = [g.role for g in grants if not g.revoked and g.expires_at > now]
    if baseline.direct_role is not None:
        roles.append(baseline.direct_role)
    return max(roles, key=ROLE_ORDER.index) if roles else None


def _require_aware(value: datetime, field_name: str) -> None:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"{field_name} must be timezone-aware, got a naive datetime")


class _Unset:
    """Sentinel type for "argument not supplied". A plain ``None`` default
    cannot serve here: ``None`` is the legitimate ``direct_role`` value for
    both ABSENT and UNKNOWN baselines, so it cannot also mean "absent
    argument" when reconciling the public keyword with its field-name alias.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return "<unset>"


_UNSET = _Unset()


def _require_known_role(role: str, field_name: str) -> None:
    if role not in ROLE_ORDER:
        raise ValueError(f"{field_name} must be one of {ROLE_ORDER}, got {role!r}")


class OperationLifecycleState(str, enum.Enum):
    """Design section 6's state progression:
    requested -> pending approval/authorized -> grant pending -> active ->
    revocation pending -> expired or revoked. Denied and definitively failed
    are terminal independently of that main line.
    """

    REQUESTED = "requested"
    PENDING_APPROVAL = "pending_approval"
    AUTHORIZED = "authorized"
    GRANT_PENDING = "grant_pending"
    ACTIVE = "active"
    REVOCATION_PENDING = "revocation_pending"
    EXPIRED = "expired"
    REVOKED = "revoked"
    DENIED = "denied"
    FAILED = "failed"


#: Terminal states -- no further lifecycle transition is expected from here.
#: Used both by Operation.__post_init__ (manual_review must never coexist
#: with a terminal state -- "terminal" means resolved, and an operation
#: still needing review is not resolved) and by later tasks' sweep logic.
TERMINAL_STATES = frozenset(
    {
        OperationLifecycleState.EXPIRED,
        OperationLifecycleState.REVOKED,
        OperationLifecycleState.DENIED,
        OperationLifecycleState.FAILED,
    }
)


class ProviderOutcome(str, enum.Enum):
    """A typed provider call result -- never a truthy dictionary (plan,
    "Domain APIs to implement").

    NOT_ATTEMPTED and UNKNOWN are deliberately distinct (Task 3 review
    finding, Critical 1): NOT_ATTEMPTED means no provider call has happened
    for this operation at all (denial, pre-call failure, or a state that
    precedes any call); UNKNOWN means a call WAS made and its result is
    ambiguous (timeout, network failure, ambiguous response) -- "a local
    lease alone is not proof that a timed-out network operation stopped"
    (design section 6). Collapsing these into one UNKNOWN allowed a FAILED
    operation to claim NOT_ATTEMPTED's pre-call innocence while actually
    describing a call whose outcome was never confirmed -- see
    ``_ALLOWED_OUTCOMES`` below, which is exactly why FAILED excludes
    UNKNOWN.
    """

    NOT_ATTEMPTED = "not_attempted"
    OBSERVED_SUCCESS = "observed_success"
    DEFINITE_REJECTION = "definite_rejection"
    UNKNOWN = "unknown"


#: The full, exhaustive (state -> allowed outcomes) legality table. Every
#: OperationLifecycleState member must appear here -- Operation.__post_init__
#: does a dict lookup with no default, so a state added later without an
#: entry here fails LOUDLY at construction time instead of silently
#: bypassing validation (the exact shape of bug that let
#: Operation(ACTIVE, UNKNOWN) and Operation(FAILED, UNKNOWN) both construct
#: before this fix -- a per-state ad hoc set only covered the states someone
#: remembered to add).
#:
#: - REQUESTED / PENDING_APPROVAL / AUTHORIZED: no provider call could have
#:   happened yet -- NOT_ATTEMPTED only.
#: - GRANT_PENDING / REVOCATION_PENDING: the only states where a call may be
#:   in flight or its result ambiguous -- all four outcomes are legal here.
#: - ACTIVE / EXPIRED / REVOKED: assert a CONFIRMED provider mutation --
#:   OBSERVED_SUCCESS only ("unknown provider outcomes remain pending"
#:   applies to ACTIVE too, not just the terminal expiry/revocation states).
#: - DENIED: a policy decision -- no provider call ever happens for a
#:   denial, so NOT_ATTEMPTED only (not DEFINITE_REJECTION, which names a
#:   GitHub-side rejection, not a policy one).
#: - FAILED: definitively failed, reachable either pre-call (e.g.
#:   baseline_unresolved) or via a confirmed provider rejection -- but never
#:   via an unconfirmed call. This is the Critical-1 fix: FAILED no longer
#:   accepts UNKNOWN, closing the permanent-access hole where a timed-out
#:   grant call could be marked terminally failed while GitHub's mutation
#:   may have landed late.
_ALLOWED_OUTCOMES: dict[OperationLifecycleState, frozenset[ProviderOutcome]] = {
    OperationLifecycleState.REQUESTED: frozenset({ProviderOutcome.NOT_ATTEMPTED}),
    OperationLifecycleState.PENDING_APPROVAL: frozenset({ProviderOutcome.NOT_ATTEMPTED}),
    OperationLifecycleState.AUTHORIZED: frozenset({ProviderOutcome.NOT_ATTEMPTED}),
    OperationLifecycleState.GRANT_PENDING: frozenset(ProviderOutcome),
    OperationLifecycleState.ACTIVE: frozenset({ProviderOutcome.OBSERVED_SUCCESS}),
    OperationLifecycleState.REVOCATION_PENDING: frozenset(ProviderOutcome),
    OperationLifecycleState.EXPIRED: frozenset({ProviderOutcome.OBSERVED_SUCCESS}),
    OperationLifecycleState.REVOKED: frozenset({ProviderOutcome.OBSERVED_SUCCESS}),
    OperationLifecycleState.DENIED: frozenset({ProviderOutcome.NOT_ATTEMPTED}),
    OperationLifecycleState.FAILED: frozenset({ProviderOutcome.NOT_ATTEMPTED, ProviderOutcome.DEFINITE_REJECTION}),
}
assert set(_ALLOWED_OUTCOMES) == set(OperationLifecycleState), (
    "every OperationLifecycleState member must have an _ALLOWED_OUTCOMES entry"
)


@dataclasses.dataclass(frozen=True)
class VerifiedGitHubIdentity:
    """The verified self-identity a request is bound to (design section 5:
    verified SAML mapping to an immutable GitHub user ID). ``actor_id`` is
    the corporate/Slack-verified actor; ``github_user_id`` is the immutable
    GitHub-side ID resolved through that mapping. ``github_login`` is
    presentation only and never used for identity comparisons.
    """

    actor_id: str
    github_user_id: str
    github_login: str
    evidence_ref: str

    def __post_init__(self) -> None:
        for field_name in ("actor_id", "github_user_id", "github_login", "evidence_ref"):
            if not getattr(self, field_name):
                raise ValueError(f"VerifiedGitHubIdentity.{field_name} must be non-empty")


@dataclasses.dataclass(frozen=True, init=False)
class DirectBaseline:
    """A (repository, user) direct-role observation with a genuine
    tri-state: PRESENT (known, has a direct role), ABSENT (known, no direct
    role), UNKNOWN (not established -- refuses mutation upstream via
    ``desired_direct_role``'s ``baseline_unresolved``).

    Field list follows the plan's interface section verbatim (``known``,
    ``direct_role``, ``source``, ``observed_at``, ``evidence_ref``), with
    ``known`` expressed as a derived property rather than an independent
    constructor argument -- see the module docstring and this class's
    ``_validate`` for why a standalone boolean is exactly the shape that
    permits the unknown/absent collapse this model exists to prevent.

    Relationship to Task 1's ``scripts/github_jit_probe.py::DirectBaseline``:
    that probe returns ``BaselineState`` (PRESENT/ABSENT/UNKNOWN) plus
    ``role`` and ``reason`` -- the same tri-state shape, field-for-field
    equivalent to this class's ``state``/``direct_role``/``reason``. This
    class additionally carries ``source`` and ``evidence_ref`` (the plan's
    interface, not the probe's), and renames ``role`` to ``direct_role`` to
    match the plan's ``DirectBaseline`` interface verbatim -- Task 15 is
    expected to bridge probe-shaped evidence into this constructor's fields.

    ``direct_role`` is a READ-SIDE property, not a plain field (Task 3
    review, Important 1): the constructor accepts ``direct_role`` as a
    keyword exactly as before, but the underlying storage is
    ``_direct_role`` and reading ``.direct_role`` on an UNKNOWN baseline
    raises ``ValueError("baseline_unresolved")`` instead of silently
    returning ``None``. Without this, ``unknown_baseline.direct_role is
    None`` is indistinguishable from a known absence -- a consumer that
    checks ``if baseline.direct_role is None: remove_direct_collaborator()``
    without first checking ``.known`` would silently delete a user's
    permanent GitHub role on an UNKNOWN baseline. ``desired_direct_role``
    (below) is unaffected: it checks ``.known`` before ever touching
    ``.direct_role``, so it never reaches the raising path -- see the
    module's test suite, which runs the verbatim helper's own tests as
    the compatibility check for this change, not merely a construction
    test.

    A plain ``@property`` shadowing a same-named dataclass field (rather
    than the ``init=False`` + hand-written ``__init__`` shape used here)
    would still let ``dataclasses`` machinery read ``self.direct_role`` for
    the auto-generated ``__repr__``/``asdict``/comparison support --
    meaning ``repr()`` of an UNKNOWN baseline would itself raise. Storing
    under ``_direct_role`` avoids that: ``@dataclass`` still generates
    ``__repr__``/``__eq__``/``__hash__`` against the real fields
    (``_direct_role`` included, so it shows up in ``repr()`` and in
    ``dataclasses.asdict()`` under that name -- Task 4's store layer must
    not assume ``asdict()`` field names match the public constructor
    keywords).

    ``dataclasses.replace()`` accepts EITHER spelling. ``init=False`` on the
    decorator suppresses ``__init__`` generation but does NOT set each
    field's own ``init`` flag to False, so ``replace()`` rebuilds the
    instance by passing every field under its FIELD name -- ``_direct_role=``
    -- which is why ``__init__`` accepts that private alias alongside the
    public ``direct_role`` keyword. Passing both different values at once is
    a caller bug and raises ``TypeError`` rather than picking a winner
    silently. (An earlier revision of this docstring claimed ``replace()``
    had to be called with ``_direct_role=``; in fact, before the alias
    existed, replacing ANY field -- including unrelated ones like
    ``evidence_ref`` -- raised ``TypeError``, because the copied-forward
    ``_direct_role=`` was passed on every call.)
    """

    class State(str, enum.Enum):
        PRESENT = "present"
        ABSENT = "absent"
        UNKNOWN = "unknown"

    class Source(str, enum.Enum):
        """Closed set of provenance kinds a direct-role observation can
        come from (spec section 6 explicitly allows a verified
        administrator import as an alternative to a live API read)."""

        PERMISSION_SOURCES = "permission_sources"
        ADMIN_IMPORT = "admin_import"

    state: DirectBaseline.State
    _direct_role: str | None
    source: DirectBaseline.Source | None
    observed_at: datetime
    evidence_ref: str | None
    reason: str | None = None

    def __init__(
        self,
        *,
        state: DirectBaseline.State,
        direct_role: str | None | _Unset = _UNSET,
        source: DirectBaseline.Source | None,
        observed_at: datetime,
        evidence_ref: str | None,
        reason: str | None = None,
        _direct_role: str | None | _Unset = _UNSET,
    ) -> None:
        # ``_direct_role`` is the FIELD-name alias dataclasses.replace()
        # passes (see the class docstring). A sentinel rather than None is
        # required to tell "not supplied" from the legitimate value None,
        # which ABSENT and UNKNOWN baselines both carry.
        #
        # PRECEDENCE: the public ``direct_role`` keyword WINS. replace()
        # always copies the source instance's ``_direct_role`` forward, so
        # "both supplied" is the ordinary case for
        # ``replace(baseline, direct_role=...)`` -- treating that as an
        # ambiguity error would make the public spelling unusable through
        # replace(), which is precisely the defect being fixed here.
        if direct_role is _UNSET:
            direct_role = _direct_role
        if direct_role is _UNSET:
            raise TypeError("DirectBaseline.__init__() missing required keyword argument 'direct_role'")

        object.__setattr__(self, "state", state)
        object.__setattr__(self, "_direct_role", direct_role)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "observed_at", observed_at)
        object.__setattr__(self, "evidence_ref", evidence_ref)
        object.__setattr__(self, "reason", reason)
        self._validate()

    def _validate(self) -> None:
        _require_aware(self.observed_at, "DirectBaseline.observed_at")

        if self.state is DirectBaseline.State.PRESENT:
            if self._direct_role is None:
                raise ValueError("DirectBaseline PRESENT requires a direct_role")
            _require_known_role(self._direct_role, "DirectBaseline.direct_role")
        else:
            # ABSENT and UNKNOWN can never carry a role -- this is the
            # structural half of the central invariant: unknown must not
            # collapse into "no access" carrying a stale/guessed role, and
            # a known absence is not license to invent one either.
            if self._direct_role is not None:
                raise ValueError(f"DirectBaseline.direct_role must be None when state is {self.state.value!r}")

        if self.state is DirectBaseline.State.UNKNOWN:
            if not self.reason:
                raise ValueError("DirectBaseline UNKNOWN requires a reason")
        else:
            # Known states (PRESENT/ABSENT) must carry their provenance --
            # an observation the caller cannot cite is not a known state.
            if self.source is None:
                raise ValueError(f"DirectBaseline.source is required when state is {self.state.value!r}")
            if not self.evidence_ref:
                raise ValueError(f"DirectBaseline.evidence_ref is required when state is {self.state.value!r}")

    @property
    def known(self) -> bool:
        """``known=False`` cannot become ``direct_role=None`` meaning
        absence -- ``_validate`` already forbids UNKNOWN from carrying a
        role, so this property can never be defeated by direct
        construction. Exposed as a derived property (not a constructor
        argument) specifically so nothing can set ``known`` independently
        of ``state``.
        """
        return self.state is not DirectBaseline.State.UNKNOWN

    @property
    def direct_role(self) -> str | None:
        """Raises ``ValueError("baseline_unresolved")`` when ``state`` is
        UNKNOWN -- the read-side half of the central invariant. Callers
        must check ``.known`` (or catch this) before reading; see the class
        docstring."""
        if self.state is DirectBaseline.State.UNKNOWN:
            raise ValueError("baseline_unresolved")
        return self._direct_role


@dataclasses.dataclass(frozen=True)
class GrantIntent:
    """The authenticated request to elevate one self-identity's direct role
    on one repository. Roles are validated at construction (five allowed
    GitHub roles only; custom repository roles are out of scope for this
    feature). ``entitlement_key`` is stable across a GitHub login rename --
    it is built from immutable IDs only, never the display login.
    """

    intent_id: str
    identity: VerifiedGitHubIdentity
    actor_id: str
    organization_id: str
    repository_id: str
    role: str
    requested_duration_hours: int
    justification: str
    requested_at: datetime

    def __post_init__(self) -> None:
        if not self.intent_id:
            raise ValueError("GrantIntent.intent_id must be non-empty")
        if not self.organization_id or not self.repository_id:
            raise ValueError("GrantIntent.organization_id and repository_id must be non-empty")
        _require_known_role(self.role, "GrantIntent.role")
        if not isinstance(self.requested_duration_hours, int) or isinstance(self.requested_duration_hours, bool):
            raise ValueError("GrantIntent.requested_duration_hours must be an int")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation
        if self.requested_duration_hours <= 0:
            raise ValueError("GrantIntent.requested_duration_hours must be positive")
        if not self.justification:
            raise ValueError("GrantIntent.justification must be non-empty")
        _require_aware(self.requested_at, "GrantIntent.requested_at")

        # Self-only identity binding (spec section 1: "Self-access is the
        # initial supported scope"): the authenticated actor must be the
        # same actor the verified identity was resolved for.
        if self.actor_id != self.identity.actor_id:
            raise ValueError(
                f"GrantIntent.actor_id {self.actor_id!r} does not match "
                f"identity.actor_id {self.identity.actor_id!r} -- self-only access only"
            )

    def entitlement_key(self) -> str:
        """Stable across a GitHub login rename: built entirely from
        immutable IDs (organization, repository, GitHub user ID), never the
        display login."""
        return f"{self.organization_id}/{self.repository_id}/{self.identity.github_user_id}"


@dataclasses.dataclass(frozen=True)
class ManagedGrant:
    """One time-limited direct-role grant this system created and manages.
    Named ``ManagedGrant`` rather than "lease": the spec reserves "lease" for
    a worker's exclusive ownership of an in-flight *operation*
    (see ``Operation.lease_owner``/``lease_expires_at`` below), a distinct
    concept from a grant's own validity window.

    Field names (``role``, ``revoked``, ``expires_at``) match the brief's
    ``desired_direct_role`` helper verbatim -- do not rename them.
    """

    grant_id: str
    role: str
    granted_at: datetime
    expires_at: datetime
    revoked: bool

    def __post_init__(self) -> None:
        if not self.grant_id:
            raise ValueError("ManagedGrant.grant_id must be non-empty")
        _require_known_role(self.role, "ManagedGrant.role")
        _require_aware(self.granted_at, "ManagedGrant.granted_at")
        _require_aware(self.expires_at, "ManagedGrant.expires_at")
        if not isinstance(self.revoked, bool):
            raise ValueError("ManagedGrant.revoked must be a bool")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation


@dataclasses.dataclass(frozen=True)
class Operation:
    """One entitlement's lifecycle record, spanning its full progression
    (``requested`` through ``expired``/``revoked``/``denied``/``failed``) --
    not a single provider call. Grant-vs-revoke is DERIVABLE from ``state``,
    not a separate field: ``GRANT_PENDING`` implies a grant call is (or was)
    in flight, ``REVOCATION_PENDING`` implies a revoke call, and every other
    state implies no provider call is currently in flight. A standalone
    ``kind``/``action`` field would be redundant with ``state`` and could
    contradict it (e.g. ``kind="grant"`` alongside
    ``state=REVOCATION_PENDING``); deriving it keeps exactly one field
    authoritative over what phase this operation is in.

    Note for Task 18: FAILED is reachable from the grant phase (a grant call
    that is confirmed rejected or fails before any call) but NOT from the
    revoke phase -- a failed revocation would leave managed access live, so
    it must stay REVOCATION_PENDING with manual_review set and an alert
    (spec section 7: "alert on first failed expiry attempt"), never
    terminal FAILED.

    ``lease_owner``/``lease_expires_at`` are the worker's exclusive-ownership
    lease over THIS operation (design section 6: "Serialize grant and
    revoke operations per entitlement ... bound call/worker lifetime"),
    distinct from ``ManagedGrant``'s own validity window.

    ``manual_review`` is an orthogonal flag for an unresolved condition
    requiring operator attention -- never itself a lifecycle state, and
    never true alongside ANY terminal state (``TERMINAL_STATES``): terminal
    means resolved, and an operation still flagged for review is not
    resolved, whether it is EXPIRED, REVOKED, DENIED, or FAILED (design
    section 6: "manual_review is a flagged unresolved condition, never
    successful expiry").

    ``outcome`` legality is governed by ``_ALLOWED_OUTCOMES``, an exhaustive
    per-state table (not a same-shaped ad hoc set per check) -- see that
    table's docstring for the full rationale, in particular why FAILED
    excludes ``ProviderOutcome.UNKNOWN`` (Task 3 review Critical 1).
    """

    operation_id: str
    entitlement_key: str
    state: OperationLifecycleState
    outcome: ProviderOutcome
    manual_review: bool
    lease_owner: str | None
    lease_expires_at: datetime | None
    updated_at: datetime

    def __post_init__(self) -> None:
        if not self.operation_id:
            raise ValueError("Operation.operation_id must be non-empty")
        if not self.entitlement_key:
            raise ValueError("Operation.entitlement_key must be non-empty")
        _require_aware(self.updated_at, "Operation.updated_at")
        if self.lease_expires_at is not None:
            _require_aware(self.lease_expires_at, "Operation.lease_expires_at")
        if not isinstance(self.manual_review, bool):
            raise ValueError("Operation.manual_review must be a bool")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation

        if self.manual_review and self.state in TERMINAL_STATES:
            raise ValueError(
                f"Operation cannot be flagged manual_review while state is {self.state.value!r} -- "
                "manual_review is a flagged unresolved condition, never true alongside a terminal state"
            )

        allowed_outcomes = _ALLOWED_OUTCOMES[self.state]
        if self.outcome not in allowed_outcomes:
            allowed_names = sorted(outcome.value for outcome in allowed_outcomes)
            raise ValueError(
                f"Operation state {self.state.value!r} does not allow outcome {self.outcome.value!r} -- "
                f"allowed outcomes for this state are {allowed_names}"
            )


@dataclasses.dataclass(frozen=True)
class ExecutionAuthorization:
    """The KMS-signed envelope a worker consumes to perform one grant/revoke
    (design section 4 step 5; plan's envelope-fields list). Its
    ``approved_duration_hours`` is the entitlement's own approved ceiling --
    NOT the same value as this envelope's own ``issued_at``/``expires_at``
    execution TTL, which is deliberately short-lived
    (``GitHubJitConfig.execution_authorization_ttl_seconds``) and unrelated
    to how long the resulting grant will last.
    """

    schema_version: int
    audience: str
    action: str
    request_id: str
    organization_id: str
    installation_id: str
    repository_id: str
    user_id: str
    role: str
    approved_duration_hours: int
    policy_version: str
    operation_generation: int
    nonce: str
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        for field_name in (
            "audience",
            "action",
            "request_id",
            "organization_id",
            "installation_id",
            "repository_id",
            "user_id",
            "policy_version",
            "nonce",
        ):
            if not getattr(self, field_name):
                raise ValueError(f"ExecutionAuthorization.{field_name} must be non-empty")
        _require_known_role(self.role, "ExecutionAuthorization.role")
        if not isinstance(self.approved_duration_hours, int) or isinstance(self.approved_duration_hours, bool):
            raise ValueError("ExecutionAuthorization.approved_duration_hours must be an int")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation
        if self.approved_duration_hours <= 0:
            raise ValueError("ExecutionAuthorization.approved_duration_hours must be positive")
        if not isinstance(self.operation_generation, int) or isinstance(self.operation_generation, bool):
            raise ValueError("ExecutionAuthorization.operation_generation must be an int")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation
        if self.operation_generation < 0:
            raise ValueError("ExecutionAuthorization.operation_generation must be non-negative")
        _require_aware(self.issued_at, "ExecutionAuthorization.issued_at")
        _require_aware(self.expires_at, "ExecutionAuthorization.expires_at")
        if self.expires_at <= self.issued_at:
            raise ValueError("ExecutionAuthorization.expires_at must be after issued_at")
