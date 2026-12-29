"""Task 13: the PRIVATE CREDENTIAL BROKER -- the only component that holds
the GitHub App private key.

Spec section 5 is blunt about the stakes: *"The App key can mint tokens
across the installation: the broker is consequently highly trusted."* So the
whole design of this module is about narrowing what a single mint can be
used for, and about making sure the values that define that narrowing come
from DURABLE STATE rather than from whoever asked.

**THE LANE IS FIXED BY THE ENDPOINT, NEVER BY THE EVENT.** This is the
central property and the reason this module looks the way it does. Lambda
does not put a trustworthy caller IAM identity inside an ordinary event:
``event`` is entirely caller-shaped, and ``context`` names the *invoked
function*, not the calling principal. So there is no lane field, no
``caller_role`` field, and nothing here reads either one. ``Lane`` arrives
as a keyword-only argument with NO DEFAULT, supplied by one of three
module-level entry points in ``src/app_github_broker.py`` that bind it at
definition time -- and each of those entry points is the ``image_config.command``
of exactly one deployed function, reachable by exactly one worker role.

The reason definition-time binding beats the alternatives, stated once:

* A *validated* ``lane`` field still depends on somebody's comparison being
  right, and an attacker who can invoke the sync broker just says
  ``{"lane": "grant"}``.
* An *environment variable* (``BROKER_LANE=grant``) has a missing-value
  failure mode: unset means either a crash or, worse, a default. A default
  lane is a lane an attacker gets for free by causing a configuration error.
* Definition-time binding has NEITHER. The lane cannot be absent, cannot be
  defaulted, and cannot be supplied by a caller, because the module never
  performs a lookup that could yield it. That is a property a test can
  assert on the source, and ``tests/github_jit/test_broker.py`` does.

**WHAT EACH LANE PROVES BEFORE ANY TOKEN EXISTS.** Every value that ends up
in a token's scope is read from durable state. Nothing scope-bearing comes
off the event -- not the repository, not the installation, not the
permissions.

* **Grant** -- given an ``intent_id``: the intent exists; neither
  cancellation channel is set; the live authorization row's nonce
  matches the operation row's; the durable ``grant_deadline`` has not
  passed; the operation is ``GRANT_PENDING``. Scope: the intent's saved
  ``repository_id``, ``administration: write`` + ``metadata: read``, plus
  ``members: read`` -- the grant path resolves the requester's SAML identity
  before it writes, and that read is organization-level.
* **Revoke** -- given an ``entitlement_key``: the operation row is
  ``REVOCATION_PENDING``, and THAT IS THE WHOLE AUTHORITY. Deliberately no
  cancellation check, no deadline check, no envelope: a revocation happens
  *because* a grant is over, so the deadline is past by definition, the
  intent is very often cancelled, and the grant envelope expired hours ago.
  Applying the grant lane's checks here would make cleanup impossible
  exactly when it is due, leaving managed access live forever. The brief:
  *"the revoke lane derives cleanup authority from DURABLE PENDING CLEANUP,
  not from an expired grant-create envelope."*
* **Sync** -- no per-operation state (it enumerates the catalog, not one
  entitlement). Scope: NO repository narrowing, and read-only permissions
  only (spec section 5: *"Sync receives read-only tokens"*).

**NO KMS.** The broker re-reads authority state itself; it does not verify
signed envelopes. It therefore needs neither ``kms:Sign`` nor ``kms:Verify``
and is granted neither -- an unused capability is a standing one.

**NO STS.** There is nothing STS could tell this process about its caller
that would be trustworthy, which is the entire reason for the endpoint-bound
lane.

**NOTHING IS PERSISTED.** The token cache is a module-level dict. This module
performs no DynamoDB write, no SQS send, and no secret write, so no token or
key can reach durable intent, a queue body, a request record, or the UI --
spec section 5: *"Do not store keys or tokens in Terraform variables/state,
logs, queue bodies, UI, or request records."*

**REDACTION.** Task 5 found four leak sites in one module, including
exception messages interpolating caller data. Discipline here, matching Task
12's: no log statement interpolates a token, a PEM, a URL, a response body,
or ``str(exc)``; exception logging carries ``type(exc).__name__`` only and
never ``exc_info=True``; ``IssuedToken.__repr__`` is explicit and omits the
token; and every refusal is a fixed structured reason code that echoes
nothing.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import logging
import math
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from src.github_jit.client import CallOutcome, GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.decision_status import operation_belongs_to_intent
from src.github_jit.models import OperationLifecycleState
from src.github_jit.org_config import GitHubApp, OrganizationConfig

logger = logging.getLogger(__name__)


class Lane(str, enum.Enum):
    """The three credential lanes. Each corresponds to exactly one deployed
    Lambda function, one execution role, and one worker permitted to invoke
    it. There is no fourth member and no "default"."""

    GRANT = "grant"
    REVOKE = "revoke"
    SYNC = "sync"


BASELINE_READ_PERMISSIONS: dict[str, str] = {
    "metadata": "read",
    "members": "read",
    "organization_administration": "read",
}

LANE_PERMISSIONS: dict[Lane, dict[str, str]] = {
    Lane.GRANT: {"administration": "write", **BASELINE_READ_PERMISSIONS},
    Lane.REVOKE: {"administration": "write", **BASELINE_READ_PERMISSIONS},
    # Read-only, and every value is checked to be "read" by a test, so a
    # permission added here with a write value fails the suite.
    # ``organization_administration: read`` is required for the same reason
    # as grant's: ``sync_identities`` -> ``enumerate_identities`` runs the
    # same SAML query, as its whole purpose rather than as one step.
    Lane.SYNC: {
        "metadata": "read",
        "administration": "read",
        "members": "read",
        "organization_administration": "read",
    },
}

#: The App JWT's lifetime. GitHub's hard ceiling is 600 seconds and it
#: refuses anything beyond; 300 leaves generous headroom without making the
#: credential long-lived. ``iat`` is backdated by ``_JWT_BACKDATE_SECONDS``
#: because GitHub rejects a JWT whose ``iat`` is in the future by even a
#: second, and Lambda clocks are not perfect.
JWT_TTL_SECONDS = 300
_JWT_BACKDATE_SECONDS = 60
_JWT_ALGORITHM = "RS256"

#: THE REVOCATION RESERVE (spec section 3: "Reconciliation and credential
#: issuance must remain available during grant overload... reserve a
#: revocation budget in shared GitHub API/token issuance capacity").
#:
#: Expressed where it can actually be enforced: the GRANT lane declines to
#: mint once GitHub's own ``x-ratelimit-remaining`` has fallen to this floor,
#: leaving that headroom for cleanup. The REVOKE lane has no floor at all --
#: the reserve exists FOR cleanup, so cleanup is never the thing it turns
#: away. This is deliberately not a distributed limiter: a shared counter
#: would need durable state, and this module persists nothing. It is a
#: last-observed-signal backstop, and the primary separation is the
#: per-function ``reserved_concurrent_executions`` in Terraform.
REVOKE_RESERVE_REQUESTS = 100

#: Structured refusal reasons. Fixed codes that echo nothing -- Task 5's
#: discipline. Every one of these is asserted somewhere in the test suite.
_REASONS = (
    "unknown_intent",
    "intent_cancelled",
    "no_authorization_issued",
    "no_grant_deadline",
    "grant_deadline_passed",
    "no_operation",
    "operation_superseded",
    "operation_not_grant_pending",
    "operation_not_pending_cleanup",
    "installation_unconfigured",
    "installation_organization_mismatch",
    "organization_not_configured",
    "invalid_repository_id",
    "app_key_unavailable",
    "app_authentication_rejected",
    "token_mint_failed",
    "token_response_malformed",
    "permissions_not_as_requested",
    "repository_scope_not_as_requested",
    "api_reserve_exhausted",
    "lane_not_handled",
)


class BrokerRefused(Exception):
    """A refusal carrying a FIXED structured reason and no caller data.

    ``.reason`` is what callers and log lines use. ``str(exc)`` is
    deliberately the same fixed code, so even a careless ``str(exc)``
    somewhere downstream cannot leak anything -- unlike an f-string message
    quoting an identifier, which is one of the four leak sites Task 5 found.
    """

    def __init__(self, reason: str) -> None:
        assert reason in _REASONS, f"unknown broker refusal reason {reason!r}"
        super().__init__(reason)
        self.reason = reason


@dataclasses.dataclass(frozen=True)
class IssuedToken:
    """One minted, scope-verified installation token.

    ``repr=False`` on the token AND an explicit ``__repr__``: a dataclass
    repr that included it would leak the credential into any traceback that
    happened to render this object, which is exactly the class of leak Task
    12 closed on the client.
    """

    token: str = dataclasses.field(repr=False)
    expires_at: datetime
    lane: Lane
    installation_id: str
    repository_ids: tuple[int, ...] | None
    permissions: dict[str, str]
    #: The INSTALLATION's own granted permissions, or None when they could
    #: not be determined. DISTINCT from ``permissions`` above, which is this
    #: token's minted scope: GitHub echoes the REQUESTED subset on a mint, so
    #: a lane minted ``administration: read`` cannot learn from its own token
    #: that the installation holds ``write``. Sync-lane only; None on every
    #: other lane by design, not by failure.
    installation_permissions: dict[str, str] | None = None

    def __repr__(self) -> str:
        return (
            f"IssuedToken(lane={self.lane.value!r}, installation_id={self.installation_id!r}, "
            f"repository_ids={self.repository_ids!r}, permissions={sorted(self.permissions)!r}, "
            f"installation_permissions={self.installation_permissions!r}, "
            f"expires_at={self.expires_at.isoformat()!r})"
        )

    __str__ = __repr__


@dataclasses.dataclass(frozen=True)
class _TokenScope:
    """What a lane resolved to, entirely from durable state."""

    organization_id: str
    installation_id: str
    repository_ids: tuple[int, ...] | None
    permissions: dict[str, str]


def early_expiry_margin_seconds(config: GitHubJitConfig) -> int:
    """How long BEFORE its stated expiry a cached token stops being served.

    DERIVED FROM CONFIG, not a literal, in the same manner as
    ``GitHubJitConfig``'s quarantine relationship. A token handed out with 12
    seconds of life to a worker whose own budget is 30 seconds expires
    mid-operation -- and a mutation that fails on an expired credential AFTER
    the PUT went out is precisely the ambiguous write this whole feature
    exists to avoid (design section 6: "a local lease alone is not proof that
    a timed-out network operation stopped").

    Deriving it means raising ``worker_timeout_seconds`` cannot silently
    reintroduce that hazard, which a constant would.
    """
    return config.worker_timeout_seconds + config.github_http_timeout_seconds + config.clock_allowance_seconds


#: The capability lookup's own ceiling. One attempt at
#: github_http_timeout_seconds (5s) plus a little slack; deliberately far
#: below the 30s Lambda so enrichment can never be what CAUSES an invocation
#: that has already minted a token to time out. This bounds the per-socket-
#: operation timeout the client's opener is given (connect, each read; see
#: ``GitHubApiClient._attempt``), not the lookup's total wall time -- DNS
#: resolution is not covered by that timeout either, so a slow lookup can
#: still take longer than this many seconds in absolute terms. Under the
#: client's own ``min(github_http_timeout_seconds, remaining)`` clamp, this
#: ceiling is not what actually reaches the wire while that config stays at
#: or below 6 (the smaller config value binds instead); it only becomes the
#: effective bound if ``github_http_timeout_seconds`` is ever raised above 6.
CAPABILITY_LOOKUP_SECONDS = 6
#: Time reserved for returning the envelope after the lookup. If less than
#: this remains, enrichment is SKIPPED -- an unenriched token beats a
#: timed-out invocation that returns nothing at all.
CAPABILITY_RESPONSE_RESERVE_SECONDS = 3


# ---------------------------------------------------------------------------
# The process-local token cache
# ---------------------------------------------------------------------------
#
# A module-level dict, and nothing more. Three deployed functions means three
# processes means three caches, with no code needed to keep the lanes apart --
# a shared cache would be one more place a grant-scoped token could be handed
# to a sync caller.
#
# It is NEVER durable. No DynamoDB item, no SQS body, no secret version: spec
# section 5 forbids tokens in queue bodies, UI, and request records, and the
# simplest way to hold that line is for this module to have no write path at
# all (asserted from the source in the test suite).

_TOKEN_CACHE: dict[tuple, IssuedToken] = {}

#: The last ``x-ratelimit-remaining`` this process observed, PER INSTALLATION
#: id: each installation has its own hourly budget, so one organization's
#: exhausted reserve must not refuse another organization's grants.
#: Process-local and advisory -- see REVOKE_RESERVE_REQUESTS.
_LAST_RATE_LIMIT_REMAINING: dict[str, int] = {}


def clear_token_cache() -> None:
    """Drop every cached token. DELIBERATELY NOT the rate-limit observation.

    Exists for tests, and for an operator-triggered reset after a key
    rotation: a token minted with the retiring key stays valid on GitHub's
    side, so clearing is not a security boundary -- it is a way to stop
    serving credentials whose provenance an operator no longer wants.

    IT MUST NOT RESET ``_LAST_RATE_LIMIT_REMAINING`` (any installation's entry). Those are unrelated
    concerns, and conflating them is actively harmful: an operator clearing
    cached credentials after a rotation would erase the observation that the
    revocation reserve is exhausted, and the grant lane would resume minting
    straight through the floor reserved for cleanup. (This was a real defect
    found in review -- it also made the reserve test pass vacuously, because
    the cleared observation read as "never observed".)
    """
    _TOKEN_CACHE.clear()


class CredentialBroker:
    """Mints operation-scoped installation tokens for one authorized lane.

    Every collaborator is injected. ``secrets_client``, the stores, the
    ``opener`` and ``now`` are seams so tests need no AWS, no socket and no
    wall clock; ``src/app_github_broker.py`` builds the production wiring.
    """

    def __init__(
        self,
        *,
        config: GitHubJitConfig,
        apps: Mapping[str, GitHubApp],
        organizations: OrganizationConfig,
        secrets_client: Any,
        authority_store: Any,
        entitlement_store: Any,
        policy_store: Any,
        opener: Callable[..., Any] | None = None,
        now: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._organizations = organizations
        self._apps = apps
        self._secrets = secrets_client
        self._authority = authority_store
        self._entitlements = entitlement_store
        self._policy = policy_store
        self._opener = opener
        self._now = now or (lambda: datetime.now(UTC))
        # A SEPARATE clock from ``_now``: the capability lookup's bound is
        # computed against the wall-clock-independent, monotonic budget the
        # transport layer itself uses (``GitHubApiClient._monotonic`` /
        # ``_remaining``), never against ``_now``'s injectable wall clock.
        # Tests that want to control the bound inject this, not ``now``.
        self._monotonic = monotonic or time.monotonic

    def __repr__(self) -> str:
        """Explicit: lists the configured organization ids only.

        No secret ARN and no App id: the ARN is the one identifier that tells
        a reader of a leaked traceback exactly which secret to go after, and
        nothing needs either in a repr.
        """
        return f"CredentialBroker(organizations={list(self._organizations.ids)!r})"

    __str__ = __repr__

    # -- the public entry point --------------------------------------------

    def mint(
        self,
        *,
        lane: Lane,
        intent_id: str | None = None,
        entitlement_key: str | None = None,
        organization_id: str | None = None,
        remaining_invocation_seconds: float | None = None,
    ) -> IssuedToken:
        """Validate durable state for ``lane``, then mint a scoped token.

        ``lane`` is KEYWORD-ONLY WITH NO DEFAULT. That is the mechanism, not
        a style choice: there is no value this can fall back to, so there is
        no lane a misconfiguration or a crafted event can produce.

        ``remaining_invocation_seconds`` anchors an ABSOLUTE invocation
        deadline on this broker's monotonic clock, taken AT ENTRY -- before
        any durable-state read, any Secrets Manager call, or the mint itself,
        all of which spend part of the same Lambda invocation the
        (sync-only) capability lookup shares. Absent a value (no caller-
        supplied source), it falls back to ``config.worker_timeout_seconds``
        rather than skipping the lookup by default -- an absent source is not
        evidence that no time remains.

        A value that is not a genuine positive, finite duration (``None``,
        a non-numeric value, ``NaN``/``inf``, zero, negative, or a ``bool`` --
        ``bool`` is an ``int`` subclass, so ``True``/``False`` would otherwise
        silently pass ``isinstance(..., int | float)``) is treated EXACTLY
        like absence and falls back the same way. A caller-supplied value is
        never trusted enough to crash this call or to be read as "no time
        left": only a value this method can positively validate as a
        sensible duration is allowed to narrow the lookup's budget.

        ``organization_id`` is read ONLY for ``Lane.SYNC``, which has no
        intent or entitlement to derive an organization from. Grant and revoke
        derive it from durable state and ignore this argument.

        Raises ``BrokerRefused`` with a fixed reason on every refusal path.
        No token is returned, logged or constructed on any of them.
        """
        seconds = self._validated_remaining_seconds(remaining_invocation_seconds)
        invocation_deadline = self._monotonic() + seconds
        scope = self._resolve_scope(
            lane=lane, intent_id=intent_id, entitlement_key=entitlement_key, organization_id=organization_id
        )
        return self._issue(lane=lane, scope=scope, invocation_deadline=invocation_deadline)

    def _validated_remaining_seconds(self, remaining_invocation_seconds: Any) -> float:
        """``remaining_invocation_seconds`` treated as untrusted input: a
        raising getter one layer up (``app_github_broker.py``'s
        ``context.get_remaining_time_in_millis()``) or a non-numeric/NaN/
        negative/boolean value must fall back exactly like absence, never
        crash this call and never be read as "no time left". Only a
        genuinely positive, finite number narrows the budget.
        """
        if (
            isinstance(remaining_invocation_seconds, bool)
            or not isinstance(remaining_invocation_seconds, (int, float))
            or not math.isfinite(remaining_invocation_seconds)
            or remaining_invocation_seconds <= 0
        ):
            return float(self._config.worker_timeout_seconds)
        return float(remaining_invocation_seconds)

    # -- per-lane durable-state validation ---------------------------------

    def _resolve_scope(
        self,
        *,
        lane: Lane,
        intent_id: str | None,
        entitlement_key: str | None,
        organization_id: str | None = None,
    ) -> _TokenScope:
        """The lane's authority check, and the ONLY place a scope is built.

        Note what is NOT a parameter: a repository, an installation, or a
        permission set. Those are derived, never accepted.
        """
        if lane is Lane.SYNC:
            # No per-operation state: it enumerates the catalog rather than
            # acting on one entitlement, so there is no operation for it to be
            # bound to. Its narrowing is its PERMISSIONS, which are read-only,
            # plus the organization its installation covers. It is not scoped
            # to a repository: a per-repository token cannot enumerate them all.
            #
            # The sync's organization comes from its payload, but only as a
            # selector: it must be a string on the allow-list, and the
            # installation still comes from that org's protected document.
            if not isinstance(organization_id, str) or organization_id not in self._organizations:
                raise BrokerRefused("organization_not_configured")
            self._app_for(organization_id)
            return _TokenScope(
                organization_id=organization_id,
                installation_id=self._installation_for(organization_id),
                repository_ids=None,
                permissions=dict(LANE_PERMISSIONS[lane]),
            )

        if lane is Lane.GRANT:
            organization_id, repository_id = self._grant_authority(intent_id)
        elif lane is Lane.REVOKE:
            organization_id, repository_id = self._revoke_authority(entitlement_key)
        else:
            # A lane with no branch here has no authority check, so it gets no
            # token: never another lane's check, and never none.
            raise BrokerRefused("lane_not_handled")

        # The App is checked BEFORE the installation read: an organization
        # with no App refuses without touching protected storage or Secrets
        # Manager, and can never borrow another organization's App.
        self._app_for(organization_id)
        return _TokenScope(
            organization_id=organization_id,
            installation_id=self._installation_for(organization_id),
            # THE SAVED REPOSITORY, from durable state -- never a
            # caller-supplied one.
            repository_ids=(repository_id,),
            permissions=dict(LANE_PERMISSIONS[lane]),
        )

    def _grant_authority(self, intent_id: str | None) -> tuple[str, int]:
        """The grant lane's full gate, mirroring ``consume_authorization``'s
        step order: envelope-independent authority state FIRST, operation
        state last. It deliberately does NOT consume anything -- the worker's
        ``consume_authorization`` owns single-consumption; duplicating it
        here would make one delivery consume twice.

        Returns ``(organization_id, repository_id)`` read from the immutable
        intent snapshot.
        """
        from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID
        from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

        stored = self._authority.read_intent_for_action(intent_id) if intent_id else None
        if stored is None:
            raise BrokerRefused("unknown_intent")

        # THE STRUCTURAL CHECK ON THE SNAPSHOT, FIRST -- before any further
        # read. ``repository_ids`` is a JSON array, and a saved value that is
        # not a plain integer must never be interpolated into one; a value
        # like "1, 2" would widen the token's scope. Same pre-wire refusal
        # shape as client.delete_repository_invitation's
        # ``invalid_invitation_id``, and placed here so an unusable snapshot
        # is refused cheaply rather than after three more storage reads.
        repository_id = self._numeric_repository_id(stored.intent.repository_id)

        # BOTH CANCELLATION CHANNELS. The authority's own ``cancelled_at``
        # attribute is one; the trusted boundary's append-only
        # ``EVIDENCE#cancellation`` row is the other, and it is the ONLY one a
        # real denial writes (Task 8 gave the boundary GetItem+PutItem and
        # nothing else). Checking either alone misses half the cancellations
        # this system can record -- ``consume_authorization``'s comment says
        # exactly this, and a broker that missed the row channel would mint
        # for every denied intent.
        if stored.cancelled_at is not None:
            raise BrokerRefused("intent_cancelled")
        if self._authority.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK) is not None:
            raise BrokerRefused("intent_cancelled")

        current = self._authority.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
        if not current or "generation" not in current:
            raise BrokerRefused("no_authorization_issued")

        # NO ``if deadline and ...``: a row without a deadline would SKIP the
        # check entirely, which is unbounded access. A missing deadline
        # refuses, exactly as ``consume_authorization`` does.
        deadline = current.get("grant_deadline")
        if not deadline:
            raise BrokerRefused("no_grant_deadline")
        if _parse_iso(deadline) <= self._now():
            raise BrokerRefused("grant_deadline_passed")

        operation = self._operation_for(stored.intent.entitlement_key())
        if not operation_belongs_to_intent(operation.nonce, current.get("nonce")):
            # A renewal minted a new authorization (new nonce); this claim is
            # superseded. NOT a generation comparison: the operation row's
            # generation is a per-ENTITLEMENT fencing counter that only climbs,
            # while the authorization generation is per INTENT and starts at 1,
            # so the two are equal only on an entitlement's first operation.
            # ``consume_authorization`` begins the operation under the live
            # authorization's nonce, so the nonce is what ties them. A missing
            # nonce on either side refuses (fail closed).
            raise BrokerRefused("operation_superseded")
        if operation.state is not OperationLifecycleState.GRANT_PENDING:
            raise BrokerRefused("operation_not_grant_pending")
        return stored.intent.organization_id, repository_id

    def _revoke_authority(self, entitlement_key: str | None) -> tuple[str, int]:
        """The revoke lane's gate: DURABLE PENDING CLEANUP, and nothing else.

        The asymmetry with ``_grant_authority`` is the brief's requirement,
        not an omission, and it is worth being explicit about what is absent
        and why:

        * **No cancellation check.** A cancelled intent is exactly what needs
          cleaning up. Refusing here would leave managed GitHub access live
          forever after a denial.
        * **No ``grant_deadline`` check.** A revocation happens because the
          deadline PASSED; enforcing it would make cleanup impossible
          precisely when it is due.
        * **No envelope and no generation match.** The grant-create envelope
          has a 120-second TTL and expired hours before expiry fires.

        What remains is sufficient: only the authority-side lifecycle can put
        an operation into ``REVOCATION_PENDING``, and the broker re-reads it
        strongly consistently.

        THE SCOPE COMES FROM THE DURABLE ROW, NOT FROM THE EVENT, and the
        distinction is worth spelling out because both are "an entitlement
        key". What is decomposed is ``operation.entitlement_key`` -- the
        value the ENTITLEMENT STORE DESERIALIZED FROM THE ITEM, written by
        the authority lifecycle from immutable IDs
        (``GrantIntent.entitlement_key``: ``<org>/<repo>/<user>``). The
        event's string is used only as a lookup key; a forged one finds no
        row (``ENT#<garbage>``) and refuses with ``no_operation``. So a
        caller cannot name a repository the authority never saved.

        WHY NOT READ THE INTENT INSTEAD. There is no reverse link to read.
        ``operation_id`` is ``op_<nonce>`` and one entitlement accumulates
        many intents over its life, so the operation row carries no intent
        id -- and adding one means changing ``begin_operation``, which is
        Task 4/17's surface, not this task's. See the Task 18 handoff (§8).

        CONSEQUENCE FOR IAM: the revoke lane reads the AUTHORITY table not at
        all, so ``github_broker_revoke_exec`` is granted nothing on it.
        """
        if not entitlement_key:
            raise BrokerRefused("no_operation")
        operation = self._operation_for(entitlement_key)
        if operation.state is not OperationLifecycleState.REVOCATION_PENDING:
            raise BrokerRefused("operation_not_pending_cleanup")
        return self._scope_from_entitlement_key(operation.entitlement_key)

    def _scope_from_entitlement_key(self, entitlement_key: str) -> tuple[str, int]:
        """``<organization_id>/<repository_id>/<github_user_id>`` -> (org, repo).

        EXACTLY three segments required. A key with more or fewer is not a
        key this system wrote, and guessing which segment is the repository
        in a malformed one is precisely how a token gets scoped to the wrong
        thing. The organization still goes through ``_installation_for``, so
        the cross-tenant installation check applies to the revoke lane too.
        """
        segments = str(entitlement_key).split("/")
        if len(segments) != 3 or not all(segments):
            # The offending value is NOT echoed.
            logger.warning("github_jit.broker.malformed_entitlement_key segments=%s", len(segments))
            raise BrokerRefused("invalid_repository_id")
        organization_id, repository_id, _user_id = segments
        return organization_id, self._numeric_repository_id(repository_id)

    def _operation_for(self, entitlement_key: str):
        operation = self._entitlements.read_operation_for_action(entitlement_key)
        if operation is None:
            # ABSENT is not "fine, proceed". No durable operation means there
            # is no operation to mint a credential for.
            raise BrokerRefused("no_operation")
        return operation

    # -- installation ------------------------------------------------------

    def _app_for(self, organization_id: str) -> GitHubApp:
        """The App that serves ``organization_id``, or refuse.

        An organization with no entry is never served by another
        organization's App: that would mint a token with the wrong App's
        key. The id is not echoed in the reason.
        """
        app = self._apps.get(organization_id)
        if app is None:
            logger.warning("github_jit.broker.app_not_configured")
            raise BrokerRefused("organization_not_configured")
        return app

    def _installation_for(self, organization_id: str | None) -> str:
        """The installation id, from PROTECTED policy storage.

        Never from the event, and never from an environment variable:
        ``authority.resolve_installation``'s docstring gives the three
        reasons, and names this broker as the second consumer that must read
        it from the same place "or the two can disagree about which
        installation a token was minted for". Reused rather than
        reimplemented for exactly that reason.
        """
        from src.github_jit.authority import AuthorityRefused, resolve_installation

        try:
            installation_id = resolve_installation(
                self._policy,
                organization_id=organization_id or "",
                configured_organizations=self._organizations.ids,
            )
        except AuthorityRefused as refused:
            # .reason, never str(exc): the authority's messages quote
            # identifiers.
            if refused.reason in ("installation_organization_mismatch", "organization_not_configured"):
                raise BrokerRefused(refused.reason) from refused
            raise BrokerRefused("installation_unconfigured") from refused
        return installation_id

    @staticmethod
    def _numeric_repository_id(repository_id: str) -> int:
        """A repository id that is not a plain integer never reaches a
        request body.

        Same pre-call refusal shape as
        ``client.delete_repository_invitation``'s ``invalid_invitation_id``,
        and for the same reason: ``repository_ids`` is a JSON array, and a
        value like ``"1, 2"`` that stringified into it would widen the
        token's scope. The offending value is NOT echoed in the reason.
        """
        if isinstance(repository_id, bool) or not isinstance(repository_id, int):
            try:
                numeric = int(str(repository_id).strip())
            except (TypeError, ValueError):
                raise BrokerRefused("invalid_repository_id") from None
        else:
            numeric = repository_id
        if numeric <= 0:
            raise BrokerRefused("invalid_repository_id")
        return numeric

    # -- minting -----------------------------------------------------------

    def _issue(self, *, lane: Lane, scope: _TokenScope, invocation_deadline: float) -> IssuedToken:
        # THE REPOSITORY COMPONENT IS LOAD-BEARING, and it is the one mutation
        # that survived this task's original test battery. Dropping
        # ``scope.repository_ids`` from this tuple leaves every other test
        # green while serving repository B's mint the token scoped to
        # repository A -- a cross-repository credential leak WITHIN the grant
        # lane. Pinned behaviourally by
        # test_the_cache_key_separates_two_repositories_in_the_SAME_lane.
        #
        # ``lane`` is deliberately ABSENT: grant and revoke request identical
        # scope for the same repository, so their keys ARE identical, and what
        # keeps them apart is that they are three separately deployed
        # functions -- three processes, three module-level caches. Task 24 must
        # therefore never collapse the brokers into one function; that would
        # silently make this cache lane-crossing. See the report's §11 handoff.
        #
        # ``app_id`` is in the key as hardening: a token minted by one App is
        # never served for another even if an installation id repeated.
        app = self._app_for(scope.organization_id)
        cache_key = (
            app.app_id,
            scope.installation_id,
            scope.repository_ids,
            tuple(sorted(scope.permissions.items())),
        )
        cached = _TOKEN_CACHE.get(cache_key)
        if cached is not None:
            margin = timedelta(seconds=early_expiry_margin_seconds(self._config))
            if cached.expires_at - margin > self._now():
                return cached
            # Inside the early-expiry margin: discard rather than serve. A
            # token with less life than the worker's own budget expires
            # mid-operation.
            del _TOKEN_CACHE[cache_key]

        # THE REVOCATION RESERVE. Checked for the grant lane only: the
        # reserve exists FOR cleanup, so cleanup is never what it turns away.
        # NOTE the `is not None` half: an UNOBSERVED budget must NOT trip the
        # floor. A fresh process has minted nothing and therefore knows
        # nothing, and refusing on no evidence would make the grant lane
        # unavailable on every cold start.
        observed = _LAST_RATE_LIMIT_REMAINING.get(scope.installation_id)
        if lane is Lane.GRANT and observed is not None and observed < REVOKE_RESERVE_REQUESTS:
            logger.warning(
                "github_jit.broker.api_reserve_exhausted lane=%s remaining=%s reserve=%s",
                lane.value,
                observed,
                REVOKE_RESERVE_REQUESTS,
            )
            raise BrokerRefused("api_reserve_exhausted")

        keys = self._app_keys(app.secret_arn)
        issued = self._mint_with_keys(
            lane=lane, scope=scope, app=app, keys=keys, invocation_deadline=invocation_deadline
        )
        # A KNOWN capability caches with its token; an UNKNOWN one does NOT.
        # GitHub tokens live an hour and the sync runs every five minutes, so
        # caching None would strand the picker for ~12 sweeps after one
        # transient lookup failure. Declining to cache costs one extra mint
        # and makes "the next sync recovers" true rather than aspirational.
        #
        # THE LANE CHECK IS LOAD-BEARING. installation_permissions is None on
        # grant and revoke BY DESIGN -- they never perform the lookup -- so a
        # bare `is not None` here would silently stop caching the two lanes
        # that execute writes, adding a mint to every grant and revoke.
        if lane is not Lane.SYNC or issued.installation_permissions is not None:
            _TOKEN_CACHE[cache_key] = issued
        return issued

    def _mint_with_keys(
        self, *, lane: Lane, scope: _TokenScope, app: GitHubApp, keys: list[str], invocation_deadline: float
    ) -> IssuedToken:
        """Try ``current``, then ``retiring`` -- and ONLY on a rejected
        authentication, and only if the retiring key is still inside its
        window (``_app_keys`` has already applied that bound).

        A non-401 failure is NOT retried with the other key: a 500 or a
        timeout is not an authentication problem, the other key cannot fix
        it, and a token POST is a mutation-shaped request this feature never
        retries automatically.
        """
        last_reason = "token_mint_failed"
        for index, pem in enumerate(keys):
            client = self._new_client(pem, app.app_id)
            result = client.create_installation_access_token(
                installation_id=scope.installation_id,
                permissions=scope.permissions,
                repository_ids=list(scope.repository_ids) if scope.repository_ids is not None else None,
            )
            if result.rate_limit_remaining is not None:
                _LAST_RATE_LIMIT_REMAINING[scope.installation_id] = result.rate_limit_remaining

            if result.outcome is CallOutcome.SUCCESS:
                issued = self._verify_token_scope(result.data, lane=lane, scope=scope)
                # THE LOOKUP RUNS AFTER A SUCCESSFUL MINT, NEVER BEFORE, AND
                # NEVER ON A REFUSAL PATH: ``_verify_token_scope`` above
                # already raised ``BrokerRefused`` on every scope-mismatch
                # case, so reaching here means a token exists. A capability
                # lookup can therefore never PREVENT a mint -- it can only
                # enrich one that already succeeded.
                if lane is Lane.SYNC:
                    installation_permissions = self._installation_capability(
                        lane=lane,
                        pem=pem,
                        app_id=app.app_id,
                        installation_id=scope.installation_id,
                        invocation_deadline=invocation_deadline,
                    )
                    issued = dataclasses.replace(issued, installation_permissions=installation_permissions)
                return issued

            if result.status == 401:
                # The rotation trigger, and the ONLY one. Structured reason;
                # nothing from the response is logged.
                logger.warning(
                    "github_jit.broker.app_authentication_rejected lane=%s key_index=%s",
                    lane.value,
                    index,
                )
                last_reason = "app_authentication_rejected"
                continue

            logger.warning(
                "github_jit.broker.token_mint_failed lane=%s outcome=%s reason=%s status=%s",
                lane.value,
                result.outcome.value,
                result.reason,
                result.status,
            )
            raise BrokerRefused("token_mint_failed")

        raise BrokerRefused(last_reason)

    def _new_client(self, pem: str, app_id: str) -> GitHubApiClient:
        """A FRESH client per mint attempt -- Task 12's handoff rule, and it
        is load-bearing here, not ceremonial.

        The transport anchors its deadline budget AT CONSTRUCTION from
        ``worker_timeout_seconds``. A broker that built one client and reused
        it would, after that budget elapsed, refuse every subsequent mint
        with ``deadline_exhausted`` -- which reads like a GitHub problem and
        is not one. A fresh client per attempt also means the App JWT for
        this attempt is the only credential that client ever holds.
        """
        return GitHubApiClient(
            config=self._config,
            token=self._app_jwt(pem, app_id),
            opener=self._opener,
        )

    def _new_capability_client(self, pem: str, app_id: str) -> GitHubApiClient:
        """A SEPARATE client from the mint's own, so the capability lookup
        can never draw down the budget a mint still needs -- a fresh
        ``GitHubApiClient`` anchors its own ``_budget_deadline`` at
        construction (Task 12's per-attempt rule), and this call gets its own
        one rather than sharing the mint's. The App JWT is minted the same
        way the mint's is: per attempt, never logged, stored, cached or
        returned (``_app_jwt``'s own docstring).

        ``monotonic=self._monotonic`` wires this client to the SAME clock
        ``_installation_capability`` computes its bound against, so the
        absolute ``deadline`` passed to ``get_installation`` is meaningful on
        the clock that client's own ``_remaining`` reads.
        """
        return GitHubApiClient(
            config=self._config,
            token=self._app_jwt(pem, app_id),
            opener=self._opener,
            monotonic=self._monotonic,
        )

    def _installation_capability(
        self, *, lane: Lane, pem: str, app_id: str, installation_id: str, invocation_deadline: float
    ) -> dict[str, str] | None:
        """The installation's own grant, or None when it cannot be
        determined.

        NEVER RAISES AND NEVER REFUSES A MINT. A broker refusal returns from
        the sync handler before catalog AND identity publication, so a
        capability lookup that could refuse would let an unrelated GitHub
        hiccup break the identity lane. Unknown is fail-closed at the
        predicate instead: no rows publish and the next sync retries.

        BOUNDED AGAINST THE INVOCATION, not just a fresh client's own budget:
        a fresh ``GitHubApiClient`` resets ``_budget_deadline`` from
        ``worker_timeout_seconds`` at construction, which does NOT extend the
        Lambda's own remaining lifetime -- minting may already have consumed
        most of it. ``bound`` is computed from ``invocation_deadline``
        (anchored at ``mint()`` entry, before any durable-state read), so it
        accounts for time the mint itself spent. ``bound <= 0`` skips the
        lookup entirely -- the client is never constructed and no App JWT is
        minted for it.

        ``bound`` caps each socket operation of the lookup's single attempt
        (connect, each read), not the attempt's total wall time, and DNS
        resolution is not covered by it either -- so the lookup can still run
        longer than ``bound`` seconds in absolute terms. This is a property
        of the underlying opener, not something specific to this lookup.
        """
        if lane is not Lane.SYNC:
            return None
        remaining_now = invocation_deadline - self._monotonic()
        bound = min(CAPABILITY_LOOKUP_SECONDS, remaining_now - CAPABILITY_RESPONSE_RESERVE_SECONDS)
        if bound <= 0:
            logger.warning(
                "github_jit.broker.installation_capability_unavailable lane=%s reason=insufficient_time",
                lane.value,
            )
            return None
        deadline = self._monotonic() + bound
        try:
            result = self._new_capability_client(pem, app_id).get_installation(
                installation_id=installation_id, deadline=deadline
            )
        except Exception as error:  # noqa: BLE001 -- see the docstring; nothing here may escape
            logger.warning(
                "github_jit.broker.installation_capability_unavailable lane=%s exception_class=%s",
                lane.value,
                type(error).__name__,
            )
            return None
        if result.outcome is not CallOutcome.SUCCESS:
            logger.warning(
                "github_jit.broker.installation_capability_unavailable lane=%s outcome=%s reason=%s status=%s",
                lane.value,
                result.outcome.value,
                result.reason,
                result.status,
            )
            return None
        permissions = result.data.get("permissions") if isinstance(result.data, dict) else None
        if not isinstance(permissions, dict):
            logger.warning(
                "github_jit.broker.installation_capability_unavailable lane=%s reason=permissions_not_a_dict",
                lane.value,
            )
            return None
        return {str(k): str(v) for k, v in permissions.items()}

    def _app_jwt(self, pem: str, app_id: str) -> str:
        """A short-lived RS256 App JWT.

        ``iat`` is BACKDATED: GitHub rejects a JWT whose ``iat`` is in the
        future, and Lambda clocks drift. ``exp`` is well inside GitHub's
        600-second hard ceiling. ``iss`` is the App id, which is not a
        secret.

        This is the only place the PEM is used, and it is never logged,
        stored, cached or returned.
        """
        import jwt

        now = int(self._now().timestamp())
        return jwt.encode(
            {
                "iat": now - _JWT_BACKDATE_SECONDS,
                "exp": now + JWT_TTL_SECONDS,
                "iss": app_id,
            },
            pem,
            algorithm=_JWT_ALGORITHM,
        )

    def _verify_token_scope(self, data: Any, *, lane: Lane, scope: _TokenScope) -> IssuedToken:
        """VERIFY THE RESPONSE. GitHub does not simply grant what was asked.

        Two documented behaviours make this mandatory rather than defensive:

        * GitHub **silently downgrades** permissions the App does not hold.
          A grant token that came back with ``administration: read`` would
          produce a 403 in the middle of a PUT -- an ambiguous write, the
          exact failure design section 6 quarantines against. Refusing here
          turns it into a clean pre-mutation refusal.
        * The ``repositories`` array can be **wider** than requested. A token
          good for a second repository is a token that can grant access to a
          repository nobody approved.

        So the check is EXACT EQUALITY in both directions, not a subset test.
        A refusal returns no token.
        """
        if not isinstance(data, dict):
            raise BrokerRefused("token_response_malformed")
        token = data.get("token")
        expires_at_raw = data.get("expires_at")
        if not isinstance(token, str) or not token:
            raise BrokerRefused("token_response_malformed")
        if not isinstance(expires_at_raw, str) or not expires_at_raw:
            # A credential of unknown lifetime is not a short-lived one, and
            # the cache could not know when to stop serving it.
            raise BrokerRefused("token_response_malformed")
        try:
            expires_at = _parse_iso(expires_at_raw)
        except ValueError:
            raise BrokerRefused("token_response_malformed") from None

        granted = data.get("permissions")
        if not isinstance(granted, dict) or granted != scope.permissions:
            logger.warning(
                "github_jit.broker.permissions_not_as_requested lane=%s requested=%s",
                lane.value,
                sorted(scope.permissions.items()),
            )
            raise BrokerRefused("permissions_not_as_requested")

        if scope.repository_ids is not None:
            repositories = data.get("repositories")
            if not isinstance(repositories, list):
                raise BrokerRefused("repository_scope_not_as_requested")
            returned = tuple(
                sorted(
                    entry.get("id")
                    for entry in repositories
                    if isinstance(entry, dict) and isinstance(entry.get("id"), int)
                )
            )
            if returned != tuple(sorted(scope.repository_ids)):
                logger.warning(
                    "github_jit.broker.repository_scope_not_as_requested lane=%s requested=%s returned_count=%s",
                    lane.value,
                    scope.repository_ids,
                    len(repositories),
                )
                raise BrokerRefused("repository_scope_not_as_requested")

        logger.info(
            "github_jit.broker.token_issued lane=%s installation=%s repositories=%s permissions=%s expires_at=%s",
            lane.value,
            scope.installation_id,
            scope.repository_ids,
            sorted(scope.permissions),
            expires_at.isoformat(),
        )
        return IssuedToken(
            token=token,
            expires_at=expires_at,
            lane=lane,
            installation_id=scope.installation_id,
            repository_ids=scope.repository_ids,
            permissions=dict(scope.permissions),
        )

    # -- the private key ---------------------------------------------------

    def _app_keys(self, secret_arn: str) -> list[str]:
        """The PEMs to try, in order: ``current``, then ``retiring`` if and
        only if it is still inside its bounded window.

        THE SECRET IS NOT IN TERRAFORM. Terraform holds an ARN and one
        ``secretsmanager:GetSecretValue`` grant; the value is populated out
        of band. A ``secret_string`` in HCL is a secret in state, in every
        plan output, and in every operator's terminal scrollback.

        Payload shape::

            {"current":  {"pem": "..."},
             "retiring": {"pem": "...", "retire_after": "<iso8601>"}}

        ROTATION IS BOUNDED BY A DURABLE TIMESTAMP, not by whoever remembers
        to clean up. Past ``retire_after`` the retiring key is not consulted
        AT ALL -- not even when ``current`` fails. A retiring entry with no
        ``retire_after``, or an unparseable one, is treated as ALREADY
        RETIRED: fail closed, because an entry with no bound is not a bounded
        transition.

        No part of this method logs, returns or caches the key material.
        Exception handling carries the class name only.
        """
        try:
            response = self._secrets.get_secret_value(SecretId=secret_arn)
            raw = response.get("SecretString")
            document = json.loads(raw) if isinstance(raw, str) else None
        except Exception as error:  # noqa: BLE001 -- any failure to read the key is one refusal
            # CLASS ONLY. A botocore ClientError's str() can quote the
            # SecretId, and a JSON error can quote the document -- which is
            # the key.
            logger.warning(
                "github_jit.broker.app_key_unavailable exception_class=%s",
                type(error).__name__,
            )
            raise BrokerRefused("app_key_unavailable") from None

        if not isinstance(document, dict):
            logger.warning("github_jit.broker.app_key_unavailable reason=not_a_json_object")
            raise BrokerRefused("app_key_unavailable")

        keys: list[str] = []
        current = document.get("current")
        if isinstance(current, dict) and isinstance(current.get("pem"), str) and current["pem"].strip():
            keys.append(current["pem"])
        if not keys:
            logger.warning("github_jit.broker.app_key_unavailable reason=no_current_key")
            raise BrokerRefused("app_key_unavailable")

        retiring = document.get("retiring")
        if (
            isinstance(retiring, dict)
            and isinstance(retiring.get("pem"), str)
            and retiring["pem"].strip()
            and self._retiring_key_is_live(retiring.get("retire_after"))
        ):
            keys.append(retiring["pem"])
        return keys

    def _retiring_key_is_live(self, retire_after: Any) -> bool:
        """Whether the retiring key is still inside its transition window.

        Fail closed on anything that is not a parseable future timestamp: a
        missing or malformed bound is not permission for an unbounded
        transition.
        """
        if not isinstance(retire_after, str) or not retire_after:
            logger.warning("github_jit.broker.retiring_key_ignored reason=no_retire_after")
            return False
        try:
            bound = _parse_iso(retire_after)
        except ValueError:
            logger.warning("github_jit.broker.retiring_key_ignored reason=unparseable_retire_after")
            return False
        if bound <= self._now():
            logger.warning("github_jit.broker.retiring_key_ignored reason=window_closed")
            return False
        return True


def _parse_iso(value: str) -> datetime:
    """Parse a stored timestamp, refusing a naive one.

    Naive is refused rather than assumed-UTC for the reason
    ``authority_store._parse_datetime`` gives: the models forbid naive
    datetimes, so a naive value means a writer bypassed the store and the
    value cannot be trusted to mean what it says. GitHub's own ``expires_at``
    is ``...Z``, which ``fromisoformat`` handles on 3.11.
    """
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp is not timezone-aware")
    return parsed
