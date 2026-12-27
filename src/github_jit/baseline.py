"""DIRECT-ACCESS BASELINE capture: what the user held BEFORE this system
touched the repository (design section 6; plan Task 15).

THE ONE THING THIS MODULE EXISTS TO PREVENT. At expiry, Task 18 restores the
baseline. If the baseline says "no direct role" for a user who actually held a
permanent one, expiry DELETES THEIR PERMANENT ACCESS. So every path here is
biased toward UNKNOWN, and UNKNOWN blocks the grant (``baseline_unresolved``)
rather than proceeding on a guess.

WHY THE EFFECTIVE-ROLE API IS UNUSABLE HERE
-------------------------------------------
``client.get_collaborator_permission`` (REST ``GET /repos/{o}/{r}/
collaborators/{u}/permission``) returns GitHub's HIGHEST EFFECTIVE role across
EVERY source -- the organization base permission, every team the user belongs
to, organization ownership, and any direct grant -- as ONE scalar with no
source attribution. An answer of ``admin`` is equally consistent with:

  1. a direct admin grant                      -> baseline PRESENT admin
  2. team-inherited admin, no direct grant      -> baseline ABSENT
  3. org-owner admin plus a permanent direct READ -> baseline PRESENT read

Those three require three DIFFERENT expiry behaviours, and case 3 is the
dangerous one: recording ``admin`` would make expiry PERMANENTLY ELEVATE a
read-only user. This module therefore never reads that endpoint, and never
reads the same effective-role scalar where GraphQL also exposes it
(``edge.permission``).

The only field carrying SOURCE ATTRIBUTION is ``permissionSources`` on the
repository ``collaborators`` connection. A direct grant is a source whose
``source.__typename == "Repository"``; its exact role is that source's
``roleName``. Team- and Organization-typed sources are inherited and are never
the baseline. Task 1's ``scripts/github_jit_probe.py`` proved this shape
against GitHub's API documentation and is the reference implementation.

WHY THE QUERY TEXT IS COPIED RATHER THAN IMPORTED. ``src/`` may never import
``scripts/`` -- the Dockerfile copies only ``src/``, so such an import is a
``ModuleNotFoundError`` at Lambda init (see
``tests/github_jit/test_src_imports.py``, which commemorates that outage).
``tests/github_jit/test_baseline.py`` pins this copy against the probe's, so
the two cannot drift.

THE TRI-STATE, AND WHAT MAY PRODUCE EACH STATE
----------------------------------------------
ABSENT is a POSITIVE OBSERVATION and has exactly two producers, both requiring
a SUCCESSFUL and COMPLETE walk:

  * the target's edge was found and its ``permissionSources`` names at least
    one source, EVERY one of them RESOLVED, and none of them
    ``Repository``-typed; or
  * the walk ran to completion (``hasNextPage`` reached false), EVERY edge in
    it carried a readable ``node.databaseId``, and the target never appeared.

Both qualifiers exist because THE CODE CANNOT DISTINGUISH "GitHub told us
there is nothing" FROM "GITHUB DID NOT TELL US" unless it checks. A source
element the response left unresolved is not a source observed to be
non-Repository, and an edge whose identifier could not be read is not an edge
observed not to be the target's -- it is merely one that could not be
compared, and an unreadable identifier anywhere in the connection withdraws
the claim "the user is not among these collaborators" for EVERY user in it.
Whether the live API produces either shape is unverified in this repository;
the walk is written to fail closed however that question resolves.

Everything else is UNKNOWN. Specifically: a 401/403 is DEFINITE about the
REQUEST and says nothing about STATE; a 404 is UNKNOWN, never absence; a
partial GraphQL response (``errors`` present) is UNKNOWN even when it carries
data; a truncated or capped walk is UNKNOWN; a missing or EMPTY
``permissionSources`` list is UNKNOWN (Task 1's Critical fix -- a collaborator
in the connection at all has at least one source, so ``[]`` is an unexplained
answer, not proof); and a ``Repository``-typed source whose ``roleName`` is
null or is not one of the five built-in roles is UNKNOWN, because a direct
grant demonstrably EXISTS and its role is unrepresentable, so neither absence
nor a guessed role is honest.

Roles are matched EXACTLY, with no case normalization. ``roleName``'s live
casing is unverified (see ``docs/github-jit-feasibility.md``); exact matching
fails toward UNKNOWN, which is the safe direction, whereas ``.lower()`` would
be a guess about an API behaviour nobody has observed.
"""

from __future__ import annotations

import dataclasses
import logging
from datetime import datetime

from src.github_jit.catalog import FreshRepository
from src.github_jit.client import (
    CallOutcome,
    GitHubApiClient,
    GraphQLPage,
)
from src.github_jit.entitlement_store import BaselineConflict
from src.github_jit.identity import FreshIdentityResolution
from src.github_jit.models import ROLE_ORDER, DirectBaseline

logger = logging.getLogger(__name__)

#: The GraphQL source ``__typename`` that means "a DIRECT grant on this
#: repository". Team and Organization sources are inherited access.
REPOSITORY_SOURCE_TYPENAME = "Repository"

#: Copied verbatim from Task 1's reference implementation. Resolves the
#: repository by node ID through the Relay ``node(id:)`` field with an inline
#: fragment, aliased back to ``repository`` so the response lands where the
#: parser reads it. ``affiliation: DIRECT`` plus the ``query: $login``
#: server-side filter keeps this to O(1) pages per user in practice; the walk
#: is still fully paginated, because a truncated walk must be UNKNOWN rather
#: than fast.
COLLABORATORS_QUERY = """
query($repositoryId: ID!, $login: String!, $after: String) {
  repository: node(id: $repositoryId) {
    ... on Repository {
      collaborators(query: $login, affiliation: DIRECT, first: 25, after: $after) {
        edges {
          permission
          permissionSources {
            permission
            roleName
            source {
              __typename
            }
          }
          node {
            id
            databaseId
            login
          }
        }
        pageInfo {
          hasNextPage
          endCursor
        }
      }
    }
  }
}
"""

#: Provenance prefix for an observed baseline's ``evidence_ref``.
_EVIDENCE_PREFIX = "github://permission_sources"


class _Unresolved(Exception):
    """Internal: the page extractor could not produce a trustworthy view.

    Raised inside the ``extract`` callback so ``paginate_graphql`` converts it
    into a ``malformed_response`` walk rather than yielding a partial snapshot
    that a caller could mistake for a complete one.
    """


def _unknown(reason: str, *, now: datetime) -> DirectBaseline:
    """Every UNKNOWN carries a reason -- ``DirectBaseline`` refuses one
    without, so a branch that forgets raises instead of storing a mute
    UNKNOWN that nobody can diagnose."""
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=now,
        evidence_ref=None,
        reason=reason,
    )


def _logged_unknown(reason: str, *, walk, now: datetime) -> DirectBaseline:
    """An UNKNOWN reached AFTER a successful, complete walk (an empty
    ``permissionSources`` from an under-scoped token, a duplicate edge...).

    Logged with the same ``github_jit.baseline.unresolved`` line the failed-
    walk branch uses: before this, such an UNKNOWN surfaced only as the
    caller's generic ``pre_write_state_unknown`` and diagnosing the live
    revoke failure (2026-10-08) took a reproduction. Reason code only -- never
    the response body, a token, a login or an email.
    """
    logger.warning(
        "github_jit.baseline.unresolved reason=%s outcome=%s complete=%s",
        reason,
        walk.outcome.value,
        walk.complete,
    )
    return _unknown(reason, now=now)


def _absent(*, now: datetime, evidence_ref: str) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=now,
        evidence_ref=evidence_ref,
        reason=None,
    )


def _present(role: str, *, now: datetime, evidence_ref: str) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=now,
        evidence_ref=evidence_ref,
        reason=None,
    )


def _direct_role_from_sources(sources) -> tuple[str | None, str | None]:
    """Inspect ONE edge's ``permissionSources``.

    Returns ``(role, unknown_reason)``:

      * ``(role, None)``  -- a ``Repository``-typed source names a supported
        built-in role. This is the DIRECT role.
      * ``(None, reason)`` -- the answer does not support any conclusion.
      * ``(None, None)``  -- the list is non-empty, EVERY element resolved to
        a real source typename, and NONE of them is ``Repository``-typed: a
        positively observed absence of a direct grant. Only this shape may
        become ABSENT, and only because every element was actually read.
    """
    if sources is None:
        return None, "permission_sources_missing"
    if not isinstance(sources, list):
        return None, "permission_sources_malformed"
    if len(sources) == 0:
        return None, "permission_sources_empty"

    # PASS 1 -- EVERY element must be RESOLVED before ANY of them is
    # interpreted. An element whose source is absent, null, or carries no
    # ``__typename`` string is one the response did not resolve, and the code
    # cannot tell it apart from a source it read and found non-Repository. It
    # therefore may not "continue" past into the absence return below; that
    # is the same argument ``permission_sources_empty`` makes for an
    # unresolvable LIST, applied one level down to an element.
    #
    # Validated as a SEPARATE PASS, not inline, so the verdict cannot depend
    # on element ORDER: scanning once and returning on the first Repository
    # source would resolve the same list to PRESENT or to UNKNOWN according
    # to which side of the Repository source the unreadable element sat on.
    for source in sources:
        if not isinstance(source, dict):
            return None, "permission_sources_malformed"
        source_info = source.get("source")
        if source_info is None:
            return None, "permission_source_unresolved"
        if not isinstance(source_info, dict):
            # Present but not an object at all -- a different diagnosis from
            # an unresolved one, and already its own reason.
            return None, "permission_sources_malformed"
        if not isinstance(source_info.get("__typename"), str) or not source_info["__typename"]:
            return None, "permission_source_unresolved"

    # PASS 2 -- every element is resolved, so a non-Repository typename here
    # is a genuine OBSERVATION and may contribute to absence.
    for source in sources:
        source_info = source["source"]
        if source_info["__typename"] != REPOSITORY_SOURCE_TYPENAME:
            continue
        role_name = source.get("roleName")
        # EXACT match against the five built-ins, deliberately without
        # normalization -- see the module docstring. A custom repository role
        # lands here too: a direct grant exists, so absence is false, and the
        # role is unrepresentable, so a guess would be restored wrongly.
        if not isinstance(role_name, str) or role_name not in ROLE_ORDER:
            return None, "direct_role_name_unresolved"
        return role_name, None

    return None, None


def observe_direct_baseline(
    *,
    client: GitHubApiClient,
    repository_node_id: str,
    github_user_id: str,
    github_login: str,
    now: datetime,
) -> DirectBaseline:
    """THE source-specific read. Never the effective-role API.

    ``github_login`` is used ONLY as the server-side ``query:`` filter, which
    narrows the connection. The EDGE is matched on ``node.databaseId`` against
    ``github_user_id``, because a login is renameable and the filter is a
    substring match: matching on the login would let a renamed user's real
    direct grant look absent, or read a STRANGER's direct grant as this user's
    baseline.
    """
    matches: list[dict] = []

    def extract(data) -> GraphQLPage:
        if not isinstance(data, dict):
            raise _Unresolved("malformed_response")
        repository = data.get("repository")
        collaborators = (repository or {}).get("collaborators") if isinstance(repository, dict) else None
        if not isinstance(collaborators, dict):
            raise _Unresolved("malformed_response")
        edges = collaborators.get("edges")
        if edges is None:
            edges = []
        if not isinstance(edges, list):
            raise _Unresolved("malformed_response")
        for edge in edges:
            if not isinstance(edge, dict):
                raise _Unresolved("malformed_response")
            node = edge.get("node") or {}
            if not isinstance(node, dict):
                raise _Unresolved("malformed_response")
            # THE IDENTIFIER MUST BE READ BEFORE IT CAN BE COMPARED. An edge
            # whose databaseId is absent, null, or not a scalar is an
            # UNRESOLVED edge, not a non-matching one: ``str()`` accepts any
            # object, so an unreadable id would simply compare unequal, the
            # edge would be skipped, and the walk would still finish SUCCESS
            # and complete -- producing the "complete scan, user never
            # appeared" ABSENT below on the strength of a field nobody could
            # read.
            #
            # Checked for EVERY edge rather than only the target's, because
            # the claim that ABSENT rests on is "the user is not among these
            # collaborators", and that claim is unavailable while any
            # collaborator in the connection is unidentifiable. Whether the
            # live API ever leaves this field unpopulated is unverified; the
            # walk must fail closed either way.
            database_id = node.get("databaseId")
            if not isinstance(database_id, (int, str)) or isinstance(database_id, bool) or database_id == "":
                raise _Unresolved("collaborator_id_unresolved")
            if str(database_id) != str(github_user_id):
                continue
            matches.append(edge)
        page_info = collaborators.get("pageInfo") or {}
        if not isinstance(page_info, dict):
            raise _Unresolved("malformed_response")
        return GraphQLPage(
            nodes=(),
            has_next_page=bool(page_info.get("hasNextPage")),
            end_cursor=page_info.get("endCursor"),
        )

    walk = client.paginate_graphql(
        query=COLLABORATORS_QUERY,
        variables={"repositoryId": repository_node_id, "login": github_login},
        extract=extract,
    )

    # ONLY a successful AND complete walk may be interpreted at all. Every
    # other shape -- a definite rejection (401/403, definite about the
    # REQUEST, never about STATE), a 404, a partial GraphQL response, a
    # truncated or capped walk -- is UNKNOWN.
    if walk.outcome is not CallOutcome.SUCCESS or not walk.complete:
        reason = walk.reason or "baseline_read_failed"
        logger.warning(
            "github_jit.baseline.unresolved reason=%s outcome=%s complete=%s",
            reason,
            walk.outcome.value,
            walk.complete,
        )
        return _unknown(reason, now=now)

    if len(matches) > 1:
        # The same user id twice in one connection is an answer we cannot
        # reconcile; picking either edge would be a guess.
        return _logged_unknown("duplicate_collaborator_edge", walk=walk, now=now)

    evidence_ref = f"{_EVIDENCE_PREFIX}/{repository_node_id}/{github_user_id}"

    if not matches:
        # A COMPLETE walk that never saw this user. There is no direct grant
        # to preserve -- the one solid ABSENT from an empty result.
        return _absent(now=now, evidence_ref=evidence_ref)

    role, reason = _direct_role_from_sources(matches[0].get("permissionSources"))
    if reason is not None:
        return _logged_unknown(reason, walk=walk, now=now)
    if role is None:
        # Sources named, none of them Repository-typed: inherited access only.
        return _absent(now=now, evidence_ref=evidence_ref)
    return _present(role, now=now, evidence_ref=evidence_ref)


def _fresh_evidence_block(repository: FreshRepository, identity: FreshIdentityResolution) -> str | None:
    """The create-time evidence gate. Returns a blocking reason, or None.

    ``exists is not True`` -- NOT ``not repository.exists``. The field is
    tri-state and ``None`` means UNKNOWN (a 301 ``repository_moved`` or a 404
    ``repository_unverifiable``); truthiness testing would fold UNKNOWN in
    with a definite ``False`` and let a BLOCKING-UNVERIFIABLE repository read
    as an ordinary absence. The fresh object's OWN ``blocked_reason`` is
    returned rather than a generic one, so the caller sees which of the two
    unverifiable conditions it hit.
    """
    if repository.blocked_reason is not None:
        return repository.blocked_reason
    if repository.exists is not True:
        return "repository_unverifiable"
    if not repository.node_id:
        return "repository_unverifiable"
    if identity.blocked_reason is not None:
        return identity.blocked_reason
    if not identity.github_user_id or not identity.github_login:
        return "identity_unresolved"
    return None


@dataclasses.dataclass(frozen=True)
class BaselineCapture:
    """The outcome of a first-capture attempt.

    ``blocked_reason`` is the only field a caller may branch on to decide
    whether to proceed. ``baseline`` is always populated, and reading
    ``.direct_role`` on an UNKNOWN one raises ``baseline_unresolved`` -- so a
    caller that ignores ``blocked_reason`` fails loudly rather than treating
    an unresolved baseline as an absence.

    ``reused`` means an existing baseline was returned and NO live read was
    issued. ``raced`` means this worker lost the conditional first write and
    adopted the stored value.
    """

    baseline: DirectBaseline
    blocked_reason: str | None = None
    reused: bool = False
    raced: bool = False


def capture_first_baseline(
    *,
    client: GitHubApiClient,
    store,
    entitlement_key: str,
    repository: FreshRepository,
    identity: FreshIdentityResolution,
    now: datetime,
) -> BaselineCapture:
    """Capture the direct baseline ONCE, for the FIRST managed grant.

    TAKES THE FRESH EVIDENCE TYPES, NOT BARE STRINGS. ``FreshRepository`` and
    ``FreshIdentityResolution`` exist as DISTINCT classes from
    ``RepositoryRecord``/``ResolvedIdentity`` precisely so a 600-second picker
    row cannot be substituted for create-time evidence -- "a picker row is the
    wrong class". Accepting a bare ``repository_node_id: str`` here would have
    discarded that enforcement at the one call site that matters, letting Task
    17 pass a snapshot-derived id with nothing to stop it. So the ids are read
    off the fresh objects and the caller must produce them via
    ``check_repository_fresh`` / ``resolve_identity_fresh`` (the latter needs
    ``organization_id`` -- Task 14's Critical fix).

    ``FreshRepository.exists`` is TRI-STATE: ``None`` means UNKNOWN, which is
    what BOTH a 301 (``repository_moved``) and a 404
    (``repository_unverifiable``) produce. It is tested with ``is not True``,
    never ``if not repository.exists``, because the latter conflates UNKNOWN
    with a definite absence. Both are BLOCKING-UNVERIFIABLE and neither is
    ever a removal.

    NEVER RESET ON A SUBSEQUENT OVERLAPPING LEASE. The stored baseline is read
    first, and if anything at all is stored this returns it WITHOUT issuing a
    live read. That ordering is load-bearing rather than merely an
    optimization: while a managed grant is active, the bot's own role IS a
    ``Repository``-typed direct source, so re-observing would record the
    ELEVATED role as the user's permanent baseline and expiry would make the
    elevation permanent.

    A stored UNKNOWN blocks and is NOT quietly filled in by a later read
    either. Resolving an UNKNOWN is a deliberate, provenance-carrying
    operation (``import_administrator_baseline``), not a side effect of
    whichever worker happened to run next.
    """
    stored = store.read_baseline_for_action(entitlement_key)
    if stored is not None:
        if not stored.known:
            return BaselineCapture(baseline=stored, blocked_reason="baseline_unresolved", reused=True)
        return BaselineCapture(baseline=stored, reused=True)

    # The fresh-evidence gate. Checked BEFORE any request is issued and before
    # anything is written, so a moved or unverifiable repository produces no
    # network call and no mutation at all.
    blocked = _fresh_evidence_block(repository, identity)
    if blocked is not None:
        return BaselineCapture(baseline=_unknown(blocked, now=now), blocked_reason=blocked)

    observed = observe_direct_baseline(
        client=client,
        repository_node_id=repository.node_id,
        github_user_id=identity.github_user_id,
        github_login=identity.github_login,
        now=now,
    )
    if not observed.known:
        # NO MUTATION. Not even an UNKNOWN row: saving one here would make the
        # next attempt -- which might well succeed -- permanently blocked,
        # because a stored UNKNOWN is only resolvable by an administrator
        # import. The grant is refused and may be retried.
        return BaselineCapture(baseline=observed, blocked_reason="baseline_unresolved")

    try:
        store.save_first_baseline(entitlement_key, observed, now=now)
    except BaselineConflict as error:
        conflict = error.stored
        if conflict is None:  # pragma: no cover - only on a concurrent delete
            raise
        # Two simultaneous first captures. DynamoDB's conditional write, not
        # local code, picked the winner. If the stored observation AGREES about
        # the state and role, adopt it -- the timestamps and evidence refs
        # differ per worker, and the stored one is what expiry will restore.
        if conflict.state is observed.state and conflict._direct_role == observed._direct_role:
            logger.info(
                "github_jit.baseline.race_adopted_stored entitlement_key=%s state=%s",
                entitlement_key,
                conflict.state.value,
            )
            return BaselineCapture(baseline=conflict, raced=True)
        # A genuinely DIFFERENT baseline is stored. Never overwrite it: it is
        # what expiry restores. Block instead.
        logger.error(
            "github_jit.baseline.conflict entitlement_key=%s stored=%s observed=%s",
            entitlement_key,
            conflict.state.value,
            observed.state.value,
        )
        return BaselineCapture(baseline=conflict, blocked_reason="baseline_conflict", raced=True)

    return BaselineCapture(baseline=observed)


@dataclasses.dataclass(frozen=True)
class AdminAttestation:
    """A human administrator's attestation of a direct role, for the case
    where no live source-specific read can establish it.

    Design section 6 permits this as the ONLY alternative to a live API read,
    and ``docs/github-jit-feasibility.md`` records its required content: the
    administrator's identity, the state they observed, WHEN they observed it,
    a citable evidence reference, and an operational commitment that no other
    administrator will change this user's direct role on this repository for
    the duration of the managed lease.

    ``observed_current_state`` and ``exclusive_direct_assignment_ownership``
    are separate REQUIRED flags rather than one "attested" boolean: they are
    two independent claims, and an import that has one but not the other is
    exactly as unsafe as having neither. Both must be True.
    """

    attested_state: DirectBaseline.State
    attested_role: str | None
    administrator: str
    observed_at: datetime
    evidence_ref: str
    exclusive_direct_assignment_ownership: bool
    observed_current_state: bool


@dataclasses.dataclass(frozen=True)
class BaselineImport:
    """The outcome of an administrator import. ``blocked_reason is None``
    means the baseline was written and audited in one transaction."""

    blocked_reason: str | None = None
    baseline: DirectBaseline | None = None


def import_administrator_baseline(
    *,
    store,
    entitlement_key: str,
    attestation: AdminAttestation,
    approved_by_protected_authority: bool,
    now: datetime,
) -> BaselineImport:
    """Record an independently verified administrative baseline import.

    CONDITIONAL, AUDITED, AND RESTRICTED. Four gates, all checked BEFORE any
    write, and the last enforced by DynamoDB rather than by this code:

    1. ``approved_by_protected_authority`` -- the caller must state that the
       protected authority approved this import.

       WHAT THIS FLAG DOES AND DOES NOT DO. It is a required keyword with no
       default, so an adapter cannot fall past the gate by OMISSION. It is
       NOT itself the access restriction: a bool an in-process caller passes
       cannot restrict anything, and claiming otherwise would be a guard whose
       docstring outruns its implementation. The actual restriction is
       structural and lives elsewhere:

         * IAM. Writing the entitlement table needs ``dynamodb:PutItem`` on
           it, which in ``infrastructure/terraform/github_jit.tf`` only
           ``github_grant_worker_exec`` and ``github_revoke_worker_exec``
           hold. Notably ``github_authority_exec`` has GetItem/Query ONLY --
           so as IAM stands today the authority role CANNOT execute this
           import. Task 20 must resolve that deliberately (see the task-15
           report, section 8) rather than by widening a policy in passing.
         * No wired entrypoint. No CLI, Slack handler or HTTP route calls
           this function; it is reachable only from code a future task adds.
    2. ``observed_current_state`` -- the administrator must have LOOKED. An
       attestation from memory is not an observation.
    3. ``exclusive_direct_assignment_ownership`` -- nobody else will change
       this user's direct role for the lease's duration. Without this, the
       attestation is stale the moment it is written.
    4. The attested state must be KNOWN (PRESENT or ABSENT) and any role must
       be one of the five built-ins. Importing an UNKNOWN would be recording
       a non-answer as an answer.

    A PROVEN baseline is NEVER replaced. An import may only fill a gap or
    resolve a stored UNKNOWN -- enforced by the store's
    ``ConditionExpression``, so a concurrent live observation that lands first
    wins and the import is refused.
    """
    if not approved_by_protected_authority:
        return BaselineImport(blocked_reason="import_not_authorized")
    if not attestation.observed_current_state:
        return BaselineImport(blocked_reason="current_state_not_observed")
    if not attestation.exclusive_direct_assignment_ownership:
        return BaselineImport(blocked_reason="exclusive_ownership_not_attested")
    if attestation.attested_state is DirectBaseline.State.UNKNOWN:
        return BaselineImport(blocked_reason="attestation_not_a_known_state")
    if attestation.attested_state is DirectBaseline.State.PRESENT:
        if attestation.attested_role not in ROLE_ORDER:
            return BaselineImport(blocked_reason="attested_role_unsupported")
    elif attestation.attested_role is not None:
        return BaselineImport(blocked_reason="attested_role_unsupported")
    if not attestation.evidence_ref or not attestation.administrator:
        return BaselineImport(blocked_reason="attestation_incomplete")

    baseline = DirectBaseline(
        state=attestation.attested_state,
        direct_role=attestation.attested_role,
        source=DirectBaseline.Source.ADMIN_IMPORT,
        observed_at=attestation.observed_at,
        evidence_ref=attestation.evidence_ref,
        reason=None,
    )
    audit_event = {
        "event": "github_jit.baseline.admin_import",
        "entitlement_key": entitlement_key,
        "administrator": attestation.administrator,
        "attested_state": attestation.attested_state.value,
        "attested_role": attestation.attested_role,
        "observed_at": attestation.observed_at.isoformat(),
        "evidence_ref": attestation.evidence_ref,
        "source": DirectBaseline.Source.ADMIN_IMPORT.value,
        "exclusive_direct_assignment_ownership": True,
        "observed_current_state": True,
    }
    imported = store.import_baseline(
        entitlement_key,
        baseline,
        audit_event=audit_event,
        now=now,
    )
    return BaselineImport(blocked_reason=imported.blocked_reason, baseline=imported.baseline)
