"""BLOCKER 1, WRITE SIDE: policy authoring inside the trusted boundary.

THE DIVERGENCE THIS CLOSES, and it is the owner's stated concern: "admin edits
could appear successful while GitHub continues enforcing an older protected
policy."

The read side moved every GitHub authorization input into
``PolicyAuthorityStore``. The authoring surface did not move with it, so an
administrator edited the PUBLIC ``role_policies`` document, received a ``200``,
reloaded and saw the edit -- while GitHub went on enforcing whatever the
protected document happened to say. That is worse than the tampering hole it
replaced: the tampering hole needs an attacker, and this one needs nobody. An
operator's belief about what they configured and what is actually enforced part
company with no error anywhere.

WHY AUTHORING LIVES HERE. ``trusted_authority.tf`` used to argue that the
boundary must not author what it evaluates. That principle was already
abandoned, deliberately, when Task 8 gave the boundary ``PutItem`` on
``policy_authority`` -- the table the GitHub authority evaluates from -- because
the alternative is worse: a protected document a PUBLIC handler can write is not
protected at all. This module is that decision applied to the last surface still
on the wrong side of it. ``policy_authority.py``'s own docstring already
committed to it: "the boundary writes an unchanged public projection row through
the existing writers."

THE ORDER OF THE TWO WRITES, AND THE CRASH WINDOW. Each authored change lands
in TWO places: the PROTECTED document (what GitHub enforces) and the PUBLIC
projection (what the AWS/Tencent/Alicloud evaluators, which serve production
today, still read). Protected is written FIRST, and the order is a decision
with a consequence worth stating plainly:

  * protected-first: a crash between the two leaves GitHub on the NEW policy
    and AWS on the OLD one. Inconsistent, but VISIBLE -- the console shows the
    old version, a re-save fixes it, and the seeding tool's ``--reproject``
    repairs it deliberately.
  * public-first: the same crash leaves GitHub silently enforcing the STALE
    policy while the console shows the new one. That is exactly the invisible
    divergence this module exists to prevent.

So the visible inconsistency is chosen over the invisible one.

THE PROJECTION IS DERIVED, SO IT IS WRITTEN UNCONDITIONALLY. The protected
document's compare-and-swap is the only concurrency control; the public row is
a copy of whatever the protected write just committed, carrying the SAME
version so the console's next read-modify-write states a version the protected
store will accept. A second CAS on the projection could fail on its own and
strand the two copies at different versions -- which is the stuck-reload loop
described below -- so the projection does not have one.

AND ON A CONFLICT THE PROJECTION IS REPAIRED BEFORE THE 409 RETURNS. Otherwise:
protected is at N, public at N-1, the console loads N-1, submits N-1, the CAS
fails, the console reloads and sees N-1 again -- a loop that never converges
because the reload keeps telling the operator something untrue. Re-projecting
first means one 409, then a truthful reload.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from src.security.admin_gate import AdminWriteError, AdminWriteRefused, require_admin
from src.security.console_permissions import role_allows
from src.security.policy_authority import (
    RULESET_KEY,
    BaselineMissing,
    PolicyAuthorityStore,
    VersionConflict,
)

logger = logging.getLogger(__name__)


class ProjectionFailed(AdminWriteError):
    """The protected document committed and the public projection did not.

    A DISTINCT CLASS, not a generic error, because the state it names is
    specific and the remedy is specific: GitHub is enforcing the new policy
    while the AWS/Tencent/Alicloud evaluators are one version behind. The
    caller must be able to say that rather than return an opaque 500 -- most
    likely cause in production is a missing ``dynamodb:PutItem`` on
    ``role_policies``, which no moto test can detect.
    """


class AdminWriteConflict(AdminWriteError):
    """The document moved since the administrator loaded it (409)."""

    def __init__(self, message: str, *, current_version: int | None = None) -> None:
        super().__init__(message)
        self.current_version = current_version


def _store() -> PolicyAuthorityStore:
    """The protected store, built exactly as ``github_jit.inputs`` builds it.

    Same env vars, same shape, so the surface that WRITES a document and the
    surface that READS it cannot end up addressing different tables.
    """
    import os

    return PolicyAuthorityStore(
        table_name=os.environ["POLICY_AUTHORITY_TABLE"],
        region_name=os.environ.get("AWS_REGION"),
    )


#: ``require_admin`` AND ITS REFUSAL NOW LIVE IN ``src/security/admin_gate.py``,
#: re-exported here so every existing
#: ``from src.security.admin_authoring import require_admin/AdminWriteRefused``
#: -- and every ``mock.patch`` of them on this module -- keeps working.
#:
#: THE MOVE WAS FORCED BY AN IMPORT CLOSURE, not by taste. ``97d24e7`` made
#: this guard shared with ``github_jit.authority.resolve_entitlement_review``,
#: and importing it dragged this whole AUTHORING module into the GitHub
#: AUTHORITY Lambda's closure -- which reaches ``core.audit`` and, via
#: ``web_ingress``, ``core.oauth_store``. That put four table variables the
#: authority function does not set (AUDIT_LOG_TABLE, OAUTH_*) into its
#: required set, and ``get_table_name`` answers a missing one with a DEFAULT
#: table name rather than raising: an authority that refuses every request
#: while claiming the intent does not exist. A lazy import would NOT have
#: helped -- the pin walks the whole AST by design. Only a leaf module severs
#: a closure. See ``admin_gate``'s docstring for the full reasoning.

#: THE PUBLIC NAME IS ``require_admin``; this alias is the original private
#: one. Kept because the guard is now REUSED outside this module -- the
#: GitHub JIT authority's ``resolve_entitlement_review`` calls it -- and a
#: leading underscore on a cross-module primitive invites the next caller to
#: write its own copy instead. There must be exactly ONE answer in this
#: codebase to "who is an administrator".
_require_admin = require_admin


def require_authoring_permission(identity: Any, route_key: str) -> str:
    """The actor's email for a write a console role may hold, else the admin gate's answer.

    ``role_allows`` is true only for a first-party console human holding the
    route's scope, so every other caller (full admin, API key, agent, anonymous)
    falls through to ``require_admin`` and is judged exactly as before.
    ``admin_gate`` is deliberately untouched: it stays the single answer to
    "who is a full admin".
    """
    if role_allows(identity, route_key):
        actor = (getattr(identity, "email", "") or "").strip()
        if not actor:
            raise AdminWriteRefused("policy authoring requires an authenticated session")
        return actor
    return require_admin(identity)


def _parse_body(body: bytes | str | dict) -> dict:
    if isinstance(body, dict):
        return body
    try:
        document = json.loads(body if isinstance(body, str) else body.decode())
    except (ValueError, AttributeError, UnicodeDecodeError, RecursionError) as error:
        raise AdminWriteRefused("the request body is not valid JSON", code="invalid_request") from error
    if not isinstance(document, dict):
        raise AdminWriteRefused("the request body must be a JSON object", code="invalid_request")
    return document


def project_ruleset_to_public(document: dict) -> None:
    """Write the derived PUBLIC row the AWS/Tencent/Alicloud evaluators read.

    Unconditional by design (see the module docstring): the protected CAS is
    the concurrency control, and a second condition here could strand the two
    copies at different versions.

    A projection failure is logged at ERROR and RE-RAISED. Swallowing it would
    leave the providers on stale rules with a ``200`` on the wire, which is the
    same silent divergence in the other direction.

    WHY THIS BYPASSES ``put_ruleset_record``. Every existing public writer is
    CONDITIONAL -- ``expected_version=None`` means "create only" there, and an
    int means "replace exactly that version". Neither fits a projection: the
    first fails on the second edit (the row exists), and the second re-derives
    a condition that the protected CAS has already decided, which is the
    stranding failure the module docstring describes. A projection is a copy of
    an already-committed decision, so it overwrites unconditionally, by
    definition.
    """
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    try:
        _get_dynamodb().Table(get_table_name("role_policies")).put_item(Item=dict(document))
    except Exception as error:
        logger.error(
            "security.admin_authoring.projection_failed key=ruleset version=%s -- "
            "the protected document is CURRENT but the public copy the AWS/Tencent/"
            "Alicloud evaluators read is STALE; re-save or run the seeding tool's "
            "--reproject to repair",
            document.get("version"),
        )
        # Re-raised as ProjectionFailed so the caller can name this exact state
        # (protected current, public stale) instead of flattening a boto
        # AccessDenied into a generic 500.
        raise ProjectionFailed(str(error)) from error


def handle_admin_ruleset_write(*, identity: Any, body: bytes | str | dict) -> dict:
    """Author the ordered ruleset: protected document first, then the projection.

    Returns the written document, which the ingress renders in the console's
    existing read model. Raises :class:`AdminWriteRefused` (403/400),
    :class:`AdminWriteConflict` (409) or :class:`BaselineMissing`.
    """
    from src.core.policies import build_ruleset_document, named_group_ids
    from src.core.policy_store import get_scim_group_ids
    from src.core.ruleset_authoring import normalise_console_rules

    actor = require_authoring_permission(identity, "PUT /v1/rules")
    document = _parse_body(body)

    rules = document.get("rules")
    default_action = document.get("default_action")
    if not isinstance(rules, list):
        raise AdminWriteRefused("rules must be a list", code="invalid_request")

    expected_version = document.get("version")
    if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
        # Version 0 / absent would mean CREATE-ONLY, which is the SEEDING
        # semantic and deliberately not reachable from an admin edit: seeding
        # is a reviewed, out-of-band act with provenance recorded beside it.
        raise AdminWriteRefused(
            "version must name the existing document being replaced",
            code="invalid_request",
        )

    store = _store()
    current = store.read(RULESET_KEY)  # BaselineMissing propagates: no fallback.

    # TWO VERSION COUNTERS EXIST, AND EACH GUARDS A DIFFERENT FAILURE. Getting
    # this wrong in either direction is a real defect, so both are here:
    #
    #   INNER (``value["version"]``) is what the CONSOLE sees -- it reads the
    #   public projection, whose version is a copy of this. Comparing the
    #   submitted version against it is the SEMANTIC guard: "the document you
    #   edited is the document I am about to replace."
    #
    #   ROW (``ProtectedDocument.version``) is DynamoDB's own conditional
    #   target, maintained by ``store.put``. Conditioning the write on it is
    #   the ATOMIC guard against two handlers committing concurrently.
    #
    # CONDITIONING ONLY ON THE ROW and ignoring the submitted version would be
    # the classic LOST UPDATE: two administrators both load version 47, the
    # first saves, the second's handler re-reads the row and its CAS succeeds
    # against the value the first just wrote -- silently discarding the first
    # edit. That is writing blind with extra steps.
    #
    # COMPARING THE SUBMITTED VERSION AGAINST THE ROW instead is what SEEDING
    # breaks: ``seed_baseline`` creates the row at version 1 whatever the
    # seeded document's inner version says, so a baseline imported from a
    # example ruleset at v47 has row=1 / inner=47. The console submits 47,
    # a row-CAS on 47 fails, the reload still shows 47 -- a conflict loop that
    # never converges. Reproduced before this code was written, not theorised.
    #
    # After the first successful edit the two agree (``built["version"]`` is
    # set from the row below), so this is the general rule and not a
    # seed-time special case.
    # ``Decimal`` IS THE NORMAL CASE, not an edge one: DynamoDB returns every
    # number as one, and ``Decimal`` is NOT an instance of ``int`` or
    # ``float``. An ``isinstance(..., (int, float))`` guard here silently
    # coerced every real version to 0 and made each edit a 409 -- the same
    # Decimal trap the read side hit on workflow priorities, in a guard
    # written after reading that comment.
    raw_version = (current.value or {}).get("version") if isinstance(current.value, dict) else None
    try:
        inner_version = int(raw_version)
    except (TypeError, ValueError):
        inner_version = 0
    if expected_version != inner_version:
        raise AdminWriteConflict(
            "the ruleset changed since you loaded it; reload and re-apply your edits",
            current_version=inner_version,
        )

    try:
        normalised_rules = normalise_console_rules(rules)
        built = build_ruleset_document(
            default_action,
            # THE CONSOLE'S SHAPE IS NOT CORE'S SHAPE, and skipping this was a
            # real defect rather than an untidiness: ``agent_initiated: null``
            # (what the console sends for a rule that never named it) is
            # REJECTED by validate_ruleset, so the first real console save of
            # such a rule would have been a hard 400. Shared with
            # ``api/routers/rules.py`` so the two writers cannot disagree
            # about what a persistable rule looks like.
            normalised_rules,
            expected_version=expected_version,
            updated_by=actor,
            # Only the groups the submitted rules name: validation checks nothing else.
            live_group_ids=get_scim_group_ids(named_group_ids(normalised_rules)),
            current=current.value if isinstance(current.value, dict) else None,
        )
    except ValueError as error:
        raise AdminWriteRefused(str(error), code="invalid_request") from error

    # ONE NUMBER, STAMPED BEFORE THE SINGLE WRITE. ``build_ruleset_document``
    # numbered the document from the CONSOLE's version (47 -> 48), while the
    # protected row runs its own sequence (1 -> 2). Two numbers both calling
    # themselves "the version" is the stuck-reload loop one step later, so the
    # ROW's next value is stamped into the document here -- before it is
    # stored, so the protected copy and the projection are byte-identical and
    # no second write is needed to reconcile them.
    #
    # After seeding from a long-lived ruleset this is a visible one-time
    # RENUMBER (v47 -> v2), surfaced in the seeding tool's dry-run output so an
    # operator sees it coming rather than meeting it in the console.
    built["version"] = current.version + 1

    try:
        written = store.put(
            RULESET_KEY,
            built,
            # THE ROW's version, not the console's -- see the two-counter
            # comment above. The console's claim was already checked against
            # the INNER version; this is the atomic guard against a concurrent
            # handler, and it is the only number DynamoDB's condition can use.
            expected_version=current.version,
            updated_by=actor,
            now=datetime.now(UTC),
        )
    except VersionConflict as error:
        # Repair the projection BEFORE returning, so the operator's reload is
        # truthful and the retry converges. See the module docstring.
        try:
            latest = store.read(RULESET_KEY)
            if isinstance(latest.value, dict):
                project_ruleset_to_public(latest.value)
        except Exception:  # noqa: BLE001 - the 409 is the caller's answer either way
            logger.error("security.admin_authoring.reproject_after_conflict_failed key=ruleset")
        # ``latest``'s INNER version, which is what the console will see on
        # reload -- not ``error.expected_version``, which is the number this
        # write already knew was stale.
        raise AdminWriteConflict(
            "the ruleset changed since you loaded it; reload and re-apply your edits",
            current_version=inner_version,
        ) from error

    # BOTH COPIES CARRY THE ROW'S NUMBER, and the projection is written from
    # the SAME dict the protected store holds. ``build_ruleset_document``
    # stamps ``expected_version + 1`` inside the document -- the public path's
    # counter -- which after a seed is a DIFFERENT sequence from the protected
    # row's (row=1/inner=47 becomes row=2/inner=48 otherwise). Two numbers
    # claiming to be "the version" is the stuck-reload loop one step later, so
    # the row's is authoritative and the document is rewritten to match before
    # anything reads it back.
    #
    # This is a one-time visible RENUMBER after seeding from a long-lived
    # ruleset: v47 becomes v2. Stated in the seeding tool's dry-run output so
    # an operator sees it coming rather than discovering it in the console.
    project_ruleset_to_public(built)

    # THE AUDIT ROW THE ROUTER USED TO EMIT. Authoring moved; the trail must
    # move with it, or the record of who changed the rules simply stops -- the
    # same gap Task 8 called out when the SCIM routers moved here. Emitted
    # AFTER both writes so a row never claims a change that did not commit.
    #
    # A failure here is logged and swallowed, and that asymmetry is deliberate:
    # the policy change HAS committed by this point, so raising would tell the
    # operator their edit failed when it did not -- and they would re-apply it
    # over a document that already has it. The boundary holds the audit-table
    # grant (trusted_authority.tf, the audit_log statement).
    try:
        from src.core.audit import emit
        from src.security.admin_gate import audit_actor_for

        # WHICH CREDENTIAL ACTED. See ``audit_actor_for``: an admin API key's row
        # names its key_id, so two keys of one owner stay distinguishable, and
        # the owner email moves into ``details.actor_email`` rather than being
        # dropped. A human row is unchanged.
        audit_actor, extra = audit_actor_for(identity, actor)
        emit(
            "ruleset.updated",
            audit_actor,
            getattr(identity, "actor_type", "oauth_user"),
            details={"version": written.version, "rule_count": len(built.get("rules") or []), **extra},
        )
    except Exception:  # noqa: BLE001 - the write is already committed
        logger.error(
            "security.admin_authoring.audit_emit_failed version=%s actor=%s -- "
            "the ruleset change COMMITTED but is not in the audit trail",
            written.version,
            actor,
        )

    logger.info(
        "security.admin_authoring.ruleset_written version=%s actor=%s rule_count=%s",
        written.version,
        actor,
        len(built.get("rules") or []),
    )
    return built


# ---------------------------------------------------------------------------
# Ingress: the routes the boundary INTERCEPTS instead of forwarding.
# ---------------------------------------------------------------------------

#: ``PUT /v1/rules`` -- the ordered ruleset. Matched on the NORMALISED path and
#: the method together, following ``is_github_web_path``'s precedent and for
#: the reason it gives: a spelling that slipped past this predicate would be
#: FORWARDED to the general API, which after the IAM revocation can no longer
#: write the table -- so the operator would see a 500 and look for a database
#: fault rather than a routing one.
#:
#: GET IS DELIBERATELY NOT INTERCEPTED. Reads stay on the general API against
#: the public projection: the console's read model, its pagination and its
#: filters are all there, and duplicating them here to serve the same bytes
#: would be a second implementation to keep in step. The projection is exactly
#: what makes that safe -- the public copy is current because the boundary
#: wrote it.
ADMIN_RULESET_ROUTE = "/v1/rules"

#: The WORKFLOW and AUTO_APPROVE authoring routes, intercepted for exactly the
#: reason the ruleset's PUT is: both documents are GitHub authorization inputs
#: read from PROTECTED storage, so an edit that lands only in the public table
#: returns 200 over a change GitHub never sees. After stage 2 of the IAM
#: cutover the general API cannot write these tables at all, so a spelling that
#: slipped past this predicate would be FORWARDED and answer AccessDenied 500 --
#: sending the operator after a database fault rather than a routing one.
ADMIN_WORKFLOWS_ROUTE = "/v1/workflows"
ADMIN_WORKFLOW_ORDER_ROUTE = "/v1/workflows/order"
ADMIN_AUTO_APPROVE_ROUTE = "/v1/config/auto-approve"


def _workflow_id_from(route: str) -> str | None:
    """The ``{workflow_id}`` of a per-workflow route, or ``None``.

    ``order`` IS EXCLUDED EXPLICITLY, mirroring the router's declaration-order
    dependency. FastAPI avoids the collision by declaring ``PUT
    /v1/workflows/order`` before ``PUT /v1/workflows/{workflow_id}``; a
    predicate has no declaration order, so the literal segment is excluded by
    name or a reorder would be dispatched as an edit to a workflow whose id is
    the string "order".
    """
    prefix = f"{ADMIN_WORKFLOWS_ROUTE}/"
    if not route.startswith(prefix):
        return None
    remainder = route[len(prefix) :]
    if not remainder or "/" in remainder or remainder == "order":
        return None
    return remainder


def is_admin_authoring_request(method: Any, path: Any) -> bool:
    """Whether the boundary serves this request itself rather than forwarding.

    GETs are NEVER intercepted, for every one of these routes. Reads stay on
    the general API against the public projection -- that is where the
    console's read model, pagination and filters live, and duplicating them
    here to serve the same bytes would be a second implementation to keep in
    step. The projection is what makes that safe: the public copy is current
    because the boundary wrote it.
    """
    from src.security.web_ingress import normalize_route

    if not isinstance(path, str) or not isinstance(method, str):
        return False
    verb = method.upper()
    route = normalize_route(path)

    if verb == "PUT" and route == ADMIN_RULESET_ROUTE:
        return True
    if verb == "POST" and route == ADMIN_WORKFLOWS_ROUTE:
        return True
    if verb == "PUT" and route == ADMIN_WORKFLOW_ORDER_ROUTE:
        return True
    if verb in ("PUT", "DELETE") and _workflow_id_from(route) is not None:
        return True
    return verb == "PUT" and route == ADMIN_AUTO_APPROVE_ROUTE


__all__ = [
    "ADMIN_AUTO_APPROVE_ROUTE",
    "ADMIN_RULESET_ROUTE",
    "ADMIN_WORKFLOWS_ROUTE",
    "ADMIN_WORKFLOW_ORDER_ROUTE",
    "AdminWriteConflict",
    "AdminWriteError",
    "AdminWriteRefused",
    "BaselineMissing",
    "ProjectionFailed",
    "handle_admin_ruleset_write",
    "is_admin_authoring_request",
    "project_ruleset_to_public",
]
