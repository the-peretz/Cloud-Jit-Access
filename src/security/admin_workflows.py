"""BLOCKER 1, WRITE SIDE: workflow and auto_approve authoring at the boundary.

THE DIVERGENCE THIS CLOSES is the ruleset's, in two more places. The read side
moved every GitHub authorization input into ``PolicyAuthorityStore``; the
ruleset's AUTHORING followed it in ``d303f4d``. These two did not, so an
administrator who created, edited, reordered or DELETED an auto-approve
workflow -- or flipped the global ``auto_approve`` toggle -- wrote the PUBLIC
table, got a ``200``, reloaded and saw the change, while GitHub went on
resolving its approval mode from the older protected document.

WHAT "THE EFFECTIVE DECISION" MEANS FOR THESE TWO, and it is NOT eligibility.
``github_jit.policy.resolve_approval_mode`` is the ladder both inputs feed:

    the rule floor (action != "allow") -> manual, whatever else says
    a matching workflow                -> workflow:<id>, requires_human=False
    the global auto_approve toggle     -> global,      requires_human=False
    nothing                            -> manual

So a workflow edit and an ``auto_approve`` flip change whether a GitHub grant
needs a human -- which is the decision, and the one the tests assert flips.

DELETE IS NOT PUT, AND IT IS THE DANGEROUS ONE. Deleting only the public row
leaves the rule in the protected document, so it STILL FIRES: the operator
believes they removed an auto-approval and GitHub goes on auto-approving. The
delete therefore removes the row from the protected list FIRST and from the
public table second, in the same protected-first order as every write here.

REORDER IS A PRIORITY REWRITE, NOT A LIST REORDER. ``github_jit.inputs``
re-sorts the protected list by ``(priority, created_at)`` and IGNORES the
stored sequence -- deliberately, so a document written in the wrong order
cannot silently change which rule wins. A reorder that only permuted the list
would therefore write the protected document and change NOTHING GitHub
enforces: it would pass a "the protected document moved" assertion while the
verdict stayed put. So this path reassigns ``priority`` to ``(index + 1) * 10``
exactly as ``core.workflows.reorder_workflows`` does, and the ordering is
carried by the numbers rather than by the sequence.

THE TWO WRITES AND THE CRASH WINDOW, unchanged from ``admin_authoring``:
protected FIRST, then the public projection.

  * protected-first: a crash between them leaves GitHub on the NEW policy and
    the AWS/Tencent/Alicloud evaluators on the OLD one -- inconsistent, but
    VISIBLE, and a re-save repairs it.
  * public-first: the same crash leaves GitHub silently enforcing the STALE
    policy while the console shows the new one -- the invisible divergence
    this module exists to prevent.

BOTH PROJECTIONS HAVE LIVE READERS, so neither is skipped. ``list_workflows``
is read by ``services.submission_delivery._resolve_submission_snapshot`` on
every Slack/AWS submission, and ``core.config.auto_approve_enabled`` is read by
``handlers.actions`` and the same delivery path. Writing a copy nothing read
would be pointless; not writing these would break production for three cloud
providers.

THE PROTECTED WORKFLOWS DOCUMENT MUST ALREADY EXIST. An admin write uses
``store.read`` and lets ``BaselineMissing`` propagate rather than creating the
document on first POST. Creating it would mean protected=[the new row] while
the public table still held five older rows -- GitHub silently enforcing a
one-rule subset of what the console displays, which is this blocker's own
failure mode in a new outfit. Seeding stays the out-of-band, provenance-
recorded act; ``scripts/seed_protected_policy.py`` covers the document and the
rollout gate in ``docs/github-jit-operations.md`` moves ``workflows`` from
optional to required-before-authoring.

NO CLIENT VERSION ON A WORKFLOW BODY. ``WorkflowWriteRequest`` carries none and
the console sends none, so unlike the ruleset there is no submitted version to
check against the document's inner one. The protected ROW's version is the
concurrency control on its own: a concurrent handler loses the CAS and gets a
409 rather than silently clobbering. The projection is repaired before that 409
returns, for the reason ``admin_authoring`` documents -- a stale reload makes
the retry loop non-converging.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from src.security.admin_authoring import (
    AdminWriteConflict,
    ProjectionFailed,
    _parse_body,
    require_authoring_permission,
)
from src.security.admin_gate import AdminWriteRefused, audit_actor_for
from src.security.policy_authority import (
    AUTO_APPROVE_KEY,
    WORKFLOWS_KEY,
    PolicyAuthorityStore,
    VersionConflict,
)

logger = logging.getLogger(__name__)


def _store() -> PolicyAuthorityStore:
    """The protected store, built exactly as ``github_jit.inputs`` builds it."""
    import os

    return PolicyAuthorityStore(
        table_name=os.environ["POLICY_AUTHORITY_TABLE"],
        region_name=os.environ.get("AWS_REGION"),
    )


def _denormalise(node):
    """``Decimal`` -> ``int``/``float``, as ``github_jit.inputs`` does.

    NOT COSMETIC. ``core.workflows._sort_key`` and ``evaluate`` both test
    ``isinstance(priority, int)``, and a ``Decimal`` read back from DynamoDB
    fails that -- so a row round-tripped through this module without
    normalisation would sort to the missing-priority sentinel and evaluate as
    though it had no priority at all. The read side hit exactly this.
    """
    from decimal import Decimal

    if isinstance(node, Decimal):
        return int(node) if node == node.to_integral_value() else float(node)
    if isinstance(node, dict):
        return {key: _denormalise(value) for key, value in node.items()}
    if isinstance(node, (list, tuple)):
        return [_denormalise(item) for item in node]
    return node


def _read_workflows(store) -> tuple[list[dict], int]:
    """The protected workflow list and its ROW version.

    ``store.read``, never ``read_optional``: see the module docstring. An
    absent document is ``BaselineMissing`` and the caller must seed it.
    """
    document = store.read(WORKFLOWS_KEY)
    rows = _denormalise(document.value)
    return (rows if isinstance(rows, list) else []), document.version


def project_workflows_to_public(rows: list[dict], *, deleted_ids: tuple[str, ...] = ()) -> None:
    """Write the derived PUBLIC rows the AWS/Tencent/Alicloud evaluators read.

    Unconditional, for the reason ``admin_authoring.project_ruleset_to_public``
    gives: the protected CAS is the only concurrency control, and a second
    condition here could strand the two copies at different versions.

    ``deleted_ids`` are removed from the public table. A projection that only
    wrote rows would leave a deleted workflow's public row behind, and that row
    still auto-approves on the AWS path -- the delete divergence pointed at the
    other three providers instead of at GitHub.

    A failure is logged at ERROR and RE-RAISED as :class:`ProjectionFailed`, so
    the caller can name the exact state (protected current, public stale)
    rather than flattening an ``AccessDenied`` into an opaque 500. The most
    likely production cause is a missing grant, which no moto test can see.

    WHY THIS BYPASSES ``core.workflow_store``, the same reason
    ``admin_authoring.project_ruleset_to_public`` bypasses
    ``put_ruleset_record`` -- and here there is a second, structural reason on
    top of the first.

    The first is the shared one: a projection is a copy of an ALREADY-COMMITTED
    decision, so it overwrites unconditionally by definition, and the store's
    writers carry semantics (validation, conflict behaviour) that re-decide
    what the protected CAS already decided.

    The second is the boundary's env-var pin. ``test_the_boundary_env_pin
    _covers_every_module_the_boundary_IMPORTS`` walks this module's calls into
    the READER modules and asserts the GitHub decision path reaches no public
    table. Calling ``workflow_store.put_workflow_record`` puts
    ``WORKFLOWS_TABLE`` into that set through the reader hop, where it is
    indistinguishable from a decision-time public READ -- the fallback blocker
    1 forbids. Addressing the table directly keeps the pin able to tell a
    projection WRITE apart from a policy READ, which is the distinction it
    exists to enforce.
    """
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("workflows"))
    try:
        for workflow_id in deleted_ids:
            table.delete_item(Key={"workflow_id": workflow_id})
        for row in rows:
            table.put_item(Item=dict(row))
    except Exception as error:
        logger.error(
            "security.admin_workflows.projection_failed rows=%s deleted=%s -- the "
            "protected document is CURRENT but the public copy the AWS/Tencent/"
            "Alicloud evaluators read is STALE; re-save to repair",
            len(rows),
            len(deleted_ids),
        )
        raise ProjectionFailed(str(error)) from error


def _commit(store, rows: list[dict], *, expected_version: int, actor: str, deleted_ids: tuple[str, ...] = ()):
    """Protected document first, then the public projection. Never the reverse."""
    try:
        written = store.put(
            WORKFLOWS_KEY,
            rows,
            expected_version=expected_version,
            updated_by=actor,
            now=datetime.now(UTC),
        )
    except VersionConflict as error:
        # Repair the projection BEFORE returning the 409, so the operator's
        # reload is truthful and the retry converges.
        try:
            latest, _ = _read_workflows(store)
            project_workflows_to_public(latest)
        except Exception:  # noqa: BLE001 - the 409 is the caller's answer either way
            logger.error("security.admin_workflows.reproject_after_conflict_failed")
        raise AdminWriteConflict(
            "the workflows changed since you loaded them; reload and re-apply your edits",
        ) from error

    project_workflows_to_public(rows, deleted_ids=deleted_ids)
    return written


def _audit(event: str, actor: str, identity, details: dict) -> None:
    """The audit row the router used to emit.

    Swallowed on failure, deliberately and asymmetrically: the change HAS
    committed by this point, so raising would tell the operator their edit
    failed when it did not -- and they would re-apply it over a document that
    already has it.
    """
    try:
        from src.core.audit import emit

        audit_actor, extra = audit_actor_for(identity, actor)
        emit(event, audit_actor, getattr(identity, "actor_type", "oauth_user"), details={**details, **extra})
    except Exception:  # noqa: BLE001 - the write is already committed
        logger.error(
            "security.admin_workflows.audit_emit_failed event=%s actor=%s -- the change "
            "COMMITTED but is not in the audit trail",
            event,
            actor,
        )


def _audit_details(record: dict) -> dict:
    """The FULL rule content, matching the router's own audit shape.

    A row that only says "a workflow was created" cannot answer "what did it
    say" once the rule is edited or deleted.
    """
    return {
        "workflow_id": record.get("workflow_id"),
        "name": record.get("name"),
        "enabled": record.get("enabled"),
        "priority": record.get("priority"),
        "conditions": record.get("conditions"),
        "action": record.get("action"),
    }


def handle_admin_workflow_create(*, identity: Any, body: bytes | str | dict) -> dict:
    """POST /v1/workflows -- author a new workflow into the protected document."""
    from src.core.workflows import build_workflow_record

    actor = require_authoring_permission(identity, "POST /v1/workflows")
    payload = _parse_body(body)
    store = _store()
    rows, version = _read_workflows(store)

    name = payload.get("name")
    # The router's duplicate-name check, kept here because it is ADDRESSING
    # (a workflow has no natural key) rather than business logic -- the same
    # ruling the router's own docstring makes. Case-insensitive and trimmed.
    if isinstance(name, str):
        for row in rows:
            if isinstance(row.get("name"), str) and row["name"].strip().lower() == name.strip().lower():
                raise AdminWriteConflict("A workflow with this name already exists; use PUT to change it")

    try:
        record = build_workflow_record(
            name=name,
            description=payload.get("description"),
            enabled=payload.get("enabled", True),
            priority=payload.get("priority"),
            conditions=payload.get("conditions"),
            action=payload.get("action"),
            updated_by=actor,
        )
    except ValueError as error:
        raise AdminWriteRefused(str(error), code="invalid_request") from error

    _commit(store, [*rows, record], expected_version=version, actor=actor)
    _audit("workflow.created", actor, identity, _audit_details(record))
    logger.info("security.admin_workflows.created id=%s actor=%s", record["workflow_id"], actor)
    return record


def handle_admin_workflow_replace(*, identity: Any, workflow_id: str, body: bytes | str | dict) -> dict:
    """PUT /v1/workflows/{id} -- replace one workflow in the protected document."""
    from src.core.workflows import build_workflow_record

    actor = require_authoring_permission(identity, "PUT /v1/workflows/{workflow_id}")
    payload = _parse_body(body)
    if not isinstance(workflow_id, str) or not workflow_id.strip():
        raise AdminWriteRefused("workflow_id must not be blank", code="invalid_request")

    store = _store()
    rows, version = _read_workflows(store)
    existing = next((row for row in rows if row.get("workflow_id") == workflow_id), None)
    if existing is None:
        # NOT FOUND, and it must stay distinguishable from a refusal: an admin
        # editing a workflow that no longer exists needs "it is gone", not
        # "you may not".
        raise AdminWriteRefused("Workflow not found", code="not_found")

    try:
        record = build_workflow_record(
            workflow_id=workflow_id,
            name=payload.get("name"),
            description=payload.get("description"),
            enabled=payload.get("enabled", True),
            priority=payload.get("priority"),
            conditions=payload.get("conditions"),
            action=payload.get("action"),
            updated_by=actor,
            # Create-time provenance carried forward, as the public writer did
            # by re-reading the row it was about to replace.
            existing=existing,
        )
    except ValueError as error:
        raise AdminWriteRefused(str(error), code="invalid_request") from error

    updated = [record if row.get("workflow_id") == workflow_id else row for row in rows]
    _commit(store, updated, expected_version=version, actor=actor)
    _audit("workflow.updated", actor, identity, _audit_details(record))
    logger.info("security.admin_workflows.replaced id=%s actor=%s", workflow_id, actor)
    return record


def handle_admin_workflow_reorder(*, identity: Any, body: bytes | str | dict) -> list[dict]:
    """PUT /v1/workflows/order -- reassign priorities across the protected rows.

    The FULL-LIST contract of ``core.workflows.reorder_workflows`` is kept: a
    partial list would renumber only the named rows and leave the others'
    priorities to collide, which ``created_at`` would then resolve arbitrarily.
    """
    actor = require_authoring_permission(identity, "PUT /v1/workflows/order")
    payload = _parse_body(body)
    ordered_ids = payload.get("workflow_ids")
    if not isinstance(ordered_ids, list) or not all(isinstance(item, str) for item in ordered_ids):
        raise AdminWriteRefused("workflow_ids must be a list of strings", code="invalid_request")
    if len(set(ordered_ids)) != len(ordered_ids):
        raise AdminWriteRefused("duplicate workflow id in reorder request", code="invalid_request")

    store = _store()
    rows, version = _read_workflows(store)
    by_id = {row.get("workflow_id"): row for row in rows if isinstance(row.get("workflow_id"), str)}
    if set(ordered_ids) != set(by_id):
        raise AdminWriteRefused(
            "reorder request must name every stored workflow, not a partial list",
            code="invalid_request",
        )

    now = datetime.now(UTC).isoformat()
    reordered = []
    for index, workflow_id in enumerate(ordered_ids):
        row = dict(by_id[workflow_id])
        # THE PRIORITY, not the list position. See the module docstring: the
        # loader re-sorts by priority and ignores the stored sequence, so a
        # permutation alone would change nothing GitHub enforces.
        row["priority"] = (index + 1) * 10
        row["updated_by"] = actor
        row["updated_at"] = now
        reordered.append(row)

    _commit(store, reordered, expected_version=version, actor=actor)
    for record in reordered:
        _audit("workflow.updated", actor, identity, _audit_details(record))
    logger.info("security.admin_workflows.reordered count=%s actor=%s", len(reordered), actor)
    return reordered


def handle_admin_workflow_delete(*, identity: Any, workflow_id: str) -> None:
    """DELETE /v1/workflows/{id} -- remove the rule from BOTH copies.

    THE MOST DANGEROUS OF THE FOUR. Deleting only the public row leaves the
    rule in the protected document, where it still fires: the operator
    believes they removed an auto-approval and GitHub goes on auto-approving
    without a human. So the protected list loses the row first, and the public
    row is deleted as part of the same projection.
    """
    actor = require_authoring_permission(identity, "DELETE /v1/workflows/{workflow_id}")
    if not isinstance(workflow_id, str) or not workflow_id.strip():
        raise AdminWriteRefused("workflow_id must not be blank", code="invalid_request")

    store = _store()
    rows, version = _read_workflows(store)
    remaining = [row for row in rows if row.get("workflow_id") != workflow_id]
    if len(remaining) == len(rows):
        # 404 rather than a cheerful 204, for the router's stated reason: a
        # success here would let an admin believe they removed a rule that in
        # fact still auto-approves under a different id.
        raise AdminWriteRefused("Workflow not found", code="not_found")

    _commit(store, remaining, expected_version=version, actor=actor, deleted_ids=(workflow_id,))
    _audit("workflow.deleted", actor, identity, {"workflow_id": workflow_id})
    logger.info("security.admin_workflows.deleted id=%s actor=%s", workflow_id, actor)


def handle_admin_auto_approve_write(*, identity: Any, body: bytes | str | dict) -> bool:
    """PUT /v1/config/auto-approve -- flip the toggle in the protected document.

    ``auto_approve`` removes the human approval rung entirely, which is why
    ``github_jit.inputs`` reads it with ``store.read`` and refuses to default
    it in either direction. Authoring it here is the write-side half of that
    same posture: the toggle GitHub consults and the toggle the console flips
    must be one value, not two that happen to agree.
    """
    from src.core.config import set_auto_approve_enabled

    actor = require_authoring_permission(identity, "PUT /v1/config/auto-approve")
    payload = _parse_body(body)
    enabled = payload.get("enabled")
    if not isinstance(enabled, bool):
        raise AdminWriteRefused("enabled must be a boolean", code="invalid_request")

    store = _store()
    current = store.read(AUTO_APPROVE_KEY)
    previous = bool(current.value)

    try:
        store.put(
            AUTO_APPROVE_KEY,
            enabled,
            expected_version=current.version,
            updated_by=actor,
            now=datetime.now(UTC),
        )
    except VersionConflict as error:
        raise AdminWriteConflict(
            "the auto-approve toggle changed since you loaded it; reload and re-apply",
            current_version=current.version,
        ) from error

    # THE PUBLIC PROJECTION, and it has real readers: handlers.actions and
    # services.submission_delivery both resolve the toggle through
    # core.config.auto_approve_enabled on the AWS/Tencent/Alicloud paths.
    try:
        set_auto_approve_enabled(enabled)
    except Exception as error:
        logger.error(
            "security.admin_workflows.auto_approve_projection_failed enabled=%s -- the "
            "protected toggle is CURRENT but the public copy the AWS/Tencent/Alicloud "
            "paths read is STALE",
            enabled,
        )
        raise ProjectionFailed(str(error)) from error

    _audit("config.auto_approve_changed", actor, identity, {"from": previous, "to": enabled})
    logger.info("security.admin_workflows.auto_approve_written enabled=%s actor=%s", enabled, actor)
    return enabled


__all__ = [
    "handle_admin_auto_approve_write",
    "handle_admin_workflow_create",
    "handle_admin_workflow_delete",
    "handle_admin_workflow_reorder",
    "handle_admin_workflow_replace",
    "project_workflows_to_public",
]
