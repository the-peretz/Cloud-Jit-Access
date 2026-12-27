"""Ordered rules that decide what happens to an ALREADY-ELIGIBLE request.

**The boundary against ``core.policies`` is the point of this module existing
separately.** That module decides WHO MAY REQUEST; this one decides WHAT
HAPPENS to a valid request. A workflow is evaluated strictly AFTER
``check_eligibility`` and can never approve something policy forbids -- which
is why the two live in different modules over different tables rather than
`auto_approve` growing a condition language inside RolePolicies.

**:func:`evaluate` is PURE and performs no I/O.** Everything it needs --
including the requester's group ids, which are a directory read -- is
assembled by the caller into an :class:`EvaluationContext`. It runs on the
Slack submission path inside a Lambda budget, and a hidden read here would be
a per-request round trip its caller can neither see nor cache.

**This module emits NO audit rows and imports no audit module**, the same
discipline ``core.policies`` follows and for a sharper reason:
:func:`evaluate` runs on every submission, so an audit row per call would bury
the log. The three ``workflow.*`` lifecycle rows are emitted from
``src/api/routers/workflows.py``, which is where the acting principal is known.

**Fail-closed on the unknown, everywhere.** An unrecognized condition key, a
malformed row, a missing ``enabled`` flag, a non-int (or bool) duration
threshold, a membership condition (``providers_in``, ``providers_not_in``,
``account_ids_in``, ``account_ids_not_in``, ``permissions_in``,
``requester_group_ids``) that is not a ``list`` -- most dangerously a bare
string, which Python's ``in``/``not in`` would otherwise silently reinterpret
as a SUBSTRING test instead of list membership -- and an action that is not
``auto_approve: True`` or lacks a usable ``workflow_id`` all make a row INERT
rather than matching. A workflow that fails to fire is a request that waits
for a human; a workflow that fires when it should not is unreviewed access.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from src.core import workflow_store
from src.core.policies import SCIM_ID_PATTERN
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS

logger = logging.getLogger(__name__)

#: The only legal ``trigger`` value. STORED on every row for forward
#: compatibility and never branched on -- a second trigger would need its own
#: evaluation entry point, not an `if` here.
TRIGGER_REQUEST_CREATED = "request_created"

#: A sanity bound on an action's duration override, NOT the real ceiling. The
#: real ceiling is the role catalog's per-account ``duration_hours``, enforced
#: per-request by the ladder's min() and again at maybe_schedule_revocation --
#: it cannot be checked here because it is unknowable without an account.
MAX_ACTION_DURATION_HOURS = 720

#: Every condition key this version implements. A row carrying anything else is
#: INERT (see :func:`_matches`), and :func:`put_workflow` refuses to author one.
_CONDITION_KEYS = frozenset(
    {
        "requester_group_ids",
        "providers_in",
        "providers_not_in",
        "account_ids_in",
        "account_ids_not_in",
        "permissions_in",
        "requested_duration_gte",
        "requested_duration_lte",
    }
)

#: Sentinel so a missing/non-int priority sorts LAST rather than first (which a
#: literal 0 sentinel would risk colliding with a deliberately-authored
#: priority 0 rule).
_MISSING_PRIORITY_SORTS_LAST = float("inf")


@dataclass(frozen=True)
class EvaluationContext:
    """Everything :func:`evaluate` needs, assembled by the caller.

    ``group_ids`` follows ``core.policies.user_group_ids``' contract exactly:
    ``None`` means the requester could not be resolved (no SCIM row, inactive,
    or the read failed) and an empty set means "active, in no groups". A
    ``None`` can never satisfy a group condition.
    """

    requester_email: str
    group_ids: set[str] | None
    provider: str
    account_id: str
    permission: str
    requested_duration_hours: int | None


@dataclass(frozen=True)
class WorkflowDecision:
    """The first matching rule. ``duration_hours`` is None for "original duration"."""

    workflow_id: str
    name: str
    duration_hours: int | None


def _sort_key(row: dict):
    """``(priority, created_at, workflow_id)`` -- a total, stable order.

    A missing or non-int ``priority`` sorts LAST (via the infinity sentinel,
    not 0, which could collide with a genuinely-authored priority-0 rule). The
    ``workflow_id`` is the final tie-break so the ordering never depends on
    scan/list order for two rows that are otherwise identical.
    """
    priority = row.get("priority")
    if not isinstance(priority, int) or isinstance(priority, bool):
        priority = _MISSING_PRIORITY_SORTS_LAST
    created_at = row.get("created_at")
    if not isinstance(created_at, str):
        created_at = ""
    workflow_id = row.get("workflow_id")
    if not isinstance(workflow_id, str):
        workflow_id = ""
    return (priority, created_at, workflow_id)


def _as_membership_list(value) -> list | None:
    """``value`` if it is a ``list`` of only ``str`` elements, else ``None``
    (malformed).

    A membership condition (``providers_in``, ``account_ids_in``,
    ``permissions_in``, ``requester_group_ids`` and their ``_not_in``
    siblings) is only ever authored through :func:`put_workflow` as a list of
    strings, and boto3 deserializes DynamoDB's ``L``/``S`` types back to
    ``list``/``str`` too -- so "a list of strings" is the one consistent shape
    a well-formed row can have. Anything else is malformed:

    * A non-iterable (``5``) would raise ``TypeError`` out of a bare
      ``in``/``not in`` check.
    * A bare **string** is technically iterable, so it would NOT raise --
      instead ``ctx.provider not in "aws-gov"`` silently becomes a SUBSTRING
      test instead of a list-membership test. That is a FAIL-OPEN, not a
      crash: a rule authored for the ``aws-gov`` account would grant access
      for plain ``aws``, purely because "aws" happens to be a substring of
      "aws-gov". This is the most dangerous shape here precisely because it
      does not crash and does not look wrong at a glance.
    * A list containing a non-string element (e.g. ``[{"id": "x"}]``, a
      half-migrated row shaped like a directory record instead of a plain id
      list) is malformed in a way that is easy to miss on the ``_not_in``
      keys specifically: ``ctx.account_id in [{"id": "x"}]`` is simply
      ``False`` (a string never equals a dict) rather than raising, so the
      EXCLUSION check silently "passes" and the row auto-approves for the
      very value it was meant to exclude. Requiring every element to be a
      ``str`` also means ``set(listed)`` (used for ``requester_group_ids``)
      can never encounter an unhashable element, so that check needs no
      separate ``try/except``.

    Treating any of these as malformed -- inert, not "helpfully" coerced into
    a one-element list, a substring pattern, or a partial match on the
    elements it can compare -- is the only reading consistent with the
    module's fail-closed docstring promise.
    """
    if not isinstance(value, list) or not all(isinstance(entry, str) for entry in value):
        return None
    return value


def _matches(row: dict, ctx: EvaluationContext) -> bool:
    """``True`` iff every condition PRESENT on ``row`` holds for ``ctx``.

    Fail-closed throughout: a non-dict ``conditions``, an empty ``conditions``,
    any key outside :data:`_CONDITION_KEYS`, or any present-but-failing
    condition all make the row not match. There is no partial credit for a row
    whose conditions this version cannot fully interpret.
    """
    conditions = row.get("conditions")
    if not isinstance(conditions, dict) or not conditions:
        return False
    if not set(conditions).issubset(_CONDITION_KEYS):
        return False

    if "requester_group_ids" in conditions:
        listed = _as_membership_list(conditions["requester_group_ids"])
        if listed is None:
            return False
        # _as_membership_list already guarantees every element is a str, so
        # set(listed) is always hashable -- no unhashable-element TypeError
        # (e.g. from a half-migrated row shaped like [{"id": "x"}] instead of
        # ["x"]) can reach this set().
        if ctx.group_ids is None or not (set(ctx.group_ids) & set(listed)):
            return False

    if "providers_in" in conditions:
        listed = _as_membership_list(conditions["providers_in"])
        if listed is None or ctx.provider not in listed:
            return False

    if "providers_not_in" in conditions:
        listed = _as_membership_list(conditions["providers_not_in"])
        if listed is None:
            return False
        if ctx.provider in listed:
            return False

    if "account_ids_in" in conditions:
        listed = _as_membership_list(conditions["account_ids_in"])
        if listed is None or ctx.account_id not in listed:
            return False

    if "account_ids_not_in" in conditions:
        listed = _as_membership_list(conditions["account_ids_not_in"])
        if listed is None:
            return False
        if ctx.account_id in listed:
            return False

    if "permissions_in" in conditions:
        listed = _as_membership_list(conditions["permissions_in"])
        if listed is None or ctx.permission not in listed:
            return False

    if "requested_duration_gte" in conditions:
        if ctx.requested_duration_hours is None:
            return False
        threshold = conditions["requested_duration_gte"]
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            return False
        if ctx.requested_duration_hours < threshold:
            return False

    if "requested_duration_lte" in conditions:
        if ctx.requested_duration_hours is None:
            return False
        threshold = conditions["requested_duration_lte"]
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            return False
        if ctx.requested_duration_hours > threshold:
            return False

    return True


def _action_decision(row: dict) -> WorkflowDecision | None:
    """``None`` unless ``action.auto_approve is True`` AND ``workflow_id`` is a
    usable (non-blank string) id -- v1 has one action.

    A row lacking a real ``workflow_id`` (absent, blank, or non-string --
    a hand-write, a restored backup, a partially-migrated row) must not
    produce an anonymous auto-approve: ``WorkflowDecision(workflow_id=None,
    ...)`` would still auto-approve the request while being unattributable in
    the audit row and the channel notice. Inert is the only safe outcome.
    """
    action = row.get("action")
    if not isinstance(action, dict) or action.get("auto_approve") is not True:
        return None
    workflow_id = row.get("workflow_id")
    if not isinstance(workflow_id, str) or not workflow_id.strip():
        return None
    duration_hours = action.get("duration_hours")
    if not isinstance(duration_hours, int) or isinstance(duration_hours, bool):
        duration_hours = None
    return WorkflowDecision(
        workflow_id=workflow_id,
        name=row.get("name"),
        duration_hours=duration_hours,
    )


def evaluate(workflows: list[dict], ctx: EvaluationContext) -> WorkflowDecision | None:
    """The first enabled, matching rule's decision, or ``None``.

    PURE -- no I/O. Filters to ``enabled is True`` FIRST, then sorts by
    :func:`_sort_key`, then returns the first matching row's decision. The
    enabled filter must run BEFORE the sort: a disabled rule at a lower
    priority number must never consume the first-match short-circuit that a
    lower-priority (higher number) enabled rule was supposed to win.
    """
    enabled_rows = [row for row in workflows if isinstance(row, dict) and row.get("enabled") is True]
    for row in sorted(enabled_rows, key=_sort_key):
        if _matches(row, ctx):
            decision = _action_decision(row)
            if decision is not None:
                return decision
    return None


def sort_workflow_records(rows: list[dict]) -> list[dict]:
    """Already-fetched workflow rows, put into EVALUATION ORDER.

    Split out of :func:`list_workflows` (which is unchanged in behaviour and
    now calls this) for BLOCKER 1: the GitHub path reads its workflow rows
    from protected storage rather than from the public table, and must order
    them by the SAME key or the two paths could disagree about which rule wins
    -- a second ordering is a second policy engine by another name.

    The order is re-derived rather than trusted from the stored sequence, so a
    document written in the wrong order cannot silently change the verdict.
    """
    return sorted(rows, key=_sort_key)


def list_workflows() -> list[dict]:
    """Every workflow row, in evaluation order (priority, then created_at)."""
    return sort_workflow_records(workflow_store.list_workflow_records())


def get_workflow(workflow_id: str) -> dict | None:
    """One workflow row by id, or ``None``."""
    return workflow_store.get_workflow(workflow_id)


def delete_workflow(workflow_id: str) -> bool:
    """Delete a workflow row. ``False`` if it was already absent (idempotent)."""
    return workflow_store.delete_workflow(workflow_id)


def _validate_name(name) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-blank string")
    return name


def _validate_priority(priority) -> int:
    if not isinstance(priority, int) or isinstance(priority, bool):
        raise ValueError("priority must be an integer")
    return priority


def _validate_conditions(conditions) -> dict:
    """Validate ``conditions`` and return a NEW dict with entries stripped.

    Returning a new dict (never mutating ``conditions`` in place) matters as
    much as the stripping itself: the caller's payload -- the router's
    request body, or a script's literal -- must not be silently rewritten out
    from under it.

    ``requester_group_ids``, ``account_ids_in``, ``account_ids_not_in`` and
    ``permissions_in`` entries are stripped before being stored. Without this,
    ``["  ReadOnly  "]`` validates (``entry.strip()`` is checked for
    truthiness) but persists WITH its padding, so ``_matches``' exact-equality
    comparison against ``ctx.permission`` can never succeed -- the rule is
    validated as fine yet is permanently inert, the same silent-failure class
    the whitespace-only rejection above already guards against, one step
    further down the pipe. ``account_ids_not_in`` is the one key in this group
    where the direction is the OPPOSITE of "permanently inert": a padded
    exclusion entry validates and persists padded, so the exclusion check can
    never fire, and the row silently AUTO-APPROVES for the very account it was
    meant to exclude -- a fail-open, not a fail-closed, in the same family of
    bug. ``providers_in``/``providers_not_in`` are deliberately NOT stripped
    here: they validate ``entry in SUPPORTED_CLOUD_PROVIDERS`` with no
    stripping, so a padded provider name (``" aws "``) is already rejected
    outright rather than silently stored -- adding a strip there would loosen
    that check.
    """
    if not isinstance(conditions, dict):
        raise ValueError("conditions must be a mapping")

    non_empty = {key: value for key, value in conditions.items() if value not in (None, [], {}, "")}
    if not non_empty:
        raise ValueError("a workflow requires at least one condition")

    unknown = set(conditions) - _CONDITION_KEYS
    if unknown:
        raise ValueError(f"unknown condition key(s): {sorted(unknown)}")

    empty_keys = sorted(set(conditions) - set(non_empty))
    if empty_keys:
        raise ValueError(f"condition key(s) present but empty: {empty_keys}")

    normalized = dict(conditions)

    if "requester_group_ids" in non_empty:
        group_ids = non_empty["requester_group_ids"]
        if not isinstance(group_ids, list) or not all(
            isinstance(entry, str) and SCIM_ID_PATTERN.match(entry.strip()) for entry in group_ids
        ):
            raise ValueError("requester_group_ids must be a list of SCIM group ids")
        normalized["requester_group_ids"] = [entry.strip() for entry in group_ids]

    for key in ("providers_in", "providers_not_in"):
        if key in non_empty:
            providers = non_empty[key]
            if not isinstance(providers, list) or not all(
                isinstance(entry, str) and entry in SUPPORTED_CLOUD_PROVIDERS for entry in providers
            ):
                raise ValueError(f"{key} must list only supported provider names")

    for key in ("account_ids_in", "account_ids_not_in"):
        if key in non_empty:
            account_ids = non_empty[key]
            if not isinstance(account_ids, list) or not all(
                isinstance(entry, str) and entry.strip() for entry in account_ids
            ):
                raise ValueError("account id entries must be non-blank strings")
            normalized[key] = [entry.strip() for entry in account_ids]

    if "permissions_in" in non_empty:
        permissions = non_empty["permissions_in"]
        if not isinstance(permissions, list) or not all(
            isinstance(entry, str) and entry.strip() for entry in permissions
        ):
            raise ValueError("permissions_in must be a list of non-blank strings")
        normalized["permissions_in"] = [entry.strip() for entry in permissions]

    gte = non_empty.get("requested_duration_gte")
    lte = non_empty.get("requested_duration_lte")
    for key, value in (("requested_duration_gte", gte), ("requested_duration_lte", lte)):
        if key in non_empty and (not isinstance(value, int) or isinstance(value, bool) or value < 1):
            raise ValueError(f"{key} duration must be a positive integer")

    if gte is not None and lte is not None and gte > lte:
        raise ValueError("requested_duration_gte/_lte form an impossible range")

    return normalized


def _validate_action(action) -> dict:
    if not isinstance(action, dict) or action.get("auto_approve") is not True:
        raise ValueError("action.auto_approve must be true -- v1 has exactly one action")

    if "duration_hours" in action:
        duration_hours = action["duration_hours"]
        if (
            not isinstance(duration_hours, int)
            or isinstance(duration_hours, bool)
            or duration_hours < 1
            or duration_hours > MAX_ACTION_DURATION_HOURS
        ):
            raise ValueError(f"action.duration_hours must be between 1 and {MAX_ACTION_DURATION_HOURS}")

    return action


def put_workflow(
    *,
    workflow_id: str | None = None,
    name,
    description: str | None = None,
    enabled: bool = True,
    priority,
    conditions,
    action,
    updated_by: str,
) -> dict:
    """Validate and persist a workflow row. Raises ``ValueError`` on any violation.

    Nothing is written until every guard passes -- a rejected payload must
    leave the table untouched, never a partial row followed by a raise.
    """
    record = build_workflow_record(
        workflow_id=workflow_id,
        name=name,
        description=description,
        enabled=enabled,
        priority=priority,
        conditions=conditions,
        action=action,
        updated_by=updated_by,
        existing=workflow_store.get_workflow(workflow_id) if workflow_id else None,
    )
    workflow_store.put_workflow_record(record)
    return record


def build_workflow_record(
    *,
    workflow_id: str | None = None,
    name,
    description: str | None = None,
    enabled: bool = True,
    priority,
    conditions,
    action,
    updated_by: str,
    existing: dict | None = None,
) -> dict:
    """Validate a workflow payload and return the row -- PURE, no I/O.

    BLOCKER 1 (WRITE SIDE). Split out of :func:`put_workflow` for the same
    reason ``build_ruleset_document`` exists beside the public ruleset writer:
    the trusted boundary must build the validated row BEFORE it writes the
    protected document, and the protected write happens FIRST -- before any
    public writer runs. A builder that fetched ``existing`` itself would make
    that ordering impossible to express, so the caller supplies it.

    ``existing`` carries the create-time provenance forward on a replace
    (``created_at``/``created_by``), exactly as the in-place version did.
    Passing ``None`` means "this is a create", which is also what an absent
    row meant before.

    Every guard runs before the record is assembled, so a rejected payload
    yields a raise and never a partial row -- the property :func:`put_workflow`
    documented and which now holds for the protected path too.
    """
    validated_name = _validate_name(name)
    validated_priority = _validate_priority(priority)
    validated_conditions = _validate_conditions(conditions)
    validated_action = _validate_action(action)

    now = datetime.now(UTC).isoformat()
    created_at = existing.get("created_at", now) if existing else now
    created_by = existing.get("created_by", updated_by) if existing else updated_by
    resolved_id = workflow_id or f"wf_{secrets.token_hex(8)}"

    return {
        "workflow_id": resolved_id,
        "name": validated_name,
        "description": description,
        "enabled": enabled is True,
        "priority": validated_priority,
        "trigger": TRIGGER_REQUEST_CREATED,
        "conditions": validated_conditions,
        "action": validated_action,
        "created_by": created_by,
        "created_at": created_at,
        "updated_by": updated_by,
        "updated_at": now,
    }


def reorder_workflows(ordered_ids: list[str], *, updated_by: str) -> list[dict]:
    """Rewrite ``priority`` across the named rows to match ``ordered_ids``.

    Every id is validated -- no duplicates, no unknowns, and (Ruling 26) no
    OMISSIONS -- BEFORE any write, so a bad request never leaves a partial
    reorder that is neither the old order nor the requested one.

    ``ordered_ids`` must name every stored row, full stop: this function
    reassigns ``(index+1)*10`` only to the rows it is given, so a PARTIAL list
    would renumber just the named rows while leaving unnamed rows' priorities
    untouched -- and those can then collide. The full-list contract is pinned
    here rather than left to convention (a TSX comment, a UI that always
    happens to send everything) because the next caller of this function need
    not be the web console -- a script, an admin curling the API, or a future
    MCP tool could send a partial list and silently create a priority
    collision that ``created_at`` resolves arbitrarily.
    """
    if len(set(ordered_ids)) != len(ordered_ids):
        raise ValueError("duplicate workflow id in reorder request")

    rows = []
    for workflow_id in ordered_ids:
        row = workflow_store.get_workflow(workflow_id)
        if row is None:
            raise ValueError(f"unknown workflow id: {workflow_id}")
        rows.append(row)

    # `.get()` + isinstance, matching this module's fail-closed idiom (cf.
    # `_sort_key`) rather than bracket access: a hand-written row missing
    # `workflow_id` would otherwise raise KeyError, which the router's
    # `except ValueError` does NOT catch -- an unhandled 500 on admin reorder.
    #
    # A row with no usable id is EXCLUDED from the comparison rather than
    # failing it. That is deliberate: such a row is unaddressable (it cannot
    # be named in `ordered_ids`, and `get_workflow` could never return it),
    # so treating it as "missing from the request" would make the reorder
    # route permanently unusable until someone hand-repaired the table. It is
    # also inert everywhere else -- `evaluate` skips it, since a row with no
    # id cannot produce a decision. Excluding it lets an admin still reorder
    # the rules that ARE real, which is the recoverable direction.
    stored_ids = {
        row.get("workflow_id")
        for row in workflow_store.list_workflow_records()
        if isinstance(row.get("workflow_id"), str)
    }
    if set(ordered_ids) != stored_ids:
        raise ValueError("reorder request must name every stored workflow, not a partial list")

    reordered = []
    for index, row in enumerate(rows):
        updated_row = dict(row)
        updated_row["priority"] = (index + 1) * 10
        updated_row["updated_by"] = updated_by
        updated_row["updated_at"] = datetime.now(UTC).isoformat()
        workflow_store.put_workflow_record(updated_row)
        reordered.append(updated_row)

    return reordered
