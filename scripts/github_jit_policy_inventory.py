"""Task 2 read-only policy/duration inventory for GitHub JIT access
(2026-09-05-github-jit-access-design.md, section 2).

Produces a REVIEWABLE per-GitHub-role mapping proposal from the platform's
EXISTING AWS eligibility/approval/duration configuration. It never writes
policy -- Task 9's signed policy-activation script applies whatever a human
reviews and approves here.

**Why this is not a lookup.** The design spec is explicit: "Do not infer a
mapping from role names or copy an arbitrary AWS account." There is no
function in this module that guesses which AWS account/permission a GitHub
role should inherit from. The caller must supply an explicit AWS PERMISSION
NAME per GitHub role, as a ``--references`` JSON document (``{"read":
{"permission": "ReadOnlyAccess", "account_id": "123..."}, ...}``);
``account_id`` is OPTIONAL and only needed to pin a specific account when
more than one disagrees on the ceiling for that permission name. A role with
no reference, an unresolvable permission name, or an unpinned reference that
resolves to divergent ceilings across accounts, becomes a named rollout gate
in the output -- never a guess.

**Why duration is per-role, not a constant.** ``src.services.revocation``
validates duration against a role's OWN ``duration_hours`` in the account's
``available_roles`` catalog (``validate_requested_duration``,
``validate_account_role_catalog``) -- there is no single "the AWS duration".
This module reads that same catalog per referenced permission and carries
the exact ceiling through to the proposal, rather than inventing one number
for all five GitHub roles.

**Indefinite duration is always rejected for GitHub**, even when the
referenced AWS role is permanent (``time_limited: False``). The design spec
requires every GitHub grant to be time-limited; a permanent AWS reference
cannot be carried over as-is and becomes a rollout gate
(``indefinite_not_permitted``), not a duration.

**Approval routing** is read from the same sources
``services/submission_delivery._resolve_submission_snapshot`` consults, in
the same precedence order (see its "THE APPROVAL LADDER" comment): the
``MANUAL_APPROVAL_SOURCES`` floor, the ordered ruleset's matched-rule floor
(any action other than "allow" forces manual), the workflow table, and the
global ``auto_approve`` config toggle. This module does not reimplement that
ladder's matching logic -- it imports and calls the same pure evaluators
(``evaluate_ruleset``) so a change to matching semantics can never make the
inventory and the runtime disagree silently.

**Read-only by construction, not by convention.** ``ReadOnlyTable`` wraps a
boto3 ``Table`` resource and exposes only ``get_item``/``query``/``scan``;
any other attribute access -- ``put_item``, ``update_item``, ``delete_item``,
``batch_write_item``, ``transact_write_items``, or anything this module's
author did not anticipate -- raises :class:`MutationRefused` before any
network call. ``src.services.dynamo`` (which exports writers alongside
readers) is deliberately never imported; this module talks to DynamoDB only
through ``boto3.resource("dynamodb")`` plus ``ReadOnlyTable``.

Credentials/region come from the environment exactly as documented in
CLAUDE.md (``AWS_PROFILE`` + ``AWS_DEFAULT_REGION`` locally; both required
together). A read failure or missing credential is not a crash -- it is
recorded as an explicit rollout gate in the emitted mapping, per the task
brief.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import sys
from decimal import Decimal

# Repo-root on sys.path when this file is invoked directly as
# `python scripts/github_jit_policy_inventory.py` from the repo root:
# CPython puts the SCRIPT's own directory (`scripts/`), not the invocation
# cwd, at sys.path[0] for a direct file invocation -- so `import src...`
# raises ModuleNotFoundError unless the caller separately sets
# PYTHONPATH=. (undocumented outside this fix) or runs it as `python -m
# scripts.github_jit_policy_inventory`. No sibling script in scripts/ has
# a working answer to this either (verified: scripts/migrate_policies_to_
# ruleset.py fails the identical way when run directly) -- there is no
# existing convention to match, so this makes the script runnable however
# it is invoked (direct, `-m`, or under pytest, which already puts the
# repo root on sys.path via `tests/github_jit/test_policy_inventory.py`'s
# `from scripts import ...` import and must not regress that path).
# Idempotent (checked before inserting) and a no-op when already correct.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

logger = logging.getLogger(__name__)

GITHUB_ROLES = ("read", "triage", "write", "maintain", "admin")

# Duplicated from src/config.py's TABLE_MAP/TABLE_DEFAULTS (lines 10-53)
# rather than imported: this module deliberately never imports
# src.services.dynamo (see module docstring -- it also exports writers),
# and src.config itself only exposes these as entries in two combined
# dicts alongside every OTHER table this platform owns, not as importable
# per-table constants. Values verified to match src/config.py:10-53 as of
# this writing; if they ever drift, src/config.py is the source of truth.
CONFIG_TABLE_ENV = "CONFIG_TABLE"
ACCOUNTS_TABLE_ENV = "ACCOUNTS_TABLE"
ROLE_POLICIES_TABLE_ENV = "ROLE_POLICIES_TABLE"
WORKFLOWS_TABLE_ENV = "WORKFLOWS_TABLE"
CONFIG_TABLE_DEFAULT = "CloudAccess-Config"
ACCOUNTS_TABLE_DEFAULT = "CloudAccess-Accounts"
ROLE_POLICIES_TABLE_DEFAULT = "CloudAccess-RolePolicies"
WORKFLOWS_TABLE_DEFAULT = "CloudAccess-Workflows"

RULESET_POLICY_ID = "ruleset"

#: Mirrors submission_delivery.MANUAL_APPROVAL_SOURCES: request origins that
#: are floored to manual approval regardless of any workflow/toggle/rule.
MANUAL_APPROVAL_SOURCES = frozenset({"mcp", "api"})

_ALLOWED_READ_METHODS = frozenset({"get_item", "query", "scan"})


class MutationRefused(Exception):
    """Raised when any code path in this script attempts anything but a
    read. This must never be caught and downgraded -- it is the one
    exception type that should always escape to the operator."""


class ReadOnlyTable:
    """Wraps a boto3 Table resource; only get_item/query/scan pass through.

    Structural, not conventional: ``__getattr__`` is the ONLY way this
    object's caller reaches the underlying table THROUGH ITS PUBLIC API --
    it raises :class:`MutationRefused` for any method name outside the
    allow-list, including a write method this module's author never
    anticipated. (The raw table is still reachable via the private
    ``_table`` attribute for anyone who reaches for it directly by name --
    this class guards the ordinary calling surface, not attribute
    visibility in general.)
    """

    __slots__ = ("_table",)

    def __init__(self, table):
        object.__setattr__(self, "_table", table)

    def __getattr__(self, name: str):
        if name not in _ALLOWED_READ_METHODS:
            raise MutationRefused(f"refusing non-read table operation: {name!r}")
        return getattr(self._table, name)


def _paginated_query(table: ReadOnlyTable, **kwargs) -> list[dict]:
    items: list[dict] = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return items
        kwargs["ExclusiveStartKey"] = last_key


def _paginated_scan(table: ReadOnlyTable, **kwargs) -> list[dict]:
    items: list[dict] = []
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return items
        kwargs["ExclusiveStartKey"] = last_key


# ---------------------------------------------------------------------------
# Live reads (I/O shell -- everything below returns plain dicts/lists so the
# pure proposal logic further down never touches boto3 or a network seam)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class InventorySources:
    """Raw material read from AWS, before any proposal logic runs.

    Every field is optional/empty-safe: a read failure for one source must
    not prevent the others from being captured, and the caller decides what
    a missing source means (a rollout gate), not this dataclass.
    """

    auto_approve_config: dict | None  # {"present": bool, "value": Any, "error": str|None}
    ruleset: dict | None  # the ordered-ruleset document, or None if missing/errored
    ruleset_error: str | None
    workflows: list[dict]
    workflows_error: str | None
    accounts_by_id: dict[str, dict]  # account_id -> account record (aws only)
    accounts_error: str | None
    approval_channel: str | None
    admin_user_ids: list[str]
    approval_config_error: str | None


def _boto3_dynamodb_resource(region: str | None = None):
    import boto3  # deferred: only needed for the live path, never in tests

    if region is None:
        return boto3.resource("dynamodb")
    return boto3.resource("dynamodb", region_name=region)


def read_config_value(table: ReadOnlyTable, key: str):
    """One CloudAccess-Config row's ``config_value``, or None if absent.

    Mirrors ``src.services.dynamo.get_config_value``'s JSON-or-raw decoding
    (a stored string may be a JSON-encoded value or the raw value itself),
    without importing that module -- this script must never share an import
    edge with a module that also exports writers.
    """
    item = table.get_item(Key={"config_key": key}, ConsistentRead=True).get("Item")
    if not item:
        return None
    value = item.get("config_value")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def read_ruleset(table: ReadOnlyTable) -> dict | None:
    item = table.get_item(Key={"policy_id": RULESET_POLICY_ID}, ConsistentRead=True).get("Item")
    if isinstance(item, dict) and "version" in item:
        item = dict(item)
        item["version"] = int(item["version"])
    return item


def read_workflows(table: ReadOnlyTable) -> list[dict]:
    return _paginated_scan(table)


def read_aws_accounts(table: ReadOnlyTable) -> list[dict]:
    from boto3.dynamodb.conditions import Key  # deferred: live path only

    return _paginated_query(
        table,
        IndexName="cloud_provider-index",
        KeyConditionExpression=Key("cloud_provider").eq("aws"),
    )


def collect_inventory(*, region: str | None = None) -> InventorySources:
    """Read every source this inventory needs, live, read-only.

    Every individual read is wrapped so a failure on one source (missing
    table, missing credentials, throttling) is captured as an error string
    rather than aborting the whole collection -- the CLI turns each captured
    error into an explicit rollout gate rather than a stack trace.

    Session/resource construction itself (``boto3.resource("dynamodb")``) is
    ALSO wrapped: a missing/misconfigured AWS profile (``ProfileNotFound``)
    or absent credentials raises before any table object even exists, and
    that failure is exactly as much a "missing configuration" rollout gate
    as a per-table read failure -- it must produce the same all-four-sources-
    errored ``InventorySources``, never an uncaught traceback.
    """
    import os

    try:
        # boto3.resource("dynamodb") itself eagerly resolves the profile
        # (ProfileNotFound/NoRegionError raise from inside this call, before
        # any table object exists or any network call happens) -- so this
        # try/except alone is what turns a missing/misconfigured AWS
        # profile into the same kind of captured rollout gate as a
        # per-table read failure, never an uncaught traceback.
        resource = _boto3_dynamodb_resource(region)
    except Exception as error:  # noqa: BLE001 -- any session-construction failure becomes a captured gate, never a crash
        logger.warning(
            "policy inventory: could not construct an AWS session (exception_class=%s)", type(error).__name__
        )
        reason = type(error).__name__
        return InventorySources(
            auto_approve_config={"present": False, "value": None, "error": reason},
            ruleset=None,
            ruleset_error=reason,
            workflows=[],
            workflows_error=reason,
            accounts_by_id={},
            accounts_error=reason,
            approval_channel=None,
            admin_user_ids=[],
            approval_config_error=reason,
        )

    config_table = ReadOnlyTable(resource.Table(os.environ.get(CONFIG_TABLE_ENV, CONFIG_TABLE_DEFAULT)))
    role_policies_table = ReadOnlyTable(
        resource.Table(os.environ.get(ROLE_POLICIES_TABLE_ENV, ROLE_POLICIES_TABLE_DEFAULT))
    )
    workflows_table = ReadOnlyTable(resource.Table(os.environ.get(WORKFLOWS_TABLE_ENV, WORKFLOWS_TABLE_DEFAULT)))
    accounts_table = ReadOnlyTable(resource.Table(os.environ.get(ACCOUNTS_TABLE_ENV, ACCOUNTS_TABLE_DEFAULT)))

    auto_approve_config: dict
    try:
        value = read_config_value(config_table, "auto_approve")
        auto_approve_config = {"present": value is not None, "value": value, "error": None}
    except Exception as error:  # noqa: BLE001 -- any transport failure becomes a captured gate, never a crash
        logger.warning(
            "policy inventory: could not read auto_approve config (exception_class=%s)", type(error).__name__
        )
        auto_approve_config = {"present": False, "value": None, "error": type(error).__name__}

    approval_channel: str | None = None
    admin_user_ids: list[str] = []
    approval_config_error: str | None = None
    try:
        channel_value = read_config_value(config_table, "approval_channel")
        approval_channel = channel_value if isinstance(channel_value, str) else None
        admin_value = read_config_value(config_table, "admin_users")
        admin_user_ids = (
            [entry for entry in admin_value if isinstance(entry, str)] if isinstance(admin_value, list) else []
        )
    except Exception as error:  # noqa: BLE001
        logger.warning(
            "policy inventory: could not read approval channel/admin config (exception_class=%s)",
            type(error).__name__,
        )
        approval_config_error = type(error).__name__

    ruleset: dict | None = None
    ruleset_error: str | None = None
    try:
        ruleset = read_ruleset(role_policies_table)
    except Exception as error:  # noqa: BLE001
        logger.warning("policy inventory: could not read ruleset document (exception_class=%s)", type(error).__name__)
        ruleset_error = type(error).__name__

    workflows: list[dict] = []
    workflows_error: str | None = None
    try:
        workflows = read_workflows(workflows_table)
    except Exception as error:  # noqa: BLE001
        logger.warning("policy inventory: could not read workflows (exception_class=%s)", type(error).__name__)
        workflows_error = type(error).__name__

    accounts_by_id: dict[str, dict] = {}
    accounts_error: str | None = None
    try:
        for account in read_aws_accounts(accounts_table):
            account_id = account.get("account_id")
            if isinstance(account_id, str) and account_id:
                accounts_by_id[account_id] = account
    except Exception as error:  # noqa: BLE001
        logger.warning("policy inventory: could not read AWS accounts (exception_class=%s)", type(error).__name__)
        accounts_error = type(error).__name__

    return InventorySources(
        auto_approve_config=auto_approve_config,
        ruleset=ruleset,
        ruleset_error=ruleset_error,
        workflows=workflows,
        workflows_error=workflows_error,
        accounts_by_id=accounts_by_id,
        accounts_error=accounts_error,
        approval_channel=approval_channel,
        admin_user_ids=admin_user_ids,
        approval_config_error=approval_config_error,
    )


# ---------------------------------------------------------------------------
# Pure proposal logic -- no I/O, no boto3. Every function below takes plain
# dicts/lists and returns plain dicts, so it can be exercised entirely
# offline with literal fixtures.
# ---------------------------------------------------------------------------


def _positive_integer(value) -> bool:
    """Mirrors ``src.services.revocation._positive_integer`` exactly (a
    positive whole number, Decimal included, never a bool) -- duration
    ceilings read off DynamoDB come back as ``Decimal``, and this inventory
    must classify them the same way the runtime validator does."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    return isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value() and value > 0


def _role_catalog_entry(account: dict, permission: str) -> dict | None:
    """One ``available_roles`` entry by name, or None if the account/role
    catalog is missing or the permission is not present. Does NOT raise --
    unlike ``src.services.revocation.validate_role_policy``, an inventory
    read must classify an absent/ambiguous match as a gate, not crash."""
    roles = account.get("available_roles")
    if not isinstance(roles, list):
        return None
    matches = [role for role in roles if isinstance(role, dict) and role.get("name") == permission]
    if len(matches) != 1:
        return None
    return matches[0]


@dataclasses.dataclass(frozen=True)
class RoleCandidate:
    """One AWS (account_id, permission) pairing's read-only facts, offered
    to a human as a candidate reference -- never auto-selected."""

    account_id: str
    permission: str
    time_limited: bool | None
    duration_hours: int | None

    def to_dict(self) -> dict:
        return {
            "account_id": self.account_id,
            "permission": self.permission,
            "time_limited": self.time_limited,
            "duration_hours": self.duration_hours,
        }


def candidates_for_permission(accounts_by_id: dict[str, dict], permission: str) -> list[RoleCandidate]:
    """Every AWS account whose catalog carries this exact permission name,
    for a human reviewer to choose from. Never chosen automatically -- see
    module docstring: "Do not infer a mapping from role names ... copy an
    arbitrary AWS account."
    """
    found = []
    for account_id, account in sorted(accounts_by_id.items()):
        entry = _role_catalog_entry(account, permission)
        if entry is None:
            continue
        time_limited = entry.get("time_limited")
        duration_hours = entry.get("duration_hours")
        found.append(
            RoleCandidate(
                account_id=account_id,
                permission=permission,
                time_limited=time_limited if isinstance(time_limited, bool) else None,
                duration_hours=int(duration_hours) if _positive_integer(duration_hours) else None,
            )
        )
    return found


def all_permission_candidates(accounts_by_id: dict[str, dict]) -> list[dict]:
    """Every distinct AWS permission name across every account's catalog,
    with its per-account ceilings and whether accounts disagree on it --
    the full picklist a reviewer chooses a ``--references`` entry from when
    a GitHub role has no reference configured yet."""
    permission_names: set[str] = set()
    for account in accounts_by_id.values():
        for role in account.get("available_roles") or []:
            if isinstance(role, dict) and isinstance(role.get("name"), str):
                permission_names.add(role["name"])

    summaries = []
    for name in sorted(permission_names):
        candidates = candidates_for_permission(accounts_by_id, name)
        distinct_shapes = {(c.time_limited, c.duration_hours) for c in candidates}
        summaries.append(
            {
                "permission": name,
                "ambiguous": len(distinct_shapes) > 1,
                "accounts": [c.to_dict() for c in candidates],
            }
        )
    return summaries


#: Gate codes this module can emit. Every one of these means "this row did
#: not get a proposed value" -- the mapping doc renders the code and reason
#: verbatim rather than ever filling in a guess.
GATE_NO_REFERENCE = "no_aws_reference_configured"
GATE_REFERENCE_NOT_FOUND = "reference_not_found"
GATE_AMBIGUOUS_CEILING = "ambiguous_ceiling"
GATE_INDEFINITE_NOT_PERMITTED = "indefinite_not_permitted"
GATE_AUTO_APPROVE_MODE_UNKNOWN = "auto_approve_mode_unknown"
GATE_RULESET_UNAVAILABLE = "ruleset_unavailable"
GATE_MISSING_DURATION_CEILING = "missing_duration_ceiling"


@dataclasses.dataclass(frozen=True)
class RoleProposal:
    """One GitHub role's reviewable proposal row. Exactly one of
    (``proposed_default_hours``/``proposed_maximum_hours``) or a non-empty
    ``gates`` list is meaningful for duration; a gated row's duration fields
    are always None -- never a best-effort number."""

    github_role: str
    reference_permission: str | None
    reference_account_id: str | None
    proposed_default_hours: int | None
    proposed_maximum_hours: int | None
    proposed_eligibility_summary: str | None
    proposed_approval_routing: str | None
    source_policy_versions: dict
    gates: list[dict]
    candidates: list[dict]
    #: Every AWS account_id that AGREES on the resolved ceiling, when the
    #: reference was unpinned -- distinct from ``reference_account_id``
    #: (which stays exactly what the human supplied, None if unpinned).
    #: Never implies one of these was specifically chosen.
    agreeing_account_ids: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "github_role": self.github_role,
            "reference_permission": self.reference_permission,
            "reference_account_id": self.reference_account_id,
            "agreeing_account_ids": self.agreeing_account_ids,
            "proposed_default_hours": self.proposed_default_hours,
            "proposed_maximum_hours": self.proposed_maximum_hours,
            "proposed_eligibility_summary": self.proposed_eligibility_summary,
            "proposed_approval_routing": self.proposed_approval_routing,
            "source_policy_versions": self.source_policy_versions,
            "gates": self.gates,
            "candidates": self.candidates,
        }


def _gate(code: str, detail: str) -> dict:
    return {"code": code, "detail": detail}


def classify_auto_approve(auto_approve_config: dict | None) -> tuple[bool | None, dict | None]:
    """(enabled_or_None, gate_or_None) for the global auto-approve toggle.

    Deliberately does NOT reuse ``core.config.auto_approve_enabled``'s
    fail-closed-to-False behavior: that function is right for the *runtime*
    (an unreadable toggle must never silently enable auto-approve), but this
    INVENTORY's job is the opposite -- surface an unrecognized/unreadable
    mode as an explicit gate, not silently normalize it to "disabled" and
    let a reviewer believe that was the deliberate value on file.
    """
    if not isinstance(auto_approve_config, dict) or auto_approve_config.get("error"):
        detail = "auto_approve config could not be read"
        if isinstance(auto_approve_config, dict) and auto_approve_config.get("error"):
            detail = f"auto_approve config read failed: {auto_approve_config['error']}"
        return None, _gate(GATE_AUTO_APPROVE_MODE_UNKNOWN, detail)
    if not auto_approve_config.get("present"):
        return False, None
    value = auto_approve_config.get("value")
    if isinstance(value, bool):
        return value, None
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true", None
    return None, _gate(
        GATE_AUTO_APPROVE_MODE_UNKNOWN,
        f"auto_approve config value is neither a bool nor 'true'/'false': {value!r}",
    )


def export_ruleset_rules(ruleset: dict | None) -> dict:
    """The ordered-ruleset document's rules, VERBATIM in document order,
    plus its ``default_action`` and ``version`` -- never flattened into a
    set or re-sorted. See module docstring: Task 9 needs the exact ordered
    first-match semantics, not a summary that could silently reorder a deny
    above an allow.
    """
    if not isinstance(ruleset, dict):
        return {"available": False, "version": None, "default_action": None, "rules": [], "rules_reaching_github": []}
    rules = ruleset.get("rules")
    return {
        "available": True,
        "version": ruleset.get("version"),
        "default_action": ruleset.get("default_action"),
        "rules": list(rules) if isinstance(rules, list) else [],
        # See rules_reaching_github's docstring: this is a STATIC scan of
        # every enabled rule's providers dimension, in document order,
        # regardless of principal -- deliberately broader than the anonymous
        # per-role evaluator below, which can miss a group-scoped wildcard
        # rule sitting above an everyone-deny.
        "rules_reaching_github": rules_reaching_github(ruleset),
    }


def ruleset_reach_for_roles(ruleset: dict | None, roles: tuple[str, ...] = GITHUB_ROLES) -> dict:
    """Whether the EXISTING ordered ruleset, unmodified, already produces a
    decision for a hypothetical ``provider="github"`` request -- for each of
    ``roles`` -- via the real, unmodified evaluator
    (``src.core.policies.evaluate_ruleset``). This is a read, not a
    recommendation: if the live document's ``default_action`` is ``allow``,
    GitHub would be OPEN the moment a provider value of "github" reaches it,
    with zero explicit GitHub rules -- a blocking finding for Task 9, which
    the spec says must "add explicit GitHub selectors" rather than rely on
    accidental wildcard reach.

    Computed ONCE for all roles by the caller (``propose_mapping``), not
    once per role's proposal -- there is exactly one document read and one
    evaluation pass regardless of how many roles are proposed.
    """
    if not isinstance(ruleset, dict):
        return {"evaluated": False, "reason": "ruleset unavailable", "per_role": {}}

    per_role = {}
    for role in roles:
        try:
            # Imported INSIDE the per-role try, not once above the loop:
            # when this script is invoked as `python scripts/foo.py` from
            # the repo root, CPython puts `scripts/` (not the repo root) on
            # sys.path[0] -- `import src` then raises ModuleNotFoundError.
            # A module-level import above this loop would let that error
            # escape past every per-role try/except and crash main() AFTER
            # every live read already succeeded, directly contradicting
            # this module's own "a read failure is never a crash" promise.
            # Importing per-iteration costs nothing extra (Python caches
            # the module after the first successful import) and keeps the
            # failure inside the same fail-closed per-role try/except this
            # loop already uses for a malformed document.
            from src.core.policies import evaluate_ruleset

            decision = evaluate_ruleset(
                ruleset,
                email=None,
                group_ids=set(),
                live_group_ids=set(),
                provider="github",
                # A BLANK account_id -- not "*" -- matches evaluate_ruleset's
                # own documented "accountless" resolution (policies.py:274-
                # 276: "A blank account_id ... matches only accounts ==
                # ['*'] rules -- parity with the old engine"). "*" happens
                # to produce the identical outcome today (a rule's accounts
                # list is either exactly ["*"] or a set of concrete values
                # per validate_ruleset, and "*" literally IN ["*"] matches
                # the same way a blank account_id's special-cased branch
                # does) -- but "*" is not the path this module's own docs
                # describe, so this probe now takes the documented route
                # rather than a coincidentally-equivalent one.
                account_id=None,
                permission=role,
                agent_initiated=False,
            )
            matched_rule = None
            if decision.rule_id is not None:
                for rule in ruleset.get("rules") or []:
                    if isinstance(rule, dict) and rule.get("rule_id") == decision.rule_id:
                        matched_rule = rule
                        break
            providers = matched_rule.get("providers") if isinstance(matched_rule, dict) else None
            wildcard_reach = matched_rule is None or providers == ["*"]
            per_role[role] = {
                "action": decision.action,
                "rule_id": decision.rule_id,
                "wildcard_reach": wildcard_reach,
            }
        except Exception as error:  # noqa: BLE001 -- a malformed live document must not crash the inventory
            per_role[role] = {"action": None, "rule_id": None, "wildcard_reach": None, "error": type(error).__name__}
    return {"evaluated": True, "reason": None, "per_role": per_role}


def workflows_reaching_any_provider(workflows: list[dict]) -> list[dict]:
    """Enabled workflow rows whose conditions carry no ``providers_in`` /
    ``providers_not_in`` key -- such a row matches ANY provider today,
    including a future ``github`` request, and would auto-approve GitHub
    grants with no GitHub-specific review. Reported for a human to scope
    explicitly (design spec: "existing AWS-specific rule selectors do not
    automatically match GitHub: add explicit GitHub selectors").
    """
    unscoped = []
    for row in workflows:
        if not isinstance(row, dict) or row.get("enabled") is not True:
            continue
        conditions = row.get("conditions")
        if not isinstance(conditions, dict):
            continue
        if "providers_in" in conditions or "providers_not_in" in conditions:
            continue
        unscoped.append(
            {
                "workflow_id": row.get("workflow_id"),
                "name": row.get("name"),
                "conditions": conditions,
            }
        )
    return unscoped


def _principal_shape(rule: dict) -> str:
    """A COUNT-only description of a rule's principal -- "everyone",
    "groups:N", "users:N", or "groups:N,users:M" -- never the actual
    emails/group ids. This module's exported findings are meant to be safe
    to include verbatim in the committed mapping doc; raw ``principal.users``
    entries are emails and must never appear there.

    ``validate_ruleset`` only forbids ``everyone`` alongside groups/users --
    groups and users MAY coexist on the same rule, so both counts are
    reported together rather than one silently shadowing the other.
    """
    principal = rule.get("principal")
    if not isinstance(principal, dict):
        return "unknown"
    if principal.get("everyone") is True:
        return "everyone"
    groups = principal.get("groups") or []
    users = principal.get("users") or []
    parts = []
    if groups:
        parts.append(f"groups:{len(groups)}")
    if users:
        parts.append(f"users:{len(users)}")
    return ",".join(parts) if parts else "unknown"


def rules_reaching_github(ruleset: dict | None) -> list[dict]:
    """Every ENABLED rule in the ordered ruleset whose ``providers``
    dimension already reaches a hypothetical ``provider="github"`` request
    -- i.e. ``providers == ["*"]`` or ``"github"`` is explicitly listed --
    in DOCUMENT ORDER, regardless of principal.

    This is deliberately a STATIC scan of the ``providers`` field, not a
    re-run of :func:`ruleset_reach_for_roles`'s per-role evaluator: that
    evaluator only ever sees the FIRST matching rule per (role, identity)
    combination, so a group-scoped wildcard rule sitting ABOVE an
    everyone-deny (the shape ``core.policies`` documents as this platform's
    example ruleset -- "everyone-deny-block-then-wildcard-allow")
    would never surface in a `group_ids=set()` probe, because
    ``_principal_matches`` cannot satisfy a group condition with no real
    directory read. A reviewer needs to see EVERY rule capable of reaching
    github, not just the one an anonymous probe happens to match, to "add
    explicit GitHub selectors" per the design spec.
    """
    if not isinstance(ruleset, dict):
        return []
    found = []
    for index, rule in enumerate(ruleset.get("rules") or []):
        if not isinstance(rule, dict) or rule.get("enabled") is not True:
            continue
        providers = rule.get("providers")
        if not isinstance(providers, list):
            continue
        if providers != ["*"] and "github" not in providers:
            continue
        found.append(
            {
                "index": index,
                "rule_id": rule.get("rule_id"),
                "action": rule.get("action"),
                "principal_shape": _principal_shape(rule),
                "providers": providers,
            }
        )
    return found


def _resolve_reference_ceiling(
    accounts_by_id: dict[str, dict],
    permission: str,
    account_id: str | None,
) -> tuple[RoleCandidate | None, dict | None, list[dict]]:
    """(candidate, gate, candidates_shown) for one reference.

    Unpinned (``account_id`` is None): gathers every account carrying this
    permission name. Zero -> ``reference_not_found``. All agreeing on
    ``(time_limited, duration_hours)`` -> that shape, citing every agreeing
    account. Any disagreement -> ``ambiguous_ceiling``, never a guess at
    which account's ceiling was meant.

    Pinned: resolves exactly that one account's catalog entry.
    """
    candidates = candidates_for_permission(accounts_by_id, permission)
    candidates_dicts = [c.to_dict() for c in candidates]

    if account_id is not None:
        pinned = accounts_by_id.get(account_id)
        if not isinstance(pinned, dict):
            return (
                None,
                _gate(GATE_REFERENCE_NOT_FOUND, f"account {account_id!r} not found in AWS account inventory"),
                candidates_dicts,
            )
        entry = _role_catalog_entry(pinned, permission)
        if entry is None:
            return (
                None,
                _gate(
                    GATE_REFERENCE_NOT_FOUND,
                    f"account {account_id!r} has no unambiguous {permission!r} role in its catalog",
                ),
                candidates_dicts,
            )
        time_limited = entry.get("time_limited")
        duration_hours = entry.get("duration_hours")
        return (
            RoleCandidate(
                account_id=account_id,
                permission=permission,
                time_limited=time_limited if isinstance(time_limited, bool) else None,
                duration_hours=int(duration_hours) if _positive_integer(duration_hours) else None,
            ),
            None,
            candidates_dicts,
        )

    if not candidates:
        return (
            None,
            _gate(GATE_REFERENCE_NOT_FOUND, f"no AWS account defines permission {permission!r}"),
            candidates_dicts,
        )

    distinct_shapes = {(c.time_limited, c.duration_hours) for c in candidates}
    if len(distinct_shapes) > 1:
        return (
            None,
            _gate(
                GATE_AMBIGUOUS_CEILING,
                f"multiple AWS accounts define {permission!r} with different ceilings "
                f"({sorted(str(s) for s in distinct_shapes)}); pin an explicit account_id in --references",
            ),
            candidates_dicts,
        )

    # All candidates agree -- represent the resolved reference by the FIRST
    # (deterministic, sorted) account id that carries it; every agreeing
    # account is still cited via `candidates_dicts` for full transparency.
    resolved = candidates[0]
    return resolved, None, candidates_dicts


def propose_role_mapping(
    github_role: str,
    *,
    reference: dict | None,
    accounts_by_id: dict[str, dict],
    ruleset: dict | None,
    ruleset_error: str | None,
    reach: dict,
    workflows: list[dict],
    auto_approve_config: dict | None,
    approval_channel: str | None,
    admin_user_ids: list[str],
) -> RoleProposal:
    """The reviewable proposal for ONE GitHub role. Pure -- every input is a
    plain value already read by :func:`collect_inventory`.

    ``reference`` is the human-supplied ``{"permission": ..., "account_id":
    ...}`` (account_id optional) for this role from ``--references`` (or
    None if the caller supplied none). Never inferred, never defaulted from
    the role name -- see module docstring.
    """
    gates: list[dict] = []
    source_policy_versions: dict = {}

    reference_permission = reference.get("permission") if isinstance(reference, dict) else None
    reference_account_id = reference.get("account_id") if isinstance(reference, dict) else None

    if not isinstance(reference_permission, str) or not reference_permission.strip():
        gates.append(
            _gate(
                GATE_NO_REFERENCE,
                f"no AWS permission reference configured for GitHub role {github_role!r}",
            )
        )
        return RoleProposal(
            github_role=github_role,
            reference_permission=None,
            reference_account_id=None,
            proposed_default_hours=None,
            proposed_maximum_hours=None,
            proposed_eligibility_summary=None,
            proposed_approval_routing=None,
            source_policy_versions=source_policy_versions,
            gates=gates,
            # NOT the full catalog here: with ~292 accounts x 51 permissions
            # live, embedding all_permission_candidates(accounts_by_id) once
            # PER gated role (five times) produced a 14MB report -- a human
            # reviewer's copy of the whole catalog belongs at the top level
            # of main()'s output exactly once (see the `catalog` key), not
            # duplicated five ways. `candidates` on a no-reference row stays
            # empty; the shared catalog is still one lookup away.
            candidates=[],
        )

    candidate, ceiling_gate, candidates_dicts = _resolve_reference_ceiling(
        accounts_by_id, reference_permission, reference_account_id
    )
    if ceiling_gate is not None:
        gates.append(ceiling_gate)

    proposed_default_hours: int | None = None
    proposed_maximum_hours: int | None = None
    # Preserve exactly what the human supplied -- None when unpinned.
    # Filling this in with whichever account happened to sort first among
    # several AGREEING candidates would read to a reviewer as "this specific
    # account was chosen", when in fact none was; every agreeing account is
    # listed instead via `agreeing_account_ids` below.
    resolved_account_id = reference_account_id
    agreeing_account_ids = (
        sorted(c["account_id"] for c in candidates_dicts)
        if candidate is not None and reference_account_id is None
        else []
    )

    if candidate is not None:
        if candidate.time_limited is False:
            # Design spec: "Reject indefinite duration for GitHub, even if
            # an AWS role permits it." A permanent AWS reference cannot
            # become a duration proposal -- it becomes a gate.
            gates.append(
                _gate(
                    GATE_INDEFINITE_NOT_PERMITTED,
                    f"referenced AWS permission {reference_permission!r} is permanent "
                    "(time_limited=False); every GitHub role must be time-limited",
                )
            )
        elif candidate.time_limited is None:
            gates.append(
                _gate(
                    GATE_REFERENCE_NOT_FOUND,
                    f"referenced AWS permission {reference_permission!r} has no valid "
                    "time_limited flag in its catalog entry",
                )
            )
        elif candidate.duration_hours is None:
            gates.append(
                _gate(
                    GATE_MISSING_DURATION_CEILING,
                    f"referenced AWS permission {reference_permission!r} is time-limited "
                    "but has no valid duration_hours ceiling",
                )
            )
        else:
            # No new numeric duration is invented (design spec): the
            # proposed default AND maximum are both the referenced role's
            # actual ceiling. A future admin task may choose a lower
            # default; this script never does, because that is a policy
            # decision, not an inventory fact.
            proposed_maximum_hours = candidate.duration_hours
            proposed_default_hours = candidate.duration_hours

    # Eligibility/approval routing summary -- read-only description of what
    # WOULD happen today if a github-provider request reached the existing
    # ladder unmodified, never a claim that it is already wired for GitHub.
    eligibility_summary = None
    if ruleset_error is not None:
        gates.append(_gate(GATE_RULESET_UNAVAILABLE, f"ruleset document could not be read: {ruleset_error}"))
    elif reach.get("evaluated"):
        role_reach = reach["per_role"].get(github_role, {})
        reach_kind = "wildcard/default" if role_reach.get("wildcard_reach") else "an explicit github-naming rule"
        eligibility_summary = (
            f"ordered ruleset (version={ruleset.get('version') if isinstance(ruleset, dict) else None}) "
            f"today resolves provider=github permission={github_role!r} to action="
            f"{role_reach.get('action')!r} via rule_id={role_reach.get('rule_id')!r} ({reach_kind})"
        )
        if isinstance(ruleset, dict) and ruleset.get("version") is not None:
            source_policy_versions["ruleset"] = ruleset["version"]
    else:
        gates.append(_gate(GATE_RULESET_UNAVAILABLE, "ruleset document is missing"))

    unscoped_workflows = workflows_reaching_any_provider(workflows)
    auto_approve_enabled, auto_approve_gate = classify_auto_approve(auto_approve_config)
    if auto_approve_gate is not None:
        gates.append(auto_approve_gate)

    routing_parts = []
    role_action = None
    if isinstance(reach, dict) and reach.get("evaluated"):
        role_action = reach["per_role"].get(github_role, {}).get("action")
    # THE RULE FLOOR (mirrors submission_delivery's ladder): a matched rule
    # whose action is not "allow" forces manual approval regardless of any
    # workflow or the global toggle.
    if role_action is not None and role_action != "allow":
        routing_parts.append(
            f"today's matched rule action is {role_action!r} (not 'allow') -- this FLOORS routing to manual, "
            "same as submission_delivery's rule floor, regardless of any workflow or the global toggle"
        )
    else:
        # THE SOURCE FLOOR: mcp/api-originated requests are always manual,
        # independent of provider. Recorded so the mapping doc states the
        # floor exists rather than silently assuming every GitHub request
        # is Slack/web-originated.
        routing_parts.append(
            f"the MANUAL_APPROVAL_SOURCES floor ({sorted(MANUAL_APPROVAL_SOURCES)}) still applies to any "
            "mcp/api-originated GitHub request regardless of the below"
        )
        if auto_approve_enabled is True:
            routing_parts.append(
                "global auto_approve toggle is ON today (would auto-approve absent a workflow/rule floor)"
            )
        elif auto_approve_enabled is False:
            routing_parts.append("global auto_approve toggle is OFF today")
        if unscoped_workflows:
            routing_parts.append(
                f"{len(unscoped_workflows)} enabled workflow(s) carry no providers_in/providers_not_in condition "
                "and would match a github-provider request unchanged: "
                + ", ".join(sorted(w.get("workflow_id") or "?" for w in unscoped_workflows))
            )
            for row in unscoped_workflows:
                if row.get("workflow_id"):
                    source_policy_versions.setdefault("workflows", []).append(row["workflow_id"])
    if approval_channel:
        routing_parts.append(f"approval channel on file: {approval_channel}")
    routing_parts.append(f"{len(admin_user_ids)} admin notification target(s) on file")
    proposed_approval_routing = "; ".join(routing_parts) if routing_parts else None

    return RoleProposal(
        github_role=github_role,
        reference_permission=reference_permission,
        reference_account_id=resolved_account_id,
        proposed_default_hours=proposed_default_hours,
        proposed_maximum_hours=proposed_maximum_hours,
        proposed_eligibility_summary=eligibility_summary,
        proposed_approval_routing=proposed_approval_routing,
        source_policy_versions=source_policy_versions,
        gates=gates,
        candidates=candidates_dicts,
        agreeing_account_ids=agreeing_account_ids,
    )


def propose_mapping(
    *,
    references: dict[str, dict],
    accounts_by_id: dict[str, dict],
    ruleset: dict | None,
    ruleset_error: str | None,
    workflows: list[dict],
    auto_approve_config: dict | None,
    approval_channel: str | None = None,
    admin_user_ids: list[str] | None = None,
) -> list[RoleProposal]:
    """The full, always-five-row mapping. ``references`` keys must be a
    subset of :data:`GITHUB_ROLES`; a role missing from it gets a
    ``no_aws_reference_configured`` gate rather than being omitted -- the
    output is a complete reviewable table, never a partial one a reviewer
    could mistake for "the rest need no gate".
    """
    reach = ruleset_reach_for_roles(ruleset)
    admin_user_ids = admin_user_ids or []
    return [
        propose_role_mapping(
            role,
            reference=references.get(role),
            accounts_by_id=accounts_by_id,
            ruleset=ruleset,
            ruleset_error=ruleset_error,
            reach=reach,
            workflows=workflows,
            auto_approve_config=auto_approve_config,
            approval_channel=approval_channel,
            admin_user_ids=admin_user_ids,
        )
        for role in GITHUB_ROLES
    ]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only inventory of AWS policy/duration/approval configuration, "
            "proposing (never applying) an explicit per-GitHub-role mapping. "
            "Never mutates any table."
        )
    )
    parser.add_argument(
        "--references",
        default=None,
        help=(
            "Path to a JSON file naming, for each GitHub role you want mapped, "
            'the AWS reference: {"read": {"permission": "ReadOnlyAccess"}}. '
            'Optionally pin {"account_id": "..."} to resolve ambiguity across accounts. '
            "A role omitted here becomes a no_aws_reference_configured gate."
        ),
    )
    parser.add_argument("--output", default=None, help="Optional path to also write the JSON result")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live AWS reads entirely; every role is emitted as a gate. For CI/dry-run use.",
    )
    # Undocumented (argparse.SUPPRESS: omitted from --help), test-only.
    # Exists SOLELY so tests/github_jit/test_policy_inventory.py's
    # TestDirectInvocationDoesNotRequirePythonpath can reproduce the exact
    # sys.path[0]=scripts/ condition of a genuine direct file invocation
    # (`python scripts/<this file>.py`) -- which neither `python -c` nor
    # `runpy.run_path` reproduce -- while calling ruleset_reach_for_roles
    # against a local fixture ruleset with zero network calls, so the
    # regression test for the reported ModuleNotFoundError crash stays
    # fully offline and credential-free.
    parser.add_argument("--self-check-ruleset-reach-import", action="store_true", help=argparse.SUPPRESS)
    return parser


def _load_references(path: str | None) -> dict[str, dict]:
    """Load and STRICTLY validate ``--references``.

    Fails fast, never silently drops: an unknown key (a typo like
    ``"reader"``) or a malformed value must raise, not be dropped in a way
    that quietly turns into a ``no_aws_reference_configured`` gate for the
    role the operator actually meant to configure -- that would look
    identical to "not yet reviewed" and hide a real authoring mistake.
    """
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError(  # noqa: TRY004 -- ValueError kept uniform across this script's input validation
            "--references file must contain a JSON object keyed by GitHub role"
        )
    unknown_keys = sorted(set(raw) - set(GITHUB_ROLES))
    if unknown_keys:
        raise ValueError(f"--references names unknown GitHub role(s): {unknown_keys} -- must be one of {GITHUB_ROLES}")
    for role, value in raw.items():
        if (
            not isinstance(value, dict)
            or not isinstance(value.get("permission"), str)
            or not value["permission"].strip()
        ):
            raise ValueError(f"--references[{role!r}] must be an object with a non-empty 'permission' string")
        if "account_id" in value and not isinstance(value["account_id"], str):
            raise ValueError(f"--references[{role!r}].account_id must be a string when present")
    return raw


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if args.self_check_ruleset_reach_import:
        # See _build_arg_parser: test-only self-check, no network I/O.
        fixture_ruleset = {"policy_id": "ruleset", "version": 1, "default_action": "deny", "rules": []}
        reach = ruleset_reach_for_roles(fixture_ruleset, roles=("read",))
        print(json.dumps(reach["per_role"]["read"]))
        return 0

    references = _load_references(args.references)

    if args.offline:
        inventory = InventorySources(
            auto_approve_config=None,
            ruleset=None,
            ruleset_error="offline mode -- no live read attempted",
            workflows=[],
            workflows_error="offline mode -- no live read attempted",
            accounts_by_id={},
            accounts_error="offline mode -- no live read attempted",
            approval_channel=None,
            admin_user_ids=[],
            approval_config_error="offline mode -- no live read attempted",
        )
    else:
        inventory = collect_inventory()

    proposals = propose_mapping(
        references=references,
        accounts_by_id=inventory.accounts_by_id,
        ruleset=inventory.ruleset,
        ruleset_error=inventory.ruleset_error,
        workflows=inventory.workflows,
        auto_approve_config=inventory.auto_approve_config,
        approval_channel=inventory.approval_channel,
        admin_user_ids=inventory.admin_user_ids,
    )

    result = {
        "status": "ok",
        "github_roles": GITHUB_ROLES,
        "ruleset_export": export_ruleset_rules(inventory.ruleset),
        # Emitted at top level, unconditionally -- NOT only inside a role
        # proposal's routing summary, which the no-reference early-return
        # skips entirely. Without this, the most likely first live run
        # (credentials fixed, but no --references supplied yet) would
        # report rules_reaching_github (already in ruleset_export) but
        # SILENTLY DROP every unscoped-workflow finding, even though that
        # finding needs no reference at all to compute.
        "workflows_reaching_any_provider": workflows_reaching_any_provider(inventory.workflows),
        "ruleset_reach_for_github": ruleset_reach_for_roles(inventory.ruleset),
        # Every distinct AWS permission name across the whole account
        # catalog, with per-account ceilings -- ONCE, at the top level. A
        # gated (no-reference) role row no longer embeds this (see
        # propose_role_mapping's no-reference branch): with ~292 accounts x
        # 51 permissions live, five per-row copies produced a 14MB report.
        # A reviewer picking a reference for an unmapped role looks here.
        "catalog": all_permission_candidates(inventory.accounts_by_id),
        "accounts_read_error": inventory.accounts_error,
        "workflows_read_error": inventory.workflows_error,
        "approval_config_error": inventory.approval_config_error,
        "approval_channel": inventory.approval_channel,
        "admin_user_ids": inventory.admin_user_ids,
        "proposals": [p.to_dict() for p in proposals],
    }
    output_json = json.dumps(result, indent=2, default=str)
    print(output_json)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
