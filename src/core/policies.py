"""Group-based eligibility: who may request what.

**This module owns the single eligibility decision on the platform.** Every
entry path -- Slack modal, website, REST API, MCP -- reaches
``check_eligibility``, and no adapter re-implements or bypasses it. It is
invoked from two *core* call sites (``core.requests.create_request``, for the
paths that already know the requester's email, and
``submission_delivery._resolve_submission_snapshot``, which every path traverses
and which is the first place the Slack path HAS an email at all, because
``core.requests.build_provisional`` hardcodes ``user_email=""``). "Enforced in
one place" therefore means ONE FUNCTION, not one call site.

**There is exactly one document: the ordered ruleset** (``policy_id ==
"ruleset"``, read by :func:`load_ruleset_snapshot`/:func:`get_ruleset`). It
holds an ordered list of ``rules`` and a pinned ``default_action``.
:func:`evaluate_ruleset` walks the rules TOP-DOWN; the FIRST rule whose
``providers``/``accounts``/``permissions``/``principal`` all match the request,
and whose optional ``agent_initiated`` (absent, or equal to the call's
``agent_initiated`` kwarg) does not rule it out, wins outright, and evaluation
stops there -- there is no "most specific wins" or "deny beats allow" tiebreak
once a rule matches, only document order.
If no rule matches, ``default_action`` decides: it is not a fallback branch
bolted onto the walk, it is the LAST rule, always present, and always
consulted exactly once the walk falls off the end. The exceptions: a
``github-team`` request, or one for a rule-timed Azure role, that matches no
rule is always denied. A wildcard ``allow``/``require_approval`` rule covers
neither: it must name ``github-team``, or name both the Azure provider and the
role. Wildcard denies still apply.

**Every rule resolves to one of three actions:** ``"allow"``, ``"deny"``, or
``"require_approval"`` (approval routing is a separate, downstream concern --
see :func:`is_eligible`, which treats ``allow`` and ``require_approval`` as
equally ELIGIBLE and only ``deny`` as ineligible). ``default_action`` is
narrower: only ``"allow"``/``"deny"`` are valid pins for it, because the
platform must always have an unambiguous answer for "nothing matched" with no
implicit approval step.

**The requester's identity is resolved BEFORE the rule walk, and is
deny-eager / allow-shy about it.** :func:`evaluate_request` reads the
requester's SCIM identity via :func:`_user_group_ids_strict`, which
distinguishes two outcomes that must never be conflated: a clean read
resolving to "no active SCIM row" is spec Sec.4 step 1's own DENY -- decided
HERE, before any rule is consulted, so an unresolvable requester can never
fall through to an ``allow`` default -- while a read EXCEPTION (a transient
infrastructure fault) RAISES instead of collapsing into that same denial.
Once inside the walk, :func:`_principal_matches` keeps the same asymmetry: an
unresolvable requester (``group_ids is None``) matches NO ``allow``/
``require_approval`` rule -- an "Everyone" principal does not rescue an
unknown identity -- but DOES match an everyone-``deny``, because a deny rule
must be at least as eager as the block it stands in for. "We could not
resolve this requester" must never be laundered into "allowed".

**Every read is fail-closed.** The ruleset document itself is read once per
decision (no caching) via :func:`load_ruleset_snapshot`/:class:`RulesetSnapshot`,
and a MISSING document raises rather than resolving open (the migration has
not run). The live SCIM-group read that backs a group-scoped principal is
LAZY -- :meth:`RulesetSnapshot.has_group_scoped_rules` gates it so a
document with no group-scoped rule never touches the group table at all --
but once needed, a read failure raises rather than being swallowed into "no
match": a group-scoped rule that could not verify its groups must never
silently fall through to a permissive ``default_action``. See
:func:`evaluate_request`'s docstring for the exact three fail-closed classes
this function keeps apart.

**``principal.groups`` holds scim_ids, never displayNames.** displayNames are
for humans and change; a rule that stored ``"SRE Team"`` would silently stop
matching after a rename -- silently *widening or narrowing* access with no
audit trail. :func:`validate_ruleset` rejects any group entry that is not
scim_id-shaped, so the constraint is enforced at the writer rather than
trusted at the reader.

**This module is deliberately PURE -- it emits no audit rows and imports no
audit module.** ``check_eligibility`` is also the engine behind picker filtering
(``eligible_permissions``, used by ``GET /v1/roles`` and the Slack permission
dropdown), so emitting ``request.eligibility_denied`` here would write one row
per hidden role on every picker open -- drowning the real denials the action
exists to record. The two enforcement call sites emit; this function only
decides.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from uuid import uuid4

from src.core import policy_store
from src.core.azure import AZURE_PROVIDERS, RULE_TIMED_ROLES
from src.core.duration_bounds import MAX_ACTION_DURATION_HOURS
from src.core.errors import PolicyViolation
from src.core.policy_store import (  # noqa: F401  (patched by name in tests)
    get_ruleset,
    get_scim_group_ids,
    get_scim_user_by_email,
)
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER

logger = logging.getLogger(__name__)

#: A SCIM group id is a UUID. A displayName can never match this, which is what
#: makes the writer-side check in :func:`validate_ruleset` meaningful.
SCIM_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

RULESET_KEY = "ruleset"
#: DynamoDB refuses an item over 400 KB with a ValidationException (a 500). The cap leaves
#: headroom for the difference between this JSON measure and DynamoDB's own item size.
MAX_RULESET_DOCUMENT_BYTES = 300_000
_VOLATILE_DOCUMENT_KEYS = ("updated_at", "updated_by", "version")
_VOLATILE_RULE_KEYS = ("created_at", "updated_at", "updated_by")
WILDCARD = "*"
RULE_ACTIONS = ("allow", "require_approval", "deny")
DEFAULT_ACTIONS = ("allow", "deny")
_EMAIL_SHAPE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TEAM_ACCOUNT_ID = re.compile(r"[1-9][0-9]*")  # use with fullmatch
_TEAM_PERMISSION = "member"


@dataclass(frozen=True)
class RuleDecision:
    """One evaluated outcome. ``rule_id`` is None when no rule matched: default_action decided, or the
    request was denied regardless of it (a ``github-team`` request is always denied then)."""

    action: str
    rule_id: str | None
    azure_max_hours: int | None = None


def _azure_hours(value) -> int | None:
    if isinstance(value, Decimal):
        if not value.is_finite() or value != value.to_integral_value():
            return None
    elif isinstance(value, bool) or not isinstance(value, int):
        return None
    return int(value) if 1 <= value <= MAX_ACTION_DURATION_HOURS else None


def _clean_str_list(value) -> list[str] | None:
    """A non-empty list of non-empty strings, stripped -- else None."""
    if not isinstance(value, list) or not value:
        return None
    cleaned = []
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            return None
        cleaned.append(entry.strip())
    return cleaned


def _validate_team_rule(rule: dict, where: str) -> None:
    """The extra shape of a rule that names ``github-team``, on the values :func:`evaluate_ruleset` reads."""
    if _clean_str_list(rule["providers"]) != [GITHUB_TEAM_RULE_PROVIDER]:
        raise ValueError(f"{where}.providers must be [{GITHUB_TEAM_RULE_PROVIDER!r}] alone for a team rule")
    accounts = _clean_str_list(rule["accounts"])
    if accounts != [WILDCARD] and not all(_TEAM_ACCOUNT_ID.fullmatch(account) for account in accounts):
        raise ValueError(f"{where}.accounts must be [{WILDCARD!r}] or numeric team ids for a team rule")
    if _clean_str_list(rule["permissions"]) not in ([_TEAM_PERMISSION], [WILDCARD]):
        raise ValueError(f"{where}.permissions must be [{_TEAM_PERMISSION!r}] or [{WILDCARD!r}] for a team rule")


def validate_ruleset(default_action, rules, *, live_group_ids: set[str] | None = None) -> None:
    """Raise ValueError unless this is a persistable ruleset.

    ``live_group_ids`` is OPTIONAL and only the admin API passes it (spec §5:
    a PUT names only groups that exist). The migration and internal callers
    pass None -- shape checks only -- because a directory read inside
    validation would be unpatchable and a stale group is already fail-closed
    at decision time.
    """
    if default_action not in DEFAULT_ACTIONS:
        raise ValueError(f"default_action must be one of {list(DEFAULT_ACTIONS)}")
    if not isinstance(rules, list):
        raise ValueError("rules must be a list")
    seen_ids: set[str] = set()
    for index, rule in enumerate(rules):
        where = f"rules[{index}]"
        if not isinstance(rule, dict):
            raise ValueError(f"{where} must be an object")
        rule_id = rule.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{where}.rule_id must be a non-empty string")
        if rule_id in seen_ids:
            raise ValueError(f"{where}.rule_id {rule_id!r} is duplicated")
        seen_ids.add(rule_id)
        if rule.get("action") not in RULE_ACTIONS:
            raise ValueError(f"{where}.action must be one of {list(RULE_ACTIONS)}")
        if not isinstance(rule.get("enabled"), bool):
            raise ValueError(f"{where}.enabled must be a boolean")
        if "auto_approve" in rule:
            raise ValueError(f"{where}.auto_approve is not a supported field")
        if "agent_initiated" in rule and not isinstance(rule["agent_initiated"], bool):
            raise ValueError(f"{where}.agent_initiated must be a boolean")
        for field in ("providers", "accounts", "permissions"):
            values = _clean_str_list(rule.get(field))
            if values is None:
                raise ValueError(f"{where}.{field} must be a non-empty list of non-empty strings")
            if WILDCARD in values and values != [WILDCARD]:
                raise ValueError(f"{where}.{field} may be [{WILDCARD!r}] or concrete values, never a mix")
        if GITHUB_TEAM_RULE_PROVIDER in _clean_str_list(rule["providers"]):
            _validate_team_rule(rule, where)
        timed = (
            rule["action"] != "deny"
            and bool(set(_clean_str_list(rule["providers"])) & AZURE_PROVIDERS)
            and bool(set(_clean_str_list(rule["permissions"])) & RULE_TIMED_ROLES)
        )
        if timed and _azure_hours(rule.get("azure_max_hours")) is None:
            raise ValueError(
                f"{where}.azure_max_hours must be a positive whole number up to {MAX_ACTION_DURATION_HOURS}"
            )
        if not timed and "azure_max_hours" in rule:
            raise ValueError(f"{where}.azure_max_hours requires a named, rule-timed Azure permission")
        principal = rule.get("principal")
        if not isinstance(principal, dict):
            raise ValueError(f"{where}.principal must be an object")
        everyone = principal.get("everyone") is True
        try:
            rule_group_ids(principal)
        except ValueError as exc:
            raise ValueError(f"{where}.{exc}") from None
        groups = principal.get("groups") or []
        users = principal.get("users") or []
        if everyone and (groups or users):
            raise ValueError(f"{where}.principal: everyone excludes groups/users")
        if not everyone and not groups and not users:
            raise ValueError(f"{where}.principal must name everyone, groups, or users")
        for group_id in groups:
            cleaned_id = normalise_group_id(group_id)
            if cleaned_id is None or not SCIM_ID_PATTERN.match(cleaned_id):
                raise ValueError(f"{where}.principal.groups must contain SCIM group ids (scim_id), never display names")
            if live_group_ids is not None and cleaned_id not in live_group_ids:
                raise ValueError(f"{where}.principal.groups: {group_id!r} does not exist")
        for user in users:
            if not isinstance(user, str) or not _EMAIL_SHAPE.match(user.strip()):
                raise ValueError(f"{where}.principal.users entries must be email addresses")


def _clean_dimension(values) -> list[str]:
    """Stripped, non-empty string entries -- ``[]`` unless EVERY entry is one.

    Shared by :func:`evaluate_ruleset`'s per-dimension matching and its
    accountless branch so both agree on what "this list is exactly the
    wildcard" means. All-or-nothing, the same convention
    :func:`_clean_str_list` already uses at the validator: a non-list value,
    or a list with even one entry that is not a non-empty string, cleans to
    ``[]`` in full -- never a filtered subset. Filtering out just the bad
    entries would let a mixed-garbage list like ``["*", 123]`` collapse to
    ``["*"]`` and be read as an unrestricted wildcard, silently WIDENING
    access on the allow path for a document that was never validated (or
    predates a stricter validator) instead of matching nothing.

    Callers that must distinguish "structurally invalid" from "validly
    empty" (there is no such thing here -- ``validate_ruleset`` requires
    every dimension list to be non-empty, so a non-list raw value or a raw
    non-empty list that cleans to ``[]`` is ALWAYS invalid shape, never a
    legitimate empty list) do that check themselves against the raw value,
    not against this return value alone -- see :func:`evaluate_ruleset`.
    """
    if not isinstance(values, list) or not values:
        return []
    cleaned = []
    for entry in values:
        if not isinstance(entry, str) or not entry.strip():
            return []
        cleaned.append(entry.strip())
    return cleaned


def _clean_dimension_or_raise(values, *, where: str, field: str) -> list[str]:
    """:func:`_clean_dimension`, but a structurally invalid raw value RAISES
    instead of silently cleaning to ``[]``.

    A validated document's dimension lists (``providers``/``accounts``/
    ``permissions``) are always non-empty lists of non-empty strings
    (``validate_ruleset``), so at evaluation time there is no legitimate way
    for the raw field to be a non-list or a non-empty list containing a bad
    entry -- either shape means the stored document is malformed (hand-edited
    or pre-dates a stricter validator), and Finding 1 (2026-08-21 review)
    requires that to fail closed by RAISING, not by being treated as a
    non-match that lets an earlier bad rule fall through to whatever sits
    below it in document order.
    """
    cleaned = _clean_dimension(values)
    if not cleaned:
        raise ValueError(f"{where}.{field} is not a valid non-empty list of non-empty strings")
    return cleaned


def _principal_matches(rule: dict, normalized_email, group_ids, live_group_ids: set[str]) -> bool:
    """Fail-closed both ways (spec §4): an unresolvable requester
    (``group_ids is None``) matches NO allow/require_approval rule -- everyone
    does not rescue an unknown identity -- but DOES match an everyone-DENY,
    because a deny must be at least as eager as the block it replaced."""
    principal = rule.get("principal") or {}
    everyone = principal.get("everyone") is True
    if group_ids is None:
        return everyone and rule.get("action") == "deny"
    if everyone:
        return True
    groups = rule_group_ids(principal)
    if group_ids & (groups & live_group_ids):
        return True
    users = {u.strip().lower() for u in (principal.get("users") or []) if isinstance(u, str) and u.strip()}
    return normalized_email is not None and normalized_email in users


def evaluate_ruleset(
    ruleset: dict,
    *,
    email,
    group_ids: set[str] | None,
    live_group_ids: set[str],
    provider: str,
    account_id,
    permission: str,
    agent_initiated: bool = False,
) -> RuleDecision:
    """Walk the ordered rules top-down; FIRST full match wins; else default
    (a ``github-team`` request with no match is always denied).

    PURE -- every read (the document, the requester's groups, the live group
    set) happens in the caller, which is what lets the migration script replay
    this exact function against a data snapshot (Task 8) and lets one snapshot
    serve a whole picker request.

    A blank ``account_id`` (the accountless permission-dropdown resolution)
    matches only ``accounts == ["*"]`` rules -- parity with the old engine,
    where that resolution saw only global rows.

    **Structurally invalid rules RAISE ValueError instead of being skipped**
    (Finding 1, 2026-08-21 review). ``validate_ruleset`` shape-checks every
    rule the API or migration ever WRITES, but this function also runs
    against whatever a hand-edited or otherwise malformed stored document
    actually contains, and a document can carry a deny rule ABOVE a broad
    allow (the everyone-deny-block-then-wildcard-allow shape this platform
    actually uses in production). Silently skipping a malformed rule "like a
    disabled one" lets exactly that deny fall through to the allow beneath
    it -- fail-OPEN against the hand-edited-document threat this function
    exists to guard against. So: a rule whose ``enabled`` is not literally
    ``True`` or ``False``, whose ``action``/``rule_id`` fail their shape
    checks, or whose providers/accounts/permissions are not each a non-empty
    list of non-empty strings, RAISES naming the rule's index/id and field --
    never returns a decision, never falls through to ``default_action``.
    Only a rule whose ``enabled`` is literally ``False`` is a legitimate
    disabled state and is skipped as before. This mirrors
    ``validate_ruleset``'s own shape checks, but is deliberately NOT
    delegated to it: the writer's error messages are keyed by list index for
    a client that submitted the whole document at once, while this raises
    with whatever positional/identifying detail is available for a document
    read back off storage.

    **A rule's optional ``agent_initiated`` field is a fifth matching
    dimension, alongside providers/accounts/permissions/principal.** Absent,
    the rule matches both human and agent-context requests. Present, it must
    be a literal bool and the rule matches only when it equals this call's
    ``agent_initiated`` kwarg (default ``False``, so every existing caller is
    unaffected); a present non-bool value RAISES, same fail-closed treatment
    as the other shape checks above -- never silently skipped, which would
    let a deny rule above it fall through to a permissive rule below. The
    ``agent_initiated`` KWARG itself is shape-checked too (raises if not a
    literal bool): an identity/equality comparison against a truthy non-bool
    caller value (an int ``1``, a boto3 ``Decimal("1")``, a JSON ``"true"``
    string) would otherwise make every agent-marked rule silently mismatch
    -- including a deny -- which is fail-OPEN, not fail-closed.
    """
    if not isinstance(agent_initiated, bool):
        raise ValueError("agent_initiated must be a boolean")
    timed = provider in AZURE_PROVIDERS and permission in RULE_TIMED_ROLES
    normalized = _normalize_email(email)
    account = account_id.strip() if isinstance(account_id, str) and account_id.strip() else None
    for index, rule in enumerate(ruleset.get("rules") or []):
        where = f"rules[{index}]" if not isinstance(rule, dict) else f"rules[{index}]({rule.get('rule_id')!r})"
        if not isinstance(rule, dict):
            raise ValueError(f"{where} must be an object")
        enabled = rule.get("enabled")
        if enabled is False:
            continue
        if enabled is not True:
            raise ValueError(f"{where}.enabled must be a boolean")
        rule_action = rule.get("action")
        rule_id = rule.get("rule_id")
        if rule_action not in RULE_ACTIONS:
            raise ValueError(f"{where}.action must be one of {list(RULE_ACTIONS)}")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{where}.rule_id must be a non-empty string")
        providers = _clean_dimension_or_raise(rule.get("providers"), where=where, field="providers")
        accounts = _clean_dimension_or_raise(rule.get("accounts"), where=where, field="accounts")
        permissions = _clean_dimension_or_raise(rule.get("permissions"), where=where, field="permissions")
        if "agent_initiated" in rule and not isinstance(rule["agent_initiated"], bool):
            raise ValueError(f"{where}.agent_initiated must be a boolean")
        agent_flag = rule.get("agent_initiated")
        if agent_flag is not None and agent_flag != agent_initiated:
            continue
        if not (providers == [WILDCARD] or provider in providers):
            continue
        if account is None:
            if accounts != [WILDCARD]:
                continue
        elif not (accounts == [WILDCARD] or account in accounts):
            continue
        if not (permissions == [WILDCARD] or permission in permissions):
            continue
        if not _principal_matches(rule, normalized, group_ids, live_group_ids):
            continue
        # A team is opened only by a rule that names the type; wildcard denies still apply.
        if provider == GITHUB_TEAM_RULE_PROVIDER and rule_action != "deny" and provider not in providers:
            continue
        if timed and rule_action != "deny":
            # Broad existing grants must never opt anyone into new privileges.
            # Wildcard denials still take effect in their original order.
            if WILDCARD in providers or WILDCARD in permissions:
                continue
            hours = _azure_hours(rule.get("azure_max_hours"))
            if hours is None:
                return RuleDecision(action="deny", rule_id=rule_id)
            return RuleDecision(action=rule_action, rule_id=rule_id, azure_max_hours=hours)
        return RuleDecision(action=rule_action, rule_id=rule_id)
    if timed:
        return RuleDecision(action="deny", rule_id=None)
    if provider == GITHUB_TEAM_RULE_PROVIDER:
        return RuleDecision(action="deny", rule_id=None)
    default = ruleset.get("default_action")
    return RuleDecision(action=default if default in DEFAULT_ACTIONS else "deny", rule_id=None)


def _user_group_ids_strict(email) -> set[str] | None:
    """The requester's group ids for the EVALUATION PATH ONLY -- a read
    failure RAISES instead of collapsing into the same ``None`` a missing or
    inactive user produces.

    Diverges from :func:`_user_group_ids`/:func:`user_group_ids` (which fold
    "no such user", "inactive", and "the read failed" into one ``None``, and
    are relied on by ``core.workflows`` and ``core.scim_deprovision`` for
    that exact fold) because :func:`evaluate_request` must tell the two
    apart: a clean read that resolves to "no active SCIM row" is spec §4
    step 1's DENY -- a legitimate, terminal outcome the rule walk should
    never see -- while a read EXCEPTION is a transient infrastructure fault
    that must never be silently reinterpreted as that same denial (which
    would let it degrade into whatever ``default_action`` says, including
    "allow"). ``None`` returned here therefore means exactly one thing:
    "resolved cleanly, no active identity" -- never "could not tell".
    """
    normalized = _normalize_email(email)
    if normalized is None:
        return None
    user = get_scim_user_by_email(normalized)
    if not isinstance(user, dict):
        return None
    if user.get("active") is not True:
        return None
    return {group_id for group_id in (user.get("group_ids") or []) if isinstance(group_id, str) and group_id}


def normalise_group_id(value: object) -> str | None:
    """The one definition of a rule's group id: the stripped string, or None if it is not a non-empty string.

    Shared by the evaluator, the validator, the keyed live lookup and admin authoring. They MUST agree: a
    lookup that asks for an unstripped id never finds the group the evaluator then matches on its stripped
    form, so a padded id in a DENY rule would silently stop denying.
    """
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def rule_group_ids(principal: object) -> set[str]:
    """The normalised group ids a rule's principal names: THE one reader of ``principal.groups``.

    Used by the evaluator, the group-scoped gate and :func:`named_group_ids`, so what is looked up is
    exactly what is matched. A list, tuple, set or frozenset of strings (DynamoDB returns a String Set as a
    ``set``) gives the stripped, non-empty ids; absent or None gives the empty set. ANY other shape (dict,
    bare str, number) or a non-string member raises ValueError: the walk then refuses, which is the same
    fail-closed class as an unreadable document. A rule is never skipped and never allowed because its
    groups could not be read.
    """
    if not isinstance(principal, dict):
        return set()
    groups = principal.get("groups")
    if groups is None:
        return set()
    if not isinstance(groups, (list, tuple, set, frozenset)):
        raise ValueError("principal.groups must be a list of group ids")
    ids: set[str] = set()
    for member in groups:
        if not isinstance(member, str):
            raise ValueError("principal.groups must contain only strings")
        cleaned = normalise_group_id(member)
        if cleaned is not None:
            ids.add(cleaned)
    return ids


def _rule_group_ids_logged(rule: dict, principal: dict) -> set[str]:
    """:func:`rule_group_ids`, logging a fixed token with the rule id only (no group ids) when it refuses."""
    try:
        return rule_group_ids(principal)
    except ValueError:
        rule_id = rule.get("rule_id")
        logger.error(
            "cloud_access.ruleset.malformed_rule rule_id=%s", rule_id if isinstance(rule_id, str) else "unknown"
        )
        raise


def named_group_ids(rules: object) -> set[str]:
    """Every non-empty group id named by ``principal.groups`` across the rules.

    Raises ValueError for an ENABLED rule whose ``principal.groups`` has a shape
    :func:`rule_group_ids` refuses, so a malformed document fails the whole
    evaluation closed instead of dropping the group from the lookup (which
    would skip a DENY), logging ``cloud_access.ruleset.malformed_rule
    rule_id=<id>`` (the id only). A DISABLED rule (``enabled is False``, the
    evaluator's own test) takes no part in evaluation and never refuses. A
    non-list ``rules`` or a non-dict rule/principal is left to the evaluator's
    own structural checks.
    """
    named: set[str] = set()
    if not isinstance(rules, list):
        return named
    for rule in rules:
        principal = rule.get("principal") if isinstance(rule, dict) else None
        if not isinstance(principal, dict):
            continue
        if rule.get("enabled") is False:
            # A disabled rule takes no part in evaluation (the walk skips it), so malformed groups on
            # it must not refuse every request; well-formed ids are still collected for authoring.
            try:
                named |= rule_group_ids(principal)
            except ValueError:
                pass
            continue
        named |= _rule_group_ids_logged(rule, principal)
    return named


class RulesetSnapshot:
    """One consistent read of the document plus cached SCIM reads, for bulk
    callers (the MCP list_roles path resolves ~292 accounts per request).
    Built per request, never cached at module scope."""

    __slots__ = (
        "_group_ids_by_email",
        "_group_ids_error_by_email",
        "_has_group_rules",
        "_live",
        "_live_error",
        "ruleset",
    )

    def __init__(self, ruleset: dict):
        self.ruleset = ruleset
        self._group_ids_by_email: dict = {}
        self._group_ids_error_by_email: dict = {}
        self._live: set | None = None
        self._live_error: Exception | None = None
        self._has_group_rules: bool | None = None

    def group_ids_for(self, email):
        """The requester's group ids, via the STRICT resolver (see
        :func:`_user_group_ids_strict`): a read failure is cached and
        RE-RAISED on every subsequent call for the same email, same contract
        :meth:`live_group_ids` already has -- never silently downgraded to
        ``None``/empty here."""
        normalized = _normalize_email(email)
        if normalized in self._group_ids_error_by_email:
            raise self._group_ids_error_by_email[normalized]
        if normalized not in self._group_ids_by_email:
            try:
                self._group_ids_by_email[normalized] = _user_group_ids_strict(email)
            except Exception as error:
                self._group_ids_error_by_email[normalized] = error
                raise
        return self._group_ids_by_email[normalized]

    def live_group_ids(self) -> set[str]:
        if self._live_error is not None:
            raise self._live_error
        if self._live is None:
            try:
                self._live = get_scim_group_ids(named_group_ids(self.ruleset.get("rules")))
            except Exception as error:
                self._live_error = error
                raise
        return self._live

    def has_group_scoped_rules(self) -> bool:
        """:func:`_any_enabled_rule_names_groups`, read at most once for this
        snapshot's lifetime -- a bulk caller (``list_roles``) recomputes this
        per candidate per account otherwise, even though the document (and
        therefore the answer) never changes within one request."""
        if self._has_group_rules is None:
            self._has_group_rules = _any_enabled_rule_names_groups(self.ruleset)
        return self._has_group_rules


def load_ruleset_snapshot() -> RulesetSnapshot:
    ruleset = get_ruleset()
    if ruleset is None:
        raise RuntimeError("ruleset document missing — run the migration (scripts/migrate_policies_to_ruleset.py)")
    return RulesetSnapshot(ruleset)


def _any_enabled_rule_names_groups(ruleset: dict) -> bool:
    """Does the document contain at least one enabled rule whose principal
    names a SCIM group? Gates whether :func:`evaluate_request` needs the
    live-group read at all.

    A document with no group-scoped rule (e.g. every rule is everyone- or
    user-scoped) can never consult ``live_group_ids`` inside
    :func:`evaluate_ruleset` -- the intersection in
    :func:`_principal_matches` is only reached for a rule that names groups
    -- so paying for that read anyway would be a pure cost with no decision
    depending on it, and would turn a directory read failure into a raised
    error nobody's rule set could ever trigger.

    Deliberately tolerant of a non-dict rule entry (unlike
    :func:`evaluate_ruleset`, which raises on one): this is a cheap pre-walk
    probe, not the authoritative structural check, so it must not raise
    ``AttributeError`` and pre-empt the walk's own ValueError with the wrong
    exception class or the wrong message. A malformed rule here is simply
    not treated as group-scoped; :func:`evaluate_ruleset` still rejects it
    properly once the walk actually reaches it."""
    for rule in ruleset.get("rules") or []:
        if not isinstance(rule, dict) or rule.get("enabled") is not True:
            continue
        principal = rule.get("principal")
        if isinstance(principal, dict) and _rule_group_ids_logged(rule, principal):
            return True
    return False


def evaluate_request(
    email,
    provider: str,
    account_id,
    permission: str,
    *,
    snapshot=None,
    agent_initiated: bool = False,
) -> RuleDecision:
    """THE decision wrapper: one document read, at most two identity reads,
    pure walk (or none at all, for an unresolvable requester -- see below).

    **Three fail-closed classes, none of which may soften into another:**

    1. An unreadable/missing ruleset document -- raises (unchanged).
    2. A group-existence read failure, when the document actually has a
       group-scoped rule to check it against -- raises. Closes a real hole
       the ruleset model introduced: a group-scoped rule that could not
       verify its groups, if merely treated as "no match", falls through to
       ``default_action`` -- and an open default would then PERMIT what the
       old per-row engine structurally could never grant on a read failure
       (a resolved policy there never fell through to the un-policied
       posture at all). The read itself is lazy (:meth:`RulesetSnapshot.
       has_group_scoped_rules`): an everyone-only or user-only ruleset never
       touches the group table and can never be false-denied by a blip it
       does not depend on.
    3. **A requester SCIM-identity read failure -- raises, same class as 1
       and 2.** A clean read that resolves to "no active SCIM row", by
       contrast, is spec §4 step 1's own DENY -- a legitimate, terminal
       outcome -- and is decided HERE, before the rule walk, rather than
       inside :func:`evaluate_ruleset`: letting an unresolvable ``group_ids
       is None`` reach the walk would let it fall through to
       ``default_action`` exactly like case 2's hole, an ``allow`` default
       PERMITTING an identity the platform could not even resolve. Spec §4
       step 1: "no active SCIM row, or a read failure -> deny" describes the
       OUTCOME class; this function is what tells the two apart at the
       raise/return boundary. :func:`evaluate_ruleset` itself keeps its
       existing ``group_ids=None`` handling unchanged (an everyone-DENY
       still rescues nothing, per :func:`_principal_matches`) as
       defense-in-depth for a caller that evaluates the pure function
       directly, e.g. the migration replay in Task 8.

    **``agent_initiated`` is shape-checked BEFORE the SCIM reads** -- a bad
    kwarg is a caller bug, not a data problem, so it must never spend a
    directory read (or trip case 3's raise/deny split) before being caught.
    """
    if not isinstance(agent_initiated, bool):
        raise ValueError("agent_initiated must be a boolean")
    snap = snapshot if snapshot is not None else load_ruleset_snapshot()
    group_ids = snap.group_ids_for(email)
    if group_ids is None:
        return RuleDecision(action="deny", rule_id=None)
    live_group_ids = snap.live_group_ids() if snap.has_group_scoped_rules() else set()
    return evaluate_ruleset(
        snap.ruleset,
        email=email,
        group_ids=group_ids,
        live_group_ids=live_group_ids,
        provider=provider,
        account_id=account_id,
        permission=permission,
        agent_initiated=agent_initiated,
    )


_DENIED_MESSAGE = "You are not eligible to request {permission} on {account_id}."


def _normalize_email(email) -> str | None:
    """Lowercase and strip, or ``None`` if there is nothing usable.

    **This is the only place the requester's email is normalized**, and it must
    happen before the lookup: the ``email-index`` GSI hash key is the LOWERCASED
    email, and ``core.scim_store.get_user_record_by_email`` passes its argument
    straight to the Query. A Slack profile email of ``Dana@Acme.Example`` would
    otherwise miss the index, resolve to zero groups, and be denied -- a silent
    false-deny that presents as a policy bug.
    """
    if not isinstance(email, str):
        return None
    normalized = email.strip().lower()
    return normalized or None


def _user_group_ids(email) -> set[str] | None:
    """The requester's group ids, or ``None`` if they cannot confer eligibility.

    ``None`` (not an empty set) is returned for "no such SCIM user" and for
    "inactive", so the caller denies rather than treating an unknown requester as
    merely group-less. The distinction is load-bearing: a user who exists in
    Slack but was never provisioned by the IdP is the most common real-world
    denial, and it must be an explicit answer rather than a side effect of
    intersecting an empty set.

    **Deliberately folds a read EXCEPTION into that same ``None``** (below,
    logged and swallowed) -- this is DIFFERENT from :func:`_user_group_ids_strict`,
    which the eligibility-evaluation path (:func:`evaluate_request` via
    :meth:`RulesetSnapshot.group_ids_for`) uses instead precisely because it
    needs to tell "read failed" apart from "resolved, no active row" (Finding
    3, 2026-08-21 review: spec Sec.4 step 1 requires the former to raise, not
    silently deny). This function keeps the older, lenient fold because its
    other callers (``core.workflows.evaluate``, ``core.scim_deprovision``)
    were built against it and still want it -- change it here and you change
    their contract too.
    """
    normalized = _normalize_email(email)
    if normalized is None:
        return None
    try:
        user = get_scim_user_by_email(normalized)
    except Exception as error:
        logger.error(
            "Could not read the SCIM user; denying policied access (exception_class=%s)",
            type(error).__name__,
        )
        return None
    if not isinstance(user, dict):
        return None
    if user.get("active") is not True:
        return None
    return {group_id for group_id in (user.get("group_ids") or []) if isinstance(group_id, str) and group_id}


def user_group_ids(email) -> set[str] | None:
    """The requester's group ids, for callers outside this module.

    A thin public face on :func:`_user_group_ids` with IDENTICAL semantics --
    ``None`` means "cannot confer eligibility" (no SCIM row, inactive, or the
    read failed), an empty set means "provisioned and active, in no groups".
    That distinction is load-bearing for every caller, not just this module's:
    ``core.workflows.evaluate`` must refuse a group condition for a ``None``
    requester rather than treating them as merely group-less.

    Exists as a wrapper rather than a rename so every shipped caller of the
    private name -- and every test that patches it -- keeps working untouched,
    while ``core.workflows`` gets a supported entry point instead of reaching
    into this module's privates.

    Keeps :func:`_user_group_ids`'s lenient "read failure folds into ``None``"
    contract on purpose, even after Finding 3 (2026-08-21 review) gave the
    eligibility-evaluation path its own stricter resolver,
    :func:`_user_group_ids_strict`, which RAISES on a read exception instead.
    That split is intentional and scoped: :func:`evaluate_request` needs to
    raise on a transient identity-read failure rather than silently deny (spec
    Sec.4 step 1), but this public helper's existing consumers
    (``core.workflows``, ``core.scim_deprovision``) do not go through
    :func:`evaluate_request` and were built against -- and still want -- the
    fold. Do not change this function's contract to match the strict one;
    add a new entry point instead if a future caller needs the raise.
    """
    return _user_group_ids(email)


def is_eligible(email, provider: str, account_id, permission: str) -> bool:
    """Non-raising eligibility: the ordered ruleset decides. ``deny`` refuses;
    ``allow`` and ``require_approval`` both grant (approval routing is a
    separate concern, decided downstream of eligibility)."""
    return evaluate_request(email, provider, account_id, permission).action != "deny"


def check_eligibility(email, provider: str, account_id, permission: str) -> None:
    """Raise :class:`PolicyViolation` unless ``email`` may request this.

    The single decision function, and a PURE one: it writes nothing, audits
    nothing, and has no side effect beyond a log line. See the module docstring
    for why (picker filtering calls it N times per dropdown open).

    Its message names the permission and the account but NEVER the groups that
    would have worked, nor the requester's own address -- enumerating groups to
    an unprivileged caller discloses org structure, and the message may be
    rendered into a shared channel.
    """
    if is_eligible(email, provider, account_id, permission):
        return
    logger.info(
        "Eligibility denied (provider=%s permission=%s account_id=%s)",
        provider,
        permission,
        account_id,
    )
    raise PolicyViolation(_DENIED_MESSAGE.format(permission=permission, account_id=account_id))


def eligible_permissions(
    email,
    provider: str,
    account_id,
    candidates,
    *,
    snapshot: RulesetSnapshot | None = None,
) -> list[str]:
    """Picker filtering. UX only -- check_eligibility still runs at submit.

    Unlike the boundary, this catches ANY exception raised while computing
    the candidate list -- the ruleset document read, the requester's
    identity read, the (lazy) live-group read, or a malformed-document bug
    surfacing as e.g. an ``AttributeError`` mid-walk -- and returns []  (an
    empty dropdown) rather than raising into Slack's 3-second ack window. It
    never converts a genuine DENY outcome into an exception -- that is a
    return value from :func:`evaluate_request`, not a raise -- but it is
    NOT scoped to "only a real read error": anything unhandled inside the
    try block empties the picker rather than crashing it."""
    try:
        snap = snapshot if snapshot is not None else load_ruleset_snapshot()
        return [
            permission
            for permission in candidates
            if evaluate_request(email, provider, account_id, permission, snapshot=snap).action != "deny"
        ]
    except Exception as error:
        logger.error(
            "Could not evaluate the picker's candidates; offering nothing (exception_class=%s)",
            type(error).__name__,
        )
        return []


def save_ruleset(
    default_action: str,
    rules: list[dict],
    *,
    expected_version: int | None,
    updated_by: str,
    live_group_ids: set[str] | None = None,
) -> dict:
    """Validate and persist the WHOLE ordered document, conditionally.

    The single writer for the ruleset: every caller (the admin API, the
    migration) inherits validation by construction. Preserves each surviving
    rule's created_at (matched by rule_id against the current document) so
    audit history survives reorders.

    Rule ids are assigned BEFORE validation runs -- validate_ruleset requires
    a rule_id on every rule, and this function is what assigns one when the
    caller did not supply it, so stamping must come first."""
    item = build_ruleset_document(
        default_action,
        rules,
        expected_version=expected_version,
        updated_by=updated_by,
        live_group_ids=live_group_ids,
        current=get_ruleset() if expected_version is not None else None,
    )
    policy_store.put_ruleset_record(item, expected_version=expected_version)
    return item


def ruleset_document_bytes(document: dict, *, content_only: bool = False) -> int:
    """Compact UTF-8 JSON size of a ruleset document.

    ``content_only`` drops the stamps every build rewrites (``updated_at``/``updated_by``/
    ``version``, and per rule ``created_at``/``updated_at``/``updated_by``), so an edit by an
    admin with a longer email cannot measure as growth.
    """
    if content_only:
        document = {k: v for k, v in document.items() if k not in _VOLATILE_DOCUMENT_KEYS}
        if isinstance(document.get("rules"), list):
            document["rules"] = [
                {k: v for k, v in rule.items() if k not in _VOLATILE_RULE_KEYS} if isinstance(rule, dict) else rule
                for rule in document["rules"]
            ]
    return len(json.dumps(document, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8"))


def build_ruleset_document(
    default_action: str,
    rules: list[dict],
    *,
    expected_version: int | None,
    updated_by: str,
    live_group_ids: set[str] | None = None,
    current: dict | None = None,
) -> dict:
    """Stamp and VALIDATE a ruleset document, without persisting it.

    BLOCKER 1 (write side) EXTRACTED THIS, and the extraction is the point
    rather than tidiness. The admin authoring surface now writes the PROTECTED
    document through the trusted boundary, while ``save_ruleset`` still writes
    the public projection. Two writers must not mean two validators: if the
    boundary re-implemented the stamping and validation, a rule shape the
    public path rejects could be accepted into the document GitHub actually
    enforces -- which is precisely the divergence this blocker exists to close.
    So there is ONE implementation, called by both, and ``save_ruleset``'s
    behaviour is unchanged by construction.

    PURE: no read, no write. ``current`` is passed IN (the previous document,
    for created_at preservation) rather than fetched, because the boundary's
    "current" is the protected copy and the public path's is the public one.
    Fetching here would bind this function to one of the two stores.
    """
    # ``timezone.utc``, matching every other timestamp in this module, rather
    # than the ``datetime.UTC`` alias ruff prefers: a lone modern spelling here
    # would be the only one in the file.
    now = datetime.now(timezone.utc).isoformat()  # noqa: UP017
    created_at_by_id = {
        r.get("rule_id"): r.get("created_at") for r in ((current or {}).get("rules") or []) if r.get("rule_id")
    }
    stamped = []
    for rule in rules:
        entry = dict(rule)
        if not entry.get("rule_id"):
            entry["rule_id"] = f"r_{uuid4().hex[:12]}"
        entry["created_at"] = created_at_by_id.get(entry["rule_id"]) or entry.get("created_at") or now
        entry["updated_at"] = now
        entry["updated_by"] = updated_by
        stamped.append(entry)
    validate_ruleset(default_action, stamped, live_group_ids=live_group_ids)
    result = {
        "policy_id": RULESET_KEY,
        "version": (expected_version or 0) + 1,
        "default_action": default_action,
        "rules": stamped,
        "updated_at": now,
        "updated_by": updated_by,
    }
    new_full = ruleset_document_bytes(result)
    logger.info("ruleset.document_bytes=%d version=%d", new_full, result["version"])
    # Only GROWTH past the cap is refused: an admin must always be able to shrink an oversize ruleset.
    if new_full > MAX_RULESET_DOCUMENT_BYTES:
        old_content = ruleset_document_bytes(current, content_only=True) if current else 0
        if ruleset_document_bytes(result, content_only=True) > old_content:
            raise ValueError(
                f"ruleset is too large ({new_full} bytes; limit {MAX_RULESET_DOCUMENT_BYTES}); remove or merge rules"
            )
    return result
