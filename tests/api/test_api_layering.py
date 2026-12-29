"""Static layering guards for ``src/api/``.

Global Constraints for phase 3a: the API layer contains ZERO business logic
and never writes or scans DynamoDB. These are properties a reviewer forgets
and a casual grep never enforces, so they are pinned here.

**Scoping ruling (see task-13-brief.md and the accompanying review record).**
Two shapes were explicitly examined and ACCEPTED, and these guards must not
trip on either:

1. In-memory transforms over already-fetched rows are PRESENTATION logic, not
   business logic -- e.g. ``routers/accounts.py``'s role union/dedup and
   ``routers/requests.py``/``routers/grants.py``'s inline ``sort()``/post-filter.
   None of these make an accept/reject decision, apply policy, or can cause a
   wrong grant; they reshape already-trusted data for display.
2. ``auth.py``'s ``principal_from_claims`` does ``normalized in allowlist``.
   Core owns the LIST (``core.config.get_admin_emails``); the API owns the
   DECISION of applying it. This is accepted, not a policy engine.

So the guards below target: DynamoDB writes/scans, and imports of
validation/decision functions that would let policy logic leak into the API
layer bypassing ``src/core``/``src/services``. They do NOT target generic
list transforms over already-fetched data, or a membership test against a
core-owned list.
"""

import ast
import pathlib
import re

API_DIR = pathlib.Path(__file__).resolve().parents[2] / "src" / "api"
DYNAMO_MODULE_PATH = pathlib.Path(__file__).resolve().parents[2] / "src" / "services" / "dynamo.py"
PY_FILES = sorted(API_DIR.rglob("*.py"))


def _sources() -> list[tuple[pathlib.Path, str]]:
    return [(path, path.read_text()) for path in PY_FILES]


def _module_name(node: "ast.ImportFrom") -> str:
    """The dotted module an ``ImportFrom`` names, WITH its leading dots.

    ``node.module`` alone drops relative-import level: ``from
    ...services.providers import get_provider`` has ``node.module ==
    "services.providers"`` and ``node.level == 3`` -- reading ``node.module``
    on its own therefore yields the bare string ``"services.providers"``,
    which does not start with ``"src."`` and would silently vanish from every
    guard that filters on that prefix. Prepending ``"." * node.level`` keeps
    a relative import visibly distinct (``"...services.providers"``) so it is
    reported rather than dropped, even though nothing in ``src/api/``
    currently uses one.
    """
    return ("." * node.level) + (node.module or "")


def _imports(text: str) -> list[tuple[str, int]]:
    """``[(fully_qualified_name, lineno), ...]`` for every import in ``text``.

    AST-based, not regex: a docstring or comment mentioning a module or
    function name (e.g. ``routers/requests.py``'s prose about
    ``resume_submission``) is never a node in the parse tree, so it can never
    be mistaken for a real import. This also correctly reconstructs
    ``from X import Y`` as ``X.Y`` instead of just capturing ``X`` -- which
    matters for e.g. ``from src.core import config as core_config``: the
    thing actually referenced is ``src.core.config``, and reporting the bare
    ``src.core`` package alongside it would be a false positive against any
    allowlist scoped to a specific submodule (``src.core.config`` is allowed;
    the ``src.core`` package itself is not a real import target).

    Relative imports (``node.level > 0``) are included via :func:`_module_name`
    rather than silently dropped -- see that function's docstring.
    """
    tree = ast.parse(text)
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            module = _module_name(node)
            for alias in node.names:
                found.append((f"{module}.{alias.name}", node.lineno))
    return found


# The full boto3/DynamoDB write-API vocabulary this guard matches as a raw
# substring against ``.<name>(``. ``transact_write_items`` and ``batch_writer``
# are real write APIs (a context-manager batch writer and the multi-table
# transactional write, respectively) and were originally missing -- caught by
# adversarial review, since neither happens to appear anywhere in the current
# source, so their absence was invisible until someone injected one.
#
# ``execute_statement``, ``batch_execute_statement``, and
# ``execute_transaction`` are DynamoDB's PartiQL API family -- a SECOND round
# of adversarial review found these missing too, and demonstrated a live
# ``boto3.client("dynamodb").execute_statement(Statement="INSERT INTO ...")``
# evading every guard in this file (``import boto3`` is outside the ``src.*``
# allowlist's jurisdiction entirely, and no ``Attribute`` matched a forbidden
# symbol name). All three PartiQL calls are dual-purpose: the SAME API name
# carries an INSERT/UPDATE/DELETE (a write) or a keyless SELECT (a scan) --
# there is no separate "PartiQL scan" method to also enumerate, so listing
# each call name once covers both halves of the Global Constraint (no writes,
# no scans) for this API family.
_FORBIDDEN_CALL_SUBSTRINGS = (
    ".put_item(",
    ".update_item(",
    ".delete_item(",
    ".batch_write_item(",
    ".transact_write_items(",
    ".batch_writer(",
    ".scan(",
    ".execute_statement(",
    ".batch_execute_statement(",
    ".execute_transaction(",
)


def _write_or_scan_offenders(sources=None) -> list[str]:
    """Any DynamoDB write or scan call anywhere in ``src/api/``, by literal text.

    **What this catches:** the call written out as ``<anything>.put_item(``
    (etc.) somewhere in the source text -- a direct boto3 resource call, or
    the same call reached through a locally-bound alias
    (``table = get_table(); table.scan(...)``), since the substring match does
    not care what the receiver's name is.

    **What this does NOT catch, by design of a substring match:** a write
    reached only through a function CALL that itself performs the write
    elsewhere (e.g. ``import src.services.dynamo as _dyn; _dyn.put_audit_event(...)``
    -- the literal text ``.put_item(`` never appears in the file doing the
    calling, only in ``dynamo.py``). That shape is exactly what
    :func:`_module_object_offenders` below is for: it resolves imported
    names (including module-object aliases, bare dotted access, and a
    bounded chain of ``target = existing_name`` rebinds -- see
    :func:`_with_simple_rebinds`) to the writer functions enumerated from
    ``src/services/dynamo.py`` itself, so a module-object write survives
    this guard but is caught by that one. The two guards are complementary,
    not redundant -- this one is the floor for anything written directly
    against a DynamoDB client/resource/table object in ``src/api/``; the
    other is the floor for calling out to a known writer through most of the
    ways it could be imported and referenced -- NOT "however it is
    imported" unconditionally: two further spellings, ``from X import *``
    and a rebind chain longer than ``_MAX_REBIND_HOPS``/routed through
    anything other than a bare ``Name = Name`` assignment, are outside even
    the module-object guard's reach; see that function's and
    ``_module_allowlist_offenders``'s docstrings for exactly what each does
    and does not cover. Neither guard resolves a write reached only through
    ``getattr``-based dynamic dispatch (e.g.
    ``getattr(_dyn, "put_" + "audit_event")(...)``) or
    ``importlib.import_module(...)`` -- those remain acknowledged gaps of
    static analysis, not something this test claims to close.

    ``sources`` defaults to the real on-disk ``src/api/`` tree; a caller may
    pass a synthetic ``[(path, text), ...]`` list instead, which is how the
    "guard the guard" test below proves this detector works without writing a
    scratch file into the real source tree.
    """
    offenders = []
    for path, text in sources if sources is not None else _sources():
        lines = text.splitlines()
        for call in _FORBIDDEN_CALL_SUBSTRINGS:
            for lineno, line in enumerate(lines, start=1):
                if call in line:
                    offenders.append(f"{path}:{lineno}: found {call!r}")
    return offenders


def test_api_never_writes_or_scans_dynamodb():
    offenders = _write_or_scan_offenders()
    assert offenders == [], (
        "src/api/ must be strictly read-only (no put_item/update_item/"
        "delete_item/batch_write_item/scan) -- Global Constraints:\n" + "\n".join(offenders)
    )


def _module_root_offenders(forbidden_roots: tuple[str, ...], sources=None) -> list[str]:
    """Offenders importing anything under one of ``forbidden_roots``.

    ``sources`` defaults to the real ``src/api/`` tree; a caller may pass a
    synthetic ``[(path, text), ...]`` list, which is how the "guard the guard"
    tests below prove each detector works from the SAME code the real
    guard-test calls, rather than a hand-duplicated copy that could silently
    drift from it.
    """
    offenders = []
    for path, text in sources if sources is not None else _sources():
        for module, lineno in _imports(text):
            if module in forbidden_roots or any(module.startswith(root + ".") for root in forbidden_roots):
                offenders.append(f"{path}:{lineno}: imports {module!r}")
    return offenders


def test_api_never_imports_slack_handlers_or_app():
    """``src.handlers``/``src.app``/``src.app_revoke`` are the Slack surface.

    Checked at the module-path level (not a substring over the text) so
    ``src/api/handler.py``'s own ``from src.api.app import app`` -- a
    different, legal module that merely shares the trailing segment ``app``
    -- is never mistaken for a forbidden import of top-level ``src.app``.

    Note on defense-in-depth: this guard's ``_module_root_offenders`` checks
    absolute import spellings only, so a RELATIVE import of the same target
    (``from ..handlers import options``) does not match its
    ``"src.handlers"`` prefix. That shape is still caught, but by a different
    guard: ``_module_allowlist_offenders`` (used by
    ``test_api_imports_only_from_the_allowed_src_modules`` below) flags every
    relative import outright, regardless of destination.
    """
    offenders = _module_root_offenders(("src.handlers", "src.app", "src.app_revoke"))
    assert offenders == [], "src/api/ must never import the Slack REST wiring:\n" + "\n".join(offenders)


def test_api_never_imports_slack_sdk_or_bolt():
    offenders = _module_root_offenders(("slack_sdk", "slack_bolt"))
    assert offenders == [], "src/api/ must never import Slack SDK/Bolt directly:\n" + "\n".join(offenders)


def test_api_never_imports_cloud_providers():
    """Provider calls are core's job; the read API must not touch cloud SDKs."""
    offenders = _module_root_offenders(("src.services.providers",))
    assert offenders == [], "src/api/ must never import a cloud provider SDK wrapper directly:\n" + "\n".join(offenders)


# Names that DECIDE something (accept/reject, apply policy, mutate state) --
# as opposed to a constant or a pure query. Importing one of these into the
# API layer would let a business decision be made outside src/core, which is
# exactly the leak the Global Constraints forbid. Kept separate from (and
# narrower than) a blanket "no src.services.revocation" ban, because
# accounts.py legitimately imports the constant SUPPORTED_CLOUD_PROVIDERS from
# that same module (Accepted Shape 1's sibling: a shared allowlist constant,
# not a decision function) -- see auth.py's own accepted `in allowlist` check
# for the same class of thing at the core.config layer.
#
# PHASE 4 TASK 7 -- "revoke" removed, paired with a narrower successor.
# POST /v1/grants/{id}/revoke (src/api/routers/admin_actions.py) legitimately
# calls src.core.grants.revoke: it is the core entry point for that endpoint,
# and unlike approve/deny it already raises InvalidState/Transient/NotFound
# and returns its record, so nothing about the decision moves into src/api/.
# Per the reconciliation note's ruling on superseding a phase-scoped guard
# ("successors of equal or greater strength, never deletion"), the removal is
# paired with test_admin_actions_calls_exactly_its_allowed_core_entry_points
# below -- an ORIGIN-scoped guard that pins the exact symbol set
# admin_actions.py may reach from src.core.grants AND from src.core.approvals,
# which is strictly stronger than this bare-name ban was for that file (it
# also catches a name never listed here). Every other name below stays
# forbidden everywhere in src/api/.
FORBIDDEN_DECISION_SYMBOLS = (
    "validate_role_policy",
    "validate_account_role_catalog",
    "emit_access_ended",
    # Task 11: src.core.policies is now module-allowlisted (for
    # eligible_permissions, the picker's UX-only filter), so the actual
    # decision functions living in that SAME module must be named here or the
    # module-level allowlist alone would let a future route reach them
    # directly and make itself the boundary. check_eligibility is the single
    # enforcement decision function (raises PolicyViolation). It does not
    # belong in src/api/ -- the boundary stays core.requests.create_request
    # and submission_delivery._resolve_submission_snapshot, both outside
    # src/api/.
    "check_eligibility",
    # Task 7 deleted resolve_policy (the old per-row resolution step) along
    # with the rest of the row-resolution engine it belonged to. Left banned
    # here anyway, at zero cost: a ban on a name that does not exist cannot
    # be satisfied by accident, and guards against the name being
    # resurrected as a shortcut around the ordered-ruleset boundary.
    "resolve_policy",
    # Task 6: src.core.policies also now hosts the ordered-ruleset decision
    # functions (evaluate_request/evaluate_ruleset/is_eligible), alongside
    # get_ruleset/save_ruleset which rules.py (the CRUD router) legitimately
    # calls. Same module-allowlist hazard as check_eligibility/resolve_policy
    # above: naming these here is what stops a future route from reaching the
    # ordered-ruleset DECISION directly and making itself the boundary. The
    # boundary stays core.requests.create_request and
    # submission_delivery._resolve_submission_snapshot, both outside src/api/.
    "evaluate_request",
    "evaluate_ruleset",
    "is_eligible",
    # Task 10: src.core.workflows is now module-allowlisted (for the
    # CRUD/reorder surface workflows.py needs), so the actual decision
    # function living in that SAME module must be named here or the
    # module-level allowlist alone would let a future route reach it
    # directly and make itself the boundary. evaluate is a decision function
    # in exactly the sense check_eligibility/resolve_policy already are: the
    # router AUTHORS rules and must never APPLY one. The boundary stays
    # services.submission_delivery._resolve_submission_snapshot, outside
    # src/api/. Deliberately absent from _WORKFLOWS_ROUTER_ALLOWED_CORE_NAMES
    # too -- the two guards are complementary, so set-equality there catches
    # it even if this name-based ban is ever removed.
    "evaluate",
)

# core entry points that mutate state or make an approve/deny/create decision.
# Phase 3a was read-only; Phase 4 is the write surface, and its FIRST write
# endpoint (POST /v1/requests, src/api/routers/write_requests.py) legitimately
# calls src.core.requests.create_request -- this is the single core mutation
# entry point that route is allowed to reach, per Global Constraint 1 ("call
# ONE core function"). Per the phase-4 reconciliation note's ruling on
# superseding a phase-scoped guard ("successors of equal or greater strength,
# never deletion"), create_request is removed from THIS forbidden-name list
# but the removal is paired with a NEW, narrower guard immediately below
# (test_write_requests_calls_exactly_one_core_mutation_entry_point) that pins
# write_requests.py to calling create_request and nothing else mutating. Every
# other name here stays forbidden -- Slack's two-phase modal internals
# (begin_submission/resume_submission/route_approval/auto_approve/
# finalize_approval) are not phase-4 API surface and must still never be
# reachable from src/api/.
#
# NOTED RISK (flagged in adversarial review, left as-is deliberately): "auto_approve"
# is a bare name check, same policy as "revoke" above, and today it is ALSO the
# literal CloudAccess-Config key string (see src/core/config.py's
# `get_config_value("auto_approve", ...)` inside `auto_approve_enabled()`). If a
# future refactor ever named a read accessor `.auto_approve()` rather than
# today's real `auto_approve_enabled()` (no collision), that read would falsely
# trip this mutation guard. Not fixed now because: (a) no such accessor exists
# in the real tree today -- verified, so there is no live false positive to
# fix; (b) narrowing the check to a specific origin module would weaken the
# guard's actual job (catching the real `auto_approve` mutation function in
# `src/core/approvals.py` regardless of how it's imported) for a hypothetical
# rename that has not happened. Resolvable at review if/when the rename occurs.
FORBIDDEN_CORE_MUTATION_SYMBOLS = (
    "begin_submission",
    "resume_submission",
    "route_approval",
    "auto_approve",
    "finalize_approval",
)

# The ONE core mutation entry point write_requests.py may call, per Global
# Constraint 1 ("call ONE core function", no business logic in src/api/).
# Any OTHER core mutation entry point appearing there (approve/deny/revoke,
# or a future one added to FORBIDDEN_CORE_MUTATION_SYMBOLS) is a violation --
# this is the successor guard for create_request's removal above.
_WRITE_REQUESTS_ALLOWED_CORE_MUTATION = "create_request"

# Hand-maintained floor: every name previously known to be a DynamoDB writer
# in src/services/dynamo.py. Kept as a static list (rather than relying solely
# on _dynamo_writers_from_source below) so the guard still has a name list
# even if dynamo.py fails to parse, and so a writer that moves OUT of
# dynamo.py into some other module is still caught by symbol name alone.
FORBIDDEN_DYNAMO_WRITERS = (
    "save_access_request",
    "initialize_submission_request",
    "create_or_get_submission_request",
    "reject_submission_request",
    "claim_submission_delivery",
    "renew_submission_delivery",
    "mark_submission_destination_delivered",
    "release_submission_delivery",
    "complete_submission_delivery",
    "update_request_status",
    "transition_request_status",
    "deny_access_request",
    "revoke_request_for_actor",
    "expire_request_for_matching_schedule",
    "expire_grant_pending_after_reconciliation",
    "mark_grant_expiry_due",
    "claim_request_processing",
    "persist_processing_grant_safety",
    "transition_processing_request",
    "transition_grant_pending_request",
    "claim_grant_reconciliation",
    "release_grant_reconciliation_claim",
    "restart_grant_reconciliation_after_manual_review",
    "mark_grant_reconciliation_manual_review",
    "mark_grant_reconciliation_alerted",
    "claim_request_finalization",
    "update_request_schedule_metadata",
    "set_config_value",
    "update_account_available_roles",
    "close_account_available_roles",
    "sync_accounts",
    "sync_users",
    "put_audit_event",
    "save_submission_redrive_cursor",
    "save_grant_reconciliation_redrive_cursor",
    "ensure_legacy_schedule_name",
    # Approval workflows. The AST-derived half of ALL_FORBIDDEN_DYNAMO_WRITERS
    # already discovers both (their bodies call .put_item(/.delete_item(
    # directly), but the hand-maintained floor exists so the guard still has a
    # name list if dynamo.py fails to parse, and so a writer that later moves
    # OUT of dynamo.py is still caught by symbol name alone.
    "put_workflow_item",
    "delete_workflow_item",
)

# The boto3 method names that make a top-level dynamo.py function a "writer"
# for purposes of _dynamo_writers_from_source. Deliberately the same write-API
# vocabulary as _FORBIDDEN_CALL_SUBSTRINGS (module-qualified there; bare
# attribute names here, since this walks a real AST rather than raw text).
# Kept in sync with _FORBIDDEN_CALL_SUBSTRINGS above (module-qualified there,
# bare attribute names here). Includes the PartiQL family
# (execute_statement/batch_execute_statement/execute_transaction) added in
# the third round of adversarial review, so a function that reaches DynamoDB
# only via PartiQL is discovered as a writer by this AST scan the same way a
# put_item-calling function is.
_WRITE_API_ATTRS = frozenset(
    {
        "put_item",
        "update_item",
        "delete_item",
        "batch_write_item",
        "transact_write_items",
        "batch_writer",
        "execute_statement",
        "batch_execute_statement",
        "execute_transaction",
    }
)


def _writers_from_module_source(source: str) -> frozenset[str]:
    """Every top-level function in ``source`` whose body reaches one of
    ``_WRITE_API_ATTRS`` (a direct call like ``table.put_item(...)``),
    discovered by walking the real AST of that file.

    Generalized from a dynamo.py-only scan (its original form) after
    adversarial review pointed out the mechanism is not dynamo-specific: fed
    ANY module's source, it finds a direct-write helper the same way. Used
    both for ``src/services/dynamo.py`` specifically (:func:`
    _dynamo_writers_from_source`) and across every allowlisted module's file
    (:func:`_writers_across_allowed_modules`), so a direct-write helper
    newly added to any module already on ``ALLOWED_MODULE_PREFIXES`` -- not
    only ``dynamo.py`` -- is discovered, not just one hand-picked module.

    CAVEAT, corrected after a third round of adversarial review found the
    original wording of this note itself overclaimed (the same "state the
    boundary, don't imply a false guarantee" pattern flagged in rounds 1 and
    2): this finds a function whose OWN body calls a write API directly. It
    does not follow a call graph, so a wrapper that merely calls an EXISTING
    writer function (e.g. ``def helper(): return put_audit_event({})``) is
    NOT discovered by this scan, and -- unlike the earlier draft of this
    docstring claimed -- it is also NOT caught by the direct-import or
    module-object-alias guards either, because those guards only recognize
    names already present in a forbidden-name set (``FORBIDDEN_DYNAMO_WRITERS``
    / ``ALL_FORBIDDEN_DYNAMO_WRITERS`` / ``FORBIDDEN_DECISION_SYMBOLS``), and
    ``helper`` is never added to any of them by this scan. Verified directly:
    for ``def record_thing(p): return put_audit_event(p)``,
    ``_writers_from_module_source`` returns an empty set and
    ``"record_thing" in ALL_FORBIDDEN_DYNAMO_WRITERS`` is ``False``. So
    importing or aliasing ``record_thing`` into ``src/api/`` is caught by NO
    guard in this file. The wrapper shape is an acknowledged, currently OPEN
    gap -- closable only by manually adding a wrapper's name to
    ``FORBIDDEN_DYNAMO_WRITERS``/``FORBIDDEN_DECISION_SYMBOLS``, or by a
    call-graph closure this test file does not attempt.
    """
    tree = ast.parse(source)
    writers = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Attribute) and sub.attr in _WRITE_API_ATTRS:
                    writers.add(node.name)
                    break
    return frozenset(writers)


def _dynamo_writers_from_source(dynamo_source: str = None) -> frozenset[str]:
    """Every top-level function in src/services/dynamo.py whose body reaches
    one of ``_WRITE_API_ATTRS``, discovered by walking the real AST.

    This is a MORE ROBUST basis than a hand-maintained name list: a hand list
    silently drifts as dynamo.py evolves (a renamed writer stops being
    caught; a new writer is never added until someone remembers to), whereas
    this is derived from the actual current file every time the suite runs.
    Combined with FORBIDDEN_DYNAMO_WRITERS (the floor) via a union in
    ALL_FORBIDDEN_DYNAMO_WRITERS below, neither a stale hand list nor a
    dynamo.py parse failure can silently blind the guard.
    """
    if dynamo_source is None:
        dynamo_source = DYNAMO_MODULE_PATH.read_text()
    return _writers_from_module_source(dynamo_source)


# Every allowlisted src.* module's file, mapped from module path to the file
# on disk that defines it. Every entry here is a SINGLE-FILE module (no
# package `__init__.py` fan-out needed) -- verified directly against the real
# tree; kept in sync with ALLOWED_MODULE_PREFIXES below by
# test_allowed_module_files_matches_the_allowlist. Used by
# _writers_across_allowed_modules to close the "new direct-write helper
# added to an already-allowlisted module OTHER than dynamo.py" gap
# adversarial review pointed out was closable, not just acknowledged: the
# same _writers_from_module_source scan that discovers a writer in
# dynamo.py works identically against any of these files.
_SRC_ROOT = pathlib.Path(__file__).resolve().parents[2] / "src"
ALLOWED_MODULE_FILES: dict[str, pathlib.Path] = {
    "src.core.errors": _SRC_ROOT / "core" / "errors.py",
    "src.core.safe_url": _SRC_ROOT / "core" / "safe_url.py",
    "src.core.github_mcp_contract": _SRC_ROOT / "core" / "github_mcp_contract.py",
    "src.core.mcp_transport": _SRC_ROOT / "core" / "mcp_transport.py",
    "src.core.provider_registry": _SRC_ROOT / "core" / "provider_registry.py",
    "src.core.provider_catalog": _SRC_ROOT / "core" / "provider_catalog.py",
    "src.core.grants": _SRC_ROOT / "core" / "grants.py",
    "src.core.audit": _SRC_ROOT / "core" / "audit.py",
    "src.core.config": _SRC_ROOT / "core" / "config.py",
    "src.core.oci": _SRC_ROOT / "core" / "oci.py",
    "src.core.azure": _SRC_ROOT / "core" / "azure.py",
    "src.core.azure_config": _SRC_ROOT / "core" / "azure_config.py",
    "src.core.gcp": _SRC_ROOT / "core" / "gcp.py",
    "src.core.gcp_config": _SRC_ROOT / "core" / "gcp_config.py",
    "src.core.requests": _SRC_ROOT / "core" / "requests.py",
    "src.core.approvals": _SRC_ROOT / "core" / "approvals.py",
    "src.core.presenter": _SRC_ROOT / "core" / "presenter.py",
    "src.services.slack_client": _SRC_ROOT / "services" / "slack_client.py",
    "src.services.approval_presenter": _SRC_ROOT / "services" / "approval_presenter.py",
    "src.services.dynamo": _SRC_ROOT / "services" / "dynamo.py",
    "src.services.notifications": _SRC_ROOT / "services" / "notifications.py",
    "src.services.revocation": _SRC_ROOT / "services" / "revocation.py",
    "src.models.request": _SRC_ROOT / "models" / "request.py",
    "src.security.web_ingress": _SRC_ROOT / "security" / "web_ingress.py",
    "src.security.request_budget": _SRC_ROOT / "security" / "request_budget.py",
    # Pure leaf (no first-party imports): console role vocabulary and the role check.
    "src.security.console_permissions": _SRC_ROOT / "security" / "console_permissions.py",
    "src.core.api_keys": _SRC_ROOT / "core" / "api_keys.py",
    "src.core.scim_tokens": _SRC_ROOT / "core" / "scim_tokens.py",
    "src.core.scim_store": _SRC_ROOT / "core" / "scim_store.py",
    "src.services.scim_deprovision": _SRC_ROOT / "services" / "scim_deprovision.py",
    "src.core.policies": _SRC_ROOT / "core" / "policies.py",
    "src.core.requestable": _SRC_ROOT / "core" / "requestable.py",
    "src.services.grant_reconciliation": (_SRC_ROOT / "services" / "grant_reconciliation.py"),
    "src.services.submission_delivery": (_SRC_ROOT / "services" / "submission_delivery.py"),
    "src.core.oauth_store": _SRC_ROOT / "core" / "oauth_store.py",
    "src.config": _SRC_ROOT / "config.py",
    # Task 10 (approval workflows): src/api/routers/workflows.py's CRUD/reorder
    # surface. Every function core.workflows exports here delegates to
    # src/core/workflow_store.py (verified: no inline put_item/scan/
    # delete_item/update_item text in this module's own body), so it does not
    # itself land on ALL_FORBIDDEN_DYNAMO_WRITERS below.
    "src.core.workflows": _SRC_ROOT / "core" / "workflows.py",
    "src.core.agent_grants": _SRC_ROOT / "core" / "agent_grants.py",
    "src.core.agent_scope_catalog": _SRC_ROOT / "core" / "agent_scope_catalog.py",
    "src.core.slack_identity": _SRC_ROOT / "core" / "slack_identity.py",
    # Not core: the Task 11 refactor's new home for send_owner_confirmation_dm.
    # This is the delivery seam itself (not a decision function), mirroring
    # src.services.slack_client's existing allowance.
    "src.services.agent_confirmation_delivery": _SRC_ROOT / "services" / "agent_confirmation_delivery.py",
    "src.services.tombstones": _SRC_ROOT / "services" / "tombstones.py",
    # GitHub JIT Task 21: the shared GitHub refusal. See
    # ALLOWED_MODULE_PREFIXES' entry for the full rationale -- it is a pure
    # predicate module with no persistence of any kind, so it cannot land on
    # ALL_FORBIDDEN_DYNAMO_WRITERS below.
    "src.core.github_requests": _SRC_ROOT / "core" / "github_requests.py",
    # Task 4 (release engineering, design 4.5). See ALLOWED_MODULE_PREFIXES'
    # entry for the full rationale -- a pure frozen dataclass plus a flag-name
    # validator, no persistence of any kind, so it cannot land on
    # ALL_FORBIDDEN_DYNAMO_WRITERS below.
    "src.core.manifest": _SRC_ROOT / "core" / "manifest.py",
    # Task 6 (release engineering, design 4.3). See ALLOWED_MODULE_PREFIXES'
    # entry for the full rationale -- its only DynamoDB call is
    # PolicyAuthorityStore.exists, a read (GetItem with ProjectionExpression
    # on the key alone), never a write, so it cannot land on
    # ALL_FORBIDDEN_DYNAMO_WRITERS below.
    "src.core.readiness": _SRC_ROOT / "core" / "readiness.py",
    # Its only side effects are an audit.emit and a Lambda invoke of the revoke
    # Lambda; it calls no writer by name, and the cooldown decision lives in core.
    "src.core.account_sync": _SRC_ROOT / "core" / "account_sync.py",
    # Plan 2 Task 7: allow-listed by FILE, never the ``src.core.sandbox`` package (that would also admit
    # ``work``, ``team`` and anything added later). The only door from the api to the lease store.
    "src.core.sandbox.leases": _SRC_ROOT / "core" / "sandbox" / "leases.py",
    "src.core.sandbox.work": _SRC_ROOT / "core" / "sandbox" / "work.py",
    "src.core.sandbox.work_hook": _SRC_ROOT / "core" / "sandbox" / "work_hook.py",
}


def _writers_across_allowed_modules() -> frozenset[str]:
    """The union of :func:`_writers_from_module_source` over every file in
    :data:`ALLOWED_MODULE_FILES` -- i.e. every allowlisted module, not only
    ``dynamo.py``. Closes direct-write helpers added to ANY allowlisted
    module (e.g. a future ``src/services/notifications.py`` function that
    calls ``.put_item(`` directly), not just the one module this mechanism
    was originally demonstrated against.

    See :func:`_writers_from_module_source` for the call-graph-closure
    caveat this does NOT close: a wrapper that merely calls an EXISTING
    writer by name, rather than calling a write API directly, is caught by
    NO guard in this file -- not by this AST body-scan (its own body has no
    write-API call to find), and NOT by the name-based
    import/module-object-alias guards either, since those only recognize
    names already present in a forbidden-name set and this scan never adds
    the wrapper's name to one. (An earlier draft of this docstring claimed
    the name-based guards would catch it; that was wrong and was corrected
    after adversarial review verified the wrapper name is absent from
    ``ALL_FORBIDDEN_DYNAMO_WRITERS``.) The wrapper shape remains open,
    closable only by manual addition to the hand-maintained forbidden-name
    tuples, or by a call-graph closure this test file does not attempt.
    """
    writers: set[str] = set()
    for path in ALLOWED_MODULE_FILES.values():
        writers |= _writers_from_module_source(path.read_text())
    return frozenset(writers)


# The union of the hand-maintained floor, the live AST-derived scan of
# dynamo.py specifically, and the live AST-derived scan of every allowlisted
# module's file. Recomputed once at import time against the real files on
# disk.
ALL_FORBIDDEN_DYNAMO_WRITERS = (
    frozenset(FORBIDDEN_DYNAMO_WRITERS) | _dynamo_writers_from_source() | _writers_across_allowed_modules()
)


def _imported_bindings(text: str) -> dict[str, tuple[str, int]]:
    """``{local_name: (fully_qualified_origin, lineno), ...}`` for every name
    an import statement binds in this module -- covering BOTH shapes:

    * ``from X import Y`` / ``from X import Y as Z`` -- binds ``Y``/``Z`` to
      ``X.Y``.
    * ``import X`` / ``import X as Z`` -- binds ``X`` (or ``Z``) to the MODULE
      object ``X`` itself. This is the shape the original guard missed
      entirely: ``from src.services import dynamo as _dyn`` binds the plain
      symbol ``"dynamo"`` (or ``"_dyn"``), never the writer function names
      living inside that module -- so a forbidden-symbol check that only
      looked at ``from X import <forbidden name>`` could never see
      ``_dyn.put_audit_event(...)``. Recording the module-object binding here
      is what lets :func:`_module_object_write_offenders` /
      :func:`_module_object_decision_offenders` below resolve
      ``_dyn.put_audit_event`` back to ``src.services.dynamo.put_audit_event``
      and flag it.
    """
    tree = ast.parse(text)
    bindings: dict[str, tuple[str, int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                # `import a.b.c` with no `as` binds the top-level name `a`;
                # `import a.b.c as x` binds `x` to the full dotted module.
                local = alias.asname or alias.name.split(".", 1)[0]
                origin = alias.name if alias.asname else alias.name.split(".", 1)[0]
                bindings[local] = (origin, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            module = _module_name(node)
            for alias in node.names:
                local = alias.asname or alias.name
                bindings[local] = (f"{module}.{alias.name}", node.lineno)
    return bindings


def _imported_names(text: str) -> list[tuple[str, str, int]]:
    """``[(module, imported_name, lineno), ...]`` for every ``from X import Y``.

    Only the bare imported name is returned (not module-qualified), because
    the forbidden-symbol lists above are function/constant names that could in
    principle be imported from more than one module -- catching the name
    itself, regardless of where it claims to come from, is the safer guard.

    This only sees direct ``from X import <name>`` bindings. A module-object
    import (``import X as y``) followed by ``y.<name>(...)`` is a SEPARATE
    shape, resolved instead by :func:`_imported_bindings` plus an attribute
    walk -- see :func:`_module_object_offenders`.
    """
    tree = ast.parse(text)
    found: list[tuple[str, str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = _module_name(node)
            for alias in node.names:
                found.append((module, alias.name, node.lineno))
    return found


def _find_forbidden_imports(forbidden_names, sources=None) -> list[str]:
    offenders = []
    for path, text in sources if sources is not None else _sources():
        for module, name, lineno in _imported_names(text):
            if name in forbidden_names:
                offenders.append(f"{path}:{lineno}: imports {name!r} from {module!r}")
    return offenders


# Bounds the rebind-chain resolution below. A DynamoDB module alias reaching
# a local variable through more than a handful of straight-line `x = y`
# hops is not a realistic shape in this codebase (there is exactly one
# demonstrated case: `_d = dynamo`) -- this cap exists so the fixed-point loop
# in _with_simple_rebinds provably terminates without needing cycle
# detection, not because a longer chain is expected.
_MAX_REBIND_HOPS = 8


def _with_simple_rebinds(text: str, bindings: dict[str, tuple[str, int]]) -> dict[str, tuple[str, int]]:
    """Extend ``bindings`` with simple ``target = existing_name`` assignments
    of an already-import-bound name to a new local name.

    Deliberately bounded, NOT general dataflow: this recognizes exactly the
    single-statement pattern ``Name = Name`` (a bare identifier assigned to a
    single bare identifier target -- ``ast.Assign`` with one ``ast.Name``
    target and an ``ast.Name`` value), and only chases it when the
    right-hand side is itself already a known binding (an import, or an
    EARLIER rebind of one). The ``len(node.targets) == 1`` check is what
    excludes CHAINED assignment (``_p = _q = dynamo`` has ``node.targets ==
    [_p, _q]``, two targets, not one) -- this is a currently undetected
    evasion, documented rather than closed, since supporting it would mean
    resolving every name in ``node.targets``, not just the first. Also not
    tracked, for the same reason (documented, not closed): tuple/starred
    assignment (``_x, _y = dynamo, None``), a conditional expression on the
    right-hand side (``_d = dynamo if cond else None``, an ``ast.IfExp``, not
    an ``ast.Name``), attribute-access results, call results, augmented
    assignment, and conditional branches generally.

    It also does NOT model execution/scope order: this walks the whole file's
    AST with no regard for statement order, so a name assigned MORE THAN ONCE
    (e.g. a reused local name, or reassignment inside a different function)
    resolves to whichever binding the fixed-point loop happens to record last
    across its bounded passes -- not necessarily the textually-last
    assignment, and not scoped per-function. This is unlike a real Python
    interpreter's last-assignment-wins semantics. The direction is still
    conservative for this guard's purpose: an incorrect resolution can only
    ever ADD a spurious binding entry (at worst causing a name that is NOT
    actually reachable to get treated as if it were, i.e. a false positive on
    an already out-of-scope, non-realistic shape) or fail to add one it
    should have (a false negative on an equally non-realistic shape) -- it
    never suppresses detection of the actual demonstrated evasion below,
    which involves exactly one assignment per name.

    This closes the specific evasion adversarial review demonstrated:
    ``from src.services import dynamo; _d = dynamo; _d.put_audit_event({})``
    -- ``_d`` is bound by assignment, not by an import statement, so
    :func:`_imported_bindings` alone never records it and
    :func:`_module_object_offenders`'s ``root not in bindings`` check would
    silently pass the access through.
    """
    tree = ast.parse(text)
    resolved = dict(bindings)
    for _ in range(_MAX_REBIND_HOPS):
        changed = False
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Name)
            ):
                continue
            target = node.targets[0].id
            source_name = node.value.id
            if source_name in resolved and resolved.get(target) != resolved[source_name]:
                resolved[target] = resolved[source_name]
                changed = True
        if not changed:
            break
    return resolved


def _attribute_root_name(node: ast.Attribute) -> str | None:
    """Walk ``node.value`` down to its root ``Name``, or ``None`` if the chain
    bottoms out in something else (a call result, a subscript, ...).

    A single-hop alias (``_dyn.put_audit_event``) has ``node.value`` already
    an ``ast.Name``. A BARE dotted import with no ``as`` (``import
    src.services.dynamo`` followed by
    ``src.services.dynamo.put_audit_event(...)``) parses as NESTED
    ``Attribute`` nodes: the outer ``Attribute.value`` is itself an
    ``Attribute`` (``src.services.dynamo``), not a ``Name`` -- so a check that
    only accepted ``isinstance(node.value, ast.Name)`` would never fire on
    this shape at all. This was a live gap found in adversarial review, found
    the same way: the offending write sailed through both the (module-object)
    guard AND the module allowlist (``import src.services.dynamo`` IS
    ``src.services.dynamo``, so it passes the allowlist cleanly) with no
    other guard positioned to catch it. Walking the chain to its root fixes
    both symbol-level guards below at once.
    """
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _module_object_offenders(forbidden_names, sources=None) -> list[str]:
    """Offenders reaching a forbidden name through a MODULE-OBJECT alias --
    covering BOTH an aliased import and a bare dotted one:

    * ``import src.services.dynamo as _dyn; _dyn.put_audit_event(...)`` --
      single-hop ``Attribute`` whose ``.value`` is the bound ``Name`` ``_dyn``.
    * ``import src.services.dynamo; src.services.dynamo.put_audit_event(...)``
      (no ``as``) -- the receiver is a chain of nested ``Attribute`` nodes
      rooted at the ``Name`` ``src`` (the only name Python actually binds for
      a dotted ``import a.b.c`` with no alias). :func:`_attribute_root_name`
      walks down to that root so this shape is not missed.
    * ``from src.services import dynamo as _dyn; _dyn.validate_role_policy(...)``
      -- same single-hop shape as the first case, different origin module.

    In every case: the attribute access's ROOT name must have been bound by
    an import, OR by a simple ``target = existing_name`` rebind of an
    already-import-bound name (see :func:`_with_simple_rebinds` -- this
    closes ``from src.services import dynamo; _d = dynamo;
    _d.put_audit_event({})``, a live evasion adversarial review demonstrated
    against the single-hop-only version of this check). Catching a forbidden
    name regardless of the alias's origin module matches
    :func:`_find_forbidden_imports`'s existing policy for direct ``from X
    import name``. The FINAL attribute in the access must be a forbidden
    name. This is exactly the shape ``_find_forbidden_imports`` (direct
    ``from X import Y``) cannot see, because a module import binds the
    MODULE's name, not the function's.

    Remaining, acknowledged gaps (not claimed to be closed by this or any
    guard here): a write reached only through ``getattr``-based dynamic
    dispatch (``getattr(_dyn, "put_" + "audit_event")(...)``) has no
    ``Attribute`` node naming the forbidden symbol at all; a rebind chain
    deeper than ``_MAX_REBIND_HOPS``, or one routed through anything other
    than a bare ``Name = Name`` assignment (a function call, a container, a
    conditional), is not tracked -- see :func:`_with_simple_rebinds` for the
    exact, deliberately bounded pattern this recognizes.
    """
    offenders = []
    for path, text in sources if sources is not None else _sources():
        bindings = _with_simple_rebinds(text, _imported_bindings(text))
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Attribute) and node.attr in forbidden_names):
                continue
            root = (
                _attribute_root_name(node.value)
                if isinstance(node.value, ast.Attribute)
                else (node.value.id if isinstance(node.value, ast.Name) else None)
            )
            if root is None or root not in bindings:
                continue
            origin, _ = bindings[root]
            offenders.append(
                f"{path}:{node.lineno}: accesses ...{node.attr!r} rooted at "
                f"{root!r} (module-object alias of {origin!r})"
            )
    return offenders


def test_api_never_imports_policy_decision_functions():
    """Real business logic (validate_role_policy, revoke, ...) must stay in
    src/core or src/services -- never reached from src/api/, whether via a
    direct ``from X import name`` or through a module-object alias
    (``import X as x; x.name(...)`` -- see _module_object_offenders)."""
    offenders = _find_forbidden_imports(FORBIDDEN_DECISION_SYMBOLS)
    offenders += _module_object_offenders(FORBIDDEN_DECISION_SYMBOLS)
    assert offenders == [], (
        "src/api/ reached a policy-decision function directly -- that logic "
        "must be called through src/core, not leaked into the read API:\n" + "\n".join(offenders)
    )


#: What each api file may reach from ``src.core.sandbox.leases``. Every other api file reaches NOTHING.
_LEASES_ALLOWED_BY_FILE = {
    "routers/sandbox.py": {
        "request_lease",
        "extend_lease",
        "present_lease",
        "mine",
        "admin_page",
        "retryable_from",
        "InvalidCursor",
        "WEB_ONLY_MESSAGE",
    },
    "routers/meta.py": {"sandbox_capability"},
    "routers/accounts.py": {"sandbox_labels"},
}
_LEASES_ORIGIN = "src.core.sandbox.leases"


def test_sandbox_surfaces_reach_exactly_their_allowed_leases_symbols():
    """Origin-scoped (module-object alias included), per file: the module allowlist alone would hand every
    api file every symbol in ``leases``. Exact set equality, so a new reach fails here even if it is not on
    any forbidden list."""
    mismatches = []
    for path, text in _sources():
        relative = path.relative_to(API_DIR).as_posix()
        reached = _names_reached_from_origin_module(text, _LEASES_ORIGIN)
        # ``from src.core.sandbox import leases`` binds the MODULE; ``leases`` itself is not a symbol.
        expected = _LEASES_ALLOWED_BY_FILE.get(relative, set())
        if reached != expected:
            mismatches.append(f"{relative}: expected exactly {sorted(expected)}, found {sorted(reached)}")
    assert mismatches == [], "\n".join(mismatches)


#: The one api file that may import the work queue module (R5-1): the composition root registers
#: ``work.enqueue`` with core's hook there. Every router, schema and dependency stays banned.
HANDLER_PATH = API_DIR / "handler.py"
_WORK_MODULE = "src.core.sandbox.work"
_LEASE_DOOR_BANNED = (
    "src.services.sandbox_lease_store",
    "src.core.sandbox_gate",
    "src.core.sandbox.team",
    "src.services.isb_client",
    "src.services.sandbox_sweep",
)


def _lease_door_offenders(sources=None) -> list[str]:
    """The api reaches the lease table only through ``leases``' helpers (ruling 17), and the work
    queue module only from ``src/api/handler.py`` (R5-1)."""
    sources = list(sources if sources is not None else _sources())
    offenders = _module_root_offenders(_LEASE_DOOR_BANNED, sources)
    offenders += _module_root_offenders(
        (_WORK_MODULE,), [(path, text) for path, text in sources if path != HANDLER_PATH]
    )
    return offenders


def test_api_never_imports_the_lease_store_the_gate_the_work_queue_or_isb():
    offenders = _lease_door_offenders()
    assert offenders == [], "\n".join(offenders)


def test_the_work_queue_ban_exempts_only_the_handler():
    source = "from src.core.sandbox import work\n"

    assert _lease_door_offenders([(HANDLER_PATH, source)]) == []
    for other in ("routers/sandbox.py", "routers/accounts.py", "deps.py", "schemas.py"):
        assert _lease_door_offenders([(API_DIR / other, source)]), other
    # The exemption is for the work module only: the store is banned in the handler too.
    assert _lease_door_offenders([(HANDLER_PATH, "from src.services import sandbox_lease_store\n")])


def test_the_work_module_is_handler_only_via_the_lease_door_check_not_the_module_allowlist():
    source = "from src.core.sandbox import work\n"
    router = API_DIR / "routers" / "sandbox.py"

    assert _module_allowlist_offenders([(HANDLER_PATH, source)]) == []
    # The module allowlist admits ``work`` for every api file (5a), so it is no longer the gate for
    # routers; ``_lease_door_offenders`` is.
    assert _module_allowlist_offenders([(router, source)]) == []
    assert _lease_door_offenders([(router, source)])
    assert _module_allowlist_offenders([(HANDLER_PATH, "from src.core.sandbox import team\n")])


def test_api_never_imports_core_mutating_entry_points():
    """Phase 3a's Slack-modal internals must stay unreachable from src/api/.

    create_request is deliberately NOT in FORBIDDEN_CORE_MUTATION_SYMBOLS as
    of Phase 4 -- see that constant's docstring and the successor guard
    immediately below, which pins write_requests.py to calling it and nothing
    else mutating.
    """
    offenders = _find_forbidden_imports(FORBIDDEN_CORE_MUTATION_SYMBOLS)
    offenders += _module_object_offenders(FORBIDDEN_CORE_MUTATION_SYMBOLS)
    assert offenders == [], (
        "src/api/ reached a Slack-modal-internal core entry point that is "
        "not part of the Phase 4 write surface:\n" + "\n".join(offenders)
    )


def _names_reached_from_origin_module(text: str, origin_module: str) -> set[str]:
    """Every symbol ``text`` reaches from ``origin_module``, by EITHER route:

    1. ``from <origin_module> import name [as alias]`` -- a direct
       ``ImportFrom`` binding. Recorded by ``alias.name`` (the real symbol),
       not ``asname`` -- so ``from X import name as _n`` is still reported as
       ``"name"``, not the alias, matching :func:`_find_forbidden_imports`'s
       existing policy.
    2. A MODULE-OBJECT alias of ``origin_module`` (``import <origin_module> as
       X`` / bare ``import <origin_module>`` / ``from <parent> import
       <leaf> as X``), followed by an attribute access ``X.name`` -- reusing
       the exact primitives :func:`_module_object_offenders` is built from
       (:func:`_imported_bindings`, :func:`_with_simple_rebinds`,
       :func:`_attribute_root_name`), rather than parallel logic. This is the
       shape an EARLIER version of this guard missed entirely: it only walked
       ``ast.ImportFrom`` nodes, so ``import src.core.requests as X;
       X.post_manual_approval_fallback(...)`` sailed through with a clean
       42/42 pass even though it reaches the exact same real, Slack-posting
       mutation as a direct ``from src.core.requests import
       post_manual_approval_fallback`` would.

    Deliberately origin-scoped rather than name-list-scoped (see the calling
    test's docstring for why a name list is insufficient on its own) --
    this returns EVERY symbol reachable from ``origin_module`` by either
    route, regardless of whether that symbol happens to appear on any
    forbidden-name list.

    ACCEPTED, NOT CLOSED: ``importlib.import_module("src.core.requests")``
    followed by ``getattr(module, "post_manual_approval_fallback")`` (or any
    other dynamic-dispatch spelling) has no ``Import``/``ImportFrom`` node and
    no ``Attribute`` node naming the real symbol at all -- there is nothing
    for a static AST guard to match against. This is the same class of gap
    :func:`_module_object_offenders`'s own docstring already acknowledges
    (``getattr``-based dynamic dispatch); not chased here for the same reason.
    """
    tree = ast.parse(text)
    found: set[str] = set()

    # Route 1: from <origin_module> import name [as alias].
    for module, name, _ in _imported_names(text):
        if module == origin_module:
            found.add(name)

    # Route 2: module-object alias of <origin_module>, then <alias>.name(...).
    #
    # _imported_bindings truncates a BARE dotted import (`import a.b.c` with
    # no `as`) to its top-level package name only (`a`), by Python's own
    # binding rules -- `a.b.c.whatever` is then a chain of nested Attribute
    # nodes rooted at that single `Name("a")`, not a lookup keyed on the full
    # dotted path. So a plain `root in bindings` + "origin == origin_module"
    # check (which _module_object_offenders itself does NOT need, since it
    # only cares about the FINAL attribute name, not path fidelity) would
    # wrongly match `import src.services.dynamo` against `origin_module =
    # "src.core.requests"` -- both truncate to the same root binding "src".
    # So instead: for a chain rooted at a bare dotted import, reconstruct the
    # FULL dotted path walked (root name + every intermediate .attr) and
    # compare THAT to origin_module, not just the truncated binding.
    bindings = _with_simple_rebinds(text, _imported_bindings(text))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        if isinstance(node.value, ast.Attribute):
            # A nested chain: node.value is itself `<root>.<mid1>.<mid2>...`.
            # Walk it to the root Name AND collect the intermediate segments,
            # so `src.core.requests.some_fn` resolves to the path
            # "src.core.requests", not just the root binding "src".
            segments: list[str] = []
            cursor = node.value
            while isinstance(cursor, ast.Attribute):
                segments.append(cursor.attr)
                cursor = cursor.value
            if not isinstance(cursor, ast.Name):
                continue
            root = cursor.id
            if root not in bindings:
                continue
            root_origin, _ = bindings[root]
            full_path = ".".join([root_origin, *reversed(segments)])
        else:
            root = node.value.id if isinstance(node.value, ast.Name) else None
            if root is None or root not in bindings:
                continue
            full_path, _ = bindings[root]
        if full_path == origin_module:
            found.add(node.attr)

    return found


def test_write_requests_calls_exactly_one_core_mutation_entry_point():
    """Successor guard for create_request's removal from the forbidden list.

    POST /v1/requests (src/api/routers/write_requests.py) is allowed to reach
    exactly one core mutation entry point -- create_request -- per Global
    Constraint 1 ("call ONE core function"). FORBIDDEN_CORE_MUTATION_SYMBOLS
    still forbids the Slack-modal internals (begin_submission,
    resume_submission, route_approval, auto_approve, finalize_approval)
    everywhere in src/api/, including here.

    **This guard is ORIGIN-scoped, not name-list-scoped, and covers BOTH
    import shapes.** The original version of this guard checked imported
    names against a closed set (FORBIDDEN_CORE_MUTATION_SYMBOLS plus
    create_request) -- but src.core.requests exports other real, public,
    mutating functions that were never in that set (e.g.
    post_manual_approval_fallback at src/core/requests.py:250, which posts to
    Slack), so a name-list check is blind to anything not already named in
    it. Demonstrated concretely: adding `post_manual_approval_fallback` to
    write_requests.py's `from src.core.requests import create_request, ...`
    line sailed straight through the name-list version of this guard (42/42
    passed) while `route_approval` (already on the forbidden list) correctly
    failed it.

    A SECOND round of review found the first origin-scoped fix still
    incomplete: it only walked ``ast.ImportFrom`` nodes via ``_imported_names``,
    so a MODULE-OBJECT alias (``import src.core.requests as X;
    X.post_manual_approval_fallback(...)``, or the bare-dotted /
    aliased-parent-package variants) reached the same real mutation with no
    ``from src.core.requests import ...`` node for that walk to see -- another
    clean 42/42 pass. Fixed by :func:`_names_reached_from_origin_module`,
    which additionally reuses :func:`_module_object_offenders`'s own
    primitives (``_imported_bindings``, ``_with_simple_rebinds``,
    ``_attribute_root_name``) to resolve a module-object alias back to its
    origin, rather than writing parallel resolution logic.

    So: collect EVERY symbol write_requests.py reaches from src.core.requests,
    by EITHER route, and assert the set is EXACTLY {"create_request"}. This
    closes the unknown-new-name case, the module-object-alias case, and any
    future addition to that module, while staying exactly as narrow as the
    current allowance -- nothing else reachable from src.core.requests is
    legitimate for this route, named or not, direct-imported or aliased.

    NOT chased (see _names_reached_from_origin_module's docstring):
    importlib.import_module + getattr-based dynamic dispatch. No AST node
    names the real symbol in that shape, so no static guard can see it.
    """
    write_requests_path = API_DIR / "routers" / "write_requests.py"
    text = write_requests_path.read_text()
    reached = _names_reached_from_origin_module(text, "src.core.requests")
    assert reached == {_WRITE_REQUESTS_ALLOWED_CORE_MUTATION}, (
        "write_requests.py must reach exactly "
        f"{_WRITE_REQUESTS_ALLOWED_CORE_MUTATION!r} from src.core.requests "
        f"(via direct import or module-object alias), found: {sorted(reached)}"
    )


# The EXACT symbol sets src/api/routers/admin_actions.py may reach from each
# core module it touches. Successor guard for "revoke"'s removal from
# FORBIDDEN_DECISION_SYMBOLS, and the symbol-level half of allowlisting
# src.core.approvals / src.core.presenter as module prefixes.
_ADMIN_ACTIONS_ALLOWED_CORE_NAMES = {
    # The two RAISING WRAPPERS, never the bare engines: core.approvals.approve
    # and .deny return None and report failure through the presenter, so
    # without a raise those failures are silent. Reaching "approve"/"deny"
    # from here would mean the route answers 200 for a nonexistent or
    # already-decided request -- this set is what forbids that.
    "src.core.approvals": {"approve_for_actor", "deny_for_actor", "DENIAL_REASON_MAX_LENGTH"},
    # ACTIVE_GRANT_STATUSES: post_revoke answers 202 revoke_queued while the returned row is still active
    # (a pool-account revoke is queued, not done).
    "src.core.grants": {"revoke", "ACTIVE_GRANT_STATUSES"},
    # Issue #44: NULL_PRESENTER is gone from this module. An EMPTY set pins
    # that it does not come back alongside the real presenter.
    "src.core.presenter": set(),
    # Issue #44: the off-Slack presenter that redraws every stored copy.
    "src.services.approval_presenter": {"stored_copies_presenter"},
}


def test_admin_actions_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for removing "revoke" from FORBIDDEN_DECISION_SYMBOLS.

    ORIGIN-scoped, exactly like
    test_write_requests_calls_exactly_one_core_mutation_entry_point, and for
    the same reason: a name-list check is blind to any real mutating symbol
    that was never added to the list, and misses the module-object-alias
    shape entirely. :func:`_names_reached_from_origin_module` covers both
    routes (``from X import y`` and ``import X as x; x.y(...)``).

    This is strictly STRONGER than the bare "revoke" ban it replaces, for
    this file: that ban only caught one hand-picked name, while this asserts
    the reached set is EXACTLY the allowed set -- so `approve`, `deny`,
    `auto_approve`, `finalize_approval`, `get_grant`, or any future symbol in
    these modules fails here even though no forbidden-name list mentions it.
    Reaching the bare `approve`/`deny` engines is the specific regression this
    exists to prevent (see _ADMIN_ACTIONS_ALLOWED_CORE_NAMES' comment).
    """
    text = (API_DIR / "routers" / "admin_actions.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_ADMIN_ACTIONS_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "admin_actions.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


def test_admin_actions_never_reaches_the_silent_approve_deny_engines():
    """Explicit, separately-named regression for the highest-consequence case
    the set-equality above already covers: importing core.approvals' bare
    ``approve``/``deny`` here would make a nonexistent or already-decided
    request answer HTTP 200. Stated as its own test so the failure message
    names the actual hazard rather than a set diff."""
    path = API_DIR / "routers" / "admin_actions.py"
    reached = _names_reached_from_origin_module(path.read_text(), "src.core.approvals")
    assert {"approve", "deny"} & reached == set(), (
        "admin_actions.py reached the bare approve/deny engines, which return "
        "None and report failure through the presenter -- with NULL_PRESENTER "
        "that makes 404/409 silently become 200. Use approve_for_actor / "
        "deny_for_actor."
    )


# The EXACT symbol set src/api/key_store.py may reach from src.core.api_keys.
# Successor guard for src.core.api_keys being allowlisted at MODULE level
# above (coarse) -- pinning it at SYMBOL level (fine) closes the gap that
# module-level allowlisting alone leaves open: a later task could add ANY
# function to src/core/api_keys.py -- including one that calls
# .put_item(/.scan( directly in its own body -- and import it into
# key_store.py, and the module allowlist would pass it cleanly (the module
# IS allowed) while _write_or_scan_offenders only greps src/api/ itself, so
# nothing would catch a raw write/scan reached this way. Same pairing
# create_request (test_write_requests_calls_exactly_one_core_mutation_entry_point)
# and admin_actions.py's core names (_ADMIN_ACTIONS_ALLOWED_CORE_NAMES) already
# got.
_KEY_STORE_ALLOWED_CORE_NAMES = {
    "src.core.api_keys": {
        "api_key_expires_at",
        "api_key_is_expired",
        "create_api_key_record",
        "get_api_key_record",
        "list_api_key_records",
        "revoke_api_key_record",
        "touch_api_key_record_last_used",
    },
}


def test_key_store_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for src.core.api_keys's module-level allowlist entry.

    ORIGIN-scoped, exactly like test_write_requests_calls_exactly_one_core_mutation_entry_point
    and test_admin_actions_calls_exactly_its_allowed_core_entry_points, and for
    the same reason: a name-list check is blind to any real symbol never added
    to the list, and misses the module-object-alias shape entirely.
    src/api/key_store.py reaches src.core.api_keys via
    ``from src.core import api_keys as _api_keys_core`` followed by
    ``_api_keys_core.<name>(...)`` -- the module-object-alias route
    :func:`_names_reached_from_origin_module` was built to cover.

    Asserts the reached set is EXACTLY the five delegate functions
    src/core/api_keys.py exports for this purpose -- so any future addition to
    that module (named or not, direct-imported or aliased) that key_store.py
    starts reaching fails here, even if that new function itself calls a write
    or scan API directly.
    """
    text = (API_DIR / "key_store.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_KEY_STORE_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "key_store.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


# The EXACT symbol set src/api/rate_limit.py may reach from src.core.api_keys.
# Same pairing as _KEY_STORE_ALLOWED_CORE_NAMES immediately above, kept as a
# SEPARATE dict (not merged into it) because each is checked against a
# DIFFERENT file's reached-set: key_store.py's own guard asserts its reached
# set is exactly its five names, and folding rate_limit.py's one name into
# that same dict would make BOTH origin-scoped tests assert the SAME six-name
# set against two files that each only reach a strict subset of it -- a
# strictly weaker guard that would silently pass key_store.py reaching
# consume_bucket_token (or rate_limit.py reaching any of the API-key CRUD
# functions), neither of which is a real, intended shape.
_RATE_LIMIT_ALLOWED_CORE_NAMES = {
    "src.core.api_keys": {"consume_bucket_token"},
}


def test_rate_limit_calls_exactly_its_allowed_core_entry_points():
    """Successor guard, same shape as test_key_store_calls_exactly_its_allowed_core_entry_points,
    for src/api/rate_limit.py's own delegation into src.core.api_keys.

    src/api/rate_limit.py reaches src.core.api_keys via
    ``from src.core import api_keys as _api_keys_core`` followed by
    ``_api_keys_core.consume_bucket_token(...)`` -- the module-object-alias
    route :func:`_names_reached_from_origin_module` was built to cover.
    Asserts the reached set is EXACTLY that one delegate function, so any
    future addition to src/core/api_keys.py that rate_limit.py starts
    reaching (named or not, direct-imported or aliased) fails here, even if
    that new function itself calls a write or scan API directly.
    """
    text = (API_DIR / "rate_limit.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_RATE_LIMIT_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "rate_limit.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


# The EXACT symbol set src/api/routers/workflows.py may reach from
# src.core.workflows. Successor guard for that module joining
# ALLOWED_MODULE_PREFIXES: module-level allowlisting alone would let this
# router reach `evaluate` (applying a rule rather than authoring one) or a
# future direct-write helper added to that same module.
#
# TRIGGER_REQUEST_CREATED is a CONSTANT, not a decision -- the router renders
# it into the response so the UI can show the fixed trigger without hardcoding
# the string, exactly as accounts.py imports SUPPORTED_CLOUD_PROVIDERS.
#
# BLOCKER 1 (WRITE SIDE) NARROWED THIS TO THE READ SYMBOLS. put_workflow,
# delete_workflow, get_workflow and reorder_workflows are gone: the four write
# routes refuse with a named 409 and authoring happens in
# src/security/admin_workflows.py, which writes the PROTECTED workflows
# document and then projects the public rows.
#
# The set-equality is what makes the migration checkable rather than
# described -- re-adding a writer to this router turns this red, and this
# Lambda loses the table's IAM write grant at stage 2 of the cutover anyway.
_WORKFLOWS_ROUTER_ALLOWED_CORE_NAMES = {
    "src.core.workflows": {
        "TRIGGER_REQUEST_CREATED",
        "list_workflows",
    },
}


def test_workflows_router_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for src.core.workflows's module-level allowlist entry.

    ORIGIN-scoped, exactly like test_key_store_calls_exactly_its_allowed_core_entry_points
    and for the same reason: a name-list check is blind to any real symbol
    never added to the list, and misses the module-object-alias shape
    entirely. src/api/routers/workflows.py reaches src.core.workflows via a
    direct ``from src.core.workflows import ...`` -- Route 1 of
    :func:`_names_reached_from_origin_module`.

    Asserts the reached set is EXACTLY the six names src/core/workflows.py
    exports for this purpose -- so any future addition to that module (named
    or not, direct-imported or aliased) that workflows.py starts reaching
    fails here, even if that new function itself calls a write/scan API or
    IS `evaluate` (the pure decision function this router must never reach --
    see FORBIDDEN_DECISION_SYMBOLS above, which is the complementary,
    name-based half of this same guarantee).
    """
    text = (API_DIR / "routers" / "workflows.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_WORKFLOWS_ROUTER_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "workflows.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


# The EXACT symbol sets src/api/mcp_agent_tools.py (the three new agent MCP
# tools) may reach from each of the four Task 11 modules. Successor guard for
# module-allowlisting src.core.agent_grants/src.core.agent_scope_catalog/
# src.core.slack_identity/src.services.agent_confirmation_delivery above --
# module-level allowlisting alone would hand src/api/ owner_decision/
# admin_decision (the Slack-click transitions) for free, which is exactly the
# leak this pins shut. Deliberately does NOT include
# timeout_owner_confirmation/is_owner_confirmation_expired -- those belong
# ONLY to mcp_tools.py's get_request_status read-repair (see
# _MCP_TOOLS_ALLOWED_AGENT_CORE_NAMES below), and merging the two files'
# allowed sets into one union would be a strictly WEAKER guard: it would
# silently pass mcp_tools.py reaching create_agent_request (a mutation, in
# the frozen-contract module) or mcp_agent_tools.py reaching
# timeout_owner_confirmation, mirroring the exact reasoning
# _OAUTH_RATE_LIMIT_ALLOWED_CORE_NAMES's own comment gives for keeping ITS
# dict separate from _OAUTH_STORE_ALLOWED_CORE_NAMES.
_MCP_AGENT_TOOLS_ALLOWED_CORE_NAMES = {
    "src.core.agent_grants": {"create_agent_request"},
    "src.core.agent_scope_catalog": {"SCOPES", "MAX_SCOPES_PER_REQUEST", "CATALOG_PROVIDERS"},
    "src.core.provider_catalog": {"get"},
    "src.core.provider_registry": {"enabled_providers"},
    "src.core.slack_identity": {"resolve_slack_user_id"},
    "src.services.agent_confirmation_delivery": {"send_owner_confirmation_dm"},
    # Task 18: the token-family tombstone pre-invoke guard -- see this name's
    # addition to ALLOWED_MODULE_PREFIXES above for the full rationale.
    "src.services.tombstones": {"is_token_family_tombstoned"},
}

# The EXACT symbol set src/api/mcp_tools.py's get_request_status may reach
# from src.core.agent_grants for its Task 11 logical-expiry read-repair --
# and ONLY that. create_agent_request is deliberately absent: mcp_tools.py is
# the frozen six-tool contract (spec D10) and must never gain a second path
# to CREATE an agent request.
_MCP_TOOLS_ALLOWED_AGENT_CORE_NAMES = {
    "src.core.agent_grants": {"is_owner_confirmation_expired", "timeout_owner_confirmation"},
}


def test_mcp_agent_tools_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for the four Task 11 module-level allowlist entries,
    for src/api/mcp_agent_tools.py specifically.

    ORIGIN-scoped, exactly like test_workflows_router_calls_exactly_its_
    allowed_core_entry_points and for the same reason: a name-list check is
    blind to any real symbol never added to the list, and misses the
    module-object-alias shape entirely.

    Asserts the reached set is EXACTLY the allowed names per origin module --
    so any future addition to src/core/agent_grants.py that
    mcp_agent_tools.py starts reaching (named or not, direct-imported or
    aliased) fails here, even if that new function itself calls a write/scan
    API or IS owner_decision/admin_decision (the Slack-click-only
    transitions the agent MCP surface must never reach -- only Task 7's
    Slack adapter and Task 8's scheduler decide an agent request; the tools
    here only create or read one).
    """
    text = (API_DIR / "mcp_agent_tools.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_MCP_AGENT_TOOLS_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "mcp_agent_tools.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


def test_mcp_tools_calls_exactly_its_allowed_agent_core_entry_points():
    """Companion guard for mcp_tools.py's own reach into
    src.core.agent_grants (Task 11's get_request_status logical-expiry
    read-repair) -- kept as a SEPARATE origin-scoped assertion from
    test_mcp_agent_tools_calls_exactly_its_allowed_core_entry_points above
    rather than unioned with it, so create_agent_request appearing in
    mcp_tools.py (a second, uncontracted way to CREATE an agent request from
    the frozen six-tool surface) is caught here, not silently absorbed into
    a union that already permits it elsewhere.
    """
    text = (API_DIR / "mcp_tools.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_MCP_TOOLS_ALLOWED_AGENT_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "mcp_tools.py reached an unexpected src.core.agent_grants symbol set "
        "(via direct import or module-object alias):\n" + "\n".join(mismatches)
    )


# Issue #44: mcp_tools.py's decision tools build the off-Slack presenter, and
# NULL_PRESENTER must not come back beside it.
_MCP_TOOLS_ALLOWED_PRESENTER_NAMES = {
    "src.core.presenter": set(),
    "src.services.approval_presenter": {"stored_copies_presenter"},
}


def test_mcp_tools_reaches_only_the_stored_copies_presenter():
    text = (API_DIR / "mcp_tools.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_MCP_TOOLS_ALLOWED_PRESENTER_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], "mcp_tools.py reached an unexpected presenter symbol set:\n" + "\n".join(mismatches)


def test_mcp_agent_tools_never_reaches_the_owner_or_admin_decision_engines():
    """Explicit, separately-named regression for the highest-consequence case
    the set-equality tests above already cover: importing agent_grants'
    owner_decision/admin_decision into EITHER mcp_agent_tools.py or
    mcp_tools.py would let the MCP surface decide an agent request, which is
    Slack-button/scheduler territory only. A disjunction over both files is
    fine here (unlike the set-equality guards above) -- this is a pure
    exclusion check, not an assertion of exactly what each file may reach."""
    reached: set[str] = set()
    for filename in ("mcp_agent_tools.py", "mcp_tools.py"):
        text = (API_DIR / filename).read_text()
        reached |= _names_reached_from_origin_module(text, "src.core.agent_grants")
    assert {"owner_decision", "admin_decision"} & reached == set(), (
        "the agent MCP surface reached owner_decision/admin_decision -- those "
        "transitions belong to Task 7's Slack adapter and Task 8's scheduler "
        "only."
    )


# The EXACT symbol sets src/api/oauth/*.py may reach from src.core.oauth_store.
# Same pairing (and same reasoning) as _KEY_STORE_ALLOWED_CORE_NAMES: the
# module-level allowlist entry above is coarse, and without this a later task
# could add ANY function to src/core/oauth_store.py -- including one calling
# .put_item(/.scan( directly in its own body -- and reach it from src/api/.
# Two SEPARATE dicts because each is asserted against a DIFFERENT file's
# reached-set; merging them would make both tests assert the same union
# against two files that each reach only a strict subset of it.
_OAUTH_STORE_ALLOWED_CORE_NAMES = {
    "src.core.oauth_store": {
        "put_oauth_client_record",
        "get_oauth_client_record",
        "refresh_oauth_client_ttl_record",
        "put_oauth_flow_record",
        "get_oauth_flow_record",
        "update_oauth_flow_record",
        "consume_oauth_flow_code_record",
        "put_oauth_token_record",
        "get_oauth_token_record",
        "revoke_oauth_token_record",
        "list_oauth_token_records",
        # Task 9: revoke_tokens_for_email is now a one-line delegate to the
        # core-level loop (src/services/scim_deprovision.py, on the revoke
        # Lambda, calls the core function directly and cannot import
        # src/api/).
        "revoke_oauth_tokens_for_email",
    },
}

_OAUTH_RATE_LIMIT_ALLOWED_CORE_NAMES = {
    "src.core.oauth_store": {"consume_oauth_bucket_token"},
}


def test_oauth_store_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for src.core.oauth_store's module-level allowlist entry.

    ORIGIN-scoped, exactly like test_key_store_calls_exactly_its_allowed_core_
    entry_points. src/api/oauth/store.py reaches it via
    ``from src.core import oauth_store as _oauth_core`` followed by
    ``_oauth_core.<name>(...)`` -- the module-object-alias route
    :func:`_names_reached_from_origin_module` covers.
    """
    text = (API_DIR / "oauth" / "store.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_OAUTH_STORE_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], (
        "oauth/store.py reached an unexpected core symbol set (via direct "
        "import or module-object alias):\n" + "\n".join(mismatches)
    )


def test_oauth_rate_limit_calls_exactly_its_allowed_core_entry_points():
    """Same shape, for src/api/oauth/rate_limit.py's single delegate."""
    text = (API_DIR / "oauth" / "rate_limit.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_OAUTH_RATE_LIMIT_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], "oauth/rate_limit.py reached an unexpected core symbol set:\n" + "\n".join(mismatches)


# The EXACT symbol set src/api/oauth/config.py may reach from src.config. The
# module-level allowlist entry is coarse (it exists only to let this one file
# import _get_ssm_secret), and src.config also exposes get_config(),
# get_slack_config(), get_table_name() and reset_config() -- get_config() in
# particular loads the ENTIRE platform secret set (Slack bot token, Tencent
# keys) from SSM, not just the OAuth broker's own secret. Without this
# origin-scoped guard a later change to oauth/config.py could start calling
# get_config() (or any other src.config symbol) with nothing here to catch it,
# exactly the gap _OAUTH_STORE_ALLOWED_CORE_NAMES/_KEY_STORE_ALLOWED_CORE_NAMES
# already close for their own modules.
_OAUTH_CONFIG_ALLOWED_CORE_NAMES = {
    "src.config": {"_get_ssm_secret"},
}


def test_oauth_config_calls_exactly_its_allowed_core_entry_points():
    """Successor guard for src.config's module-level allowlist entry.

    ORIGIN-scoped, exactly like test_oauth_rate_limit_calls_exactly_its_allowed_
    core_entry_points. src/api/oauth/config.py reaches src.config via
    ``from src.config import _get_ssm_secret`` -- the direct from-import route
    :func:`_names_reached_from_origin_module` covers, same as every other guard
    in this section.
    """
    text = (API_DIR / "oauth" / "config.py").read_text()
    mismatches = []
    for origin, allowed in sorted(_OAUTH_CONFIG_ALLOWED_CORE_NAMES.items()):
        reached = _names_reached_from_origin_module(text, origin)
        if reached != set(allowed):
            mismatches.append(f"{origin}: expected exactly {sorted(allowed)}, found {sorted(reached)}")
    assert mismatches == [], "oauth/config.py reached an unexpected core symbol set:\n" + "\n".join(mismatches)


def test_names_reached_from_origin_module_catches_a_module_object_alias():
    """Guard the guard: a synthetic module-object-alias access to a name NOT
    already on any forbidden list must still be discovered by
    _names_reached_from_origin_module -- proving the mechanism is genuinely
    origin-scoped and not secretly relying on a name-list lookup somewhere."""
    synthetic_text = "import src.core.requests as _req\ndef h():\n    _req.some_never_named_mutation(1)\n"
    found = _names_reached_from_origin_module(synthetic_text, "src.core.requests")
    assert found == {"some_never_named_mutation"}


def test_names_reached_from_origin_module_catches_a_bare_dotted_alias():
    synthetic_text = "import src.core.requests\ndef h():\n    src.core.requests.some_never_named_mutation(1)\n"
    found = _names_reached_from_origin_module(synthetic_text, "src.core.requests")
    assert found == {"some_never_named_mutation"}


def test_api_never_imports_dynamo_writers():
    """Only DynamoDB reader functions may be reached from src/api/ -- neither
    a direct import of a writer NOR a module-object alias's attribute
    (``import src.services.dynamo as _dyn; _dyn.put_audit_event(...)``,
    the shape adversarial review found the original guard missed entirely)."""
    offenders = _find_forbidden_imports(ALL_FORBIDDEN_DYNAMO_WRITERS)
    offenders += _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS)
    assert offenders == [], (
        "src/api/ reached a DynamoDB writer function -- the read API must call readers only:\n" + "\n".join(offenders)
    )


# Every src.* module the API layer may legally import from. This is an
# allowlist over MODULES, not symbols -- it is the coarse net; the
# symbol-level guards above are the fine one that actually distinguishes
# Accepted Shape 1/2 from a real violation within an allowed module (e.g.
# src.services.revocation is allowed for its SUPPORTED_CLOUD_PROVIDERS
# constant, but validate_role_policy from that same module is still caught by
# test_api_never_imports_policy_decision_functions above).
ALLOWED_MODULE_PREFIXES = (
    "src.api.",
    "src.core.errors",
    "src.core.safe_url",
    # The GitHub MCP tool contract the API's stub tools publish. Leaf module (typing and
    # typing_extensions only); pinned by tests/core/test_github_mcp_contract.py.
    "src.core.github_mcp_contract",
    # MCP transport pieces shared with the boundary's GitHub-only server. Stdlib only at module level
    # (the mcp SDK is imported inside its functions); pinned by tests/security/test_github_mcp_interception.py.
    "src.core.mcp_transport",
    # stdlib + src.core.flags + src.core.provider_catalog only; no I/O, no writers.
    "src.core.provider_registry",
    "src.core.provider_catalog",
    "src.core.grants",
    "src.core.audit",
    "src.core.config",
    # Task 11: accounts.py clamps the console role summary with clamp_oci_role. Pure, no I/O; imports only
    # the flag-free provider catalog.
    "src.core.oci",
    # accounts.py reads role settings and clamps the Azure and Google Cloud role summaries.
    "src.core.azure",
    "src.core.azure_config",
    "src.core.gcp",
    "src.core.gcp_config",
    # Phase 4: write_requests.py's single allowed core mutation entry point
    # (create_request) and the shared Slack client factory that lets an
    # API-created request's outbox notifications actually fire -- both
    # narrowly, not the whole src.core.requests / src.services.slack_client
    # module surface (the symbol-level guards above still apply within them).
    "src.core.requests",
    "src.services.slack_client",
    "src.services.approval_presenter",
    # Phase 4 Task 7: the admin mutation surface. admin_actions.py reaches
    # src.core.approvals for the two raising wrappers (approve_for_actor /
    # deny_for_actor) plus the DENIAL_REASON_MAX_LENGTH constant; pinned at
    # SYMBOL level by the origin-scoped successor guard
    # test_admin_actions_calls_exactly_its_allowed_core_entry_points below --
    # the same pairing create_request got. src.core.presenter stays
    # allowlisted for the Presenter protocol; neither admin_actions.py nor
    # mcp_tools.py reaches it any more (issue #44, pinned by the symbol guards
    # below).
    "src.core.approvals",
    "src.core.presenter",
    # GitHub JIT Task 21: the single shared GitHub refusal, imported by
    # write_requests.py for its two route-level guards.
    #
    # This ADDS NO CAPABILITY to src/api/. The module is a pure predicate
    # plus two raisers -- no DynamoDB, no boto3, no network, no credential,
    # no state (verified: its only import is src.core.errors.PolicyViolation,
    # and tests/api/test_github_jit_routes.py pins the import graph). The
    # thing it hands the API layer is the ability to REFUSE, which is the
    # opposite of the bypass this allowlist exists to prevent.
    #
    # It lives in src/core/ rather than src/api/ precisely BECAUSE the API is
    # not its only caller: core.requests, core.approvals, core.grants and
    # services.grant_execution all use it. One guard whose call sites can be
    # enumerated is the whole design (see the module docstring); a copy in
    # src/api/ would be a second definition that could drift from the one
    # core enforces.
    "src.core.github_requests",
    "src.security.web_ingress",
    # F5: the caller budget that bounds grant-worker invokes. src/api/handler.py
    # installs it at its entrypoint; nothing else under src/api/ may import it.
    # Stdlib-only module (no env reads, no first-party imports), pinned at SYMBOL
    # level by test_handler_reaches_exactly_its_allowed_request_budget_symbols.
    "src.security.request_budget",
    # Pure leaf, no I/O, no writers; pinned by test_the_console_permissions_module_stays_a_leaf.
    "src.security.console_permissions",
    "src.services.dynamo",
    "src.services.notifications",
    "src.services.revocation",
    "src.models.request",
    # Phase 5 (MCP + scoped API keys): src/api/key_store.py's entire
    # persistence surface (create/get/list/revoke/touch) delegates here rather
    # than reaching src.services.dynamo's api_keys writers directly -- the
    # same shape write_requests.py already uses via src.core.requests. Every
    # function in src/core/api_keys.py delegates by name (no inline
    # put_item/update_item/scan text in its own body), so it does not itself
    # land on ALL_FORBIDDEN_DYNAMO_WRITERS below.
    "src.core.api_keys",
    # Phase 6 Task 2: SCIM bearer tokens. src/api/scim/tokens.py's persistence
    # delegates to src/core/scim_tokens.py, mirroring src/core/api_keys.py's
    # shape exactly (every function there delegates by name to
    # src.services.dynamo, no inline put_item/update_item/scan text in its
    # own body), so it does not itself land on ALL_FORBIDDEN_DYNAMO_WRITERS
    # below.
    "src.core.scim_tokens",
    "src.services.grant_reconciliation",
    "src.services.submission_delivery",
    # Phase 6 Task 3: the SCIM user/group store. src/api/scim/store.py's
    # persistence delegates to src/core/scim_store.py, mirroring
    # src/core/api_keys.py and src/core/scim_tokens.py exactly (every function
    # there delegates by name to src.services.dynamo, no inline
    # put_item/update_item/delete_item/scan text in its own body), so it does
    # not itself land on ALL_FORBIDDEN_DYNAMO_WRITERS below. Note what did NOT
    # move down: the fail-closed ORDERING of the authoritative group row
    # against the derived ScimUser.group_ids index stays in
    # src/api/scim/store.py, where its two seams (set_user_group_ids /
    # _write_group_member_ids) remain patchable by the crash tests that prove
    # it. Only the raw I/O is delegated.
    "src.core.scim_store",
    # Phase 6 Task 6: the async de-provisioning ENQUEUE seam. src/api/scim/
    # routers/users.py imports two names from it (enqueue_scim_deprovision
    # and the DEPROVISION_LOST_EVENT log token) and calls it inside a try/except that swallows
    # every failure -- the SCIM response must never depend on it (spec section
    # 6). Note what this module is NOT: it holds no DynamoDB access of any kind
    # (its only side effect is a Lambda invoke, added by Task 12), so it
    # contributes nothing to ALL_FORBIDDEN_DYNAMO_WRITERS, and it makes no
    # approve/deny/eligibility decision inside src/api/ -- the impact algorithm
    # (which grants to revoke) runs entirely in the WORKER, on the revoke
    # Lambda, downstream of the HTTP response. The API layer only says "a user
    # was de-provisioned"; it never decides what that costs them.
    "src.services.scim_deprovision",
    # Task 11: picker filtering. src/api/routers/accounts.py imports exactly
    # one name from here -- eligible_permissions -- the batch/filter-shaped
    # accessor that hides ineligible roles from GET /v1/roles. This is
    # Accepted Shape 1 (a presentation-layer filter over already-fetched
    # data), not a decision leaking into src/api/: the route never resolves a
    # policy or calls check_eligibility itself, it only acts on the one
    # helper's output. check_eligibility (the actual decision function) is
    # NOT on any allowlist and stays unreachable from src/api/ -- the boundary
    # is still core.requests.create_request, reached the ordinary way through
    # the existing "src.core.requests" entry above, never a picker.
    "src.core.policies",
    # Task 2 (account-scoped picker): accounts.py uses requestable_permissions
    # as a read-only, UX-only picker helper. The boundary stays
    # check_eligibility at submit; this helper performs no write.
    "src.core.requestable",
    "src.core.oauth_store",
    # Task 3: src/api/oauth/config.py reaches src.config for exactly one
    # symbol -- _get_ssm_secret, the SAME secret-loading primitive
    # src/config.py's own get_config() uses for every other platform secret
    # (Slack token, Tencent keys, ...). It contributes nothing to
    # ALL_FORBIDDEN_DYNAMO_WRITERS: src/config.py holds no DynamoDB access at
    # all (the module docstring, if any, and every function in it only reads
    # env vars and calls SSM's get_parameter).
    "src.config",
    # Task 10 (approval workflows): src/api/routers/workflows.py reaches
    # src.core.workflows for CRUD/reorder plus the TRIGGER_REQUEST_CREATED
    # constant, mirroring src/api/routers/policies.py's shape over
    # src.core.policies exactly. Allowlisted at MODULE level here (coarse) and
    # pinned at SYMBOL level by the origin-scoped successor guard
    # test_workflows_router_calls_exactly_its_allowed_core_entry_points below
    # (fine) -- the same pairing create_request and _KEY_STORE_ALLOWED_CORE_NAMES
    # already got. `evaluate`, the pure decision function in that same module,
    # is deliberately NOT reachable -- see its addition to
    # FORBIDDEN_DECISION_SYMBOLS above and its deliberate absence from
    # _WORKFLOWS_ROUTER_ALLOWED_CORE_NAMES: the two guards are complementary.
    "src.core.workflows",
    # Task 11 (agent-access): src/api/mcp_agent_tools.py's three agent MCP
    # tools (plus mcp_tools.py's get_request_status logical-expiry
    # read-repair) reach src.core.agent_grants (create_agent_request,
    # timeout_owner_confirmation, is_owner_confirmation_expired),
    # src.core.agent_scope_catalog (the read-only scope catalog for
    # list_agent_scopes), src.core.slack_identity
    # (resolve_slack_user_id, the same email->Slack-ID seam request_access's
    # create_request already uses internally), and
    # src.services.agent_confirmation_delivery (send_owner_confirmation_dm).
    # All four allowlisted at MODULE level here (coarse) and pinned at SYMBOL
    # level by test_mcp_agent_tools_calls_exactly_its_allowed_core_entry_points
    # below (fine) -- the same pairing create_request/admin_actions/key_store
    # already got. owner_decision/admin_decision (the Slack-click-only
    # transitions) are deliberately NOT reachable from src/api/ -- Task 11's
    # tools only ever CREATE or READ an agent request, never decide one.
    "src.core.agent_grants",
    "src.core.agent_scope_catalog",
    "src.core.slack_identity",
    "src.services.agent_confirmation_delivery",
    # Task 18: get_agent_session_credentials' token-family tombstone
    # pre-invoke guard -- src.services.tombstones.is_token_family_tombstoned
    # is a read-only existence check the vending worker itself cannot perform
    # (it has no notion of an OAuth session family; only this
    # already-authenticated API layer knows principal.session_id). Allowlisted
    # at MODULE level here (coarse) and pinned at SYMBOL level by
    # test_mcp_agent_tools_calls_exactly_its_allowed_core_entry_points below
    # (fine), same pairing as every other Task 11/18 entry above. Contributes
    # nothing to ALL_FORBIDDEN_DYNAMO_WRITERS: the only DynamoDB call this
    # module makes is a GetItem (existence check), never a write.
    "src.services.tombstones",
    # Task 4 (release engineering, design 4.5): src/api/handler.py declares a
    # module-level MANIFEST via src.core.manifest.EntrypointManifest. This
    # module is a pure, frozen dataclass plus a validator that checks flag
    # names against src.core.flags.FLAGS -- no DynamoDB, no boto3, no
    # network, no credential, no decision function of any kind (mirrors the
    # src.core.github_requests rationale above: it can only ever narrow what
    # this Lambda declares it needs, never widen what it can do). Contributes
    # nothing to ALL_FORBIDDEN_DYNAMO_WRITERS.
    "src.core.manifest",
    # Task 6 (release engineering, design 4.3): src/api/handler.py dispatches
    # the readiness action via src.core.readiness.readiness, exactly where
    # keep_warm would be if this Lambda handled it. This module is READ-ONLY
    # by construction: every DynamoDB call it can reach is
    # PolicyAuthorityStore.exists (a GetItem with ProjectionExpression on the
    # key attribute alone, never a value read), and it performs no write, no
    # decision, and no widening of what this Lambda can do -- it can only
    # ever report that this VERSION is not yet ready to serve traffic.
    # Nothing invokes it in production yet; Plan 3's pre-traffic hook is its
    # first caller.
    "src.core.readiness",
    # Its only side effects are an audit.emit and a Lambda invoke of the revoke
    # Lambda; it calls no writer by name, and the cooldown decision lives in core.
    "src.core.account_sync",
    # Plan 2 Task 7 (ruling 17): the sandbox lease read/request helpers, by FILE. The api reaches the
    # lease table only through these (it never imports the store, the gate, the work queue or ISB).
    # Every write the module makes is a conditional store call made by a named function, so it lands on
    # no forbidden-writer list; the symbol sets each api file may reach are pinned by
    # test_sandbox_surfaces_reach_exactly_their_allowed_leases_symbols.
    "src.core.sandbox.leases",
    # Plan 2 Task 5a (ruling R5-1): src/api/handler.py, and only it, registers the sandbox work queue's
    # enqueue function with the hook core reads (core.grants' pool-row revoke, core.approvals' finalize
    # recheck). work.py's only side effect is an SQS SendMessage; it holds no DynamoDB access and no decision.
    # work_hook is the seam: it never imports work.py. The route modules still never import either.
    "src.core.sandbox.work",
    "src.core.sandbox.work_hook",
)


# Only OAuth configuration reads the active broker. Only its callback may
# complete a pending SSM verification. Keep administrative writes out of API.
_IDENTITY_IMPORTS = {
    API_DIR / "oauth" / "config.py": {"src.security.identity_console.active_broker"},
    API_DIR / "routers" / "oauth.py": {
        "src.security.identity_console.TEST_PREFIX",
        "src.security.identity_console.finish_test",
    },
}


def test_identity_imports_are_restricted_to_their_oauth_callers():
    for path, symbols in _IDENTITY_IMPORTS.items():
        for symbol in symbols:
            source = f"from src.security.identity_console import {symbol.split('.')[-1]}"
            assert not _module_allowlist_offenders([(path, source)])
            for other in (*_IDENTITY_IMPORTS, API_DIR / "auth.py"):
                if other != path:
                    assert _module_allowlist_offenders([(other, source)])
        for source in ("from src.security.identity_console import _save", "import src.security.identity_console"):
            assert _module_allowlist_offenders([(path, source)])


def _module_allowlist_offenders(sources=None) -> list[str]:
    """Every ``src.*`` import in ``sources`` that is not on the allowlist.

    A RELATIVE import (``from ...services.providers import get_provider``,
    ``node.level > 0``) is reported as ``module.startswith("src.")`` being
    false -- since :func:`_imports`/:func:`_module_name` render it with
    leading dots (``"...services.providers"``), never as bare
    ``"src.services.providers"``. Silently ``continue``-ing past anything not
    starting with ``"src."`` would let a relative import skip this allowlist
    entirely (an actual gap found in adversarial review): a package-relative
    import of a forbidden module would never start with the literal string
    ``"src."`` and would sail through unflagged. So a relative import into
    ANY parent package is instead always reported as an offender outright --
    nothing in this API layer currently needs one (every import in the real
    tree is absolute), and a relative import is exactly the kind of
    non-obvious spelling that should get review scrutiny rather than a free
    pass through a prefix check tuned for the absolute form.

    A STAR IMPORT (``from src.services.dynamo import *``) is likewise always
    reported outright, rather than evaluated against the allowlist by prefix.
    ``_imports`` renders it as ``"src.services.dynamo.*"``, which itself
    STARTS WITH the allowed prefix ``"src.services.dynamo"`` -- so a plain
    prefix check would silently accept it, and every symbol the star-import
    actually binds (``dynamo.py`` has no ``__all__``, so ``*`` really does
    export every public name, including every writer) becomes a bare,
    unqualified call (``put_audit_event({})``) with no ``Attribute`` node and
    no `from X import <forbidden name>` node for any other guard in this file
    to match against. This was a live, unguarded write found by adversarial
    review, not a hypothetical: nothing in the real ``src/api/`` tree uses a
    star import today (verified), so rejecting the form outright costs
    nothing and closes the whole class rather than special-casing the one
    module it was demonstrated against.

    This star-import check runs BEFORE the ``src.`` prefix filter (same
    ordering as the relative-import check above it), so it is deliberately
    broader than "no star import from an allowed src.* module": it also
    rejects a star import from a THIRD-PARTY package (``from fastapi import
    *``) or any other non-``src`` module. Zero false positives against the
    real tree today (no star import of any kind exists anywhere in
    ``src/api/``), and this is the same "reject the whole non-obvious
    spelling outright" stance already taken for relative imports -- not an
    accidental widening.

    ``sources`` defaults to the real ``src/api/`` tree; a caller may pass a
    synthetic list instead -- see ``_write_or_scan_offenders`` for why.
    """
    offenders = []
    for path, text in sources if sources is not None else _sources():
        for module, lineno in _imports(text):
            if module.startswith("."):
                offenders.append(f"{path}:{lineno}: relative import {module!r}")
                continue
            if module.endswith(".*"):
                offenders.append(f"{path}:{lineno}: star import {module!r}")
                continue
            if not module.startswith("src."):
                continue
            if module == _WORK_MODULE and path == HANDLER_PATH:
                continue  # R5-1: the composition root registers work.enqueue with core's hook
            if module in _IDENTITY_IMPORTS.get(path, ()):
                continue
            if not any(module.startswith(prefix) for prefix in ALLOWED_MODULE_PREFIXES):
                offenders.append(f"{path}:{lineno}: imports {module!r}")
    return offenders


def test_api_imports_only_from_the_allowed_src_modules():
    """Every ``src.*`` import in the API layer is on the allowlist.

    This is deliberately a MODULE allowlist (coarse), paired with the
    symbol-level guards above (fine), PLUS relative-import and star-import
    rejection (see ``_module_allowlist_offenders``'s own docstring). The
    honest boundary, stated exactly rather than implied away (adversarial
    review found the previous wording -- "always caught" -- overclaimed
    this): this guard catches an unexpected MODULE PATH named in absolute
    ``from X import ...``/``import X`` form (e.g. a brand new
    ``src.services.providers`` or ``src.handlers`` import), any relative
    import, and any star import. It does NOT by itself catch a forbidden
    SYMBOL reached from inside an already-allowed module (e.g.
    ``validate_role_policy`` living in the allowed ``src.services.revocation``)
    -- that is what the symbol-level guards above
    (``test_api_never_imports_policy_decision_functions`` et al., including
    their module-object-alias, bare-dotted-import, and bounded-rebind-chain
    coverage via ``_module_object_offenders``) are for.

    A DIRECT-WRITE helper newly added to any allowlisted module (not only
    ``dynamo.py``) IS closed, via ``_writers_across_allowed_modules`` folding
    into ``ALL_FORBIDDEN_DYNAMO_WRITERS`` -- this was previously an
    acknowledged-but-unclosed gap; adversarial review pointed out the same
    AST body-scan mechanism generalizes with no dynamo-specific assumption,
    so it now does. What remains genuinely unclosed: a writer or decision
    function reached only via ``getattr``-based dynamic dispatch
    (``getattr(_dyn, "put_" + "audit_event")(...)``), via
    ``importlib.import_module(...)``, or a WRAPPER function that merely
    calls an existing writer/decision function by name rather than a write
    API directly (no call-graph closure here -- see
    ``_writers_from_module_source``'s docstring) -- acknowledged limits of
    static analysis, not guarantees this test makes.
    """
    offenders = _module_allowlist_offenders()
    assert offenders == [], "src/api/ imported a src.* module outside the read-only allowlist:\n" + "\n".join(offenders)


_NAIVE_DATETIME_PATTERN = re.compile(r"datetime\.now\(\s*\)|utcnow\(")


def test_no_naive_datetime_construction_in_the_api_layer():
    """All timestamps are ISO-8601 UTC (Global Constraints).

    ``datetime.now(timezone.utc)`` -- the pattern actually used throughout
    src/core and src/services -- does NOT match: the empty-parens branch
    requires no arguments at all. Verified directly:
    ``_NAIVE_DATETIME_PATTERN.search("datetime.now(timezone.utc)")`` is
    ``None``.
    """
    offenders = []
    for path, text in _sources():
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _NAIVE_DATETIME_PATTERN.search(line):
                offenders.append(f"{path}:{lineno}: {line.strip()!r}")
    assert offenders == [], "naive datetime construction found:\n" + "\n".join(offenders)


def test_every_router_module_is_registered_in_the_app():
    app_source = (API_DIR / "app.py").read_text()
    router_modules = sorted(p.stem for p in (API_DIR / "routers").glob("*.py") if p.stem != "__init__")
    assert router_modules, "expected at least one router module to exist"
    for module in router_modules:
        if module in DELIBERATELY_UNMOUNTED_ROUTERS:
            continue
        assert f"{module}.router" in app_source, f"{module} router is not included in app.py"


DELIBERATELY_UNMOUNTED_ROUTERS = frozenset({"oauth"})


def test_the_deliberately_unmounted_list_is_not_a_silent_escape_hatch():
    """Every name on that list must be unmounted ON PURPOSE and provably so.

    Without this, adding a router to DELIBERATELY_UNMOUNTED_ROUTERS would be
    an unreviewed way to skip the registration guard entirely.
    """
    app_source = (API_DIR / "app.py").read_text()
    for module in DELIBERATELY_UNMOUNTED_ROUTERS:
        assert f"{module}.router" not in app_source, f"{module} is listed as unmounted but app.py still includes it"
        assert (API_DIR / "routers" / f"{module}.py").exists(), (
            f"{module} is listed as unmounted but no such router module exists"
        )


def test_write_or_scan_detector_catches_a_synthetic_scan_call():
    synthetic = [(pathlib.Path("synthetic.py"), "def h():\n    return table.scan(Limit=10)\n")]
    offenders = _write_or_scan_offenders(synthetic)
    assert any("synthetic.py" in o and ".scan(" in o for o in offenders), (
        f"expected a .scan( offender in synthetic.py, got: {offenders}"
    )


def test_write_or_scan_detector_catches_transact_write_items_and_batch_writer():
    """The two write APIs adversarial review found missing from the original
    forbidden-call list -- both real DynamoDB write operations."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "def h():\n"
            "    tbl.transact_write_items(TransactItems=[])\n"
            "    with tbl.batch_writer() as bw:\n"
            "        pass\n",
        )
    ]
    offenders = _write_or_scan_offenders(synthetic)
    assert any(".transact_write_items(" in o for o in offenders), offenders
    assert any(".batch_writer(" in o for o in offenders), offenders


def test_write_or_scan_detector_catches_partiql_insert():
    """THE critical evasion a third round of adversarial review found: a raw
    boto3 client (outside the src.* allowlist's jurisdiction entirely, since
    `import boto3` is a third-party import) issuing a PartiQL INSERT via
    execute_statement -- a real write that no other guard in this file could
    see (no Attribute matches a forbidden symbol name; the module allowlist
    only filters src.*)."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "import boto3\n"
            "_ddb = boto3.client('dynamodb')\n"
            "def h():\n"
            "    _ddb.execute_statement(Statement='INSERT INTO \"T\" VALUE {}')\n",
        )
    ]
    offenders = _write_or_scan_offenders(synthetic)
    assert any(".execute_statement(" in o for o in offenders), offenders


def test_write_or_scan_detector_catches_partiql_select_as_the_scan_half():
    """The SAME execute_statement call name also carries a keyless PartiQL
    SELECT, which is a full-table scan -- there is no separate "PartiQL scan"
    method, so this proves the single substring closes BOTH halves of the
    Global Constraint (no writes, no scans) for the PartiQL API family, not
    only the write half."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "import boto3\n"
            "_ddb = boto3.client('dynamodb')\n"
            "def h():\n"
            "    return _ddb.execute_statement(Statement='SELECT * FROM \"T\"')\n",
        )
    ]
    offenders = _write_or_scan_offenders(synthetic)
    assert any(".execute_statement(" in o for o in offenders), offenders


def test_write_or_scan_detector_catches_partiql_batch_and_transaction_variants():
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "def h():\n"
            "    _ddb.batch_execute_statement(Statements=[])\n"
            "    _ddb.execute_transaction(TransactStatements=[])\n",
        )
    ]
    offenders = _write_or_scan_offenders(synthetic)
    assert any(".batch_execute_statement(" in o for o in offenders), offenders
    assert any(".execute_transaction(" in o for o in offenders), offenders


def test_write_or_scan_detector_reports_every_violation_line_not_just_the_first():
    """Regression for the original _write_or_scan_offenders, which used
    next(...) and silently reported only the FIRST matching line in a file
    with multiple violations."""
    synthetic = [(pathlib.Path("synthetic.py"), "def h():\n    a.put_item(x)\n    b.put_item(y)\n")]
    offenders = _write_or_scan_offenders(synthetic)
    assert sum(1 for o in offenders if ".put_item(" in o) == 2, offenders


def test_write_or_scan_detector_ignores_clean_source():
    synthetic = [(pathlib.Path("synthetic.py"), "def h():\n    return {'ok': True}\n")]
    assert _write_or_scan_offenders(synthetic) == []


def test_slack_surface_detector_catches_a_synthetic_handlers_import():
    synthetic = [(pathlib.Path("synthetic.py"), "from src.handlers import options\n")]
    offenders = _module_root_offenders(("src.handlers", "src.app", "src.app_revoke"), synthetic)
    assert any("src.handlers.options" in o for o in offenders), offenders


def test_slack_surface_detector_does_not_trip_on_src_api_app_import():
    """Regression guard for the specific near-miss: ``src.api.app`` shares the
    trailing segment ``app`` with the forbidden ``src.app``, but is a
    different, legal module (this is exactly what ``handler.py`` imports).
    Calls the real ``_module_root_offenders`` the guard-test uses, not a
    hand-rolled copy of its matching logic.
    """
    synthetic = [(pathlib.Path("synthetic.py"), "from src.api.app import app\n")]
    offenders = _module_root_offenders(("src.handlers", "src.app", "src.app_revoke"), synthetic)
    assert offenders == []


def test_decision_symbol_detector_catches_a_synthetic_import():
    synthetic = [(pathlib.Path("synthetic.py"), "from src.services.revocation import validate_role_policy\n")]
    offenders = _find_forbidden_imports(FORBIDDEN_DECISION_SYMBOLS, sources=synthetic)
    assert any("validate_role_policy" in o for o in offenders), offenders


def test_decision_symbol_detector_does_not_trip_on_the_accepted_constant_import():
    """Accepted Shape 1's sibling: SUPPORTED_CLOUD_PROVIDERS from the same
    module as validate_role_policy is a shared constant, not a decision."""
    offenders = _find_forbidden_imports(
        FORBIDDEN_DECISION_SYMBOLS,
        sources=[
            (pathlib.Path("synthetic.py"), "from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS\n"),
        ],
    )
    assert offenders == []


def test_module_object_detector_catches_dynamo_alias_write():
    """THE critical evasion adversarial review found: a module-object import
    of src.services.dynamo followed by an attribute call to a writer function
    never appears as a direct `from X import <writer>`, so the original
    _find_forbidden_imports (text-import-name matching only) could not see
    it. _module_object_offenders resolves the alias back to its origin."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "from src.services import dynamo as _dyn\ndef h():\n    _dyn.put_audit_event({})\n",
        )
    ]
    offenders = _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic)
    assert any("put_audit_event" in o for o in offenders), offenders


def test_module_object_detector_catches_revocation_alias_policy_call():
    """The same evasion shape against the decision-symbol list: `import
    src.services.revocation as _r; _r.validate_role_policy(...)`."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "import src.services.revocation as _r\ndef h():\n    _r.validate_role_policy({}, 'x', 'y')\n",
        )
    ]
    offenders = _module_object_offenders(FORBIDDEN_DECISION_SYMBOLS, synthetic)
    assert any("validate_role_policy" in o for o in offenders), offenders


def test_module_object_detector_does_not_trip_on_an_allowed_attribute():
    """A module-object alias calling something that is NOT a forbidden name
    (e.g. the real get_accounts_by_provider reader) must not be flagged --
    otherwise every module-object import at all would become unusable."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "from src.services import dynamo as _dyn\ndef h():\n    return _dyn.get_accounts_by_provider('tencent')\n",
        )
    ]
    assert _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic) == []


def test_module_object_detector_catches_a_bare_dotted_import_with_no_alias():
    """A SECOND round of adversarial review found the FIRST fix incomplete:
    `import src.services.dynamo as _dyn` was handled, but a bare
    `import src.services.dynamo` (no `as` at all) followed by the fully
    spelled-out `src.services.dynamo.put_audit_event(...)` parses as NESTED
    Attribute nodes (the receiver of the outer Attribute is itself an
    Attribute, not a Name), and the original _module_object_offenders
    required `isinstance(node.value, ast.Name)` -- so this shape sailed
    through silently, undetected by every other guard too (the module
    allowlist accepts `src.services.dynamo` as an allowed prefix). Fixed by
    _attribute_root_name walking the chain down to its root Name."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "import src.services.dynamo\ndef h():\n    src.services.dynamo.put_audit_event({})\n",
        )
    ]
    offenders = _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic)
    assert any("put_audit_event" in o for o in offenders), offenders


def test_module_object_detector_bare_dotted_import_does_not_trip_on_allowed_attribute():
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "import src.services.dynamo\n"
            "def h():\n    return src.services.dynamo.get_accounts_by_provider('tencent')\n",
        )
    ]
    assert _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic) == []


def test_dynamo_writers_from_source_discovers_known_real_writers():
    """Sanity check on the AST-derived writer set: three known real writers
    from the hand-maintained floor must actually be discovered by walking the
    real src/services/dynamo.py, so the two lists are not talking past each
    other. (Not a full superset check -- just that the AST walk itself works
    on the real file, for at least a representative sample of writers.)"""
    derived = _dynamo_writers_from_source()
    for name in ("put_audit_event", "save_access_request", "set_config_value"):
        assert name in derived, f"{name!r} not found by AST-derived writer scan: {sorted(derived)}"


def test_allowed_module_files_matches_the_allowlist():
    """ALLOWED_MODULE_FILES (used to close direct-write helpers across every
    allowlisted module, not just dynamo.py) must name exactly the same set of
    modules as ALLOWED_MODULE_PREFIXES, minus the "src.api." self-reference
    (the API layer's own files are not scanned for DynamoDB writers -- that
    is the OTHER guards' job). If a module is ever added to one list and not
    the other, this test catches the drift instead of one of the two
    mechanisms silently going stale."""
    prefix_modules = {p for p in ALLOWED_MODULE_PREFIXES if p != "src.api."}
    assert set(ALLOWED_MODULE_FILES) == prefix_modules


def test_writers_from_module_source_finds_a_direct_write_helper_in_synthetic_source():
    """The generalized scan (not dynamo.py-specific) against a synthetic
    module: a helper whose body calls .put_item( directly is discovered."""
    synthetic_source = (
        "def read_thing():\n    return table.get_item(Key={})\n\ndef write_thing():\n    table.put_item(Item={})\n"
    )
    writers = _writers_from_module_source(synthetic_source)
    assert writers == frozenset({"write_thing"})


def test_writers_across_allowed_modules_closes_a_new_writer_in_notifications():
    """Direct proof that the closure adversarial review asked for actually
    works: inject (in-memory, not on disk) a .put_item( call into a copy of
    notifications.py's source and confirm the union-of-modules scan finds it
    -- demonstrating the mechanism generalizes beyond dynamo.py, per the
    reviewer's own verification that _dynamo_writers_from_source's approach
    works unmodified against non-dynamo source."""
    notifications_source = ALLOWED_MODULE_FILES["src.services.notifications"].read_text()
    injected_source = notifications_source + ("\n\ndef _synthetic_injected_writer():\n    table.put_item(Item={})\n")
    baseline = _writers_from_module_source(notifications_source)
    with_injection = _writers_from_module_source(injected_source)
    assert "_synthetic_injected_writer" not in baseline
    assert "_synthetic_injected_writer" in with_injection


def test_module_object_detector_catches_a_writer_reached_through_a_non_dynamo_allowed_module():
    """End-to-end proof of the closure: a module-object alias of
    src.services.notifications (an allowed module) reaching a name that
    _writers_across_allowed_modules would discover as a direct writer IF
    that name existed in the real file is caught by the combined
    ALL_FORBIDDEN_DYNAMO_WRITERS set the same way a dynamo.py writer is --
    proven here against put_audit_event specifically to show the detection
    path is name-based and does not care which allowed module the alias
    claims to originate from (the existing, already-verified policy)."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "from src.services import notifications as _n\ndef h():\n    _n.put_audit_event({})\n",
        )
    ]
    offenders = _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic)
    assert any("put_audit_event" in o for o in offenders), offenders


def test_module_allowlist_detector_catches_a_synthetic_provider_import():
    synthetic = [(pathlib.Path("synthetic.py"), "from src.services.providers import get_provider\n")]
    offenders = _module_allowlist_offenders(synthetic)
    assert any("src.services.providers" in o for o in offenders), offenders


def test_module_allowlist_detector_accepts_the_real_allowed_imports():
    """The allowlist itself, replayed against real accepted imports (Accepted
    Shapes 1 and 2's supporting modules), never flags them."""
    synthetic = [
        (pathlib.Path("synthetic.py"), "from src.core import config as core_config\n"),
        (pathlib.Path("synthetic2.py"), "from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS\n"),
    ]
    assert _module_allowlist_offenders(synthetic) == []


def test_module_allowlist_detector_catches_a_relative_import():
    """The other evasion adversarial review found: a relative import
    (``from ...services.providers import get_provider``) renders with
    leading dots and never starts with the literal string "src.", so a naive
    ``if not module.startswith("src."): continue`` would silently skip it
    rather than flag it. Nothing in the real tree uses one; this proves the
    guard does not create a free pass for the shape if one appeared."""
    synthetic = [(pathlib.Path("synthetic.py"), "from ...services.providers import get_provider\n")]
    offenders = _module_allowlist_offenders(synthetic)
    assert any("relative import" in o for o in offenders), offenders


def test_imports_helper_reports_a_relative_import_with_dots_preserved():
    """Direct unit check on the primitive _module_allowlist_offenders and
    _module_root_offenders both depend on: a relative ImportFrom must resolve
    to a dotted-prefixed module string, not silently drop its level."""
    text = "from ..handlers import options\n"
    module, lineno = _imports(text)[0]
    assert module == "..handlers.options", module


def test_module_allowlist_detector_catches_a_star_import():
    """THE critical evasion the second round of adversarial review found: a
    star import (`from src.services.dynamo import *`) renders as
    "src.services.dynamo.*", which itself STARTS WITH the allowed prefix
    "src.services.dynamo" -- so a plain prefix check would silently accept
    it, and dynamo.py has no __all__, so every name it defines (every
    writer included) becomes callable bare (`put_audit_event({})`) with no
    Attribute node for any other guard to match. Verified failing before the
    fix, passing after."""
    synthetic = [
        (pathlib.Path("synthetic.py"), "from src.services.dynamo import *\ndef h():\n    put_audit_event({})\n")
    ]
    offenders = _module_allowlist_offenders(synthetic)
    assert any("star import" in o for o in offenders), offenders


def test_module_allowlist_detector_does_not_trip_on_a_normal_named_import():
    """Regression: the star-import check must key on the literal ``*`` alias,
    not accidentally flag a normal named import whose name happens to end in
    something matched carelessly."""
    synthetic = [(pathlib.Path("synthetic.py"), "from src.services.dynamo import get_accounts_by_provider\n")]
    assert _module_allowlist_offenders(synthetic) == []


def test_module_object_detector_catches_an_assignment_rebind_of_an_import():
    """THE Important evasion the second round of adversarial review found:
    `from src.services import dynamo; _d = dynamo; _d.put_audit_event({})`.
    `_d` is bound by a plain assignment, not an import statement, so the
    original _imported_bindings-only lookup in _module_object_offenders
    never recorded it. _with_simple_rebinds extends the binding table with
    exactly this pattern (bounded, not general dataflow)."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "from src.services import dynamo\n_d = dynamo\ndef h():\n    _d.put_audit_event({})\n",
        )
    ]
    offenders = _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic)
    assert any("put_audit_event" in o for o in offenders), offenders


def test_module_object_detector_follows_a_two_hop_rebind_chain():
    """A second rebind of an already-rebound name (`_d2 = _d`) must also
    resolve, proving the fixed-point loop in _with_simple_rebinds actually
    iterates rather than only handling a single hop."""
    synthetic = [
        (
            pathlib.Path("synthetic.py"),
            "from src.services import dynamo\n_d = dynamo\n_d2 = _d\ndef h():\n    _d2.put_audit_event({})\n",
        )
    ]
    offenders = _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic)
    assert any("put_audit_event" in o for o in offenders), offenders


def test_module_object_detector_rebind_does_not_trip_on_an_unrelated_assignment():
    """A plain `x = y` where `y` is NOT an import-bound name must not be
    treated as a rebind of anything -- otherwise _with_simple_rebinds would
    need to explain why an ordinary local variable assignment is suspicious,
    which it is not."""
    synthetic = [(pathlib.Path("synthetic.py"), "def h():\n    y = 5\n    x = y\n    return x.put_audit_event\n")]
    assert _module_object_offenders(ALL_FORBIDDEN_DYNAMO_WRITERS, synthetic) == []


def test_with_simple_rebinds_terminates_on_a_direct_self_reference():
    """A pathological `x = x` (rebinding a name to itself, which is not an
    import-bound source and not a real evasion) must not spin: the
    fixed-point loop's `changed` flag only trips on an actual VALUE change,
    so this converges in the first iteration."""
    text = "x = x\n"
    result = _with_simple_rebinds(text, {})
    assert result == {}


# The EXACT symbol set src/api/handler.py may reach from src.security.request_budget.
# The caller budget is installed at the API entrypoint and nothing else in src/api/
# may import it, so this pin is the only route for the budget into the API layer.
_HANDLER_ALLOWED_REQUEST_BUDGET_NAMES = {"API_CALLER_CAP_SECONDS", "caller_budget_from_context"}


def test_handler_reaches_exactly_its_allowed_request_budget_symbols():
    text = (API_DIR / "handler.py").read_text()
    reached = _names_reached_from_origin_module(text, "src.security.request_budget")
    assert reached == _HANDLER_ALLOWED_REQUEST_BUDGET_NAMES
