"""Gate: Phase 5 builds on Phase 2-4 seams. Fail loudly with the expected name.

Phases 2-4 have landed since the Phase 5 plan was written, so this table is
reconciled against the SHIPPED code (src/core/, src/api/), not the plan's
original assumptions.

Renames from the plan's original REQUIRED table:
- create_request: `requester` -> `requester_email` (src/core/requests.py)
- approvals.approve / .deny: `approver` -> `approver_id` (src/core/approvals.py).
  Also gated here: approve_for_actor / deny_for_actor -- the RAISING wrappers
  that headless callers (the write API, and Phase 5's MCP tools) actually use.
  The raw approve/deny are Slack-shaped (report failure via a presenter and
  return None); they never raise NotFound/InvalidState, which Task 12's own
  test plan (test_invalid_state_becomes_tool_error_and_audits_failure) requires.
- audit.record_event -> audit.emit (src/core/audit.py); same param names,
  `action` is now positional-first instead of last.
- identity.slack_id_for_email -> slack_identity.resolve_slack_user_id
  (src/core/slack_identity.py, NOT src/core/identity.py); signature is
  `resolve_slack_user_id(email, *, client)` -- a Slack client is now required.
- src.core.grants.revoke, src.core.grants.list_active_grants,
  src.api.app.create_app, src.core.errors.* : unchanged from the plan.
"""

import importlib
import inspect

import pytest

REQUIRED = [
    (
        "src.core.requests",
        "create_request",
        ["requester_email", "provider", "account_id", "role", "justification", "source", "idempotency_token"],
    ),
    ("src.core.approvals", "approve", ["request_id", "approver_id", "source"]),
    ("src.core.approvals", "deny", ["request_id", "approver_id", "source"]),
    ("src.core.approvals", "approve_for_actor", ["request_id", "approver_id", "source"]),
    ("src.core.approvals", "deny_for_actor", ["request_id", "approver_id", "reason", "source"]),
    ("src.core.grants", "list_active_grants", []),
    ("src.core.grants", "revoke", ["request_id", "actor", "source"]),
    ("src.core.audit", "emit", ["actor", "actor_type", "action"]),
    ("src.core.slack_identity", "resolve_slack_user_id", ["email", "client"]),
    ("src.api.app", "create_app", []),
]


@pytest.mark.parametrize("module_name,func_name,params", REQUIRED)
def test_seam_exists_with_expected_parameters(module_name, func_name, params):
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        pytest.fail(f"Phase 5 requires {module_name}.{func_name}; module missing: {exc}")
    func = getattr(module, func_name, None)
    assert func is not None, f"Phase 5 requires {module_name}.{func_name}"
    signature = inspect.signature(func)
    missing = [p for p in params if p not in signature.parameters]
    assert not missing, f"{module_name}.{func_name} missing parameters {missing}: got {signature}"


def test_core_error_codes_available():
    errors = importlib.import_module("src.core.errors")
    for name in ("CoreError", "NotFound", "NotAuthorized", "InvalidState", "PolicyViolation"):
        cls = getattr(errors, name, None)
        assert cls is not None, f"Phase 5 requires src.core.errors.{name}"
        assert isinstance(cls.code, str) and cls.code


def test_the_oauth_bearer_branch_is_GONE_from_the_shared_dependency():
    """INVERTED by the 2026-09-05 web-boundary split, not deleted.

    This gate used to pin that ``authenticate_request`` branches on the
    ``mat_`` prefix before the key stores. That branch is now the thing that
    must NOT exist: a human OAuth token is read only by the trusted web
    ingress, and the general API is handed a signed assertion instead. Any
    fallback accepting a human bearer here would let a compromised general
    API replay a captured credential, which is precisely the capability the
    split removes.

    Kept as an inversion rather than removed so the guarantee stays pinned at
    this seam -- deleting the test would leave the branch free to come back
    silently, which is how the old shape would return.
    """
    auth = importlib.import_module("src.api.auth")
    assert not hasattr(auth, "OAUTH_TOKEN_PREFIX"), "the mat_ prefix constant is back -- so, probably, is the branch"
    source = inspect.getsource(auth.authenticate_request)
    assert "OAUTH_TOKEN_PREFIX" not in source
    assert "mat_" not in source
    # The machine branches are untouched and must stay reachable.
    assert "SCIM_KEY_PREFIX" in source
    assert "API_KEY_PREFIX" in source


def test_the_human_branch_is_an_assertion_checked_before_any_bearer():
    """Its replacement: the assertion path, and its ordering.

    Checked BEFORE the bearer branches so a request carrying both is resolved
    by the half that cannot be forged.
    """
    auth = importlib.import_module("src.api.auth")
    source = inspect.getsource(auth.authenticate_request)

    assert "_principal_from_web_assertion" in source
    assert source.index("_principal_from_web_assertion") < source.index("SCIM_KEY_PREFIX")
    assert source.index("_principal_from_web_assertion") < source.index("API_KEY_PREFIX")


def test_oauth_principal_factory_exists_with_live_scope_computation():
    principal_module = importlib.import_module("src.api.principal")
    factory = getattr(principal_module, "principal_from_oauth_token_record", None)
    assert factory is not None
    signature = inspect.signature(factory)
    assert "admin_emails" in signature.parameters, (
        "scopes must be computed from a passed-in admin list, not read inside "
        "the factory -- that is what makes them per-request rather than cached"
    )
    assert principal_module.OAUTH_ACTOR_TYPE == "oauth_user"
    assert principal_module.OAUTH_BASE_SCOPES == frozenset({"requests:create", "requests:read"})
