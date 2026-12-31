import json
import os
import sys
from unittest.mock import patch

import pytest

os.environ["AZURE_TENANT_IDS"] = json.dumps(
    {
        "azure-primary": "10000000-0000-4000-8000-000000000001",
        "azure-dev": "10000000-0000-4000-8000-000000000002",
        "azure-research": "10000000-0000-4000-8000-000000000003",
    }
)
os.environ["AZURE_SOURCE_DOMAINS"] = "acme.example"
os.environ["GITHUB_TEAM_ORGANIZATION_ID"] = "10000001"
_TEAM_NAMES = {
    80000001: "example group 01",
    80000002: "example group 02",
    80000003: "example group 03",
    80000004: "Managed Teams",
    80000005: "Example Group 05",
    80000006: "Example Group 06",
    80000007: "Example Group 07",
    80000008: "Example Group 08",
    80000009: "Example Group 09",
    80000010: "Example Group 10",
    80000011: "Compliance",
    80000012: "EXAMPLE GROUP 12",
    80000013: "example group 13",
    80000014: "Example Group 14",
    80000015: "Example Group 15",
    80000016: "Example Group 16",
    80000017: "Example Group 17",
    80000018: "Example Group 18",
    80000019: "Example Group 19",
    80000020: "Example Group 20",
    80000021: "Example Group 21",
    80000022: "Example Group 22",
    80000023: "Example Group 23",
    80000024: "Example Group 24",
    80000025: "Research",
    80000026: "Example Group 26",
    80000027: "Example Group 27",
    80000028: "Example Group 28",
    80000029: "Example Group 29",
    80000030: "EXAMPLE GROUP 30",
    80000031: "Example Group 31",
    80000032: "Example Group 32",
    80000033: "Example Group 33",
    80000034: "org-owner",
    80000035: "GH-Admins",
}
os.environ["GITHUB_BLOCKED_TEAM_IDS"] = ",".join(map(str, _TEAM_NAMES))
os.environ["GITHUB_BLOCKED_TEAM_NAMES"] = json.dumps(_TEAM_NAMES)
os.environ["GITHUB_BLOCKED_TEAM_NAME_RULES"] = json.dumps(
    {"names": ["gh-admins", "managed teams"], "slugs": ["gh-admins", "managed-teams"], "prefixes": ["team-"]}
)
os.environ["JIT_PROVIDERS"] = "aws,tencent,alicloud"
os.environ["SLACK_BOT_TOKEN"] = "xoxb-test-token"
os.environ["SLACK_SIGNING_SECRET"] = "test-signing-secret"
os.environ["TENCENTCLOUD_SECRET_ID"] = "test-secret-id"
os.environ["TENCENTCLOUD_SECRET_KEY"] = "test-secret-key"
os.environ["TENCENT_ZONE_ID"] = "test-zone-id"
os.environ["ACCOUNTS_TABLE"] = "test-accounts"
os.environ["ACCESS_REQUESTS_TABLE"] = "test-access-requests"
os.environ["CONFIG_TABLE"] = "test-config"
os.environ["AUDIT_LOG_TABLE"] = "test-audit-log"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["ALICLOUD_ACCESS_KEY_ID"] = "test-alicloud-key-id"
os.environ["ALICLOUD_ACCESS_KEY_SECRET"] = "test-alicloud-key-secret"
os.environ["ALICLOUD_DIRECTORY_ID"] = "d-test123"
_OCI_PLACEHOLDER = (
    '{"tenancy_ocid": "test-placeholder", "user_ocid": "test-placeholder", "fingerprint": "test-placeholder",'
    ' "private_key": "test-placeholder", "domain_url": "https://identity.example.invalid"}'
)
os.environ["OCI_TENANCY_DEFAULT"] = _OCI_PLACEHOLDER
os.environ["OCI_TENANCY_TEST"] = _OCI_PLACEHOLDER


@pytest.fixture
def anyio_backend():
    """Required by @pytest.mark.anyio (tests/api/test_mcp_request_access.py
    exercises MCP tools through the SDK's in-memory Client, which is async).
    Function-scoped default is fine; nothing here needs cross-test asyncio
    backend parametrization."""
    return "asyncio"


@pytest.fixture(autouse=True)
def _stub_audit_put():
    """Keep audit emission off real DynamoDB for every test.

    The lifecycle now emits an audit row from approve/deny/grant/revoke/expiry.
    ``core.audit.emit`` swallows write failures, so an unstubbed suite would not
    *fail* -- it would silently pay a boto3 credential lookup plus retry backoff
    on every lifecycle test. The stub is on the durable write, NOT on ``emit``,
    so emit's own validation and coercion still run in every test that reaches
    it. Tests that need to observe writes patch ``put_audit_event`` themselves,
    which overrides this fixture for their duration.

    Patched on ``src.core.audit`` because that module binds the name at import
    (``from src.services.dynamo import put_audit_event``); patching the dynamo
    module would not intercept the already-bound reference.
    """
    with patch("src.core.audit.put_audit_event"):
        yield


@pytest.fixture(autouse=True)
def _stub_notification_account_read():
    """Keep the duration line of Slack summaries off real DynamoDB; tests of that line patch it themselves."""
    with patch("src.services.notifications._read_account", return_value=None):
        yield


@pytest.fixture(autouse=True)
def _stub_role_policy_read():
    """Default every test's ordered-ruleset document to OPEN, on the DynamoDB
    read seam -- so every eligibility decision in the suite defaults to "no
    rule matches, default_action=allow" rather than paying a real boto3
    credential lookup and failing on ``NoCredentialsError``, an environment
    artifact, not a behavior change.

    ``core.policies.check_eligibility``/``is_eligible``/
    ``eligible_permissions`` all resolve through ``core.policies.
    evaluate_request``, which reads the ordered-ruleset document
    (``policy_id == "ruleset"``) via ``dynamo.get_role_policy_item`` and,
    fail-closed, RAISES when that read returns ``None`` (spec: "run the
    migration"). A blanket ``return_value=None`` would therefore turn every
    eligibility call in the suite into a crash instead of an open-by-default
    answer. The stub discriminates by key instead -- a ``side_effect`` that
    answers a permissive ruleset document (no rules, ``default_action:
    "allow"``, matching what the Task 8 migration writes for a deployment
    with no pre-existing policy rows) for ``"ruleset"`` and ``None`` for
    every other key.

    Stubbed on the DYNAMO call, not on ``core.policies.get_ruleset``: all of
    ``core.policies``' real document-walk and fail-closed logic still
    executes in every test that reaches it. Tests that need a specific
    ruleset patch ``src.core.policies.get_ruleset`` directly, which overrides
    this fixture for their duration.

    Also stubs ``scan_role_policy_items`` -> ``[]``: nothing in the surviving
    engine calls it (Task 7 deleted the bulk per-row index that used to), but
    it is kept stubbed so a future caller does not silently pay a real scan
    in the test suite the moment it starts using it. Tests that need it patch
    ``src.core.policy_store.dynamo.scan_role_policy_items`` themselves, which
    overrides this fixture for their duration.
    """
    open_ruleset = {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "allow",
        "rules": [],
    }

    def _get_role_policy_item(policy_id):
        return dict(open_ruleset) if policy_id == "ruleset" else None

    with (
        patch("src.core.policy_store.dynamo.get_role_policy_item", side_effect=_get_role_policy_item),
        patch("src.core.policy_store.dynamo.scan_role_policy_items", return_value=[]),
    ):
        yield


@pytest.fixture(autouse=True)
def _stub_scim_user_read():
    """Default every test's requester identity to a provisioned, active user
    with no groups, on the read seam.

    Finding 3 (2026-08-21 review) made the evaluation path resolve identity
    through ``_user_group_ids_strict``, which RAISES on a read exception
    rather than folding it into the ``None`` a missing/inactive user
    produces. Before that split, an unstubbed suite silently paid a real
    boto3 lookup, had it fail (no test credentials), folded the failure to
    ``None`` via the old lenient ``_user_group_ids``, and fell through to
    the open ``default_action`` -- the exact fail-open hole Finding 3
    closed. With that hole closed, every test that reaches
    ``check_eligibility``/``evaluate_request`` without stubbing this seam
    now raises ``NoCredentialsError`` instead of quietly resolving open.

    An active, group-less user is the faithful default: it is what
    "provisioned, in no groups" means, it permits under an open
    ``default_action`` (matching every affected test's actual, unrelated
    subject), and it denies under any group-scoped rule -- the same answers
    those tests were written against before Finding 3 existed to be
    concerned about. Tests that need a specific identity (or want to prove
    an unresolvable/failing one) patch ``src.core.policies.get_scim_user_by_email``
    themselves, which overrides this fixture for their duration.
    """
    with patch(
        "src.core.policies.get_scim_user_by_email",
        return_value={"active": True, "group_ids": []},
    ):
        yield


@pytest.fixture(autouse=True)
def _stub_pending_request_scan():
    """Default every test's pending-request read to EMPTY, on the read seam.

    Task 8 wired ``core.requests.pending_request_for_account`` (the
    duplicate-request guard) into BOTH ``core.requests.create_request`` and
    ``submission_delivery._resolve_submission_snapshot``, so the submission
    path now queries the ``by_status`` GSI. Tests that stub only that path's
    older collaborators (``get_account``, ``get_config_value``,
    ``begin_submission``) would otherwise pay a real boto3 credential lookup
    and fail on ``NoCredentialsError`` -- an environment artifact, not a
    behavior change. Exactly the shape, and the reason, of
    ``_stub_role_policy_read`` above.

    ``([], None)`` is not a convenient fiction: those tests mock persistence
    (``_FakeTable``, a patched ``begin_submission``), so no request row is
    ever actually written, and an empty page is what a real query against
    their tables would genuinely return. The stub is faithful.

    Patched on ``src.core.requests.query_requests_by_status`` -- the binding
    the lookup actually calls -- which covers BOTH enforcement sites at once,
    including the Slack seam, whose deferred
    ``from src.core.requests import pending_request_for_account`` resolves
    that same module global. All of ``pending_request_for_account``'s real
    matching, exclusion and page-walk logic still executes.

    This does default the guard to "nothing pending" suite-wide, so the real
    query is stubbed out EVERYWHERE by default -- ``tests/api/`` included,
    since this file sits at the ``tests/`` root and its autouse fixtures apply
    there too. The compensating real-query coverage is therefore exactly one
    place, and it is not optional:

        tests/test_dynamo.py::TestDuplicateGuardAgainstTheRealIndex

    which overrides this stub with the REAL ``query_requests_by_status`` and
    runs the lookup against a moto-backed ``by_status`` GSI. Do not delete it
    as redundant -- nothing else in the suite exercises the query itself. (The
    three moto-backed fallout files create only ``status-index``, not
    ``by_status``, so they cannot stand in for it.)

    What keeps the stub honest: the Task 8 tests patch this binding inside the
    test body (which overrides an autouse fixture for its duration), and the
    class named above covers the real query. A test that genuinely needs a
    pending row patches the binding itself.
    """
    with patch("src.core.requests.query_requests_by_status", return_value=([], None)):
        yield


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Default every test's AWS sandbox-pool lookup to "not a pool account".

    ``core.requests.create_request`` and ``begin_submission`` call
    ``core.sandbox_gate.require_sandbox_access_allowed`` for provider "aws",
    which does a consistent catalog read and, fail-closed, RAISES ``Transient``
    when that read fails. Every pre-existing aws request test mocks the older
    collaborators only, so unstubbed it would pay a real boto3 credential
    lookup and be refused -- an environment artifact, not a behavior change.
    Same shape as ``_stub_pending_request_scan`` above.

    Compensating coverage, not optional: tests/core/test_sandbox_gate.py and
    tests/handlers/test_sandbox_gate_budget.py override THIS fixture (same
    name, no-op body) and exercise the real function against fake catalog rows
    (the latter proves the gate read uses the bounded resource). The handler
    mapping tests (tests/handlers/test_sandbox_gate_handlers.py) mock
    ``begin_submission`` / the gate directly and do NOT cover the real lookup.
    A test that needs a pool account patches the binding itself, and any future
    caller of ``is_sandbox_pool_account`` is stubbed to False suite-wide unless
    its tests override this fixture too.
    """
    with patch("src.core.sandbox_gate.is_sandbox_pool_account", return_value=False):
        yield


@pytest.fixture(autouse=True)
def _default_sandbox_work_enqueuer():
    """Register an enqueuer that reports the work queue DISABLED, for every test (Plan 2 Task 5a).

    Core reaches the sandbox work queue only through ``core.sandbox.work_hook`` (it may never import
    ``work.py``), and an unregistered hook fails closed with ``RuntimeError``. Production registers
    ``work.enqueue`` at load in app.py, api/handler.py and app_revoke.py, and the queue is disabled until the
    flip, so "registered, disabled" is the faithful default: Plan 1's inline path. Importing one of those
    entrypoints in a test registers the real function process-wide, which is why every test starts from this
    and the previous value is restored afterwards. A test that wants a live queue registers its own fake;
    the "unregistered fails closed" tests clear the hook explicitly.
    """
    from src.core.sandbox import work_hook

    def _queue_disabled(action, payload, *, group):
        raise work_hook.QueueDisabled("The sandbox work queue is disabled in this test.")

    previous = work_hook.registered()
    work_hook.register(_queue_disabled, lambda: False)
    try:
        yield
    finally:
        work_hook.register(*previous)


@pytest.fixture(autouse=True)
def _stub_covering_grant_query():
    """Default every test's revoke-coverage read to EMPTY, on the read seam.

    src.app_revoke's scheduled path and grant_reconciliation's expiry now ask
    src.core.grant_coverage whether a later grant still covers the assignment
    before deleting it. Every pre-existing test of those paths patches the
    older collaborators only; unstubbed, they would issue a real Query (a live
    one on a machine with a resolvable AWS profile) and, because the check
    fails toward delete, still pass -- the exact silent-network trap
    _no_kill_switch_reads documents. Empty is faithful: those tests seed no
    second grant, so "nothing covers" is what a real query would answer.

    Compensating real-index coverage, not optional:
    tests/core/test_scheduled_revoke_coverage.py (moto, real by_status GSI) and
    tests/services/test_dynamo_requests_created_after.py. A test that needs a
    coverer patches this binding itself, which overrides this fixture.
    """
    with patch("src.core.grant_coverage.query_requests_by_status_created_after", return_value=([], None)):
        yield


@pytest.fixture(autouse=True)
def _stub_transient_sibling_query():
    """Default every test's transient-sibling index read to EMPTY.

    Retry-path tests that need an in-flight sibling patch this read seam
    directly; without the default, unrelated retry tests can reach DynamoDB.
    """
    with patch("src.core.grant_coverage.query_requests_by_status", return_value=([], None)):
        yield


@pytest.fixture(autouse=True)
def _stub_workflow_scan():
    """Default every test's workflows table to EMPTY, on the read seam.

    Task 7 wired ``core.workflows`` into
    ``submission_delivery._resolve_submission_snapshot``, so the submission
    path now scans the workflows table. Tests that stub only the older
    collaborators would otherwise pay a real boto3 credential lookup and fail
    on ``NoCredentialsError`` -- an environment artifact, not a behavior
    change. An empty table is the ships-dark default: the ladder's first rung
    is a no-op and every pre-Task-7 assertion stands unchanged.

    Also stubs ``get_workflow_item`` (single-item read, ``get_workflow_item``
    -> ``None``, i.e. "not found") for the same reason: ``core.workflows.
    get_workflow`` reaches this seam too, and until this fix any test driving
    a persisted ``workflow:`` mode through that path (rather than the scan)
    hit real boto3 and failed on ``NoCredentialsError`` instead of exercising
    the behavior under test.

    Stubbed on the DYNAMO calls, not on ``evaluate``/``list_workflows``/
    ``get_workflow``, so all of ``core.workflows``' real ordering and matching
    logic still executes in every test that reaches it.
    """
    with (
        patch("src.core.workflow_store.dynamo.scan_workflow_items", return_value=[]),
        patch("src.core.workflow_store.dynamo.get_workflow_item", return_value=None),
    ):
        yield


@pytest.fixture(autouse=True)
def _no_kill_switch_reads(request):
    """Default every test to "nothing is killed" WITHOUT a boto3 round trip.

    NOT an optimization. Task 5 wired ``src.core.flags._killed`` into the real
    DynamoDB-backed cache, so from that commit every ``is_enabled`` call in the
    suite attempts a credential lookup and a ``table.scan()``. It does not FAIL
    -- ``kill_switches.refresh`` swallows every exception and ``is_killed``
    then answers False -- which is precisely why this fixture cannot be added
    on a "if tests go red" trigger: measured before it existed, two flag
    modules alone emitted 35 ``kill_switches.refresh_failed`` ERROR lines, each
    one a real outbound AWS attempt from a unit test. On a developer machine
    with a resolvable profile those are live Scans against us-east-1, not
    failures.

    Patched on the seam in src.core.flags rather than on kill_switches.is_killed
    so a test that wants real cache behavior imports src.core.kill_switches and
    drives it directly (tests/core/test_kill_switches.py) without this fixture
    intercepting. Tests that need ``is_enabled`` itself to see a real kill
    declare the ``_real_kill_switch_seam`` fixture, which this checks for by
    name (tests/core/test_flags_kill_integration.py). ``request.fixturenames``
    is resolved before any fixture body runs, so the check does not depend on
    instantiation order.
    """
    if (
        "_real_kill_switch_seam" in request.fixturenames
        or "aws_gov_flag_state" in request.fixturenames
        or "oci_flag_state" in request.fixturenames
        or "azure_flag_state" in request.fixturenames
        or "gcp_flag_state" in request.fixturenames
        or "replace_flag_state" in request.fixturenames
        or "console_roles_flag_state" in request.fixturenames
        or "expiry_sweep_flag_state" in request.fixturenames
        or "expiry_sweep_auto_flag_state" in request.fixturenames
    ):
        yield
        return
    with patch("src.core.flags._killed", return_value=False):
        yield


@pytest.fixture
def aws_gov_flag_state(request, monkeypatch):
    """Drive the registered GovCloud flag through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    Reset the kill-switch cache around each case so no cached state can leak.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "provider.aws_gov")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def console_roles_flag_state(request, monkeypatch):
    """Drive the registered console roles flag through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_CONSOLE_ROLES", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "console.roles")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def api_key_offboarding_flag_state(request, monkeypatch):
    """Drive the registered API-key offboarding flag through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_API_KEYS_REVOKE_ON_OFFBOARDING", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "api_keys.revoke_on_offboarding")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def oci_flag_state(request, monkeypatch):
    """Drive the registered Oracle Cloud flag through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_PROVIDER_OCI", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "provider.oci")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def gcp_flag_state(request, monkeypatch):
    """Drive the registered Google Cloud flag through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_PROVIDER_GCP", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "provider.gcp")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def replace_flag_state(request, monkeypatch):
    """Drive requests.replace_automated_pending through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_REQUESTS_REPLACE_AUTOMATED_PENDING", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "requests.replace_automated_pending")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def recent_identical_flag_state(request, monkeypatch):
    """Drive requests.refuse_recent_identical_grant through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_REQUESTS_REFUSE_RECENT_IDENTICAL_GRANT", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "requests.refuse_recent_identical_grant")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def expiry_sweep_flag_state(request, monkeypatch):
    """Drive revoke.expiry_sweep through its real rollout and kill readers.

    Parametrize indirectly with ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[request.param]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_SWEEP", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "revoke.expiry_sweep")
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def expiry_sweep_auto_flag_state(request, monkeypatch):
    """Drive revoke.expiry_sweep AND revoke.expiry_sweep_auto_revoke through their real readers.

    Parametrize indirectly with a ``(sweep, auto)`` pair, each ``on``, ``never_enabled`` or ``killed``.
    """
    from src.core import flags, kill_switches

    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    sweep, auto = request.param
    (sweep_rollout, sweep_killed), (auto_rollout, auto_killed) = states[sweep], states[auto]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_SWEEP", sweep_rollout)
    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_SWEEP_AUTO_REVOKE", auto_rollout)
    monkeypatch.setattr(
        flags,
        "_killed",
        lambda name: (
            (sweep_killed and name == "revoke.expiry_sweep")
            or (auto_killed and name == "revoke.expiry_sweep_auto_revoke")
        ),
    )
    yield request.param
    kill_switches.reset_cache()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    """Close any moto context opened by tests/support/web_assertions.py, before fixtures are torn down.

    A hook, not an autouse fixture: moto restores the AWS credential variables
    correctly only when mocks stop in reverse start order. The helpers' mocks
    start in the test body, inside any fixture-owned mock (``make_client``), and
    an autouse fixture would close them after it, leaving moto's fake keys set
    for the rest of the process.
    """
    support = sys.modules.get("tests.support.web_assertions")
    try:
        if support is not None:
            support.close_open_contexts()
    finally:
        # Fixture finalizers must run even when closing failed. No `return` in
        # here: it would swallow the closing error.
        result = yield
    return result


@pytest.fixture(autouse=True)
def _reset_boundary_caches():
    """Per-environment caches in the trusted boundary must not cross tests.

    Production builds these once per Lambda environment; in one pytest process
    that would carry a moto-bound or monkeypatched client from one test into
    the next. Cleared only if the module is already imported -- importing it
    here would change every test's import order.
    """
    _clear_boundary_caches()
    yield
    _clear_boundary_caches()


def _clear_boundary_caches():
    import sys

    # Only "never import the module" is guarded (the `is not None` checks
    # above/below); once a module IS in sys.modules, its attributes are
    # accessed directly, with no `hasattr`, so a rename of any of these
    # fails loudly (AttributeError) instead of silently skipping the reset.
    github_jit = sys.modules.get("src.handlers.github_jit")
    if github_jit is not None:
        github_jit._boundary_stores.cache_clear()
        github_jit._entitlement_store.cache_clear()
        github_jit._team_entitlement_store.cache_clear()
        github_jit._bounded_catalog_store.cache_clear()
        github_jit._bounded_entitlement_store.cache_clear()
        github_jit._email_surface_dynamodb.cache_clear()
        github_jit._email_surface_stores.cache_clear()
        github_jit._email_surface_entitlement_store.cache_clear()
        github_jit._email_surface_team_entitlement_store.cache_clear()

    boundary = sys.modules.get("src.app_identity_boundary")
    if boundary is not None:
        boundary._reset_warm_state()
    slack_client = sys.modules.get("src.services.slack_client")
    if slack_client is not None:
        slack_client.clear_bounded_gateway_invokes()
    grant_execution = sys.modules.get("src.services.grant_execution")
    if grant_execution is not None:
        grant_execution._client_cache.clear()


@pytest.fixture(autouse=True)
def _reset_provider_instances():
    from src.services.providers import reset_provider_instances

    reset_provider_instances()
    yield
    reset_provider_instances()


@pytest.fixture(autouse=True)
def _clear_secret_caches():
    from src.config import clear_secret_caches

    clear_secret_caches()
    yield
    clear_secret_caches()


@pytest.fixture
def moto_access_requests_table():
    """A moto access-requests table carrying the REAL ``by_status`` GSI
    (``infrastructure/terraform/dynamodb.tf``: hash ``status``, range
    ``created_at``, projection ALL) -- the index the revoke-coverage walk reads.

    ``reset_dynamodb()`` on entry AND exit: ``src.services.dynamo`` caches its
    boto3 resource, so without the reset a resource created by an earlier test
    points outside this mock (``NoCredentialsError`` under ``-k``/``-x``), and
    one created here would leak a dead moto endpoint into the next test. See
    tests/test_dynamo.py::TestDuplicateGuardAgainstTheRealIndex._use_the_real_query.
    """
    import boto3
    from moto import mock_aws

    from src.config import get_table_name
    from src.services.dynamo import reset_dynamodb

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=get_table_name("access_requests"),
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "by_status",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        reset_dynamodb()
        try:
            yield boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("access_requests"))
        finally:
            reset_dynamodb()


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "real_expiry_marks: run the real mark_expiry_failed / mark_expiry_status_alert (moto-backed tests)"
    )


@pytest.fixture(autouse=True)
def _stub_expiry_marks(request):
    """Never let a scheduled-expiry test reach the real once-per-expiry DynamoDB marks.

    ``_fire``-style tests drive run_scheduled_expiry, whose failure paths call these conditional writes; unstubbed they
    hit whatever AWS credentials the machine has. Opt out with ``@pytest.mark.real_expiry_marks`` or by using the
    ``moto_access_requests_table`` fixture (both want the real function against moto). A test that patches either name
    itself simply overrides this stub for its duration.
    """
    if request.node.get_closest_marker("real_expiry_marks") or "moto_access_requests_table" in request.fixturenames:
        yield
        return
    targets = [
        "src.services.dynamo.mark_expiry_failed",
        "src.services.dynamo.mark_expiry_status_alert",
        "src.app_revoke.mark_expiry_failed",
        "src.app_revoke.mark_expiry_status_alert",
    ]
    from contextlib import ExitStack

    with ExitStack() as stack:
        for target in targets:
            stack.enter_context(patch(target, return_value=True))
        yield


@pytest.fixture
def azure_flag_state(request, monkeypatch):
    """Drive the real flag reader with a (tenant, state) pair or a tenant-to-state mapping."""
    from src.core import flags, kill_switches
    from src.core.provider_catalog import get

    tenants = request.param.items() if isinstance(request.param, dict) else [request.param]
    killed_flags = set()
    kill_switches.reset_cache()
    for pid, state in tenants:
        entry = get(pid)
        assert entry.family == "azure"
        rollout = {"on": "true", "never_enabled": "false", "killed": "true"}[state]
        monkeypatch.setenv(f"FLAG_PROVIDER_{entry.key.upper()}", rollout)
        if state == "killed":
            killed_flags.add(entry.flag)
    monkeypatch.setattr(flags, "_killed", killed_flags.__contains__)
    yield request.param
    kill_switches.reset_cache()


@pytest.fixture
def stored_assignment_marks():
    """For approval tests that stub the request row's writes: stubs the two writes of the existing-assignment
    check as well. The check itself still runs, against the stand-in provider's ``has_direct_assignment``."""
    with (
        patch("src.services.direct_assignment.mark_direct_assignment_checked", return_value=True),
        patch("src.services.direct_assignment.release_direct_assignment_check"),
    ):
        yield
