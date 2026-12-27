"""Heavy per-environment setup happens at PROVISIONED-CONCURRENCY INIT, not on a request.

2026-09-23 (findings.md): a first request in a boundary environment paid
whichever of SSM, KMS, slack_sdk, FastAPI/Mangum or GitHub-store construction
its own path touched -- an on-demand cold start's p50 was 4.8 s, and a first
SCIM call paid ~6 s -- because PC init only ran the module body. These tests
pin that ``_warm()`` builds the signer, the web signer, the gateway, the
OAuth handler, the SCIM handler and the decision stores, that nothing a
request touches builds any of THOSE again afterwards, that only a PC init
warms, and that a PC import has already loaded the ten modules ``_warm()``
imports for their import cost. They do NOT pin the Lambda client: fix round 1
reverted client caching (see ``_forward``'s comment), so each forward call
still builds its own fresh client, on purpose.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import src.app_identity_boundary as boundary
from src.handlers import github_jit

REPO_ROOT = Path(__file__).parents[2]

_ENV = {
    "AWS_REGION": "us-east-1",
    "SLACK_ASSERTION_KEY_ID": "alias/slack-assertion",
    "WEB_ASSERTION_KEY_ID": "alias/web-assertion",
    "PROTECTED_MESSAGES_TABLE": "gh-protected-messages",
    "POLICY_AUTHORITY_TABLE": "gh-policy",
    "EVIDENCE_REPLAY_TABLE": "gh-replay",
    "GITHUB_ORGANIZATION_ID": "4242",
    "GITHUB_CATALOG_TABLE": "gh-catalog",
    "GITHUB_AUTHORITY_TABLE": "gh-authority",
    "GITHUB_AUTHORITY_AUDIT_TABLE": "gh-authority-audit",
    "GITHUB_ENTITLEMENTS_TABLE": "gh-entitlements",
}


@pytest.fixture
def boundary_env(monkeypatch):
    for name, value in _ENV.items():
        monkeypatch.setenv(name, value)
    # The SSM read is the one network call; stand in for it at the seam every
    # getter already goes through.
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-warm", "SLACK_SIGNING_SECRET": "warm-secret"}
    )


def _forbid_aws_construction(monkeypatch):
    import boto3

    def _refuse(*args, **kwargs):
        raise AssertionError(f"built an AWS client on the request path after warm: {args!r}")

    monkeypatch.setattr(boto3, "client", _refuse)
    monkeypatch.setattr(boto3, "resource", _refuse)


def test_after_warm_no_cached_getter_rebuilds_an_aws_client(boundary_env, monkeypatch):
    """The cached getters (and ``github_jit``'s ``boundary_deps``/
    ``web_boundary_deps``) build nothing on a second call -- none of them,
    never mind a request handler, is exercised here. The Lambda client is
    NOT among them (fix round 1): each forward deliberately builds its own
    fresh client every time, so it is asserted separately, below, as the
    opposite property."""
    boundary._warm()
    _forbid_aws_construction(monkeypatch)

    boundary._get_signer()
    boundary._get_web_signer()
    boundary._get_gateway()
    boundary._get_oauth_handler()
    boundary._get_scim_handler()
    boundary._get_decision_stores()
    boundary._get_decision_stores(bounded=True)
    boundary._get_ack_verify_gateway()
    github_jit.boundary_deps()
    github_jit.web_boundary_deps()


def test_warm_is_idempotent_and_the_getters_return_what_it_built(boundary_env):
    boundary._warm()
    built = [
        boundary._get_signer(),
        boundary._get_web_signer(),
        boundary._get_gateway(),
        boundary._get_oauth_handler(),
        boundary._get_scim_handler(),
        boundary._get_decision_stores(),
        boundary._get_ack_verify_gateway(),
    ]

    boundary._warm()

    again = [
        boundary._get_signer(),
        boundary._get_web_signer(),
        boundary._get_gateway(),
        boundary._get_oauth_handler(),
        boundary._get_scim_handler(),
        boundary._get_decision_stores(),
        boundary._get_ack_verify_gateway(),
    ]
    assert all(a is b for a, b in zip(built, again, strict=True))


def test_each_forward_builds_its_own_fresh_lambda_client(boundary_env, monkeypatch):
    """Fix round 1 (security review, I1): a CACHED zero-retry client can hold
    a keep-alive connection across a PC freeze/idle gap that the far end has
    since closed. botocore raises ``ConnectionClosedError`` on that stale
    connection, which ``_invoke_timeout_errors()`` does not catch and
    ``max_attempts: 0`` never retries -- so a cached client turns a routine
    resume into an unhandled 502 instead of the boundary's own graceful 504.
    Reverted to building a fresh client per call (base behaviour, restored
    exactly); this pins that property so nobody re-introduces the cache
    without seeing this rationale.

    Fix round 2 (Opus re-review of f859511): the REMOVED cache was keyed
    PER INVOKE TIMEOUT (``_lambda_clients[read_timeout]``), so calling
    ``_forward`` once and ``_forward_web`` once -- two DIFFERENT timeouts --
    would still yield two distinct clients under that cache and never catch
    its reintroduction. Each forward is now called TWICE so a per-timeout
    cache's second call to the SAME forward, which would return the SAME
    cached client, is what actually fails this test."""
    import io

    monkeypatch.setenv("MAIN_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:main:live")
    monkeypatch.setenv("API_LAMBDA_ALIAS_ARN", "arn:aws:lambda:us-east-1:1:function:api:live")

    import boto3

    built = []
    real_client = boto3.client

    def _spy(service, *args, **kwargs):
        client = real_client(service, *args, **kwargs)
        if service == "lambda":
            built.append(client)
            monkeypatch.setattr(client, "invoke", lambda **_kw: {"Payload": io.BytesIO(b'{"statusCode": 200}')})
        return client

    monkeypatch.setattr(boto3, "client", _spy)

    boundary._forward({"headers": {}}, "assertion-token")
    boundary._forward({"headers": {}}, "assertion-token")
    boundary._forward_web({"version": "2.0"})
    boundary._forward_web({"version": "2.0"})

    assert len(built) == 4, "every forward call must build its OWN client, never share one"
    assert len({id(client) for client in built}) == 4, "all four clients must be DISTINCT objects"


def test_a_secret_failure_during_warm_raises_before_anything_is_built(boundary_env, monkeypatch):
    def _ssm_down():
        raise RuntimeError("ssm unavailable")

    monkeypatch.setattr(boundary, "_config", _ssm_down)

    with pytest.raises(RuntimeError, match="ssm unavailable"):
        boundary._warm()

    assert boundary._signer is None
    assert boundary._gateway is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [("provisioned-concurrency", True), ("on-demand", False), ("snap-start", False), ("", False), (None, False)],
)
def test_only_a_provisioned_concurrency_init_warms(value, expected):
    environ = {} if value is None else {"AWS_LAMBDA_INITIALIZATION_TYPE": value}
    assert boundary._should_warm_at_import(environ) is expected


_WARM_IMPORTED_MODULES = (
    "src.api.errors",
    "src.handlers.commands",
    "src.handlers.home",
    "src.handlers.modals",
    "src.security.admin_authoring",
    "src.security.api_key_authority",
    "src.security.decision_dispatch",
    "src.security.evidence",
    "src.security.web_github",
    "src.security.web_ingress",
)

_IMPORT_PROBE = textwrap.dedent(
    """
    import json
    import sys
    import src.app_identity_boundary as b
    _WARM_IMPORTED_MODULES = (
        "src.api.errors",
        "src.handlers.commands",
        "src.handlers.home",
        "src.handlers.modals",
        "src.security.admin_authoring",
        "src.security.api_key_authority",
        "src.security.decision_dispatch",
        "src.security.evidence",
        "src.security.web_github",
        "src.security.web_ingress",
    )
    print("WARM_JSON" + json.dumps({
        "signer": b._signer is not None,
        "gateway": b._gateway is not None,
        "scim": b._scim_handler is not None,
        "oauth": b._oauth_handler is not None,
        "decision_stores": b._decision_stores is not None,
        "warm_imports_loaded": sorted(m for m in _WARM_IMPORTED_MODULES if m in sys.modules),
        "api_app_loaded": "src.api.app" in sys.modules,
    }))
    """
)


def _import_boundary_fresh(init_type: str | None) -> dict:
    # A FRESH interpreter: pytest has long since imported the module, so an
    # in-process import would run no module-level code. Direct Slack secrets and
    # NO SSM_* variable keep src.config off the network; boto3 construction
    # itself makes no call.
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONPATH": str(REPO_ROOT),
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "SLACK_BOT_TOKEN": "xoxb-probe",
        "SLACK_SIGNING_SECRET": "probe-secret",
        **_ENV,
    }
    if init_type is not None:
        env["AWS_LAMBDA_INITIALIZATION_TYPE"] = init_type
    completed = subprocess.run(
        [sys.executable, "-c", _IMPORT_PROBE],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    line = next(line for line in completed.stdout.splitlines() if line.startswith("WARM_JSON"))
    return json.loads(line[len("WARM_JSON") :])


def test_a_provisioned_concurrency_import_arrives_warm():
    state = _import_boundary_fresh("provisioned-concurrency")

    assert state == {
        "signer": True,
        "gateway": True,
        "scim": True,
        "oauth": True,
        "decision_stores": True,
        "warm_imports_loaded": sorted(_WARM_IMPORTED_MODULES),
        "api_app_loaded": False,
    }


@pytest.mark.parametrize("init_type", ["on-demand", None])
def test_an_on_demand_or_test_import_stays_lazy(init_type):
    """Only the getters are pinned lazy here. ``warm_imports_loaded`` is
    deliberately NOT asserted on this path (observed empty at fix round 1,
    in a fresh subprocess -- nothing at this module's top level pulls any of
    the ten in): the PC case's FULL set is this task's actual claim, and
    pinning an incidental empty-today fact here would fail the moment an
    unrelated on-demand code path started reaching one of them first."""
    state = _import_boundary_fresh(init_type)

    assert state["signer"] is False
    assert state["gateway"] is False
    assert state["scim"] is False
    assert state["oauth"] is False
    assert state["decision_stores"] is False


# ---------------------------------------------------------------------------
# Task 18b: the bounded ack-path stores built in _warm()
# ---------------------------------------------------------------------------


def test_warm_builds_the_bounded_decision_stores_distinct_from_the_unbounded_ones(boundary_env):
    """``_get_decision_stores(bounded=True)`` is a DIFFERENT cache from
    ``_get_decision_stores()`` -- built at ``_warm()``, both, so a PC init
    holds both before its first request (F's async invokes are served by the
    same PC environments the ack path is)."""
    boundary._warm()

    unbounded = boundary._get_decision_stores()
    bounded = boundary._get_decision_stores(bounded=True)

    assert unbounded is not bounded
    assert unbounded["authority_store"] is not bounded["authority_store"]
    assert "protected_store" in bounded
    assert "protected_store" not in unbounded


def test_the_bounded_stores_carry_the_ack_client_config(boundary_env):
    """Every DynamoDB client the bounded stores hold -- authority, replay,
    policy, and the protected-message store -- must carry the exact §6.6
    botocore ``Config`` values, so a slow DynamoDB call on the ack path fails
    fast within the 2.5s handler deadline instead of blocking on botocore's
    default retry schedule."""
    boundary._warm()
    bounded = boundary._get_decision_stores(bounded=True)

    def _assert_bounded(client) -> None:
        config = client.meta.config
        assert config.connect_timeout == 0.5
        assert config.read_timeout == 1.0
        assert config.retries["total_max_attempts"] == 1

    _assert_bounded(bounded["authority_store"]._client)
    _assert_bounded(bounded["authority_store"]._table.meta.client)
    _assert_bounded(bounded["replay_store"]._client)
    _assert_bounded(bounded["policy_authority"]._store._table.meta.client)
    _assert_bounded(bounded["protected_store"]._table.meta.client)


def test_warm_is_idempotent_for_the_bounded_stores_too(boundary_env):
    boundary._warm()
    built = boundary._get_decision_stores(bounded=True)

    boundary._warm()
    again = boundary._get_decision_stores(bounded=True)

    assert built is again


def test_reset_warm_state_clears_the_bounded_stores(boundary_env):
    boundary._warm()
    assert boundary._bounded_decision_stores is not None
    assert boundary._ack_verify_gateway is not None

    boundary._reset_warm_state()

    assert boundary._bounded_decision_stores is None
    assert boundary._decision_stores is None
    assert boundary._ack_verify_gateway is None


def test_the_ack_verify_gateway_uses_the_bounded_protected_store(boundary_env):
    """Fix round 1 (Opus review, finding 1): the SEPARATE gateway
    ``dispatch_decision``/``dispatch_submission`` verify the clicked
    coordinate through must hold the BOUNDED protected store -- the same one
    ``_ack_gateway`` uses -- never the unbounded, shared
    ``_get_protected_store()``."""
    boundary._warm()

    gateway = boundary._get_ack_verify_gateway()
    bounded_store = boundary._get_decision_stores(bounded=True)["protected_store"]

    assert gateway._protected is bounded_store
    assert gateway._protected is not boundary._get_protected_store()


def test_the_ack_lambda_client_carries_the_ack_client_config(boundary_env):
    """``_get_ack_lambda_client()`` (Task 18a, cached in ``_warm()``) carries
    the same bounded config as the DynamoDB clients -- one shared
    ``ack_client_config()`` for every ack-path client, DynamoDB or Lambda."""
    boundary._warm()
    client = boundary._get_ack_lambda_client()

    config = client.meta.config
    assert config.connect_timeout == 0.5
    assert config.read_timeout == 1.0
    assert config.retries["total_max_attempts"] == 1


def test_the_policy_authority_has_an_approver_email_resolver_wired(boundary_env):
    """Self-approval design, R2: ``_get_decision_stores(bounded=True)``'s
    ``ApproverPolicy`` must never be built with no resolver -- a bare
    ``ApproverPolicy(store)`` fails closed for EVERY web-origin approval
    (see ``verify_not_requester``), so an unwired resolver would refuse
    every one of them as ``busy``, forever."""
    boundary._warm()
    policy_authority = boundary._get_decision_stores(bounded=True)["policy_authority"]

    assert policy_authority._approver_email_resolver is not None
    assert policy_authority._approver_email_resolver is boundary._approver_email_resolver


def test_the_approver_email_resolver_builds_a_client_with_the_given_timeout(boundary_env, monkeypatch):
    """The resolver must build its ``WebClient`` with the TIMEOUT IT WAS
    GIVEN, never the SDK's own default (30s) -- that is the whole reason it
    exists rather than reusing ``_get_slack_client()``, which has no
    per-call timeout at all."""
    seen_kwargs = {}

    class _FakeWebClient:
        def __init__(self, **kwargs):
            seen_kwargs.update(kwargs)

        def users_info(self, *, user):
            return {"user": {"profile": {"email": "alexm.smith@acme.example"}}}

    import slack_sdk

    monkeypatch.setattr(slack_sdk, "WebClient", _FakeWebClient)

    email = boundary._approver_email_resolver("U_APPROVER", 0.5)

    assert email == "alexm.smith@acme.example"
    assert seen_kwargs["timeout"] == 0.5
    assert seen_kwargs["token"] == "xoxb-warm"
    # Opus review I1: slack_sdk 3.33.5's DEFAULT WebClient carries a
    # ConnectionErrorRetryHandler that retries once on a connection error
    # after sleeping `0.5 + random()` -- measured at 2.16s against a
    # blackhole endpoint, versus 0.50s with retries disabled. The gate
    # (`APPROVER_LOOKUP_TIMEOUT_SECONDS + POLICY_FLOOR_SECONDS`) reserves
    # only 2.0s, so the default retry silently breaks the "0.5s worst case"
    # every budget calculation in this feature assumes. `retry_handlers=[]`
    # is the fix -- assert it explicitly rather than merely that "some"
    # kwargs were passed.
    assert seen_kwargs["retry_handlers"] == []


def test_the_bounded_stores_include_a_35_second_view_claim_store(boundary_env):
    from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS

    boundary._warm()
    bounded = boundary._get_decision_stores(bounded=True)

    assert VIEW_CLAIM_LEASE_SECONDS == 35
    assert bounded["view_claim_store"]._lease_seconds == 35
    assert bounded["replay_store"]._lease_seconds != 35
    assert bounded["view_claim_store"] is not bounded["replay_store"]
    assert bounded["view_claim_store"]._client is bounded["replay_store"]._client
    assert "view_claim_store" not in boundary._get_decision_stores()
