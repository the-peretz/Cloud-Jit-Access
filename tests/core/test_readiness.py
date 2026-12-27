"""The readiness action (design 4.3).

WHAT IT IS FOR. CodeDeploy's BeforeAllowTraffic hook invokes it on the NEW
VERSION, by version qualifier, before any traffic moves. `ok: false` fails
the deployment and CodeDeploy rolls back. So every check here is one the
outage would have failed:

  * missing_env -- Consequence A: main lost a variable its image read at
    import and 500'd at init.
  * missing_protected_docs -- lesson 2: the boundary refused every login
    because PolicyAuthorityStore was empty (BaselineMissing).
  * git_sha -- lesson 3: verify the qualifier the caller invokes actually
    runs the code you built.

WHAT IT MUST NEVER DO: raise. A readiness probe that throws is
indistinguishable from a Lambda that cannot start, and the hook would
report the same Failed either way -- losing the diagnosis exactly when it
is most needed. Every path returns a dict.
"""

import boto3
import pytest
from moto import mock_aws

from src.core import kill_switches
from src.core import readiness as readiness_module
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.security.policy_authority import PolicyAuthorityStore

TABLE = "test-policy-authority"


@pytest.fixture
def store():
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield PolicyAuthorityStore(table_name=TABLE, dynamodb_resource=resource)


def test_the_action_name_is_the_one_the_hook_sends():
    assert READINESS_ACTION == "readiness"


def test_a_fully_satisfied_entrypoint_is_ok(monkeypatch, store):
    # Pins kill_switch_selftest's False below to this module's conditions
    # rather than to test ORDER: the field's cache half reads a module global,
    # so an earlier moto test that forgot to reset it would otherwise flip
    # this assertion with a confusing diff.
    kill_switches.reset_cache()
    monkeypatch.setenv("GIT_SHA", "e4a0b3c8716f665426fb2debd17be4b04f35ccb3")
    monkeypatch.setenv("CONFIG_TABLE", "CloudAccess-Config")
    store._table.put_item(Item={"authority_key": "admin_emails", "value": []})

    result = readiness(
        EntrypointManifest(
            required_env=("CONFIG_TABLE",),
            required_protected_docs=("admin_emails",),
            flags_read=("github_jit.accept_requests",),
        ),
        protected_store=store,
    )

    assert result == {
        "ok": True,
        "git_sha": "e4a0b3c8716f665426fb2debd17be4b04f35ccb3",
        "handler_imported": True,
        "missing_env": [],
        "missing_protected_docs": [],
        "protected_store_error": None,
        "flags_ok": True,
        # False, and correctly so: conftest's autouse _no_kill_switch_reads
        # guard stubs the seam without ever loading the cache, so
        # cache_is_loaded() is False for every test in this module. The
        # reachable-table case is covered in
        # tests/core/test_readiness_kill_switch.py under moto.
        "kill_switch_selftest": False,
    }


def test_a_missing_variable_makes_it_not_ok(monkeypatch, store):
    monkeypatch.setenv("GIT_SHA", "abc")
    monkeypatch.delenv("NEVER_SET_ANYWHERE", raising=False)

    result = readiness(EntrypointManifest(required_env=("NEVER_SET_ANYWHERE",)), protected_store=store)

    assert result["ok"] is False
    assert result["missing_env"] == ["NEVER_SET_ANYWHERE"]


def test_a_blank_variable_counts_as_missing(monkeypatch, store):
    """CONFIG_TABLE="" is not a table name. Terraform's ternaries project
    "" for a dark seam, and a readiness check that accepted it would call a
    half-configured function ready."""
    monkeypatch.setenv("GIT_SHA", "abc")
    monkeypatch.setenv("HALF_CONFIGURED", "   ")

    result = readiness(EntrypointManifest(required_env=("HALF_CONFIGURED",)), protected_store=store)

    assert result["missing_env"] == ["HALF_CONFIGURED"]


def test_a_missing_protected_document_makes_it_not_ok(monkeypatch, store):
    """Lesson 2, made mechanical. A genuine absence is NOT a store failure:
    the check ran fine, it just found the document missing -- so
    protected_store_error stays None and the specific key is listed."""
    monkeypatch.setenv("GIT_SHA", "abc")

    result = readiness(
        EntrypointManifest(required_protected_docs=("admin_emails", "auto_approve")),
        protected_store=store,
    )

    assert result["ok"] is False
    assert result["missing_protected_docs"] == ["admin_emails", "auto_approve"]
    assert result["protected_store_error"] is None


def test_missing_lists_are_sorted_and_deterministic(monkeypatch, store):
    """The hook logs these. A set's iteration order would make two identical
    failures look like two different ones."""
    monkeypatch.setenv("GIT_SHA", "abc")
    for name in ("ZULU_MISSING", "ALPHA_MISSING"):
        monkeypatch.delenv(name, raising=False)

    result = readiness(EntrypointManifest(required_env=("ZULU_MISSING", "ALPHA_MISSING")), protected_store=store)

    assert result["missing_env"] == ["ALPHA_MISSING", "ZULU_MISSING"]


def test_an_unregistered_flag_makes_flags_not_ok(monkeypatch, store):
    """A manifest cannot normally hold an unregistered flag (the dataclass
    refuses one), but a flag DELETED from the registry while a deployed
    manifest still names it is exactly the drift readiness should catch."""
    from src.core import readiness as readiness_module

    monkeypatch.setenv("GIT_SHA", "abc")
    manifest = EntrypointManifest(flags_read=("github_jit.accept_requests",))
    monkeypatch.setattr(readiness_module, "FLAGS", {})

    result = readiness(manifest, protected_store=store)

    assert result["flags_ok"] is False
    assert result["ok"] is False


def test_a_kill_switch_read_failure_makes_flags_not_ok(monkeypatch, store):
    """flags_ok proves the _killed seam is callable, not merely that the
    flag name is registered. A kill-switch table outage that made _killed
    raise must be reported here, never surfaced only on the first real
    request.

    Patched on ``src.core.flags`` -- the module attribute ``_flags_ok`` now
    resolves at call time -- not on a name re-exported into readiness. Fix
    round 1 removed that from-import precisely so this seam is the only one.
    """
    from src.core import flags as flags_module

    monkeypatch.setenv("GIT_SHA", "abc")

    def _explode(name):
        raise RuntimeError("kill table unreachable")

    monkeypatch.setattr(flags_module, "_killed", _explode)

    result = readiness(
        EntrypointManifest(flags_read=("github_jit.accept_requests",)),
        protected_store=store,
    )

    assert result["flags_ok"] is False
    assert result["ok"] is False


def test_readiness_routes_through_the_seam_the_conftest_guard_patches(monkeypatch, store):
    """THE GUARD MUST ACTUALLY REACH HERE. Fix round 1.

    tests/conftest.py's autouse _no_kill_switch_reads patches
    ``src.core.flags._killed`` to keep the whole suite off DynamoDB. Until fix
    round 1, readiness.py held its own ``from src.core.flags import _killed``
    binding, resolved at import time, so that patch did not intercept this
    module at all -- every readiness test with a non-empty flags_read made a
    real Scan (one kill_switches.refresh_failed line, measured).

    What is asserted is that a callable patched onto src.core.flags._killed is
    ACTUALLY INVOKED with this manifest's flag name. Note that the answer it
    returns deliberately cannot be asserted instead: _flags_ok discards the
    return value (a killed flag is not a readiness failure -- flags_ok proves
    the seam is CALLABLE, not that every flag is on), so "patched True makes
    flags_ok False" is not this function's contract and a test asserting it
    would be pinning behavior that does not exist. Invocation is the only
    honest observable, and it is the exact thing a from-import would break.
    """
    from src.core import flags as flags_module

    monkeypatch.setenv("GIT_SHA", "abc")
    manifest = EntrypointManifest(flags_read=("github_jit.accept_requests",))

    seen: list[str] = []

    def _record(name):
        seen.append(name)
        return True

    monkeypatch.setattr(flags_module, "_killed", _record)

    result = readiness(manifest, protected_store=store)

    assert seen == ["github_jit.accept_requests", readiness_module.SELFTEST_FLAG], (
        "readiness must call src.core.flags._killed through the module attribute; a "
        "from-import binding would bypass this patch (and tests/conftest.py's guard). "
        "BOTH call sites route through it: _flags_ok once per manifest flag, then "
        "_kill_switch_selftest once for the selftest probe"
    )
    assert result["flags_ok"] is True


def test_a_dynamodb_failure_is_reported_not_raised(monkeypatch):
    """Never raise. A probe that throws is indistinguishable from a Lambda
    that cannot start, and the hook loses the diagnosis.

    A store failure is NOT the same outcome as a genuine absence: the check
    never ran, so missing_protected_docs must stay empty (never claim a key
    is missing when the store could not confirm anything), and the error is
    surfaced in protected_store_error with its exact text for the hook to
    log."""

    class _Exploding:
        def exists(self, key):
            raise RuntimeError("dynamodb is unreachable")

    monkeypatch.setenv("GIT_SHA", "abc")

    result = readiness(EntrypointManifest(required_protected_docs=("admin_emails",)), protected_store=_Exploding())

    assert result["ok"] is False
    assert result["missing_protected_docs"] == []
    assert result["protected_store_error"] == "RuntimeError: dynamodb is unreachable"


def test_a_confirmed_absent_key_is_dropped_when_a_later_key_fails(monkeypatch):
    """The mixed case: one key genuinely absent, the next key's exists()
    raises. Bailing immediately means the confirmed absence is deliberately
    NOT reported -- missing_protected_docs is empty, not
    ["admin_emails"], even though that key really was checked and really is
    missing. This is the same fail-closed posture as the store-failure
    case: once the store is flaking, a partial answer is not trustworthy
    enough to act on, and a re-run after recovery gives the honest one."""

    class _MixedFailure:
        def exists(self, key):
            if key == "admin_emails":
                return False
            raise RuntimeError("dynamodb is unreachable")

    monkeypatch.setenv("GIT_SHA", "abc")

    result = readiness(
        EntrypointManifest(required_protected_docs=("admin_emails", "auto_approve")),
        protected_store=_MixedFailure(),
    )

    assert result["ok"] is False
    assert result["missing_protected_docs"] == []
    assert result["protected_store_error"] == "RuntimeError: dynamodb is unreachable"


def test_the_default_store_client_has_bounded_timeouts(monkeypatch):
    """No client timeout on the readiness DynamoDB path would let a
    degraded DynamoDB hang this probe past the hook's own timeout.
    total_max_attempts=1 is EXACTLY one attempt -- retries={"max_attempts":
    1} is NOT the same thing: botocore's legacy mode treats max_attempts as
    one RETRY (two attempts total), and ReadTimeoutError/
    EndpointConnectionError are both retryable, so that spelling would
    double the worst case this test exists to bound.

    Asserted on the Config OBJECT actually passed to boto3.resource, not on
    a client's resolved meta.config: botocore's client-side merge rewrites
    ``retries`` into its own internal representation (confirmed empirically
    against a real client, not assumed), which would make this test couple
    to that internal bookkeeping instead of to what this module actually
    requests."""
    import boto3

    from src.core.readiness import _default_store

    monkeypatch.setenv("POLICY_AUTHORITY_TABLE", "any-table")
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    captured = {}
    real_resource = boto3.resource

    def _capture_resource(*args, **kwargs):
        captured["config"] = kwargs.get("config")
        return real_resource(*args, **kwargs)

    monkeypatch.setattr(boto3, "resource", _capture_resource)

    from moto import mock_aws

    with mock_aws():
        _default_store()

    config = captured["config"]
    assert config is not None, "no botocore Config was passed to boto3.resource"
    assert config.connect_timeout == 2
    assert config.read_timeout == 3
    assert config.retries == {"total_max_attempts": 1}


def test_git_sha_is_reported_even_when_unset(monkeypatch, store):
    """The hook compares this against the SHA in the deployment description.
    "unknown" must never match a real SHA, and matches src/app.py:253's
    existing keep_warm default exactly."""
    monkeypatch.delenv("GIT_SHA", raising=False)

    result = readiness(EntrypointManifest(), protected_store=store)

    assert result["git_sha"] == "unknown"


def test_no_protected_store_is_needed_when_no_documents_are_required(monkeypatch):
    """A private worker declares no protected documents, and readiness must
    not construct a DynamoDB client (or demand POLICY_AUTHORITY_TABLE) just
    to prove an empty tuple is satisfied."""
    monkeypatch.setenv("GIT_SHA", "abc")
    monkeypatch.delenv("POLICY_AUTHORITY_TABLE", raising=False)

    result = readiness(EntrypointManifest(required_env=()))

    assert result["ok"] is True
