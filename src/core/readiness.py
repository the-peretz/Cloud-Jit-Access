"""The readiness action every entrypoint answers (design 4.3).

CodeDeploy's BeforeAllowTraffic hook invokes this on the NEW VERSION, by
version qualifier, before any traffic moves. `ok: false` fails the
deployment and CodeDeploy rolls back automatically. Each field answers one
failure the outage produced:

    missing_env             Consequence A -- main lost a variable its image
                            read AT IMPORT and 500'd at init.
    missing_protected_docs  lesson 2 -- the boundary refused every login
                            because PolicyAuthorityStore was empty.
    protected_store_error   distinct from missing_protected_docs: set only
                            when the STORE ITSELF could not be checked (a
                            DynamoDB fault, not a genuine absence), so an
                            operator is never told to seed a document that
                            may already exist.
    git_sha                 lesson 3 -- verify the qualifier the caller
                            invokes actually runs the code you built.
    handler_imported        the call returning at all proves it.
    kill_switch_selftest    INFORMATIONAL, never part of `ok` -- whether this
                            process can both read the kill-switch table and
                            sees platform.kill_switch_selftest un-killed.

THIS FUNCTION MUST NEVER RAISE. A probe that throws is indistinguishable
from a Lambda that cannot start: the hook reports Failed either way, and
the diagnosis is lost exactly when it is most needed. Every failure becomes
a field in the returned dict.

VALUES ARE NEVER READ. missing_protected_docs is an existence check
(PolicyAuthorityStore.exists, ProjectionExpression on the key alone). This
runs on a version that has taken no traffic; an authorization document's
contents must not pass through it.

IMPORT HYGIENE. This module must not import boto3 at module scope (it is
imported at the TOP of every entrypoint, and a module-scope boto3 import
would put a client construction in every cold start's critical path for
entrypoints that declare no protected documents at all) and must not import
any entrypoint module (it is a leaf `src/core/` module; an entrypoint import
here would make every entrypoint transitively import every other one).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Callable, Mapping

from src.core import flags as flags_module
from src.core.flags import FLAGS
from src.core.manifest import EntrypointManifest

logger = logging.getLogger(__name__)

#: The action the hook sends. Dispatched exactly where keep_warm is.
READINESS_ACTION = "readiness"

#: The SHA the drill reports. A literal that is obviously not a git object:
#: 40 zeroes never collides with a real commit, and it reads unmistakably in
#: a hook's CloudWatch log as "this was the drill", not "the deploy shipped
#: the wrong image".
DRILL_SHA = "0" * 40

#: Env var arming the deliberate-failure drill (release-engineering spec 8).
#: Set ONLY by terraform, ONLY on grant-worker, ONLY when
#: var.readiness_drill_wrong_sha is true -- see that variable's description
#: for why it is a reviewed PR rather than a runtime toggle. Pinned by
#: tests/core/test_readiness_drill_seam.py.
DRILL_ENV_VAR = "READINESS_DRILL_WRONG_SHA"


def reported_git_sha() -> str:
    """The git SHA the readiness action reports.

    Normally the image's baked ``GIT_SHA``. When the drill is armed, a
    deliberate mismatch, so the CodeDeploy BeforeAllowTraffic hook refuses the
    version and CodeDeploy rolls back -- proving the gate works, on a private
    worker, without breaking anything.

    Report-only: nothing else in this process behaves differently. An
    accidental enable blocks that function's next release; it does not break
    the function.

    Exact-match on ``"true"`` because that is what terraform renders for a
    bool. Accepting "1"/"yes"/"TRUE" would widen the ways this can be armed
    for no benefit.
    """
    # READ THROUGH THE CONSTANT, NOT THE LITERAL -- this is load-bearing.
    # tests/terraform/_env_closure.py::direct_env_reads collects
    # `os.environ.get("X")` calls with no default as REQUIRED env, and it
    # matches only when the argument is an ast.Constant. `DRILL_ENV_VAR` is a
    # Name, so this read is invisible to that derivation. Inlining the string
    # here would make READINESS_DRILL_WRONG_SHA a required variable in all six
    # entrypoint manifests (this module is in every closure), failing the
    # contract tests with a confusing message and demanding terraform project
    # the drill key onto every function -- the exact widening the seam exists
    # to prevent. Pinned by tests/core/test_readiness_drill_seam.py.
    if os.environ.get(DRILL_ENV_VAR) == "true":
        return DRILL_SHA
    return os.environ.get("GIT_SHA", "unknown")


def _missing_env(required: tuple[str, ...]) -> list[str]:
    """Blank counts as missing: terraform projects "" for a dark seam, and
    "" is not a table name, an ARN, or a function name."""
    return sorted(name for name in required if not (os.environ.get(name) or "").strip())


def _default_store() -> Any:
    # Read before constructing anything: a missing table name is itself a
    # readiness failure, and must be caught by _missing_protected_docs's
    # own except clause without ever reaching botocore.
    table_name = os.environ["POLICY_AUTHORITY_TABLE"]

    import boto3
    import botocore.config

    from src.security.policy_authority import PolicyAuthorityStore

    # Bounded so a DynamoDB outage cannot make this probe hang past the
    # hook's own timeout. total_max_attempts=1 is EXACTLY one attempt, no
    # retry -- retries={"max_attempts": 1} is NOT this: botocore's legacy
    # mode treats max_attempts as one RETRY (two attempts total), and
    # ReadTimeoutError/EndpointConnectionError are both retryable, so that
    # spelling doubles the worst case. With one attempt, per key the worst
    # case is connect_timeout + read_timeout = 2 + 3 = 5s, and a per-key
    # failure bails immediately (see _missing_protected_docs), so the whole
    # readiness call is bounded by ~5s plus one client construction --
    # Plan 3 must set the hook timeout well above 5s.
    config = botocore.config.Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})
    resource = boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1"), config=config)
    return PolicyAuthorityStore(
        table_name=table_name,
        dynamodb_resource=resource,
    )


def _missing_protected_docs(required: tuple[str, ...], store: Any | None) -> tuple[list[str], str | None]:
    """(missing, error) -- absence and store failure are DISTINCT outcomes.

    Fail closed, matching PolicyAuthorityStore.read()'s own posture: a
    document this probe could not confirm is a document the running function
    may not be able to read either, and shipping past that is how lesson 2
    happened. But a DynamoDB failure and a genuinely absent document must
    not look the same to the operator: an absence tells them to seed a
    document; a store failure means the check never ran at all, and listing
    every required key as "missing" would send them seeding documents that
    may already exist. So a store failure reports an EMPTY missing list plus
    a populated `error`, never the full required set.
    """
    if not required:
        return [], None
    try:
        resolved = store if store is not None else _default_store()
    except Exception as error:  # noqa: BLE001 -- a missing table name or a client
        # construction failure is itself a readiness failure, never a raise.
        logger.error("readiness.protected_store_unavailable exception_class=%s", type(error).__name__)
        return [], f"{type(error).__name__}: {error}"

    missing: list[str] = []
    for key in sorted(required):
        try:
            if not resolved.exists(key):
                missing.append(key)
        except Exception as error:  # noqa: BLE001 -- see the module docstring
            # Bail immediately rather than keep listing keys as "missing":
            # once the store is flaking, an "absent" answer from it is not
            # trustworthy either, `ok` is False regardless, and a partial
            # missing_protected_docs would mislead an operator into seeding
            # documents that may already exist. A re-run after DynamoDB
            # recovers gives the full, honest answer.
            logger.error("readiness.protected_read_failed key=%s exception_class=%s", key, type(error).__name__)
            return [], f"{type(error).__name__}: {error}"
    return missing, None


def _flags_ok(flags_read: tuple[str, ...]) -> bool:
    """The registry loaded, every flag this entrypoint reads is in it, AND
    the kill-switch seam (`_killed`) answers without raising for each one.

    `_killed` is Plan 4's DynamoDB-backed kill tier, wired to
    src.core.kill_switches' 30-second cache by Task 5. It is no longer a stub,
    which is what makes this check load-bearing rather than decorative: the
    call now reaches a real Scan, and a kill-switch table outage that made
    `_killed` raise would otherwise be invisible here until the first real
    request hit it. Note that the cache itself is fail-soft (a failed read
    answers "not killed" and logs), so this guard fires only on an outright
    raise. The softer "has never managed to read the table at all" case is
    surfaced separately (kill_switches.cache_is_loaded), not folded in here.

    CALLED THROUGH THE MODULE ATTRIBUTE (``flags_module._killed``), never via
    a ``from src.core.flags import _killed`` binding. A from-import resolves
    the function object once at import time, so patching
    ``src.core.flags._killed`` -- which is what tests/conftest.py's autouse
    _no_kill_switch_reads guard does for the whole suite -- would NOT
    intercept this call site, and every readiness test with a non-empty
    flags_read would quietly make a real DynamoDB Scan. Fix round 1 measured
    exactly that: one kill_switches.refresh_failed ERROR line out of
    tests/core/test_readiness.py before this change, zero after.
    """
    for name in flags_read:
        if name not in FLAGS:
            return False
        try:
            flags_module._killed(name)
        except Exception:  # noqa: BLE001 -- never raise; a broken kill-switch
            # read is a readiness failure like any other, not a crash.
            logger.error("readiness.kill_switch_read_failed flag=%s", name)
            return False
    return True


#: The one flag readiness reports the effective value of. Kill-tier, gates
#: nothing, exists exactly so the mechanism can be exercised against
#: production without subtracting anything real (src/core/flags.py).
SELFTEST_FLAG = "platform.kill_switch_selftest"


def _kill_switch_selftest() -> bool:
    """Whether this process can read the kill-switch table AND sees the
    selftest flag un-killed. INFORMATIONAL: never part of `ok`.

    TWO CONDITIONS, ONE FIELD, both required by spec 8's phase-5 live test.
    `cache_is_loaded()` alone would make the field constant under a kill and
    the drill unobservable; `_killed` alone would report True on a function
    that has never managed to Scan the table at all, which is the state where
    a kill provably cannot land. So: unreachable table -> False, reachable and
    un-killed -> True, reachable and killed -> False. The drill watches the
    third transition (scripts/observe_kill_switch.py --expect false).

    ONE FLAG, DELIBERATELY. Reporting every flag's effective value here would
    leak the live rollout state of every lane to anything that can invoke
    readiness. This flag gates nothing, so its value is safe to emit.

    NOT PART OF `ok`. The live test kills this flag against PRODUCTION; if
    that made readiness unhealthy, the CodeDeploy BeforeAllowTraffic hook
    would fail every deployment for as long as the probe was killed -- turning
    a self-test into an outage of the release pipeline.

    CALLED THROUGH ``flags_module._killed``, never ``kill_switches.is_killed``,
    for the same reason `_flags_ok` does: tests/conftest.py's autouse
    _no_kill_switch_reads guard patches the seam on src.core.flags, and a
    direct call here would make every readiness test do a real DynamoDB Scan.
    """
    try:
        from src.core import kill_switches

        # ORDER IS LOAD-BEARING. `_killed` is what triggers the lazy refresh,
        # so it must run BEFORE cache_is_loaded is read -- `cache_is_loaded()
        # and not _killed(...)` short-circuits on a cold cache, never calls
        # `_killed`, never scans, and so reports False forever on any
        # entrypoint whose manifest declares no flags for `_flags_ok` to warm
        # the cache with. Measured: three tests in
        # tests/core/test_readiness_kill_switch.py fail on the other order.
        killed = flags_module._killed(SELFTEST_FLAG)
        return kill_switches.cache_is_loaded() and not killed
    except Exception:  # noqa: BLE001 -- see the module docstring: never raise.
        logger.error("readiness.kill_switch_selftest_failed flag=%s", SELFTEST_FLAG)
        return False


def readiness(
    manifest: EntrypointManifest,
    *,
    protected_store: Any | None = None,
    informational: Mapping[str, Callable[[], str]] | None = None,
) -> dict:
    """Whether THIS version can serve traffic. Never raises."""
    missing_env = _missing_env(manifest.required_env)
    missing_docs, protected_store_error = _missing_protected_docs(manifest.required_protected_docs, protected_store)
    flags_ok = _flags_ok(manifest.flags_read)
    # Order relative to _flags_ok does not matter: _kill_switch_selftest warms
    # the cache itself (see its own comment). Placed last only to read in the
    # same order as the returned dict.
    kill_switch_selftest = _kill_switch_selftest()

    result = {
        "ok": not missing_env and not missing_docs and protected_store_error is None and flags_ok,
        # Baked into the image at build time (Dockerfile ARG GIT_SHA). The
        # hook compares it against the SHA in the deployment description.
        # "unknown" matches src/app.py's existing keep_warm default and can
        # never equal a real SHA. reported_git_sha() is where the
        # deliberate-failure drill (spec 8) substitutes DRILL_SHA when armed;
        # `ok` above is computed independently and is untouched by the drill
        # -- it is report-only, and the hook's separate git_sha comparison is
        # what fails.
        "git_sha": reported_git_sha(),
        "handler_imported": True,
        "missing_env": missing_env,
        "missing_protected_docs": missing_docs,
        # None on success or when required_protected_docs is empty. Set only
        # when the STORE ITSELF could not be checked (construction failure or
        # a DynamoDB fault) -- distinct from missing_docs, which means the
        # check ran and found specific documents absent.
        "protected_store_error": protected_store_error,
        "flags_ok": flags_ok,
        # INFORMATIONAL ONLY -- deliberately absent from `ok` above. See
        # _kill_switch_selftest: killing the probe must never fail a
        # deployment. This is the field scripts/observe_kill_switch.py polls.
        "kill_switch_selftest": kill_switch_selftest,
    }
    for name, check in (informational or {}).items():
        if name in result:
            logger.error("readiness.informational_reserved_name name=%s", name)
            continue
        try:
            result[name] = check()
        except Exception as error:  # noqa: BLE001 -- informational checks never affect readiness.
            logger.error("readiness.informational_failed name=%s exception_class=%s", name, type(error).__name__)
            result[name] = "error"
    return result
