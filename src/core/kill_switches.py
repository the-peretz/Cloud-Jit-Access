"""The kill-switch tier of the flag model (release-engineering spec 4.4).

A process-wide cache over a full-table Scan of ``CloudAccess-KillSwitches``,
refreshed at most every 30 seconds. ``src.core.flags.is_enabled`` computes
``rollout_value(name) and not is_killed(name)``, so a row here can only ever
SUBTRACT -- it cannot enable a lane whose rollout flag is false. That
asymmetry is what makes this write path safe to hold outside the PR process
that owns rollout flags.

WHY LAZY, NEVER A BACKGROUND THREAD. A Lambda execution environment is frozen
between invocations. A refresh thread would sleep through the freeze and wake
against a wall clock that jumped by however long the sandbox was idle. So the
staleness check runs inline on every ``is_killed`` call, against
``time.monotonic`` -- which does not advance during the freeze either, but is
at least never wrong about elapsed *running* time, and cannot go backwards.

WHY A SCAN AND NOT A GETITEM PER FLAG. The reader does not know which flags it
will be asked about before it is asked. The table holds single-digit rows, so
a Scan is one read unit, while a per-flag GetItem on a cold cache would put N
round trips in the request path.

THE THREE FAILURE SEMANTICS, all from spec 4.4, all chosen for which way they
fail:

  * A read failure KEEPS THE LAST CACHED VALUE. A DynamoDB blip must not
    resurrect a lane an operator killed thirty seconds ago.
  * NEVER READ YET means NOT KILLED. A blip during a cold start must not take
    the platform down. Rollout defaults already fail closed, so the worst a
    wrong "not killed" can do is leave a lane exactly as a reviewed PR set it.
  * An UNKNOWN flag name is NOT KILLED. Rows outlive the code that read them,
    and this module deliberately does not import the registry -- validating
    the name is the writer's job (scripts/kill_switch.py).
"""

from __future__ import annotations

import logging
import time

import boto3
import botocore.config

from src.config import get_table_name

logger = logging.getLogger(__name__)

#: Spec 4.4: "refreshed every 30 s". Also the number the phase-5 live test
#: measures against (spec 8: observed by all functions within 60 s -- one full
#: window plus margin).
REFRESH_SECONDS = 30.0

_dynamodb = None

#: flag_name -> killed. ``None`` until the first SUCCESSFUL Scan; the
#: never-read-yet case is exactly this being None, and it is why an empty
#: table (``{}``) and a never-read cache are distinguishable.
_cache: dict[str, bool] | None = None

#: ``clock()`` at the last successful read. Never updated by a failed read --
#: a failure must be retried on the next call, not waited out for another
#: full window.
_last_read: float | None = None


def _get_dynamodb():
    """Lazily-created module-level resource. Same shape as
    src.services.dynamo._get_dynamodb: creating it at import would pay a
    credential lookup in every unrelated test and at every cold start.

    BOUNDED, unlike that one. A default-config resource waits 60 s to connect
    and 60 s to read, under botocore's legacy retry mode -- and this Scan sits
    in the CodeDeploy readiness hook's path via ``cache_is_loaded``. A
    DynamoDB outage would hang the hook past its own timeout instead of giving
    it a clean false. The three literals below are COPIED FROM
    src/core/readiness.py's ``_default_store`` (readiness is deliberately not
    imported here -- it imports this module, and the cycle is worse than the
    duplication). ``total_max_attempts=1`` is EXACTLY one attempt;
    ``max_attempts=1`` is NOT the same thing -- in legacy mode that means one
    RETRY, and both ReadTimeoutError and EndpointConnectionError are
    retryable, so the wrong spelling doubles the worst case. One attempt puts
    the ceiling at connect_timeout + read_timeout = 2 + 3 = 5 s, and a failed
    refresh keeps the last cache rather than raising.
    """
    global _dynamodb
    if _dynamodb is None:
        config = botocore.config.Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})
        _dynamodb = boto3.resource("dynamodb", config=config)
    return _dynamodb


def prime_dynamodb() -> None:
    """Build the bounded resource now, at provisioned-concurrency init, so the
    first interaction does not pay for it. Builds only; no network call."""
    _get_dynamodb()


def reset_cache() -> None:
    """Drop the cache and the boto3 resource. Test hook, mirroring
    src.services.dynamo.reset_dynamodb()."""
    global _cache, _last_read, _dynamodb
    _cache = None
    _last_read = None
    _dynamodb = None


def cache_is_loaded() -> bool:
    """Whether any Scan has ever succeeded in this process.

    A function that has never managed to read the table is a function whose
    flags cannot be killed. Readiness surfaces that as ONE HALF of its
    ``kill_switch_selftest`` field, which is
    ``cache_is_loaded() and not flags._killed("platform.kill_switch_selftest")``
    -- INFORMATIONAL ONLY. It does NOT move ``ok`` and ``_flags_ok``'s
    semantics are unchanged: the live drill kills that flag against
    production, and a field that failed readiness would fail every CodeDeploy
    hook for as long as the probe was killed. See src/core/readiness.py's
    _kill_switch_selftest."""
    return _cache is not None


def refresh(*, dynamodb=None, clock=time.monotonic) -> bool:
    """Scan the whole table and replace the cache. Returns whether it worked.

    On failure the previous cache and the previous ``_last_read`` are both left
    untouched -- the first so a blip does not resurrect a killed lane, the
    second so the next call retries immediately instead of waiting out another
    window.
    """
    global _cache, _last_read

    resource = dynamodb if dynamodb is not None else _get_dynamodb()
    # Resolved before the try purely so it is in scope for the failure log.
    # get_table_name is a dict lookup plus os.environ.get (src/config.py:136)
    # and cannot raise for a registered key, so it needs no guard of its own.
    table_name = get_table_name("kill_switches")
    try:
        table = resource.Table(table_name)
        rows: dict[str, bool] = {}
        kwargs: dict = {}
        while True:
            response = table.scan(**kwargs)
            for item in response.get("Items", []):
                name = item.get("flag_name")
                if isinstance(name, str):
                    # Only an explicit True is a kill. A hand-written row with
                    # no `killed` attribute is not one.
                    rows[name] = item.get("killed") is True
            last_key = response.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
    except Exception as error:
        # Only the exception CLASS is logged: a boto3 error string can carry
        # AWS-composed text, the same rule src/services/grant_execution.py
        # follows for its invoke failures. The table name is ours, so it is
        # safe and it is what makes this line locatable.
        logger.error(
            "kill_switches.refresh_failed table=%s exception_class=%s cache_loaded=%s",
            table_name,
            type(error).__name__,
            _cache is not None,
        )
        return False

    _cache = rows
    _last_read = clock()
    return True


def is_killed(name: str, *, dynamodb=None, clock=time.monotonic) -> bool:
    """Whether ``name`` is currently killed. Refreshes first if stale.

    Never raises. Every path that could fail resolves to False (not killed)
    or to the last cached value, per this module's docstring.
    """
    now = clock()
    stale = _last_read is None or (now - _last_read) >= REFRESH_SECONDS
    if stale:
        refresh(dynamodb=dynamodb, clock=clock)

    if _cache is None:
        return False
    return _cache.get(name, False)
