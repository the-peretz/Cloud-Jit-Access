"""The id-only async nudge of F (``handle_github_jit_followup`` on the
trusted boundary), shared by every OTHER caller that needs to re-drive it:
the authority and the grant/revoke workers (Task 19b/21/22a wire the calls;
this task only ships the module).

THE BOUNDARY ITSELF DOES NOT USE THIS MODULE, AND MUST NOT. Its own
self-invoke (``_invoke_followup`` in ``src/app_identity_boundary.py``) uses
``src.security.deadline.invoke_event`` directly, addressing itself via the
runtime-provided ``AWS_LAMBDA_FUNCTION_NAME`` rather than
``SLACK_GATEWAY_FUNCTION_NAME`` -- which the boundary deliberately omits as a
recursion tripwire (CLAUDE.md, global.md). Importing this module into the
boundary would either require adding that variable back (undoing the
tripwire) or leave ``nudge`` unable to resolve its own function name.

LEAN ON PURPOSE (spec 6.1, CLAUDE.md's env-pin gotcha): this module sits
inside the authority's own import-closure scan and inside the grant/revoke
workers' whole-module scan (``github_jit/**``). Anything imported here
beyond ``os``/``json``/``logging``/``boto3`` becomes a transitive env-var
read those functions get pinned to require. Do not import
``src.services.ops_notify``, ``src.services.dynamo``, or any other
``src.github_jit`` submodule here -- cut the edge in the CALLER instead.

CALL STYLE (binding, PF13): every caller does
``from src.github_jit import followup_nudge`` and calls
``followup_nudge.nudge(...)`` through the module -- never
``from src.github_jit.followup_nudge import nudge`` -- so a test can
``monkeypatch.setattr(followup_nudge, "nudge", ...)`` and actually intercept
every caller's invocation.
"""

from __future__ import annotations

import json
import logging
import os

import boto3

logger = logging.getLogger(__name__)


def nudge(intent_id: str, *, lambda_client=None) -> bool:
    """Fire an async (``Event``) invoke of F on the boundary's ``live``
    alias, telling it to re-derive and re-render one intent.

    ID-ONLY: the payload carries nothing but ``intent_id``. F re-reads every
    fact it needs from the authority's own tables (spec 5.4) -- this
    function does not decide what happened, only that F should look again.

    NEVER RAISES. Every failure mode (a missing ``SLACK_GATEWAY_FUNCTION_NAME``
    env var, a client construction failure, the invoke call itself raising)
    is caught, logged by exception class only (never the exception text,
    which could carry request internals), and reported as ``False``. Callers
    that need a reliable re-drive already have one: the reconcile sweep
    (spec 8.1); this is a best-effort fast path.

    ``lambda_client`` is accepted so tests can substitute a fake without
    monkeypatching ``boto3`` globally; production callers pass nothing and
    get a lazily constructed real client (never built at import time, and
    never cached across calls -- this module holds no state).
    """
    try:
        function_name = os.environ["SLACK_GATEWAY_FUNCTION_NAME"]
        client = lambda_client if lambda_client is not None else boto3.client("lambda")
        payload = json.dumps({"action": "github_jit_followup", "intent_id": intent_id})
        client.invoke(
            FunctionName=function_name,
            Qualifier="live",
            InvocationType="Event",
            Payload=payload,
        )
        return True
    except Exception as error:  # noqa: BLE001 -- never raise; this is a best-effort nudge
        logger.warning(
            "github_jit.followup_nudge.failed exception_class=%s intent_id=%s",
            type(error).__name__,
            intent_id,
        )
        return False
