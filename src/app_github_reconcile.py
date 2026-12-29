"""The reconciliation sweep Lambda -- ``cloud-access-bot-github-reconcile``.

TASK 19. Runs on a schedule and re-drives work that the ordinary paths lost:
operations whose worker died mid-call, ambiguous mutations whose quarantine
has closed, and grants whose one-shot expiry schedule never fired (spec
section 7: "One-shot schedule loss, dead-letter delivery, expired operation
leases, and pending writes are covered by independent sweeps").

**THE EVENT IS NOT READ, AND THAT IS THE POINT.** Everything this function
acts on comes from the due-time index and from configuration -- never from the
payload. There is no entitlement key, no grant id and no action to forge: a
caller who could reach this function still cannot aim it. This mirrors
``src/app_github_sync.py``, and it is why the sweep's own tests assert on what
it enumerated rather than on a validation branch.

**THREE PASSES.** The repository sweep, the pending pass, then the team pass
(``src/github_jit/team_reconcile.py``), which cannot fail the other two: it
only logs ``pass_degraded``.

**IT NEVER TALKS TO GITHUB.** No broker invoke, no installation token, no
signing key -- exactly one worker role may invoke each broker lane, and this
is not one of them. The sweep decides from durable state and hands convergence
to the revoke lane, which already owns the scoped token, the reserved
cleanup concurrency, the pre-write drift check and the independent
verification. See ``src/github_jit/reconcile.py``'s module docstring for why
that split is deliberate rather than a gap.

**MOUNTED BY TASK 20.** The ``aws_lambda_function``, its five-minute
``aws_scheduler_schedule``, its scheduler role, its log group and its two
alarms are declared in ``infrastructure/terraform/github_jit.tf``. Task 19
had already added the IAM the handler needs (``sqs:SendMessage`` on the
revoke queue and ``dynamodb:PutItem`` on the entitlement table), and the
mounting required NO further widening: Task 20's incident/outbox rows are
UpdateItem and PutItem on the same table, both already granted. All of it is
pinned against the Terraform source, because moto authorizes everything and
no mocked test can see a missing grant, a missing env var or a schedule that
was never created.

The environment variables this handler reads are enumerated here, and
``test_terraform_sets_every_env_var_the_reconcile_handler_reads`` DERIVES the
required set from this module's source rather than restating it -- so adding
a read here without wiring it fails the build:

* ``GITHUB_ENTITLEMENTS_TABLE`` -- read via ``get_table_name``, which falls
  back to ``src/config.py``'s defaults rather than raising when unset.
* ``GITHUB_REVOKE_QUEUE_URL`` -- REQUIRED, and it raises when missing. An
  unset queue URL means every hand-off silently vanishes, which is the exact
  failure ``REVOKE_LAMBDA_NAME``'s comment records having already happened
  twice elsewhere in this codebase.
* ``GITHUB_AUTHORITY_TABLE`` -- TASK 22a. Read via ``os.environ`` directly
  (a subscript, not ``.get()``), because it addresses the AUTHORITY table's
  own `PENDING`-row sweep (``reconcile_pending_work``), a second and
  independent due-time stream from the entitlement-table sweep above. Unlike
  ``GITHUB_ENTITLEMENTS_TABLE`` this has no ``get_table_name`` fallback: the
  authority table is not one of ``src/config.py``'s defaulted names, and a
  silent fallback to the wrong table would have this pass read (and act on)
  nothing.
* ``GITHUB_AUTHORITY_FUNCTION_NAME`` -- TASK 22a. The authority Lambda's own
  name, so a due `dispatch`-phase row can be re-invoked (``Event``, no
  qualifier -- the exact shape ``app_identity_boundary.py``'s
  ``_invoke_authority_if_budget_allows`` already uses). REQUIRED for the same
  reason as ``GITHUB_REVOKE_QUEUE_URL``: an unset value would mean every
  pending-pass dispatch invocation silently never happens.

* ``GITHUB_TEAM_ENTITLEMENTS_TABLE`` -- the team pass's table, read via
  ``get_table_name``.
* ``GITHUB_TEAM_GRANT_QUEUE_URL`` and ``GITHUB_TEAM_REVOKE_QUEUE_URL`` -- where
  the team pass sends. Without either, that pass alone fails.

The authority table and authority function variables are wired on this
function's environment in THIS task (``infrastructure/terraform/github_jit.tf``'s
``github_reconcile`` function block). TASK 22b ADDS the IAM this pass needs to actually run against AWS:
`dynamodb:Query` on the authority table's `pending-index` GSI (referenced by
its constant name -- the GSI itself is Task 23's, not this task's, to
create) and `lambda:InvokeFunction` on the constructed authority ARN, in its
own statement alongside the pre-existing `OpsSlackViaBoundaryGateway` one.
The reconciliation role already held `dynamodb:GetItem`/`Query` on the BARE
authority table (`github_jit.tf`'s ``github_reconciliation_exec`` policy),
which covers ``read_pending`` but never covered a `pending-index` Query --
`_pending_query` would have been refused by AWS (never by moto) without
Task 22b's grant. `tests/github_jit/test_reconcile.py` DOES exercise this
exact function against a local (moto) GSI, and the Lambda client is stubbed
there; neither substitution can see a missing REAL IAM grant or a REAL GSI
that does not exist yet in production -- only ``tests/terraform`` pins that
shape.

TASK 22b ALSO adds two OPEN-row operator alert conditions to the pending
pass itself (spec 8.1): a `phase=approval` row with no `EVIDENCE#slack_approval`
recorded well after its own `EVIDENCE#submission.submitted_at`, and a
`phase=dispatch` row stuck on a configuration refusal. Both need the SAME
`EntitlementStore` (its incident-dedup rows) that `reconcile_due_work` above
already reads/writes -- so `lambda_handler` passes the ONE it already built
(`clients["entitlement_store"]`) into the pending pass rather than building a
second one, adding NO new environment variable to this enumeration.
"""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime

logger = logging.getLogger()
# logging.basicConfig is a NO-OP in Lambda: awslambdaric pre-installs a
# WARNING-level root handler, so the level must be set explicitly or every
# logger.info below is silently discarded (CLAUDE.md's recorded incident).
logger.setLevel(logging.INFO)


def _build_clients():
    """Constructed HERE and passed in, so the sweep itself holds no boto3
    import and every client is substitutable in tests."""
    import boto3

    from src.config import get_table_name
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.entitlement_store import EntitlementStore

    region = os.environ.get("AWS_REGION")
    return {
        # THE SAME VALUES THE REVOKE WORKER USES, restated rather than
        # imported only because both handlers construct their own config;
        # they must not drift, and the quarantine window in particular is
        # validated against the worker and network timeouts at construction.
        "config": GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        "entitlement_store": EntitlementStore(table_name=get_table_name("github_entitlements"), region_name=region),
        "sqs_client": boto3.client("sqs", region_name=region),
        "revoke_queue_url": _required_env("GITHUB_REVOKE_QUEUE_URL"),
    }


def _build_pending_clients():
    """TASK 22a. Built SEPARATELY from ``_build_clients``: the two sweeps
    read different tables and need no shared state, and keeping them apart
    means a failure constructing one (a missing env var) cannot prevent the
    other pass from even being attempted -- see ``lambda_handler``'s ordering.
    """
    import boto3

    from src.github_jit.authority_store import AuthorityStore

    region = os.environ.get("AWS_REGION")
    authority_table = os.environ["GITHUB_AUTHORITY_TABLE"]
    return {
        "authority_store": AuthorityStore(
            table_name=authority_table,
            # THE SAME TABLE NAME, not a real audit table read. This pass
            # never calls any AuthorityStore method that touches the audit
            # table (it reads the pending row, the request and its evidence,
            # through `reconcile_pending_work`) -- a real
            # `os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"]` here would be a
            # SECOND env read this handler does not otherwise need, which
            # would re-redden the terraform env pin for a table this pass
            # never writes to or reads from. AuthorityStore's constructor
            # requires SOME audit table name; this one is inert for this
            # caller.
            audit_table_name=authority_table,
            region_name=region,
            # Alerts read the request to name its entitlement.
            accept_teams=True,
        ),
        "pending_query": _pending_query,
        "lambda_client": boto3.client("lambda", region_name=region),
        "authority_function_name": _required_env("GITHUB_AUTHORITY_FUNCTION_NAME"),
    }


def _build_team_clients():
    """Built separately, inside the team pass's own ``try``: a missing variable
    must not stop the other passes."""
    import boto3
    from botocore.config import Config

    from src.config import get_table_name
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    region = os.environ.get("AWS_REGION")
    # A hung call must not use up the function. The mode is set here because the
    # image sets legacy retries. ``team_reconcile.MIN_SECONDS_PER_ROW`` is
    # derived from these three settings.
    short = Config(connect_timeout=3, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2})
    return {
        "store": TeamEntitlementStore(
            table_name=get_table_name("github_team_entitlements"),
            dynamodb_client=boto3.client("dynamodb", region_name=region, config=short),
        ),
        "sqs_client": boto3.client("sqs", region_name=region, config=short),
        "grant_queue_url": _required_env("GITHUB_TEAM_GRANT_QUEUE_URL"),
        "revoke_queue_url": _required_env("GITHUB_TEAM_REVOKE_QUEUE_URL"),
    }


def _seconds_left(context) -> float | None:
    """Seconds the Lambda has left, or ``None`` when that cannot be read."""
    try:
        return context.get_remaining_time_in_millis() / 1000
    except Exception:  # noqa: BLE001 -- unknown is never a reason to skip
        return None


def _pending_query(now):
    """Pages Task 7's sparse `pending-index` to exhaustion
    (`pending_shard = "1" AND pending_due_at <= iso(now)`, following
    `LastEvaluatedKey`), yielding one `intent_id` per KEYS_ONLY row -- the
    exact contract `reconcile_pending_work` documents. A LOW-LEVEL client
    query, not the ``AuthorityStore`` resource: the index is KEYS_ONLY and
    this function only ever needs the `pk`, so there is nothing here for the
    higher-level store to deserialize.
    """
    import boto3

    from src.github_jit import pending as pending_mod

    client = boto3.client("dynamodb", region_name=os.environ.get("AWS_REGION"))
    table_name = os.environ["GITHUB_AUTHORITY_TABLE"]
    # Fix round 1 (Opus review, M1): built from PENDING_INDEX_HASH/RANGE's own
    # attribute names rather than the literal strings, so the query, the
    # terraform GSI declaration and pending.py's constants cannot drift apart.
    hash_name = pending_mod.PENDING_INDEX_HASH[0]
    range_name = pending_mod.PENDING_INDEX_RANGE[0]
    kwargs: dict = {
        "TableName": table_name,
        "IndexName": pending_mod.PENDING_INDEX_NAME,
        "KeyConditionExpression": f"{hash_name} = :s AND {range_name} <= :now",
        "ExpressionAttributeValues": {
            ":s": {"S": pending_mod.PENDING_SHARD},
            ":now": {"S": pending_mod.iso(now)},
        },
    }
    while True:
        response = client.query(**kwargs)
        for item in response.get("Items", []):
            pk = item["pk"]["S"]
            yield pk[len("INTENT#") :]
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return
        kwargs["ExclusiveStartKey"] = last_key


def _required_env(name: str) -> str:
    """RAISES rather than defaulting. A sweep that ran with no queue URL would
    log a clean pass while every cleanup it decided on went nowhere -- worse
    than not running, because the counters would say the backlog was
    handled."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is not set: the reconciliation sweep cannot hand off cleanup")
    return value


def lambda_handler(event, context):
    """The team pass runs last (see the module docstring). Before it, run one
    reconciliation pass over EACH of the two independent due-time streams: the
    entitlement table's ``due-index`` (unchanged, Task 19), then
    the authority table's ``pending-index`` (TASK 22a, ``PENDING`` rows --
    spec 6.4/6.4a).

    ORDER AND ISOLATION ARE BOTH LOAD-BEARING (the brief, binding). The
    pending pass runs AFTER the existing sweep, in ITS OWN ``try``, and its
    exception is RE-RAISED once the existing sweep has already completed --
    never the reverse, and never swallowed. Two properties follow, and both
    matter:

    * a pending-pass failure (expected once, at first deploy: the
      `pending-index` GSI can still be backfilling -- see Task 22b) can never
      starve the entitlement-table sweep of a run it would otherwise have
      had. That sweep's own convergence work (expired grants, dead leases)
      must not silently stop because a SECOND, unrelated index is not ready.
    * the failure still REACHES this function's own error metric (via the
      re-raise), because a schedule is not a queue: there is no redelivery
      and no DLQ, so an alarm that never fires would mean the pending pass
      silently stopped working forever, not just once.
    """
    from src.github_jit.reconcile import reconcile_due_work, reconcile_pending_work

    clients = _build_clients()
    now = datetime.now(UTC)

    result = reconcile_due_work(
        sweep_id=getattr(context, "aws_request_id", "unknown"),
        now=now,
        **clients,
    )

    logger.info(
        "github_jit.reconcile.pass_complete observed_live=%d handed_off=%d failed_unattempted=%d enqueued=%d errors=%d",
        result.observed_live,
        result.handed_off,
        result.failed_unattempted,
        result.enqueued,
        result.errors,
    )

    # A FIXED TOKEN FOR THE SUSTAINED-BACKLOG ALARM. CloudWatch cannot extract
    # ``errors=1`` as a number from the line above, and filtering on
    # ``-"errors=0"`` would be fragile. Same quantity as ``reconcile._backlog``
    # (``observed_live`` is health, not backlog). ERROR, so it sits with the
    # lines operators already read.
    if result.errors > 0 or result.enqueued > 0:
        logger.error(
            "github_jit.reconcile.pass_degraded errors=%d enqueued=%d",
            result.errors,
            result.enqueued,
        )

    pending_result = None
    pending_error = None
    try:
        pending_clients = _build_pending_clients()
        # TASK 22b. THE SAME `EntitlementStore` `reconcile_due_work` JUST USED
        # ABOVE, not a second construction: the pending pass's own two new
        # alert conditions (a missing approval prompt, a dispatch row stuck
        # on a configuration refusal) dedupe incidents through the SAME
        # `_deduplicated` claim every other alert in this module uses, and
        # that claim lives on the ENTITLEMENT table -- `clients["entitlement_store"]`
        # is already built and already reads `GITHUB_ENTITLEMENTS_TABLE`
        # (via `get_table_name`, invisible to the env-var AST scan below).
        # Reusing it, rather than building a second store here, adds NO new
        # environment read this handler needs pinned.
        pending_result = reconcile_pending_work(
            now=now, entitlement_store=clients["entitlement_store"], **pending_clients
        )
        logger.info(
            "github_jit.reconcile.pending_pass_complete "
            "processed=%d dispatched=%d nudged=%d skipped=%d errors=%d unsupported=%d",
            pending_result.processed,
            pending_result.dispatched,
            pending_result.nudged,
            pending_result.skipped,
            pending_result.errors,
            pending_result.unsupported,
        )
    except Exception as error:
        # NEVER SWALLOWED. See the docstring: the existing sweep has already
        # run, so re-raising here cannot starve it -- but it still must reach
        # this function's own error metric, or the pending pass could stop
        # working with nothing to show for it.
        logger.error(
            "github_jit.reconcile.pending_pass_failed exception_class=%s",
            type(error).__name__,
        )
        pending_error = error

    # LAST, and nothing it does escapes or changes the return value.
    try:
        from src.github_jit.team_reconcile import sweep_team_grants

        team_result = sweep_team_grants(now=now, seconds_left=lambda: _seconds_left(context), **_build_team_clients())
        logger.info("github_jit.reconcile.team_pass_complete %s", team_result)
    except Exception as error:  # noqa: BLE001 -- teams must never break repository work
        logger.error("github_jit.reconcile.team_pass_failed exception_class=%s", type(error).__name__)
        logger.error("github_jit.reconcile.pass_degraded team_pass_failed=1")

    if pending_error is not None:
        raise pending_error

    return {
        "observed_live": result.observed_live,
        "handed_off": result.handed_off,
        "failed_unattempted": result.failed_unattempted,
        "enqueued": result.enqueued,
        "errors": result.errors,
        "pending_processed": pending_result.processed if pending_result else 0,
        "pending_dispatched": pending_result.dispatched if pending_result else 0,
        "pending_nudged": pending_result.nudged if pending_result else 0,
        "pending_skipped": pending_result.skipped if pending_result else 0,
        "pending_errors": pending_result.errors if pending_result else 0,
        "pending_unsupported": pending_result.unsupported if pending_result else 0,
    }
