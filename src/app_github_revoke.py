"""``cloud-access-bot-github-revoke-worker`` -- the SQS-triggered revoke worker.

A thin adapter, exactly like ``src/app_github_grant.py``: it builds the AWS
clients, reads the configured scope from the environment, and hands everything
to ``src/github_jit/revoke.py``, which owns the order and every refusal.
Nothing is decided here.

WHAT ARRIVES. The expiry one-shot's payload (``src/github_jit/scheduling.py``)
carries IDENTITY ONLY -- ``entitlement_key`` and ``grant_id`` among them, and
NO role, login, permission or duration. Every value that decides WHAT ROLE a
user ends up with is re-read from durable state, so a forged or edited message
cannot steer that.

THE ONE THING IT *CAN* STEER, STATED PRECISELY RATHER THAN CLAIMED AWAY.
``action`` selects whether the lease is CANCELLED before cleanup, so anyone
holding ``sqs:SendMessage`` on this queue -- or ``scheduler:CreateSchedule``
targeting it -- can end a LIVE lease EARLY by sending
``deprovision_github_grant``. That is DENIAL-ONLY and permitted by design
(early revocation is the manual-revoke feature), but the payload is NOT inert:
Task 24 must not widen ``CreateSchedule`` or the queue's writer set believing
that it is. What no message can do in any direction is grant, extend or
uncancel.

WHY THE CLIENTS ARE BUILT PER INVOCATION. The GitHub transport anchors a
worker deadline budget at construction (Task 12's ONE CLIENT PER WORKER
INVOCATION rule) and ``revoke.py`` builds it from the token this invocation
minted. Caching a broker or a client across invocations hands a later one an
already-expired budget.

THE INVOCATION DEADLINE IS READ FROM THE LAMBDA CONTEXT, NOT COMPUTED. It is
persisted as the operation lease, and Task 19 quarantines unknown calls on it,
so it has to describe when THIS INVOCATION actually stops.

NO CREDENTIALS ARE READ HERE. Every client is built from the Lambda's own
execution role. The GitHub credential is minted by the revoke broker lane over
a synchronous invoke and never touches durable state.

EVERY ENVIRONMENT VARIABLE READ HERE IS PINNED against this function's
Terraform ``environment`` block by tests/terraform/test_github_jit.py, which
DERIVES the required set from this module's own source and its
``src/github_jit/**`` import closure. Moto authorizes everything, so no mocked
test can see a missing variable or a missing IAM grant; the terraform-derived
pin is what does.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime, timedelta

from src.github_jit import followup_nudge
from src.github_jit.revoke import execute_revoke

logger = logging.getLogger()
logger.setLevel(logging.INFO)

#: Fallback used ONLY when the runtime gives no remaining-time budget (a
#: direct/test invocation with a stub context). Deliberately SHORTER than the
#: configured worker timeout so a missing budget can never produce a LONGER
#: lease than a real invocation would -- an over-long lease delays a
#: successor's quarantine, which is the dangerous direction.
_FALLBACK_REMAINING_MS = 15_000

#: The expiry one-shot's action (src/github_jit/scheduling.py). The DEFAULT
#: when a message names none, because the scheduler's payload predates the
#: departure lane and the deadline is the authority there.
EXPIRY_ACTION = "expire_github_grant"

#: The departure-cleanup action (src/services/scim_deprovision.py). The ONLY
#: value that cancels a lease before cleaning it up.
DEPROVISION_ACTION = "deprovision_github_grant"

#: A CLOSED SET. An action outside it is reported, never treated as an expiry.
_ACTIONS = frozenset({EXPIRY_ACTION, DEPROVISION_ACTION})


def _invocation_deadline(context, *, now: datetime) -> datetime:
    """When THIS invocation stops, as an absolute time."""
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if callable(remaining):
        try:
            return now + timedelta(milliseconds=int(remaining()))
        except Exception as error:  # noqa: BLE001 -- a stub context must not break the worker
            logger.warning("github_jit.revoke.remaining_time_unreadable exception_class=%s", type(error).__name__)
    return now + timedelta(milliseconds=_FALLBACK_REMAINING_MS)


def _build_clients():
    """Assemble the production wiring, ONCE PER INVOCATION.

    A FUNCTION rather than module state, returned as a plain dict so a test
    can substitute the whole set at one seam. Nothing is cached across
    invocations.

    NOTABLY ABSENT: no KMS verifier and no authority store. This worker
    redeems NO signed envelope -- the revoke lane's authority is the durable
    ``REVOCATION_PENDING`` operation row, which ``revoke.py`` writes itself
    (Task 13). The revoke BROKER holds no authority-table grant either, and
    adding a read here would need IAM widened in the same commit.
    """
    import boto3

    from src.config import get_table_name
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.entitlement_store import EntitlementStore

    from src.github_jit.org_config import parse_organizations

    organization_logins = {
        organization.organization_id: organization.login
        for organization in parse_organizations(os.environ["GITHUB_ORGANIZATIONS"]).organizations
    }

    region = os.environ.get("AWS_REGION")
    return {
        "config": GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        "entitlement_store": EntitlementStore(table_name=get_table_name("github_entitlements"), region_name=region),
        "lambda_client": boto3.client("lambda", region_name=region),
        "broker_function_name": os.environ["GITHUB_REVOKE_BROKER_FUNCTION_NAME"],
        "organization_logins": organization_logins,
    }


def lambda_handler(event, context):
    """Process one SQS batch of revoke deliveries.

    ``ReportBatchItemFailures`` IS THE RESPONSE CONTRACT, and AN EMPTY LIST
    ACKS EVERY RECORD -- which is why what goes in it is a correctness
    decision rather than bookkeeping. Task 17 shipped ``failures = []`` and
    silently lost every failed delivery. NOTHING IS RETRIED UNLESS IT IS
    REPORTED.

    * **REPORTED** -- a malformed or incomplete body, and ANY exception
      escaping ``execute_revoke``. An escape is overwhelmingly infrastructure
      (a DynamoDB throttle) from before the operation row was written, so
      nothing is durable and ACKing would lose the delivery entirely. A
      malformed body can never succeed, but reporting is still right: ACKing
      DELETES it, so the DLQ never sees it and nobody learns it happened.
    * **ACKED** -- EVERY ``RevokeResult``, including ``pending``. A pending
      revocation is already durable -- ``REVOCATION_PENDING``, its due-index
      entry intact, ``manual_review`` set and an operator alerted -- and the
      sweep owns it. Redriving would re-attempt a mutation that may already
      have applied.
    """
    clients = _build_clients()

    failures: list[dict] = []
    for record in (event or {}).get("Records") or []:
        message_id = record.get("messageId")
        now = datetime.now(UTC)

        try:
            body = json.loads(record.get("body") or "{}")
            entitlement_key = body["entitlement_key"]
            grant_id = body["grant_id"]
            if not entitlement_key or not grant_id:
                raise ValueError("empty identity")
            # THE ACTION SELECTS ONLY *WHETHER TO CANCEL FIRST*, and the
            # vocabulary is a CLOSED SET. There is no action a public SCIM
            # event can name that grants, extends or uncancels anything: both
            # members converge on the same cleanup, one of them truncating the
            # lease first. An unrecognised action is REFUSED rather than
            # defaulting, so a future sender cannot silently get expiry
            # semantics for something else.
            action = body.get("action", EXPIRY_ACTION)
            if action not in _ACTIONS:
                raise ValueError("unknown action")
            cancel_first = action == DEPROVISION_ACTION
        except Exception:  # noqa: BLE001 -- ANY unreadable body must be reported, not classified
            logger.error("github_jit.revoke.malformed_delivery message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue

        try:
            result = execute_revoke(
                entitlement_key=entitlement_key,
                grant_id=grant_id,
                cancel_first=cancel_first,
                cancellation_reason="deprovisioned",
                worker_id=getattr(context, "aws_request_id", "unknown"),
                invocation_deadline=_invocation_deadline(context, now=now),
                now=now,
                **clients,
            )
        except Exception:
            # ``execute_revoke`` converts every refusal it can reach into a
            # typed RevokeResult, so an exception here is almost certainly an
            # infrastructure failure before anything durable existed. This
            # branch cannot PROVE that -- there is no claim in scope to ask --
            # but the costs are asymmetric: reporting a post-claim escape
            # costs a redelivery that merely replays, while ACKing a pre-claim
            # one loses the revocation until the sweep finds it.
            logger.exception("github_jit.revoke.unhandled message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue

        logger.info(
            "github_jit.revoke.delivery_complete message_id=%s outcome=%s reason=%s",
            message_id,
            result.outcome,
            result.reason,
        )

        # -- Q10: NUDGE F AFTER A REVOCATION SETTLES. -------------------------
        # "Settles" means outcome in {"revoked", "already_revoked"} -- access
        # has ACTUALLY ended for this grant, which is the one case F has
        # something new to render (the marker-guarded access-ended DM).
        #
        # FINAL WAVE, GROUP C (Task 21): "already_revoked" is nudged TOO, not
        # only "revoked". "already_revoked" is a REPLAY -- nothing was said to
        # GitHub again -- but a replay is not proof F was ever nudged for the
        # original revocation: a prior delivery could have crashed AFTER the
        # durable revoke write but BEFORE its own nudge call, and a
        # redelivery of that exact message replays into "already_revoked",
        # never back into "revoked". Without nudging here too, that crash
        # left the access-ended DM permanently unsent -- no later delivery of
        # this message could ever produce a "revoked" outcome again to retry
        # it. Nudging on a replay is safe regardless of whether the earlier
        # nudge actually landed: F's own at-most-once notification markers
        # (design 5.4) already prevent a duplicate DM, so the worst case is
        # one harmless, no-op re-render. "pending" means nothing changed yet
        # -- the sweep owns recovery and will nudge again once it resolves.
        #
        # THE INTENT ID IS DERIVED FROM THE GRANT ID: grant_id_for
        # (src/github_jit/grant.py) mints every grant id as "g-<intent_id>",
        # so a grant id that does not start with "g-" has no derivable
        # intent and must not nudge with a wrong or truncated id.
        #
        # Best effort and never raising outward, exactly like the grant
        # worker: execute_revoke has already returned, so a nudge failure can
        # never reverse or re-drive an already-recorded revocation.
        intent_id = (
            result.grant_id.removeprefix("g-")
            if result.outcome in ("revoked", "already_revoked") and result.grant_id and result.grant_id.startswith("g-")
            else None
        )
        if intent_id:
            try:
                followup_nudge.nudge(intent_id)
            except Exception:  # noqa: BLE001 -- best-effort; must never affect the batch response
                logger.exception("github_jit.revoke.nudge_failed message_id=%s", message_id)

    return {"batchItemFailures": failures}
