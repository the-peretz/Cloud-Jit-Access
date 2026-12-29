"""``cloud-access-bot-github-grant-worker`` -- the SQS-triggered grant worker.

THE ONLY CODE IN THIS FEATURE THAT CAUSES A GITHUB WRITE. It is a thin
adapter: it builds the AWS clients, reads the configured scope from the
environment, and hands everything to ``src/github_jit/grant.py``, which owns
the order and every refusal. Nothing decided here.

WHY THE CLIENTS ARE BUILT PER INVOCATION AND NOT AT MODULE SCOPE. The GitHub
transport anchors a worker deadline budget at construction (Task 12's ONE
CLIENT PER WORKER INVOCATION rule) and ``grant.py`` builds it from the token
this invocation minted. Caching a broker or a client across invocations hands
a later one an already-expired budget.

THE INVOCATION DEADLINE IS READ FROM THE LAMBDA CONTEXT, NOT COMPUTED. It is
persisted as the operation lease, and Task 19 quarantines unknown calls on it,
so it has to describe when THIS INVOCATION actually stops. ``now +
worker_timeout_seconds`` would be a guess that ignores however much of the
budget the invocation already spent -- and a lease that expires while its
holder is still running is how one decision gets executed twice.

NO CREDENTIALS ARE READ HERE. Every client is built from the Lambda's own
execution role; there is no key material, no profile, and no
``sts:AssumeRole`` anywhere in this module or in ``grant.py``. The GitHub
credential is never constructed locally either -- it is minted by the broker
lane, over a synchronous invoke, and never touches durable state.

EVERY ENVIRONMENT VARIABLE READ HERE IS PINNED against this function's
Terraform ``environment`` block by tests/terraform/test_github_jit.py, which
DERIVES the required set from this module's own source (and its
``src/github_jit/**`` import closure) rather than from a hand-written list.
Moto authorizes everything, so no mocked test can see a missing variable or a
missing IAM grant; the terraform-derived pin is what does.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime, timedelta

logger = logging.getLogger()
logger.setLevel(logging.INFO)

#: Fallback used ONLY when the runtime gives no remaining-time budget (a
#: direct/test invocation with a stub context). A real Lambda always supplies
#: one, and the value is deliberately SHORTER than the configured worker
#: timeout so a missing budget can never produce a LONGER lease than a real
#: invocation would -- an over-long lease is the dangerous direction, because
#: it delays a successor's quarantine.
_FALLBACK_REMAINING_MS = 15_000


def _invocation_deadline(context, *, now: datetime) -> datetime:
    """When THIS invocation stops, as an absolute time."""
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if callable(remaining):
        try:
            return now + timedelta(milliseconds=int(remaining()))
        except Exception as error:  # noqa: BLE001 -- a stub context must not break the worker
            logger.warning("github_jit.grant.remaining_time_unreadable exception_class=%s", type(error).__name__)
    return now + timedelta(milliseconds=_FALLBACK_REMAINING_MS)


def _build_clients():
    """Assemble the production wiring, ONCE PER INVOCATION.

    A FUNCTION rather than module state, and returned as a plain dict so a
    test can substitute the whole set at one seam instead of patching six
    names. Nothing here is cached across invocations: the GitHub transport
    anchors a deadline budget at construction (Task 12), so a client reused by
    a later invocation would start already out of budget.

    Every value is read from the environment or built from the Lambda's own
    execution role. No credential is read and no role is assumed.
    """
    import boto3

    from src.config import get_table_name
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.catalog import CatalogStore
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.entitlement_store import EntitlementStore
    from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationVerifier

    from src.github_jit.org_config import parse_organizations

    from src.core.flags import is_enabled

    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    organization_logins = {
        organization.organization_id: organization.login for organization in organizations.organizations
    }
    primary_organization_id = organizations.primary.organization_id

    def admit_organization(organization_id: str) -> str | None:
        """The grant worker's org gate: None admits, a string is the refusal
        reason. Runs before the claim (authority.consume_authorization). A
        non-primary org is paused while github_jit.multi_org_picker is off: a
        pre-claim refusal, ACKed like granting_disabled."""
        if organization_id not in organization_logins:
            return "organization_not_configured"
        if organization_id != primary_organization_id and not is_enabled("github_jit.multi_org_picker"):
            return "organization_paused"
        return None

    region = os.environ.get("AWS_REGION")
    return {
        "config": GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        "verifier": AuthorizationVerifier(
            kms_client=boto3.client("kms", region_name=region),
            key_id=os.environ["GITHUB_AUTHORIZATION_KEY_ID"],
            # STATED, never defaulted: this worker redeems GRANT envelopes
            # only, so a revoke authorization presented here is refused as
            # audience_mismatch rather than executed.
            audience=GRANT_AUDIENCE,
        ),
        "authority_store": AuthorityStore(
            table_name=get_table_name("github_authority"),
            audit_table_name=get_table_name("github_authority_audit"),
            region_name=region,
        ),
        "entitlement_store": EntitlementStore(table_name=get_table_name("github_entitlements"), region_name=region),
        "catalog_store": CatalogStore(table_name=get_table_name("github_catalog"), region_name=region),
        "lambda_client": boto3.client("lambda", region_name=region),
        "scheduler_client": boto3.client("scheduler", region_name=region),
        "broker_function_name": os.environ["GITHUB_GRANT_BROKER_FUNCTION_NAME"],
        "organization_logins": organization_logins,
        "admit_organization": admit_organization,
        "revoke_queue_arn": os.environ["GITHUB_REVOKE_QUEUE_ARN"],
        "scheduler_role_arn": os.environ["GITHUB_EXPIRY_SCHEDULER_ROLE_ARN"],
    }


def lambda_handler(event, context):
    """Process one SQS batch of grant deliveries.

    ``ReportBatchItemFailures`` IS THE RESPONSE CONTRACT, and an EMPTY list
    ACKS EVERY RECORD -- which is why what goes in it is a correctness
    decision rather than bookkeeping. The split is PRE-CLAIM vs POST-CLAIM:

    * **PRE-CLAIM** -- a malformed body, or a failure before
      ``consume_authorization`` has written the operation row (a KMS throttle
      in ``verify``, a DynamoDB throttle in ``begin_operation``). NOTHING is
      durable, so ACKing deletes the message and LOSES a valid authorization
      until re-authorization after the envelope's TTL. REPORTED, so the queue
      redelivers and ``maxReceiveCount`` eventually routes it to the DLQ.
    * **POST-CLAIM** -- the operation row exists. A redelivery OBSERVES it
      (``claim.replayed``) and cannot repeat the write, so a retry buys
      nothing and only burns attempts toward the DLQ. ACKED; the
      reconciliation sweep owns recovery, which is what the operation lease
      and its recorded invocation deadline are for.
    * **GRANTING DISABLED (M10)** -- a THIRD exit, before either of the
      above: ``github_jit.grant_enabled`` is read at RUNTIME, before
      ``execute_grant`` is ever called. Nothing is claimed, so ACKING is
      safe -- the authority's own sweep re-authorises the intent or lets its
      envelope expire.

    A refusal or a ``pending`` verdict is NOT a batch failure either: both are
    fully processed outcomes with durable state behind them.
    """
    from src.core.flags import is_enabled
    from src.github_jit import followup_nudge
    from src.github_jit.grant import execute_grant

    clients = _build_clients()

    failures: list[dict] = []
    for record in (event or {}).get("Records") or []:
        message_id = record.get("messageId")
        now = datetime.now(UTC)

        try:
            body = json.loads(record.get("body") or "{}")
            token = body["authorization"]
        except Exception:  # noqa: BLE001 -- ANY unreadable body must be reported, not classified
            # REPORTED, not dropped. This delivery can never succeed, but
            # ACKing it DELETES it: the DLQ never sees it and the failure is
            # invisible to everyone. Reporting lets maxReceiveCount carry it
            # to the DLQ where an operator can actually find it.
            logger.error("github_jit.grant.malformed_delivery message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue

        # -- M10: grant_enabled READ AT RUNTIME, BEFORE execute_grant. --------
        # A SECOND, independent gate from the authority's own step-7 check
        # (src/app_github_authority.py): that one runs before a token is ever
        # sent, so this one is what makes killing the lane stop a token that
        # is ALREADY IN THE QUEUE, within the reconciliation window rather
        # than only stopping future ones. Nothing has been claimed yet --
        # execute_grant has not run -- so ACKing here is safe: the authority's
        # own sweep re-authorises the intent or lets its envelope expire.
        if not is_enabled("github_jit.grant_enabled"):
            logger.info("github_jit.grant.granting_disabled message_id=%s", message_id)
            continue

        try:
            result = execute_grant(
                token,
                worker_id=getattr(context, "aws_request_id", "unknown"),
                invocation_deadline=_invocation_deadline(context, now=now),
                now=now,
                **clients,
            )
        except Exception:
            # PRE-CLAIM IN EVERY CASE execute_grant ACCOUNTS FOR -- but this
            # is a judgement about the likely case, NOT a proof. execute_grant
            # converts every refusal it can reach -- envelope, authority
            # state, broker, provider -- into a typed GrantResult, and after
            # the claim it returns "pending" rather than raising; its
            # post-claim AWS calls catch ClientError explicitly for exactly
            # this reason. So an exception arriving here is overwhelmingly an
            # infrastructure failure (a KMS or DynamoDB throttle) from before
            # the operation row was written: nothing is durable, and ACKing
            # would lose a valid authorization.
            #
            # A post-claim escape is not IMPOSSIBLE, though, and this branch
            # cannot tell the two apart -- there is no claim in scope to ask.
            # Reporting one costs a redelivery that merely OBSERVES the
            # existing operation and an attempt burned toward the DLQ.
            #
            # Reported, therefore. The cost of being wrong in this direction
            # is a redelivery that observes an existing operation and does
            # nothing; the cost of the other direction is silent loss.
            logger.exception("github_jit.grant.unhandled message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue

        # EVERY GrantResult IS A PROCESSED DELIVERY -- including "refused" and
        # "pending". Both have durable state behind them and neither is made
        # better by redelivery: a refusal is a decision, and a pending write
        # must never be retried because it may already have applied.
        logger.info(
            "github_jit.grant.delivery_complete message_id=%s outcome=%s reason=%s",
            message_id,
            result.outcome,
            result.reason,
        )

        # -- THE FOLLOW-UP NUDGE, AFTER THE DURABLE WRITE. --------------------
        # execute_grant has already returned -- its result is final and
        # recorded -- so a nudge here can never gate, delay or reverse the
        # grant outcome. Best effort and never raising outward: a Slack/Lambda
        # failure must not turn a successfully processed delivery into a
        # reported batch failure, which would cause the queue to redeliver a
        # decision that is already recorded. Keyed by the MESSAGE's own
        # intent_id (the authority's own send already carries it), never by
        # anything execute_grant returned, so a stored GrantResult with no
        # intent_id of its own still lets F be re-driven for the right intent.
        intent_id = body.get("intent_id")
        if isinstance(intent_id, str) and intent_id:
            try:
                followup_nudge.nudge(intent_id)
            except Exception:  # noqa: BLE001 -- best-effort; must never affect the batch response
                logger.exception("github_jit.grant.nudge_failed message_id=%s", message_id)

    return {"batchItemFailures": failures}
