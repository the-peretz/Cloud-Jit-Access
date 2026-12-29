"""The GitHub JIT AUTHORITY store: immutable request intents, their approval
evidence, and an append-only authority audit trail (plan Task 4; design
sections 3, 4 and 6).

This module is one half of the authorization boundary. Design section 3:
"DynamoDB GitHub authority and entitlement tables are separate from
public-writable request/projection tables. Public handlers cannot write
authorization, baseline, expiry, lease, revocation, or identity-mapping
state." The Terraform side of that boundary (which role may write which
table) lives in infrastructure/terraform/github_jit.tf and is asserted by
tests/terraform/test_github_jit.py; this module is the API that the single
authorized writer -- the private authority Lambda -- uses.

Three properties are structural here rather than conventional:

* Intents are IMMUTABLE. ``save_intent`` is a conditional PutItem; a second,
  DIFFERENT snapshot under a live intent id is refused. Design section 4
  step 3 requires that human approval bound to a snapshot's digest "cannot
  be reused for a modified role, subject, repository, or duration" -- if the
  snapshot itself could be edited in place, that binding would be worthless.
  A byte-identical re-save IS allowed, because SQS redelivery is normal.
* Cancellation is one-way. There is deliberately no un-cancel API, and
  ``cancel_intent`` uses ``if_not_exists`` so a replayed cancellation cannot
  move the recorded timestamp forward. ``claim_intent_for_execution``
  conditions on ``attribute_not_exists(cancelled_at)``, so the refusal is
  enforced by DynamoDB at the moment of claiming, not by a caller's earlier
  read (which could be stale).
* Reads that decide a mutation are STRONGLY CONSISTENT. Every method named
  ``*_for_action`` passes ``ConsistentRead=True``. This is encoded in the
  store rather than left to callers precisely because a caller that forgets
  is indistinguishable from one that did it right until the day a stale read
  authorizes a cancelled grant.

TTL: this module writes NO ttl attribute. Expiry is driven by EventBridge
schedules and the reconciliation sweep (Tasks 16/19/20); DynamoDB TTL
deletes on a best-effort basis up to 48 hours late and can never be the
expiry engine.
"""

from __future__ import annotations

import dataclasses
import logging
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.target_kinds import REPOSITORY, TARGET_KIND, TEAM, target_kind_of
from src.github_jit.team_models import TeamIntent, kind_of_intent

logger = logging.getLogger(__name__)

_INTENT_SK = "INTENT"
SUBJECT_INDEX_NAME = "github-subject-index"
_SUBJECT_QUERY_MAX = 50
_EVIDENCE_SK_PREFIX = "EVIDENCE#"
_AUDIT_SK_PREFIX = "EVENT#"


class AuthorityStoreError(Exception):
    """Base for every failure this store raises, so callers can catch the
    boundary as a whole without also swallowing botocore errors."""


class IntentConflict(AuthorityStoreError):
    """A write was refused because a DIFFERENT immutable record already
    exists under that key. Carries the stored record so the caller can log
    what it collided with rather than re-reading and racing again."""

    def __init__(self, message: str, stored: Any = None) -> None:
        super().__init__(message)
        self.stored = stored


class IntentCancelled(AuthorityStoreError):
    """Execution was refused because the intent carries a cancellation."""


class IntentNotFound(AuthorityStoreError):
    """No intent exists under that id. Distinct from a cancelled one: a
    missing intent is a delivery/routing bug, a cancelled one is a normal
    lifecycle outcome."""


class UnsupportedTargetKind(AuthorityStoreError):
    """The request is of a kind this store was not asked to handle, so it is
    not read as another: its other fields may not mean what that one's would."""

    def __init__(self, intent_id: str, target_kind: str) -> None:
        super().__init__(f"intent {intent_id} has unsupported target kind {target_kind!r}")
        self.intent_id = intent_id
        self.target_kind = target_kind


@dataclasses.dataclass(frozen=True)
class StoredIntent:
    """An intent as it came back from storage, plus the mutable authority
    state that lives alongside it. The intent itself is the immutable
    snapshot; ``cancelled_at``/``cancellation_reason`` are the only fields
    the authority may change after creation."""

    intent: GrantIntent | TeamIntent
    cancelled_at: datetime | None
    cancellation_reason: str | None
    created_at: datetime
    #: TASK 16. The absolute grant deadline ``issue_authorization_generation``
    #: anchored with ``if_not_exists`` -- read-side exposure of a value that
    #: was already being written, added because Task 16's scheduling must
    #: take the deadline from DURABLE STATE. Computing
    #: ``now + approved_duration_hours`` in a worker instead would hand a
    #: delivery that sat in the queue for two hours a two-hour-longer grant,
    #: silently, with every test still green.
    #:
    #: ``None`` until the intent has been authorized at least once, and
    #: DEFAULTED here so this is a purely additive change: no existing
    #: construction site or test needed touching. A caller that needs the
    #: deadline must refuse on ``None`` rather than substituting its own --
    #: an intent nobody authorized has no approved duration to honour.
    grant_deadline: datetime | None = None
    grant_deadline_anchored_at: datetime | None = None
    #: The monotonic authorization counter, for the same read-side reason.
    #: ``None`` before the first authorization; DynamoDB returns it as a
    #: Decimal, so it is cast to a true ``int`` on the way out.
    authorization_generation: int | None = None


def _isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_datetime(value: str, field_name: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        # Never assume UTC for a naive stored value: the models refuse naive
        # datetimes outright, so a naive one here means a writer bypassed
        # this module and the item cannot be trusted to mean what it says.
        raise IntentConflict(f"stored {field_name} is not timezone-aware: {value!r}")
    return parsed


#: The one fixed evidence id a cancellation is recorded at. Mirrored by
#: ``src.github_jit.authority.CANCELLATION_EVIDENCE_ID``; defined here too so
#: the store's ConditionCheck does not import the authority module (which
#: imports the store -- a cycle).
CANCELLATION_EVIDENCE_SK = "cancellation"


def _is_transaction_cancelled(error: ClientError) -> bool:
    """A TransactionCanceledException whose reasons include a failed condition.

    Distinguished from an ordinary ConditionalCheckFailedException because a
    transaction reports its per-item failures under a different error code,
    and treating that as an unexpected error would turn "this intent is
    cancelled" into a 500.
    """
    code = error.response.get("Error", {}).get("Code")
    if code != "TransactionCanceledException":
        return False
    reasons = error.response.get("CancellationReasons") or []
    return any(reason.get("Code") == "ConditionalCheckFailed" for reason in reasons)


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


class AuthorityStore:
    """The private authority Lambda's view of its own tables.

    ``table_name``/``audit_table_name`` are injected rather than read from
    the environment inside this class so tests (and later tasks' local
    tooling) can point it at a fixture table; production callers resolve
    them through ``src.config.get_table_name``.

    ``accept_teams`` is off unless a caller handles team requests: without it
    a team request is neither saved nor read. The claim and generation writes
    do not check the kind, so a caller reads the request first and picks its
    path from that.
    """

    def __init__(
        self,
        *,
        table_name: str,
        audit_table_name: str,
        region_name: str | None = None,
        dynamodb_resource: Any = None,
        dynamodb_client: Any = None,
        accept_teams: bool = False,
    ) -> None:
        self._accept_teams = accept_teams
        resource = dynamodb_resource or boto3.resource("dynamodb", region_name=region_name)
        self._table = resource.Table(table_name)
        self._audit_table = resource.Table(audit_table_name)
        # A SEPARATE low-level client, exactly as EvidenceReplayStore does and
        # for the same two reasons: transact_write_items exists only there
        # (claim_intent_for_execution is now a transaction -- see its
        # docstring), and the RESOURCE layer's own client would double-wrap
        # attribute values. This store already hands out attribute-value JSON
        # from evidence_transact_item, so the explicit-serialization
        # convention is the one already in force here.
        self._client = dynamodb_client or boto3.client("dynamodb", region_name=region_name)
        self._table_name = table_name

    @property
    def table_name(self) -> str:
        """The authority table's name, for callers (Task 12's §6.4a co-commit)
        that build their own low-level ``TransactItems`` against this table
        via :mod:`src.github_jit.pending` rather than through a method here."""
        return self._table_name

    def read_pending(self, intent_id: str) -> dict | None:
        """Strongly consistent read of the mutable ``PENDING`` row (Task 7).

        ``ConsistentRead=True`` for the same reason every ``*_for_action``
        read is: a decision about whether to commit an approve/deny reads
        this row, and an eventually consistent view could miss a phase
        transition that already happened.
        """
        from src.github_jit.pending import PENDING_SK

        response = self._table.get_item(
            Key={"pk": self._intent_pk(intent_id), "sk": PENDING_SK},
            ConsistentRead=True,
        )
        return response.get("Item")

    def transact_write(self, items: list[dict]) -> None:
        """A thin wrapper over the low-level client's ``transact_write_items``.

        Exists so callers that build their own attribute-value ``TransactItems``
        (the ``dispatch_put_on_approve``/``closed_put`` functions in
        :mod:`src.github_jit.pending`, alongside this store's own
        ``evidence_transact_item``) do not need to reach past this store for
        the client. Raises on any ``ClientError`` -- callers that need to
        distinguish a conditional failure from a genuine fault inspect it
        themselves, exactly as every other transaction in this module does.
        """
        self._client.transact_write_items(TransactItems=items)

    # -- intents ---------------------------------------------------------

    def save_intent(self, intent: GrantIntent | TeamIntent, *, now: datetime) -> None:
        """Persist the immutable request snapshot.

        Conditional on the item not already existing. On collision the
        stored snapshot is re-read CONSISTENTLY and compared: byte-identical
        is idempotent success (duplicate delivery), anything else raises
        ``IntentConflict``. Comparing rather than blindly succeeding is what
        stops a second, altered snapshot from being written under an intent
        id whose approval evidence is already bound.

        A cancellation already recorded on the row is PRESERVED -- the
        conditional put never fires for an existing row, so re-saving cannot
        resurrect a cancelled intent.
        """
        self._refuse_unsupported_kind(intent.intent_id, kind_of_intent(intent))
        item = self._intent_item(intent, now=now)
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            stored = self.read_intent_for_action(intent.intent_id)
            if stored is None:  # pragma: no cover - only on a concurrent delete
                raise IntentConflict(f"intent {intent.intent_id} vanished between put and read") from error
            if stored.intent != intent:
                raise IntentConflict(
                    f"intent {intent.intent_id} already exists with a different snapshot; "
                    "immutable request snapshots are never rewritten",
                    stored=stored,
                ) from error
            logger.info("github_jit.authority.intent_replay intent_id=%s", intent.intent_id)

    def read_intent_for_action(self, intent_id: str) -> StoredIntent | None:
        """Strongly consistent read. Named ``_for_action`` because anything
        deciding whether to mutate GitHub must use this rather than a query
        or an eventually consistent get."""
        response = self._table.get_item(
            Key={"pk": self._intent_pk(intent_id), "sk": _INTENT_SK},
            ConsistentRead=True,
        )
        item = response.get("Item")
        if item is None:
            return None
        return self._stored_intent(item)

    def query_subject_intent_ids(self, github_user_id: str, *, limit: int) -> list[tuple[str, str]]:
        """``(intent_id, requested_at)`` for one GitHub subject, newest first.

        Reads the KEYS_ONLY ``github-subject-index`` GSI, which is eventually
        consistent: callers re-read each intent from the base table and must
        not act on this list alone. ``requested_at`` is the stored ISO string
        (always ``+00:00``; ``+`` sorts before ``.``), so the index's string
        ordering is chronological.
        """
        if not 1 <= limit <= _SUBJECT_QUERY_MAX:
            raise ValueError(f"limit must be between 1 and {_SUBJECT_QUERY_MAX}, got {limit}")
        response = self._table.query(
            IndexName=SUBJECT_INDEX_NAME,
            KeyConditionExpression="identity_github_user_id = :subject",
            ExpressionAttributeValues={":subject": github_user_id},
            ScanIndexForward=False,
            Limit=limit,
        )
        prefix = self._intent_pk("")
        return [(item["pk"].removeprefix(prefix), item["requested_at"]) for item in response.get("Items", [])]

    def cancel_intent(self, intent_id: str, *, reason: str, now: datetime) -> None:
        """Record a one-way cancellation.

        ``if_not_exists`` on both attributes: a replayed cancellation keeps
        the ORIGINAL timestamp and reason, so the audit record continues to
        say when authority was actually withdrawn rather than when the last
        duplicate arrived. There is no method to clear these attributes.
        """
        try:
            self._table.update_item(
                Key={"pk": self._intent_pk(intent_id), "sk": _INTENT_SK},
                UpdateExpression=(
                    "SET cancelled_at = if_not_exists(cancelled_at, :now), "
                    "cancellation_reason = if_not_exists(cancellation_reason, :reason)"
                ),
                ExpressionAttributeValues={":now": _isoformat(now), ":reason": reason},
                ConditionExpression="attribute_exists(pk)",
            )
        except ClientError as error:
            if _is_conditional_failure(error):
                raise IntentNotFound(f"cannot cancel unknown intent {intent_id}") from error
            raise

    def claim_intent_for_execution(self, intent_id: str, *, worker_id: str, now: datetime) -> StoredIntent:
        """Take execution ownership of an intent, refusing a cancelled one.

        The cancellation check is a DynamoDB ConditionExpression, not a
        read-then-write: a cancellation landing between a caller's read and
        its claim must lose, and only a conditional write gives that.
        """
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        pk = serializer.serialize(self._intent_pk(intent_id))
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": {"pk": pk, "sk": serializer.serialize(_INTENT_SK)},
                            "UpdateExpression": "SET claimed_by = :worker, claimed_at = :now",
                            "ExpressionAttributeValues": {
                                ":worker": serializer.serialize(worker_id),
                                ":now": serializer.serialize(_isoformat(now)),
                            },
                            "ConditionExpression": ("attribute_exists(pk) AND attribute_not_exists(cancelled_at)"),
                        }
                    },
                    {
                        # THE PUT-ONLY BOUNDARY'S CANCELLATION CHANNEL.
                        # Task 8 gave the trusted boundary GetItem+PutItem only
                        # on this table, so it cannot call cancel_intent (an
                        # UpdateItem). It records a cancellation as an
                        # append-only row at ONE FIXED key instead, and this
                        # ConditionCheck is what makes that row actually STOP a
                        # worker -- atomically, so a cancellation landing
                        # between a worker's read and its claim still loses.
                        #
                        # A fixed key, not CANCELLATION#<n>: DynamoDB cannot
                        # ConditionCheck a prefix.
                        "ConditionCheck": {
                            "TableName": self._table_name,
                            "Key": {
                                "pk": pk,
                                "sk": serializer.serialize(f"{_EVIDENCE_SK_PREFIX}{CANCELLATION_EVIDENCE_SK}"),
                            },
                            # attribute_not_exists(pk): the HASH key. On a
                            # composite-key table either key attribute proves
                            # the ITEM is absent, and naming the partition key
                            # matches how evidence_transact_item's own Put
                            # condition is written.
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not (_is_conditional_failure(error) or _is_transaction_cancelled(error)):
                raise
            stored = self.read_intent_for_action(intent_id)
            if stored is None:
                raise IntentNotFound(f"cannot claim unknown intent {intent_id}") from error
            cancellation = self.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK)
            if cancellation is not None:
                raise IntentCancelled(f"intent {intent_id} was cancelled: {cancellation.get('reason')}") from error
            raise IntentCancelled(
                f"intent {intent_id} was cancelled at {stored.cancelled_at}: {stored.cancellation_reason}"
            ) from error
        claimed = self.read_intent_for_action(intent_id)
        if claimed is None:  # pragma: no cover - the transaction just wrote it
            raise IntentNotFound(f"cannot claim unknown intent {intent_id}")
        return claimed

    def issue_authorization_generation(
        self,
        intent_id: str,
        *,
        nonce: str,
        grant_deadline: datetime,
        now: datetime,
    ) -> tuple[int, datetime]:
        """Take the next authorization generation for this intent, atomically.

        Returns ``(generation, anchored_grant_deadline)``.

        WHY THIS IS A STORE METHOD AND NOT A READ-THEN-WRITE. Two concurrent
        renewals that each read generation 3 and each wrote 4 would produce
        two envelopes claiming to supersede the same predecessor and to
        supersede each other -- neither retired, both live. ``ADD`` is an
        atomic counter, so the increments cannot be lost.

        THE DEADLINE IS ANCHORED ONCE, with ``if_not_exists``. This is the
        rule the whole renewal design turns on: the envelope's execution
        window renews, but the DURABLE grant deadline -- when the GitHub
        access actually ends -- is fixed at the first authorization. A
        deadline recomputed as ``now + approved_duration_hours`` on each
        renewal would let a worker that sat in a queue for two hours extend
        the grant by two hours, silently, with every test still green. So the
        caller passes the deadline it WOULD anchor and this method returns
        the one that IS anchored; on a renewal those differ and the stored
        one wins.

        BOTH CANCELLATION CHANNELS ARE REFUSED, and this is a transaction
        for exactly that reason. ``cancelled_at`` is the AUTHORITY's own
        UpdateItem channel; ``EVIDENCE#cancellation`` is the only one the
        TRUSTED BOUNDARY can use, because Task 8 gave it GetItem+PutItem and
        nothing else -- so a real denial (``decision_dispatch`` ->
        ``record_cancellation``) writes the row and never touches the
        attribute. Conditioning on the attribute alone therefore missed every
        production denial, and a denied intent still minted a validly signed
        envelope. ``claim_intent_for_execution`` already had this shape; this
        method now matches it, so "a cancellation before issuance never
        yields an envelope" is true rather than merely intended.

        A fixed evidence key, not ``CANCELLATION#<n>``: DynamoDB cannot
        ConditionCheck a prefix.

        THE NONCE READBACK IS GENUINELY LOAD-BEARING HERE, and this is the
        function that makes it so. ``transact_write_items`` returns NO
        attributes -- unlike the ``update_item`` with ``ReturnValues="ALL_NEW"``
        this method used before it had to ConditionCheck the cancellation row
        -- so the post-state must be re-read, and two concurrent renewals can
        both read the SAME row. Both would otherwise believe they own the
        generation they see.

        The caller whose nonce is NOT on the row lost, and raising
        ``IntentConflict`` here rather than returning is what keeps the
        invariant that later code depends on: a loser never reaches
        ``record_authorization``, so no live authorization row is ever
        published with a nonce belonging to a different generation. The
        matching check in ``consume_authorization`` is defence in depth
        against a change to THIS handling; its comment says so and points
        back here.

        The re-read is CONSISTENT for the same reason every ``*_for_action``
        read is.

        The condition refuses a cancelled intent for the same reason
        ``claim_intent_for_execution`` does: a cancellation landing between a
        caller's read and this write must lose, and only a conditional write
        gives that.
        """
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        pk = serializer.serialize(self._intent_pk(intent_id))
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table_name,
                            "Key": {"pk": pk, "sk": serializer.serialize(_INTENT_SK)},
                            "UpdateExpression": (
                                "SET authorization_nonce = :nonce, "
                                "authorization_issued_at = :now, "
                                "grant_deadline = if_not_exists(grant_deadline, :deadline), "
                                "grant_deadline_anchored_at = if_not_exists(grant_deadline_anchored_at, :now) "
                                "ADD authorization_generation :one"
                            ),
                            "ExpressionAttributeValues": {
                                ":nonce": serializer.serialize(nonce),
                                ":now": serializer.serialize(_isoformat(now)),
                                ":deadline": serializer.serialize(_isoformat(grant_deadline)),
                                ":one": serializer.serialize(1),
                            },
                            "ConditionExpression": "attribute_exists(pk) AND attribute_not_exists(cancelled_at)",
                        }
                    },
                    {
                        # THE BOUNDARY'S CANCELLATION CHANNEL. Without this a
                        # denied intent still minted a signed envelope -- see
                        # the docstring. Same fixed key, same reasoning as
                        # claim_intent_for_execution's own ConditionCheck.
                        "ConditionCheck": {
                            "TableName": self._table_name,
                            "Key": {
                                "pk": pk,
                                "sk": serializer.serialize(f"{_EVIDENCE_SK_PREFIX}{CANCELLATION_EVIDENCE_SK}"),
                            },
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if not (_is_conditional_failure(error) or _is_transaction_cancelled(error)):
                raise
            stored = self.read_intent_for_action(intent_id)
            if stored is None:
                raise IntentNotFound(f"cannot authorize unknown intent {intent_id}") from error
            cancellation = self.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK)
            if cancellation is not None:
                raise IntentCancelled(f"intent {intent_id} was cancelled: {cancellation.get('reason')}") from error
            raise IntentCancelled(
                f"intent {intent_id} was cancelled at {stored.cancelled_at}: {stored.cancellation_reason}"
            ) from error

        # transact_write_items returns NO attributes, so the post-state is
        # re-read -- CONSISTENTLY, like every other read that decides an
        # action.
        item = self._table.get_item(
            Key={"pk": self._intent_pk(intent_id), "sk": _INTENT_SK},
            ConsistentRead=True,
        ).get("Item")
        if item is None:  # pragma: no cover - the transaction just wrote it
            raise IntentNotFound(f"intent {intent_id} vanished between authorization and read")
        if item.get("authorization_nonce") != nonce:
            raise IntentConflict(
                f"a concurrent authorization of {intent_id} took the generation; this caller must not emit an envelope"
            )
        # DynamoDB returns every N attribute as a Decimal; the envelope model
        # rejects anything that is not a true int, so this cast is
        # load-bearing rather than cosmetic.
        return int(item["authorization_generation"]), _parse_datetime(item["grant_deadline"], "grant_deadline")

    # -- evidence --------------------------------------------------------

    def save_evidence(self, intent_id: str, *, evidence_id: str, payload: dict, now: datetime) -> None:
        """Store approval/authentication evidence beside its intent.

        Conditional and never overwritten, for the same reason the intent is
        immutable: evidence that can be rewritten after the fact proves
        nothing about what was actually approved.
        """
        try:
            self._table.put_item(
                Item={
                    "pk": self._intent_pk(intent_id),
                    "sk": f"{_EVIDENCE_SK_PREFIX}{evidence_id}",
                    "intent_id": intent_id,
                    "evidence_id": evidence_id,
                    "payload": payload,
                    "created_at": _isoformat(now),
                },
                ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise IntentConflict(
                f"evidence {evidence_id} already exists for intent {intent_id}; evidence is never rewritten",
                stored=self.read_evidence(intent_id, evidence_id),
            ) from error

    def evidence_transact_item(self, intent_id: str, *, evidence_id: str, payload: dict, now: datetime) -> dict:
        """The same write ``save_evidence`` performs, as a ``TransactItems`` entry.

        Task 8 co-commits the decision's evidence with
        ``EvidenceReplayStore.complete_claim`` so that "this delivery is
        decided" and "here is what was decided" share one atomic fate. The
        condition is identical to ``save_evidence``'s, so a second writer is
        rejected by DynamoDB here exactly as it is there.

        CO-COMMITTED WITH ``complete_claim``, NEVER WITH ``begin_claim``.
        Binding it to the claim's creation would leave an evidence row behind
        a PENDING claim whose worker died; the recovering worker's takeover
        would then fail ``attribute_not_exists(sk)`` on every attempt and the
        approval would strand permanently. See
        ``tests/security/test_decision_atomicity.py`` for that reasoning in
        executable form.

        Returned as low-level attribute-value JSON because
        ``transact_write_items`` lives on the client, which does not run the
        resource layer's automatic serializer.
        """
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        item = {
            "pk": self._intent_pk(intent_id),
            "sk": f"{_EVIDENCE_SK_PREFIX}{evidence_id}",
            "intent_id": intent_id,
            "evidence_id": evidence_id,
            "payload": payload,
            "created_at": _isoformat(now),
        }
        return {
            "Put": {
                "TableName": self._table.name,
                "Item": {key: serializer.serialize(value) for key, value in item.items()},
                "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)",
            }
        }

    def record_authorization(self, intent_id: str, *, evidence_id: str, payload: dict, now: datetime) -> None:
        """Record an issued authorization: one IMMUTABLE row, one CURRENT row.

        The immutable row (``EVIDENCE#<evidence_id>#<generation>``) is the
        audit trail -- every authorization ever issued for this intent,
        conditional and never rewritten, exactly like ``save_evidence``.

        The CURRENT row (``EVIDENCE#<evidence_id>``) is the pointer, and it IS
        overwritten on renewal. That is the one deliberate exception to this
        table's never-rewrite rule and it needs the justification: "which
        authorization is live" has exactly one answer at any instant, and a
        worker must be able to read it in a single ``GetItem`` rather than
        querying every generation and computing a maximum. Conditioning the
        overwrite on the generation strictly increasing is what keeps a slow
        predecessor from writing itself back over its successor -- the same
        fencing the entitlement store uses, for the same reason.
        """
        generation = payload["generation"]
        self._table.put_item(
            Item={
                "pk": self._intent_pk(intent_id),
                "sk": f"{_EVIDENCE_SK_PREFIX}{evidence_id}#{generation}",
                "intent_id": intent_id,
                "evidence_id": f"{evidence_id}#{generation}",
                "payload": payload,
                "created_at": _isoformat(now),
            },
            ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
        )
        try:
            self._table.put_item(
                Item={
                    "pk": self._intent_pk(intent_id),
                    "sk": f"{_EVIDENCE_SK_PREFIX}{evidence_id}",
                    "intent_id": intent_id,
                    "evidence_id": evidence_id,
                    "payload": payload,
                    "created_at": _isoformat(now),
                },
                ConditionExpression="attribute_not_exists(pk) OR payload.generation < :generation",
                ExpressionAttributeValues={":generation": generation},
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            # A concurrent renewal already published a HIGHER generation. Its
            # authorization is the live one; ours is superseded before it was
            # ever used. The immutable row above still records that it was
            # issued, which is what the audit needs.
            logger.info(
                "github_jit.authority.authorization_superseded_before_publish intent_id=%s generation=%s",
                intent_id,
                generation,
            )

    def read_evidence(self, intent_id: str, evidence_id: str) -> dict | None:
        response = self._table.get_item(
            Key={"pk": self._intent_pk(intent_id), "sk": f"{_EVIDENCE_SK_PREFIX}{evidence_id}"},
            ConsistentRead=True,
        )
        item = response.get("Item")
        return None if item is None else item["payload"]

    # -- append-only audit ------------------------------------------------

    def append_audit_event(self, *, intent_id: str, event_id: str, event: dict, now: datetime) -> None:
        """Append one authority audit event.

        There is deliberately NO update or delete counterpart on this class,
        and the IAM policy grants the authority role PutItem only on the
        audit table (github_jit.tf) -- append-only is enforced at both
        layers, per design section 3's "Audit storage must prevent public
        roles from rewriting GitHub authority events."
        """
        try:
            self._audit_table.put_item(
                Item={
                    "pk": self._intent_pk(intent_id),
                    "sk": f"{_AUDIT_SK_PREFIX}{event_id}",
                    "intent_id": intent_id,
                    "event_id": event_id,
                    "event": event,
                    "recorded_at": _isoformat(now),
                },
                ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise IntentConflict(
                f"audit event {event_id} already recorded for intent {intent_id}; the audit trail is append-only"
            ) from error

    # -- serialization ----------------------------------------------------

    @staticmethod
    def _intent_pk(intent_id: str) -> str:
        return f"INTENT#{intent_id}"

    def _intent_item(self, intent: GrantIntent | TeamIntent, *, now: datetime) -> dict:
        if isinstance(intent, TeamIntent):
            target: dict = {TARGET_KIND: TEAM, "team_id": intent.team_id, "grant_mode": intent.grant_mode}
            if intent.requested_duration_hours is not None:
                target["requested_duration_hours"] = intent.requested_duration_hours
        else:
            target = {
                "repository_id": intent.repository_id,
                "role": intent.role,
                "requested_duration_hours": intent.requested_duration_hours,
            }
        return {
            "pk": self._intent_pk(intent.intent_id),
            "sk": _INTENT_SK,
            "intent_id": intent.intent_id,
            "actor_id": intent.actor_id,
            "organization_id": intent.organization_id,
            **target,
            "justification": intent.justification,
            "requested_at": _isoformat(intent.requested_at),
            "entitlement_key": intent.entitlement_key(),
            "identity_actor_id": intent.identity.actor_id,
            "identity_github_user_id": intent.identity.github_user_id,
            "identity_github_login": intent.identity.github_login,
            "identity_evidence_ref": intent.identity.evidence_ref,
            "created_at": _isoformat(now),
        }

    def _refuse_unsupported_kind(self, intent_id: str, kind: str) -> None:
        if kind == REPOSITORY or (kind == TEAM and self._accept_teams):
            return
        raise UnsupportedTargetKind(intent_id, kind)

    @staticmethod
    def _request_fields(item: dict) -> dict:
        """The stored fields every kind of request has."""
        return {
            "intent_id": item["intent_id"],
            "identity": VerifiedGitHubIdentity(
                actor_id=item["identity_actor_id"],
                github_user_id=item["identity_github_user_id"],
                github_login=item["identity_github_login"],
                evidence_ref=item["identity_evidence_ref"],
            ),
            "actor_id": item["actor_id"],
            "organization_id": item["organization_id"],
            "justification": item["justification"],
            "requested_at": _parse_datetime(item["requested_at"], "requested_at"),
        }

    def _repository_intent(self, item: dict) -> GrantIntent:
        return GrantIntent(
            **self._request_fields(item),
            repository_id=item["repository_id"],
            role=item["role"],
            # DynamoDB returns every N attribute as a Decimal, and the
            # models reject anything that is not a true int -- so this
            # cast is load-bearing, not cosmetic.
            requested_duration_hours=int(item["requested_duration_hours"]),
        )

    def _team_intent(self, item: dict) -> TeamIntent:
        # Only a whole number is converted. Anything else is left as stored for
        # the model to refuse, as is an absent or unexpected duration.
        hours = item.get("requested_duration_hours")
        if isinstance(hours, Decimal) and hours % 1 == 0:
            hours = int(hours)
        return TeamIntent(
            **self._request_fields(item),
            team_id=item["team_id"],
            grant_mode=item["grant_mode"],
            requested_duration_hours=hours,
        )

    def _stored_intent(self, item: dict) -> StoredIntent:
        # Before any other field: a row of another kind need not carry them.
        kind = target_kind_of(item)
        self._refuse_unsupported_kind(item["pk"].removeprefix(self._intent_pk("")), kind)
        cancelled_at = item.get("cancelled_at")
        grant_deadline = item.get("grant_deadline")
        grant_deadline_anchored_at = item.get("grant_deadline_anchored_at")
        authorization_generation = item.get("authorization_generation")
        return StoredIntent(
            intent=self._team_intent(item) if kind == TEAM else self._repository_intent(item),
            cancelled_at=None if cancelled_at is None else _parse_datetime(cancelled_at, "cancelled_at"),
            cancellation_reason=item.get("cancellation_reason"),
            created_at=_parse_datetime(item["created_at"], "created_at"),
            # TASK 16. Present only once the intent has been authorized.
            grant_deadline=(None if grant_deadline is None else _parse_datetime(grant_deadline, "grant_deadline")),
            grant_deadline_anchored_at=(
                None
                if grant_deadline_anchored_at is None
                else _parse_datetime(grant_deadline_anchored_at, "grant_deadline_anchored_at")
            ),
            # A true int, not the Decimal DynamoDB returns: the models reject
            # anything that is not, so the cast is load-bearing.
            authorization_generation=(None if authorization_generation is None else int(authorization_generation)),
        )
