"""Task 14: the repository CATALOG -- what is requestable, and what a grant
validates against.

Read-only. Nothing in this module mutates anything at GitHub, and the token it
is handed is read-only by construction (Task 13's sync lane: ``metadata:
read``, ``administration: read``, ``members: read``, no ``repository_ids``).

**THE CENTRAL RULE: an incomplete enumeration must never be published.** Spec
section 5: "Catalog and identity sync run every five minutes initially and
publish only complete paginated snapshots", and "failed sync alerts without
deleting the last good snapshot". An incomplete enumeration that publishes
anyway is the defect this task most plausibly ships, so completeness is
proven in three independent places:

1. Task 12's ``PaginatedResult.complete`` must be True. It is False for a
   failed page, an off-host ``next`` link, an exhausted budget, a capped walk
   and a malformed body -- every one of which would otherwise look like a
   short catalog.
2. Every row must parse into a ``RepositoryRecord`` with a numeric ID. A row
   we cannot key on an immutable ID is not a catalog entry, and its presence
   makes the whole enumeration incomplete rather than being dropped quietly.
3. Publication is TWO PHASES with a conditional pointer flip, so a crash
   between them leaves the previous snapshot serving (see ``CatalogStore``).

**WHY ``GET /orgs/{org}/repos`` AND NOT ``GET /installation/repositories``.**
The latter returns an OBJECT (``{"total_count", "repository_selection",
"repositories": [...]}``). Task 12's ``list_paginated`` requires each page's
body to be a JSON array and classifies anything else ``malformed_response``,
so that path would fail on page 1 in production while a bare-list fixture
passed in tests. The organization path returns a plain array. Pinned by
``test_enumeration_never_uses_the_object_shaped_installation_repositories_path``.

**WHERE THE 301 LANDS, AND WHY IT IS NOT A REMOVAL.** Task 12 never follows a
redirect, so a renamed or transferred repository yields ``UNKNOWN`` /
``unexpected_redirect`` on every PER-REPOSITORY call. List endpoints do not
301: a rename appears as a new ``name`` on the SAME numeric ``id``, and a
transfer out appears as absence from a COMPLETE list. Therefore:

* Enumeration issues no per-repository GET at all, so a moved repository
  cannot stick the whole catalog.
* ``check_repository_fresh`` maps ``unexpected_redirect`` to
  ``repository_moved`` -- stuck-incomplete, never "removed". A ``404`` is
  ``repository_unverifiable``, also never absence.

**NAMES ARE FOR PRESENTATION ONLY.** Every record carries the immutable
numeric ID and the current name. Task 9 established that a name-based rule
would let anyone with repo-admin rename their way past a DENY, so every key
here is the ID.

**STALE vs FRESH, SEPARATED BY TYPE.** ``CatalogSnapshot``/
``RepositoryRecord`` are picker data bounded by
``config.picker_cache_max_age_seconds``. ``FreshRepository`` is returned only
by a function that just made a live call and carries no ``published_at`` at
all, so a snapshot row cannot be passed where fresh evidence is required --
the requirement is structural, not advisory.
"""

from __future__ import annotations

import dataclasses
import enum
import logging
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.github_jit.client import MAX_RESPONSE_BYTES, CallOutcome, GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import ROLE_ORDER

logger = logging.getLogger(__name__)

#: The walk warns once a page or the clock passes this share of its cap, so
#: the alarm fires while there is still room to act (per_page or the budget).
WALK_HEADROOM_FRACTION = 0.7

#: The single pointer item the picker reads. One partition key for every
#: pointer kind so a reader needs one GetItem, and a range key per kind.
CATALOG_POINTER_PK = "CURRENT"
CATALOG_POINTER_SK = "CATALOG"
IDENTITY_POINTER_SK = "IDENTITY"

_SNAPSHOT_PK_PREFIX = "SNAPSHOT#"
_STATUS_PK = "STATUS"

#: DynamoDB's hard limit for one BatchWriteItem request.
_BATCH_SIZE = 25
#: Retries for ``UnprocessedItems``. If items remain after these, the staging
#: is abandoned WITHOUT flipping the pointer -- a partially staged generation
#: is simply never named by anything.
_MAX_BATCH_RETRIES = 5


class SnapshotNotPublished(LookupError):
    """There is no per-org pointer for THIS organization.

    Before an organization's first publish it always lands here. The retired
    single-org (legacy) pointers are never consulted. Raised by the catalog AND
    identity readers; a caller may treat it as "this organization has not been
    published yet".
    """


class SnapshotOrganizationMismatch(LookupError):
    """The per-org pointer itself names another organization (corruption)."""


class SnapshotIncomplete(LookupError):
    """A pointer exists but its generation holds fewer rows than it claims.

    Deliberately NOT a ``SnapshotNotPublished``: the organization HAS been
    published, and a short generation is damage, not "not yet".
    """


@dataclasses.dataclass(frozen=True)
class SnapshotLayout:
    """Where one organization's snapshot lives.

    ``legacy=True`` is the retired single-org key shape (``CURRENT/CATALOG``,
    ``SNAPSHOT#<gen>``, ``STATUS/CATALOG``). Nothing in production constructs
    it any more: it stays only to document those key shapes for the later data
    step and ``scripts/github_catalog_prune_orphans.py``. The per-org shape
    suffixes the organization id so two organizations published with the same
    ``now`` never share a partition.
    """

    organization_id: str
    legacy: bool = False

    def pointer_sk(self, kind: str) -> str:
        return kind if self.legacy else f"{kind}#{self.organization_id}"

    def status_sk(self, kind: str) -> str:
        return kind if self.legacy else f"{kind}#{self.organization_id}"

    def snapshot_pk(self, generation: int) -> str:
        if self.legacy:
            return f"{_SNAPSHOT_PK_PREFIX}{generation}"
        return f"{_SNAPSHOT_PK_PREFIX}{self.organization_id}#{generation}"


def layouts_for(organization_id: str) -> tuple[SnapshotLayout, ...]:
    """The layouts a sync publishes for one organization: the per-org shape only."""
    return (SnapshotLayout(organization_id),)


class CatalogSyncOutcome(str, enum.Enum):
    """What one sync run did.

    ``FAILED_INCOMPLETE`` is deliberately not called "failed": the
    distinction that matters to every caller is that the enumeration was not
    complete, and therefore nothing was published and the last good snapshot
    is untouched.
    """

    PUBLISHED = "published"
    FAILED_INCOMPLETE = "failed_incomplete"
    FAILED_PUBLICATION = "failed_publication"


@dataclasses.dataclass(frozen=True)
class RepositoryRecord:
    """One published catalog row. PICKER DATA.

    ``repository_id`` is the immutable numeric ID as a string (DynamoDB
    numbers round-trip as ``Decimal``, and every other identifier in this
    feature is a string). ``name`` is presentation only.
    """

    repository_id: str
    node_id: str
    name: str
    organization_id: str
    organization_login: str
    private: bool
    archived: bool
    #: Explicitly marked, per the brief: "Mark archived/unwritable repos
    #: explicitly". False for archived, disabled, or no administration
    #: permission -- a collaborator permission cannot be applied to any of
    #: them, so presenting them as requestable would produce a grant that
    #: fails at the provider.
    writable: bool

    def to_item(self, *, layout: SnapshotLayout, generation: int) -> dict:
        return {
            "pk": layout.snapshot_pk(generation),
            "sk": f"REPO#{self.repository_id}",
            "repository_id": self.repository_id,
            "node_id": self.node_id,
            "name": self.name,
            "organization_id": self.organization_id,
            "organization_login": self.organization_login,
            "private": self.private,
            "archived": self.archived,
            "writable": self.writable,
        }

    @classmethod
    def from_item(cls, item: dict) -> RepositoryRecord:
        return cls(
            repository_id=str(item["repository_id"]),
            node_id=str(item.get("node_id") or ""),
            name=str(item.get("name") or ""),
            organization_id=str(item["organization_id"]),
            organization_login=str(item.get("organization_login") or ""),
            private=bool(item.get("private")),
            archived=bool(item.get("archived")),
            writable=bool(item.get("writable")),
        )


@dataclasses.dataclass(frozen=True)
class FreshRepository:
    """A repository observed by a LIVE call, just now.

    A DISTINCT TYPE from ``RepositoryRecord``, and deliberately so: create-time
    authorization must use fresh provider evidence rather than the
    600-second picker cache, and the cleanest enforcement of that is that a
    picker row is the wrong class. There is no ``published_at`` here, because
    there is no age to reason about.

    ``exists`` is TRI-STATE. ``None`` means UNKNOWN -- which is what a 301
    (moved) and a 404 (inaccessible or absent, indistinguishable) both
    produce. It is never False on an ambiguous answer.
    """

    exists: bool | None
    blocked_reason: str | None
    repository_id: str | None = None
    node_id: str | None = None
    name: str | None = None
    archived: bool | None = None
    writable: bool | None = None
    fresh: bool = True


@dataclasses.dataclass(frozen=True)
class EnumerationResult:
    """``complete`` is the load-bearing field, exactly as on Task 12's
    ``PaginatedResult``: publication is conditional on it being True."""

    complete: bool
    repositories: tuple[RepositoryRecord, ...] = ()
    reason: str | None = None


@dataclasses.dataclass(frozen=True)
class CatalogSnapshot:
    """A published, complete snapshot. PICKER DATA -- see ``is_stale``."""

    generation: int
    published_at: datetime
    item_count: int
    organization_id: str
    repositories: tuple[RepositoryRecord, ...]

    def is_stale(self, *, now: datetime, config: GitHubJitConfig) -> bool:
        """Older than the configured picker bound.

        The bound is read from ``GitHubJitConfig.picker_cache_max_age_seconds``
        and never restated as a literal here: the plan's Initial Controls set
        sync at 300s and the picker bound at 600s, and the config object holds
        both with a validated relationship.
        """
        return (now - self.published_at).total_seconds() > config.picker_cache_max_age_seconds


@dataclasses.dataclass(frozen=True)
class SyncResult:
    outcome: CatalogSyncOutcome
    generation: int | None = None
    item_count: int = 0
    reason: str | None = None


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


class CatalogStore:
    """Two-phase, generation-based snapshot publication.

    **Phase 1 -- stage.** Rows are written under ``pk="SNAPSHOT#<gen>"``.
    Nothing reads that generation, so a crash mid-write leaves the previous
    snapshot fully intact and serving.

    **Phase 2 -- flip.** ONE pointer item is written with
    ``ConditionExpression`` requiring the new generation to be strictly
    greater than the stored one (or the pointer absent). DYNAMODB rejects a
    backwards move, not a local comparison -- a slow predecessor cannot
    overwrite a successor's snapshot.

    ``transact_write_items`` is deliberately not used: it would require
    ``dynamodb:ConditionCheckItem``, which ``github_sync_exec`` does not hold,
    and widening IAM to match code is the wrong direction.

    **2026-09-18 retention fix.** Superseded catalog generations used to be
    kept forever (112 distinct ``SNAPSHOT#<gen>`` partitions retained after
    ~9 hours live, ~148k rows/day, unbounded). ``publish_pointer`` now
    optionally carries ``previous_generations`` -- the bounded history of
    still-retained superseded generations -- inside the SAME conditional
    PutItem that flips CURRENT, so the pointer and its own prune history can
    never disagree (a separate tracking write could desync from the flip on
    a crash, or race a concurrent flip). ``delete_generation_rows``, called by
    ``sync_catalog`` for whatever falls outside the retained window, deletes
    the dropped generations' exact rows via ``BatchWriteItem``
    ``DeleteRequest`` -- no ``dynamodb:DeleteItem`` grant needed, since
    ``BatchWriteItem`` already authorizes both request shapes and
    ``github_sync_exec`` already holds it for staging. This is a disclosed,
    additive change to that grant's effect, not a widening of the action set
    itself.

    Pruning deletes ONLY the exact ``(pk, sk)`` keys a generation's own
    ``query_generation`` returns, never a partition wholesale: the identity
    sync (``src/github_jit/identity.py``) writes ``IDENTITY#`` rows under the
    SAME ``SNAPSHOT#<gen>`` partition prefix, and ``src/app_github_sync.py``
    calls both syncs with the same ``now`` -- so a catalog generation and an
    identity generation can be numerically identical and share a partition.
    A partition-level delete would destroy the identity sync's rows too.
    """

    def __init__(self, *, table_name: str, region_name: str | None = None, dynamodb_resource: Any = None) -> None:
        self._dynamodb = (
            dynamodb_resource if dynamodb_resource is not None else boto3.resource("dynamodb", region_name=region_name)
        )
        self.table = self._dynamodb.Table(table_name)

    def next_generation(self, *, now: datetime) -> int:
        """A monotonically increasing generation.

        Derived from the run's own timestamp rather than read-modify-write on
        a counter: two concurrent syncs incrementing a counter would need a
        conditional update anyway, and the pointer's own ``generation >``
        condition is already the serialization point. Microseconds keep two
        runs in the same second distinct.
        """
        return int(now.timestamp() * 1_000_000)

    def stage_repositories(self, *, layout: SnapshotLayout, generation: int, records: list[RepositoryRecord]) -> bool:
        return self._stage([record.to_item(layout=layout, generation=generation) for record in records])

    def stage_items(self, *, items: list[dict]) -> bool:
        return self._stage(items)

    def _stage(self, items: list[dict]) -> bool:
        """Write every item, retrying ``UnprocessedItems``.

        Returns False if anything remained unwritten. The caller must then NOT
        flip the pointer: a partially staged generation that nothing names is
        harmless, whereas naming it would publish a short catalog.
        """
        for start in range(0, len(items), _BATCH_SIZE):
            batch = items[start : start + _BATCH_SIZE]
            requests = [{"PutRequest": {"Item": item}} for item in batch]
            for _attempt in range(_MAX_BATCH_RETRIES):
                response = self._dynamodb.meta.client.batch_write_item(RequestItems={self.table.name: requests})
                requests = (response.get("UnprocessedItems") or {}).get(self.table.name) or []
                if not requests:
                    break
            if requests:
                logger.error(
                    "github_jit.catalog.staging_incomplete unprocessed=%s -- pointer NOT flipped",
                    len(requests),
                )
                return False
        return True

    def publish_pointer(
        self,
        *,
        layout: SnapshotLayout,
        kind: str,
        generation: int,
        item_count: int,
        published_at: datetime,
        previous_generations: list[int] | None = None,
    ) -> bool:
        """Flip the pointer, or refuse. Returns False when DynamoDB rejected a
        backwards or equal generation.

        ``previous_generations`` is written ONLY when the caller supplies it
        (both the catalog and the identity sync now do; a pointer written
        before this field existed simply has none). It is the bounded list of still-retained
        superseded generations, carried in this SAME conditional PutItem as
        the flip itself so "what generation is CURRENT" and "what is safe to
        prune" can never disagree -- a separate tracking write could desync
        from the flip on a crash between the two, or lose a race against a
        concurrent flip. A pointer written before this field existed simply
        has none; callers treat that as an empty history, not an error.
        """
        item: dict[str, Any] = {
            "pk": CATALOG_POINTER_PK,
            "sk": layout.pointer_sk(kind),
            "generation": generation,
            "item_count": item_count,
            "organization_id": layout.organization_id,
            "published_at": published_at.astimezone(UTC).isoformat(),
        }
        if previous_generations is not None:
            item["previous_generations"] = previous_generations
        try:
            self.table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(pk) OR generation < :generation",
                ExpressionAttributeValues={":generation": generation},
            )
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                logger.warning("github_jit.catalog.pointer_not_advanced kind=%s generation=%s", kind, generation)
                return False
            raise
        return True

    def read_pointer(self, kind: str, *, layout: SnapshotLayout) -> dict | None:
        response = self.table.get_item(
            Key={"pk": CATALOG_POINTER_PK, "sk": layout.pointer_sk(kind)}, ConsistentRead=True
        )
        return response.get("Item")

    def read_repository_item(self, *, layout: SnapshotLayout, generation: int, repository_id: str) -> dict | None:
        """One repository row, by its exact key. A POINT READ, not a scan of
        the whole generation: a caller that only wants a display name (Task 4
        fix round 1's ``read_repository_name``) has no reason to pull the
        full ~500-row snapshot to find one row in it."""
        response = self.table.get_item(
            Key={"pk": layout.snapshot_pk(generation), "sk": f"REPO#{repository_id}"},
            ConsistentRead=True,
        )
        return response.get("Item")

    def delete_generation_rows(self, *, layout: SnapshotLayout, generation: int, sk_prefix: str) -> bool:
        """Delete every row of ONE generation under ONE sk prefix.

        Reads the exact keys via ``query_generation`` first and deletes only
        those -- never a partition-level delete -- because the identity sync
        can share this same ``SNAPSHOT#<gen>`` partition (see the module
        docstring). Uses ``BatchWriteItem`` ``DeleteRequest``, mirroring
        ``_stage``'s retry loop for ``UnprocessedItems``; no
        ``dynamodb:DeleteItem`` IAM action is required.

        Returns False if anything remained unwritten after retries -- the
        caller must treat that generation as still-orphaned (logged, not
        raised) rather than losing track of it.
        """
        keys = [
            {"pk": item["pk"], "sk": item["sk"]}
            for item in self.query_generation(layout=layout, generation=generation, sk_prefix=sk_prefix)
        ]
        if not keys:
            return True
        for start in range(0, len(keys), _BATCH_SIZE):
            batch = keys[start : start + _BATCH_SIZE]
            requests = [{"DeleteRequest": {"Key": key}} for key in batch]
            for _attempt in range(_MAX_BATCH_RETRIES):
                response = self._dynamodb.meta.client.batch_write_item(RequestItems={self.table.name: requests})
                requests = (response.get("UnprocessedItems") or {}).get(self.table.name) or []
                if not requests:
                    break
            if requests:
                logger.error(
                    "github_jit.catalog.prune_incomplete organization=%s generation=%s unprocessed=%s",
                    layout.organization_id,
                    generation,
                    len(requests),
                )
                return False
        return True

    def query_generation(self, *, layout: SnapshotLayout, generation: int, sk_prefix: str) -> list[dict]:
        """Read one generation's rows with a STRONGLY CONSISTENT query.

        Consistent because the row count is compared against the pointer's
        ``item_count`` to prove completeness, and an eventually consistent read
        could make a complete snapshot look short.
        """
        from boto3.dynamodb.conditions import Key

        items: list[dict] = []
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("pk").eq(layout.snapshot_pk(generation)) & Key("sk").begins_with(sk_prefix),
            "ConsistentRead": True,
        }
        while True:
            response = self.table.query(**kwargs)
            items.extend(response.get("Items") or [])
            last = response.get("LastEvaluatedKey")
            if not last:
                return items
            kwargs["ExclusiveStartKey"] = last

    def record_status(
        self,
        *,
        layout: SnapshotLayout,
        kind: str,
        now: datetime,
        success_generation: int | None,
        failure_reason: str | None,
        item_count: int | None = None,
        writable_count: int | None = None,
    ) -> None:
        """The alertable record. A failure updates the failure fields and
        LEAVES ``last_success_generation`` alone, so "when did this last
        actually work" survives a run of failures.

        ``item_count``/``writable_count`` are written ONLY when supplied, which
        in practice means only on a successful catalog publication. "Complete
        catalog, zero writable rows" is a real outage -- the picker is empty --
        that records as SUCCESS, because the catalog genuinely is complete;
        the counts are what make it distinguishable from a healthy sync.
        Writing them on a failure path would attach numbers to rows that were
        never published, and a stale number reads as fact.
        """
        names = {"#attempt": "last_attempt_at"}
        values: dict[str, Any] = {":attempt": now.astimezone(UTC).isoformat()}
        sets = ["#attempt = :attempt"]
        if success_generation is not None:
            names["#gen"] = "last_success_generation"
            names["#success"] = "last_success_at"
            values[":gen"] = success_generation
            values[":success"] = now.astimezone(UTC).isoformat()
            sets += ["#gen = :gen", "#success = :success"]
        if failure_reason is not None:
            names["#reason"] = "last_failure_reason"
            names["#failed"] = "last_failure_at"
            values[":reason"] = failure_reason
            values[":failed"] = now.astimezone(UTC).isoformat()
            sets += ["#reason = :reason", "#failed = :failed"]
        if item_count is not None:
            names["#items"] = "item_count"
            values[":items"] = item_count
            sets.append("#items = :items")
        if writable_count is not None:
            names["#writable"] = "writable_count"
            values[":writable"] = writable_count
            sets.append("#writable = :writable")
        self.table.update_item(
            Key={"pk": _STATUS_PK, "sk": layout.status_sk(kind)},
            UpdateExpression="SET " + ", ".join(sets),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )

    def read_status(self, kind: str, *, layout: SnapshotLayout) -> dict | None:
        response = self.table.get_item(Key={"pk": _STATUS_PK, "sk": layout.status_sk(kind)}, ConsistentRead=True)
        return response.get("Item")


# ---------------------------------------------------------------------------
# Enumeration
# ---------------------------------------------------------------------------


def _is_writable(payload: dict, *, token_can_administer: bool) -> bool:
    """Whether a collaborator permission could actually be applied.

    THE CAPABILITY MEASURED IS THE MINTED TOKEN'S, NOT THE INSTALLATION'S
    AND NOT THE CALLER'S. An earlier cut read the repository payload's
    ``permissions`` block, which is GitHub's COLLABORATOR permission set --
    what the authenticated caller is as a repository member. A GitHub App
    installation is not a member, so that block is
    ``{"admin": false, "maintain": false, ...}`` for every repository
    regardless of what the App may do, and the predicate could only ever
    return False. Live evidence 2026-09-22: 514 repositories, 0 writable,
    picker empty (docs/github-jit-empty-picker-findings.md).

    ``token_can_administer`` is NOT the installation's granted permission --
    the App may hold ``administration: read & write`` while a given lane's
    minted token holds only what that lane's ``LANE_PERMISSIONS`` entry says
    (``src/github_jit/broker.py``). The sync lane mints ``administration:
    read``, so this predicate is ``False`` for every repository the sync
    lane enumerates, by design (see spec `2026-09-22-github-jit-requestable-
    repos-design.md` section 4.1/7). Resolving writability from the
    installation's actual grant rather than the lane's own minted token is
    scoped, unimplemented follow-up work.

    **FAILS CLOSED, DELIBERATELY.** ``token_can_administer`` is resolved
    once per invocation from the broker envelope's minted permissions; an
    unknown or unreadable capability arrives here as False and every
    repository reads NOT writable. ``writable`` is what the picker offers as
    requestable, so a fail-open would advertise repositories whose grant then
    dies at the provider.

    ``archived``/``disabled`` remain per-repository blocks: the token's
    capability cannot overcome them.
    """
    if payload.get("archived") or payload.get("disabled"):
        return False
    return bool(token_can_administer)


class _Unparseable:
    """Sentinel: this array element is not a row we can interpret.

    DISTINCT FROM ``FOREIGN``, and the distinction is the whole point. Both
    used to be ``None``, which made the caller unable to tell "we deliberately
    refused this row" from "we could not read this row" -- so both took the
    same silent ``continue`` and an unreadable response published as a
    COMPLETE, short catalog. That defeats the module's central invariant.
    """


class _Foreign:
    """Sentinel: a well-formed row owned by a DIFFERENT organization.

    A deliberate refusal, so it is dropped and the walk stays complete. It
    must not make the enumeration incomplete: one foreign repository in the
    response would otherwise stop the catalog publishing at all.
    """


UNPARSEABLE = _Unparseable()
FOREIGN = _Foreign()


def _record_from_payload(
    payload: Any, *, organization_id: str, token_can_administer: bool
) -> RepositoryRecord | _Unparseable | _Foreign:
    """One array element -> a record, ``FOREIGN``, or ``UNPARSEABLE``.

    Ownership is checked against the numeric ``owner.id``, not the owner
    login: a login is mutable and a login comparison is exactly the
    name-based check Task 9 ruled out.

    Returning two distinct sentinels rather than ``None`` for both is what
    lets ``enumerate_repositories`` honour the module header's promise that a
    row it cannot key "makes the whole enumeration incomplete rather than
    being dropped quietly", while still filtering foreign rows on a complete
    walk.
    """
    if not isinstance(payload, dict):
        return UNPARSEABLE
    repository_id = payload.get("id")
    owner = payload.get("owner") if isinstance(payload.get("owner"), dict) else {}
    owner_id = owner.get("id")
    name = payload.get("name")
    if repository_id is None or owner_id is None or not name:
        return UNPARSEABLE
    if str(owner_id) != str(organization_id):
        logger.warning("github_jit.catalog.foreign_owner_row_dropped")
        return FOREIGN
    return RepositoryRecord(
        repository_id=str(repository_id),
        node_id=str(payload.get("node_id") or ""),
        name=str(name),
        organization_id=str(organization_id),
        organization_login=str(owner.get("login") or ""),
        private=bool(payload.get("private")),
        archived=bool(payload.get("archived")),
        writable=_is_writable(payload, token_can_administer=token_can_administer),
    )


def enumerate_repositories(
    *,
    client: GitHubApiClient,
    organization_login: str,
    organization_id: str,
    token_can_administer: bool,
) -> EnumerationResult:
    """Every repository in the CONFIGURED organization, or an incomplete
    result.

    Scoped by ``organization_login``, which the handler takes from the
    ``GITHUB_ORGANIZATIONS`` environment list
    (``src/app_github_sync.py``) -- NOT from the protected
    installation document, which is consulted for ``organization_id`` only.
    The two are therefore independent, which is why the rows are filtered on
    ``owner.id`` below rather than trusted because of the login. No caller of
    the sync handler supplies an organization: the handler's event is unread
    for scope, so there is nothing to hop with.

    Issues NO per-repository GET, which is what keeps a renamed/transferred
    repository's 301 out of the enumeration path entirely.
    """
    walk = client.list_paginated(path=f"/orgs/{organization_login}/repos?type=all&sort=full_name")
    logger.info(
        "github_jit.catalog.walk pages=%d max_page_bytes=%d seconds=%.1f complete=%s",
        walk.pages,
        walk.max_page_bytes,
        walk.elapsed_seconds,
        walk.complete,
    )
    if (
        walk.max_page_bytes >= WALK_HEADROOM_FRACTION * MAX_RESPONSE_BYTES
        or walk.elapsed_seconds >= WALK_HEADROOM_FRACTION * client.budget_seconds
    ):
        logger.warning(
            "github_jit.catalog.walk_headroom_low organization=%s pages=%d max_page_bytes=%d seconds=%.1f",
            organization_id,
            walk.pages,
            walk.max_page_bytes,
            walk.elapsed_seconds,
        )
    if not walk.complete:
        logger.error(
            "github_jit.catalog.enumeration_incomplete outcome=%s reason=%s status=%s",
            walk.outcome.value,
            walk.reason,
            walk.status,
        )
        return EnumerationResult(complete=False, reason=walk.reason or "enumeration_incomplete")

    records: list[RepositoryRecord] = []
    foreign = 0
    for payload in walk.items:
        record = _record_from_payload(
            payload, organization_id=organization_id, token_can_administer=token_can_administer
        )
        if record is FOREIGN:
            # A deliberate refusal, already logged. The walk stays complete:
            # one foreign row must not stop the catalog publishing.
            foreign += 1
            continue
        if record is UNPARSEABLE:
            # ANY row we cannot interpret -- a missing id, a missing or
            # malformed owner, no name, or an element that is not an object at
            # all. Previously only the missing-id case landed here and the
            # rest took the `continue` above, so a row vanished with no log
            # line and the walk still reported COMPLETE: a short catalog
            # published as a whole one, which is the precise failure this
            # module exists to prevent.
            logger.error("github_jit.catalog.unkeyable_repository_row -- enumeration incomplete, nothing will publish")
            return EnumerationResult(complete=False, reason="unkeyable_repository_row")
        records.append(record)

    if foreign and not records:
        # A WHOLLY-FOREIGN WALK. Every row parsed cleanly and EVERY one was
        # dropped as belonging to another organization -- so the enumeration
        # is "complete" and empty, which reports as a successful sync of an
        # empty organization.
        #
        # THE REALISTIC CAUSE IS A FORMAT ERROR, NOT AN ATTACK.
        # ``organization_id`` is the NUMERIC owner id; GitHub also publishes an
        # ``O_``-prefixed GraphQL node id for the same organization, and
        # supplying that instead makes ``str(owner_id) != str(organization_id)``
        # true for every single row. Each drop logs a per-row warning and
        # nothing aggregates them, so the failure presented as a green deploy
        # with an empty picker.
        #
        # WHY THIS IS NOT ALREADY COVERED by ``sync_catalog``'s
        # ``empty_enumeration_would_overwrite`` guard: that one is conditioned
        # on an existing pointer, because with no last-good snapshot to protect
        # a genuinely empty organization is a legitimate state. On the FIRST
        # sync there is no pointer -- which is exactly when a misconfigured id
        # would be supplied -- so a wholly-foreign walk published green.
        #
        # Distinguished from a genuinely empty organization by ``foreign``: an
        # org with no repositories returns no rows at all and stays complete,
        # which must remain representable.
        logger.error(
            "github_jit.catalog.every_row_foreign dropped=%s -- enumeration incomplete, nothing will publish; "
            "check that the organization_id in github_organizations is the NUMERIC owner id and not the O_-prefixed node id",
            foreign,
        )
        return EnumerationResult(complete=False, reason="every_row_foreign")

    return EnumerationResult(complete=True, repositories=tuple(records))


# ---------------------------------------------------------------------------
# Publication
# ---------------------------------------------------------------------------


def split_retained_generations(old_pointer: dict | None, *, retained: int) -> tuple[list[int], list[int]]:
    """``(keep_newest_first, prune)`` for the pointer read BEFORE staging.

    known = CURRENT plus ``previous_generations``; keep the newest
    ``max(retained - 1, 1)`` (CURRENT itself is the +1 once the new
    generation flips); the rest is prunable. A pointer written before
    ``previous_generations`` existed names one generation, so nothing is
    prunable on its first run -- never "everything but current".
    """
    known: set[int] = set()
    if old_pointer:
        known.add(int(old_pointer["generation"]))
        known.update(int(g) for g in (old_pointer.get("previous_generations") or []))
    ordered = sorted(known, reverse=True)
    keep = max(retained - 1, 1)
    return ordered[:keep], ordered[keep:]


def existing_snapshot_pointer(store: CatalogStore, kind: str, *, layout: SnapshotLayout) -> dict | None:
    """The pointer the empty-overwrite guard must protect for ``layout``.

    The layout's own pointer only: readers no longer serve the retired legacy
    pointer, so it protects nothing here.
    """
    return store.read_pointer(kind, layout=layout)


def prune_generations(
    store: CatalogStore, generations: list[int], *, layout: SnapshotLayout, sk_prefix: str, kind: str
) -> None:
    """Prune LAST, and never fail the sync: the snapshot being current matters
    more than it being small. Each generation is deleted independently so one
    bad batch does not orphan the rest, and every failure is logged BY
    GENERATION NUMBER for the one-off cleanup. ``kind`` is ``catalog`` or
    ``identity``.
    """
    for stale_generation in generations:
        try:
            if not store.delete_generation_rows(layout=layout, generation=stale_generation, sk_prefix=sk_prefix):
                logger.error(
                    "github_jit.%s.prune_failed organization=%s generation=%s -- orphaned, will need a one-off cleanup",
                    kind,
                    layout.organization_id,
                    stale_generation,
                )
        except Exception:
            logger.exception(
                "github_jit.%s.prune_failed organization=%s generation=%s -- orphaned, will need a one-off cleanup",
                kind,
                layout.organization_id,
                stale_generation,
            )


def _publish_catalog_layout(
    *,
    store: CatalogStore,
    layout: SnapshotLayout,
    repositories: tuple[RepositoryRecord, ...],
    config: GitHubJitConfig,
    now: datetime,
    generation: int,
) -> SyncResult:
    """The publish sequence for ONE layout: old pointer, empty-overwrite
    guard, stage, publish, status, prune."""
    # Read ONCE, before staging: reused both by the empty-enumeration guard
    # below and, on the publish path, as the basis for the retained-
    # generations history that travels into the new pointer's conditional
    # PutItem. A pointer written before the 2026-09-18 retention fix has no
    # ``previous_generations`` attribute -- treated as an empty history, not
    # an error, so the migration is silent.
    old_pointer = store.read_pointer(CATALOG_POINTER_SK, layout=layout)

    if not repositories and existing_snapshot_pointer(store, CATALOG_POINTER_SK, layout=layout):
        # A COMPLETE but EMPTY enumeration over an existing snapshot. Publishing
        # it would record success while wiping the requestable set -- the same
        # end state as deleting the last good snapshot, which spec section 5
        # forbids, reached by a path that looks like success.
        #
        # The realistic cause is a misconfigured scope: enumerate_repositories
        # takes organization_login (which builds the URL) and organization_id
        # (which ownership-filters the rows) as INDEPENDENT inputs, so a login
        # and an id naming different organizations drops every row as foreign
        # and returns complete-and-empty. That is indistinguishable from an
        # organization that genuinely has no repositories -- so the tie is
        # broken by what there is to lose.
        #
        # Guarded on the pointer, not on emptiness alone: with no pointer there
        # is no last-good snapshot to protect, and a genuinely empty organization
        # is a legitimate picker state that must be representable.
        store.record_status(
            layout=layout,
            kind="CATALOG",
            now=now,
            success_generation=None,
            failure_reason="empty_enumeration_would_overwrite",
        )
        logger.error(
            "github_jit.catalog.empty_enumeration_would_overwrite -- refusing to replace a non-empty snapshot; "
            "check that organization_login and organization_id name the SAME organization"
        )
        return SyncResult(CatalogSyncOutcome.FAILED_PUBLICATION, reason="empty_enumeration_would_overwrite")

    if not store.stage_repositories(layout=layout, generation=generation, records=list(repositories)):
        store.record_status(
            layout=layout, kind="CATALOG", now=now, success_generation=None, failure_reason="staging_incomplete"
        )
        return SyncResult(CatalogSyncOutcome.FAILED_PUBLICATION, reason="staging_incomplete")

    # Publish-then-prune (never the reverse): the retained-generations history
    # that decides what becomes prunable is computed BEFORE the flip, but
    # nothing is deleted until AFTER the pointer names the new generation
    # CURRENT. A crash before the flip leaves the old pointer, and therefore
    # every retained generation, untouched.
    generations_to_keep, generations_to_prune = split_retained_generations(
        old_pointer, retained=config.catalog_retained_generations
    )

    if not store.publish_pointer(
        layout=layout,
        kind=CATALOG_POINTER_SK,
        generation=generation,
        item_count=len(repositories),
        published_at=now,
        previous_generations=generations_to_keep,
    ):
        store.record_status(
            layout=layout, kind="CATALOG", now=now, success_generation=None, failure_reason="pointer_not_advanced"
        )
        return SyncResult(CatalogSyncOutcome.FAILED_PUBLICATION, reason="pointer_not_advanced")

    writable_count = sum(1 for record in repositories if record.writable)
    store.record_status(
        layout=layout,
        kind="CATALOG",
        now=now,
        success_generation=generation,
        failure_reason=None,
        item_count=len(repositories),
        writable_count=writable_count,
    )
    if repositories and not writable_count:
        logger.warning(
            "github_jit.catalog.no_writable_rows item_count=%s -- the catalog is complete but the picker is empty",
            len(repositories),
        )
    logger.info(
        "github_jit.catalog.published organization=%s generation=%s repositories=%s",
        layout.organization_id,
        generation,
        len(repositories),
    )

    # Prune LAST, and a prune failure must never fail the sync: the catalog
    # being current matters more than the catalog being small. Each
    # generation is deleted independently so one bad batch does not orphan
    # the rest, and every failure is logged BY GENERATION NUMBER so the same
    # operator cleanup that will retire the ~112 pre-fix generations can pick
    # these up too.
    prune_generations(store, generations_to_prune, layout=layout, sk_prefix="REPO#", kind="catalog")

    return SyncResult(CatalogSyncOutcome.PUBLISHED, generation=generation, item_count=len(repositories))


def assert_layouts(layouts: tuple[SnapshotLayout, ...], organization_id: str) -> None:
    assert layouts, "at least one layout is required"
    assert all(layout.organization_id == str(organization_id) for layout in layouts), (
        "every layout must carry the synced organization id"
    )


def sync_catalog(
    *,
    client: GitHubApiClient,
    store: CatalogStore,
    organization_id: str,
    organization_login: str,
    config: GitHubJitConfig,
    now: datetime,
    token_can_administer: bool,
    layouts: tuple[SnapshotLayout, ...],
) -> SyncResult:
    """One catalog sync run.

    Publishes ONLY on a complete enumeration and a fully accepted staging. On
    any other path it records an alertable status and leaves the pointer --
    and therefore the last good snapshot -- exactly where it was.

    Enumerates once, then runs the publish sequence once per layout (today
    always exactly the per-org shape). All layouts share one generation number.
    Returns the result for ``layouts[0]``; a failure on a later layout logs the
    same ``sync_failed`` token so the alarm still sees it.
    """
    assert_layouts(layouts, organization_id)
    enumeration = enumerate_repositories(
        client=client,
        organization_login=organization_login,
        organization_id=organization_id,
        token_can_administer=token_can_administer,
    )
    if not enumeration.complete:
        for layout in layouts:
            store.record_status(
                layout=layout, kind="CATALOG", now=now, success_generation=None, failure_reason=enumeration.reason
            )
        logger.error(
            "github_jit.catalog.sync_failed organization=%s reason=%s -- last good snapshot retained",
            organization_id,
            enumeration.reason,
        )
        return SyncResult(CatalogSyncOutcome.FAILED_INCOMPLETE, reason=enumeration.reason)

    generation = store.next_generation(now=now)
    results: list[SyncResult] = []
    for index, layout in enumerate(layouts):
        result = _publish_catalog_layout(
            store=store,
            layout=layout,
            repositories=enumeration.repositories,
            config=config,
            now=now,
            generation=generation,
        )
        if index > 0 and result.outcome is not CatalogSyncOutcome.PUBLISHED:
            logger.error(
                "github_jit.catalog.sync_failed organization=%s reason=%s layout=%s -- last good snapshot retained",
                organization_id,
                result.reason,
                "legacy" if layout.legacy else "per_org",
            )
        results.append(result)
    return results[0]


def read_current_pointer(store: CatalogStore, kind: str, *, organization_id: str) -> tuple[dict, SnapshotLayout]:
    """The pointer THIS organization may use, and the layout it lives in.

    The per-org pointer only. Absent is ``SnapshotNotPublished``; one naming
    another organization is ``SnapshotOrganizationMismatch``. The retired
    legacy pointers are never read.
    """
    organization_id = str(organization_id)
    per_org = SnapshotLayout(organization_id)
    pointer = store.read_pointer(kind, layout=per_org)
    if pointer:
        if str(pointer.get("organization_id")) != organization_id:
            raise SnapshotOrganizationMismatch(
                f"the {kind.lower()} pointer for organization {organization_id} names another organization"
            )
        return pointer, per_org
    raise SnapshotNotPublished(f"no {kind.lower()} snapshot has been published for organization {organization_id}")


def read_catalog_snapshot(store: CatalogStore, *, organization_id: str) -> CatalogSnapshot:
    """The current published snapshot for ONE organization, or ``LookupError``.

    Raises rather than returning an empty snapshot: "no catalog published yet"
    and "the catalog is empty" must not be the same value to a caller, because
    the second is a legitimate picker state and the first is a rollout gate.

    Completeness is RE-PROVEN here, not assumed: the queried row count must
    equal the pointer's ``item_count``. A short generation raises
    ``SnapshotIncomplete`` (never ``SnapshotNotPublished``).
    """
    pointer, layout = read_current_pointer(store, CATALOG_POINTER_SK, organization_id=organization_id)
    generation = int(pointer["generation"])
    item_count = int(pointer["item_count"])
    items = store.query_generation(layout=layout, generation=generation, sk_prefix="REPO#")
    if len(items) != item_count:
        raise SnapshotIncomplete(
            f"catalog generation {generation} holds {len(items)} rows but the pointer claims {item_count}"
        )
    return CatalogSnapshot(
        generation=generation,
        published_at=datetime.fromisoformat(str(pointer["published_at"])),
        item_count=item_count,
        organization_id=str(pointer["organization_id"]),
        repositories=tuple(RepositoryRecord.from_item(item) for item in items),
    )


def read_repository_name(store: CatalogStore, *, organization_id: str, repository_id: str) -> str | None:
    """The catalog's display name for one repository, or ``None``.

    A POINT READ (pointer GetItem + one row GetItem), not
    ``read_catalog_snapshot`` -- this is display-only text for a single confirm
    DM, and pulling the whole ~500-row published generation to find one row in
    it would cost a full table scan's worth of read capacity for a value used
    once. ``None`` covers every "no display name available" case alike: no
    catalog published for this organization yet, the row absent from the
    current generation, or a malformed row -- the caller
    (``src.handlers.github_jit.display_context``) already treats an unknown
    name as a degrade, not a failure, so the causes need not be distinguished.
    """
    try:
        pointer, layout = read_current_pointer(store, CATALOG_POINTER_SK, organization_id=organization_id)
    except (SnapshotNotPublished, SnapshotOrganizationMismatch):
        return None
    generation = int(pointer["generation"])
    item = store.read_repository_item(layout=layout, generation=generation, repository_id=repository_id)
    if not item:
        return None
    name = item.get("name")
    return str(name) if name else None


# ---------------------------------------------------------------------------
# Request-UI projection
# ---------------------------------------------------------------------------


def github_accounts_projection(repositories, *, durations: dict) -> list[dict]:
    """Writable repositories as account rows for the request UI's catalog.

    A PROJECTION, not a second source of truth: the catalog snapshot stays
    authoritative and this is rebuilt from it every sync.

    ``account_id`` is the NUMERIC repository id because that is what the
    ruleset matches on (src/github_jit/policy.py puts the repository id in the
    account dimension) and what ``entitlement_key`` is built from.
    ``account_name`` is ``org/repo`` because that is what a person
    recognises -- the 2026-09-05 spec forbids presenting repositories as
    account numbers in user-facing labels.

    Unwritable and archived repositories are EXCLUDED rather than published
    and marked: the request form has no "visible but ungrantable" affordance,
    and offering one produces a grant that dies at the provider. They stay in
    the catalog snapshot with their flag for diagnosis.

    ``durations`` maps role -> {"maximum_hours", "default_hours"} for every
    role that has a REVIEWED duration policy. A role absent from this dict is
    OMITTED from the row's ``available_roles`` rather than defaulted to any
    number: inventing a duration would grant access for a length nobody
    approved. A repository left with no usable role at all is not published.
    """
    rows = []
    for repository in repositories:
        if not repository.writable:
            continue
        available = [
            {
                "name": role,
                "duration_hours": durations[role]["default_hours"],
                "time_limited": True,
            }
            for role in ROLE_ORDER
            if role in durations
        ]
        if not available:
            # No reviewed duration means no offer. Guessing one would grant
            # access for a length nobody approved.
            continue
        rows.append(
            {
                "account_id": repository.repository_id,
                "account_name": f"{repository.organization_login}/{repository.name}",
                "cloud_provider": "github",
                "available_roles": available,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# FRESH create-time evidence
# ---------------------------------------------------------------------------


def check_repository_fresh(
    *, client: GitHubApiClient, organization_id: str, owner: str, repo: str, token_can_administer: bool
) -> FreshRepository:
    """A LIVE per-repository check, for create time.

    Never reads a snapshot: the brief requires create-time checks to use fresh
    provider evidence rather than the 600-second picker cache, and this
    function has no store parameter to read one with.

    THE 301. ``unexpected_redirect`` means the repository was renamed or
    transferred, so the path we asked about no longer names it. That is
    ``repository_moved`` -- stuck, unverifiable, blocking -- and NOT a
    removal. ``404`` is likewise UNKNOWN (Task 12: it means "absent" or
    "invisible to this installation", indistinguishable), so it blocks as
    ``repository_unverifiable``.
    """
    result = client.get_repository(owner=owner, repo=repo)
    if result.outcome is not CallOutcome.SUCCESS:
        if result.reason == "unexpected_redirect":
            return FreshRepository(exists=None, blocked_reason="repository_moved")
        if result.reason == "not_found_or_inaccessible":
            return FreshRepository(exists=None, blocked_reason="repository_unverifiable")
        return FreshRepository(exists=None, blocked_reason="repository_check_failed")

    payload = result.data if isinstance(result.data, dict) else {}
    repository_id = payload.get("id")
    owner_id = (payload.get("owner") or {}).get("id") if isinstance(payload.get("owner"), dict) else None
    if repository_id is None or owner_id is None:
        return FreshRepository(exists=None, blocked_reason="repository_check_failed")
    if str(owner_id) != str(organization_id):
        # Checked against the CONFIGURED numeric organization, so a repository
        # in another organization cannot be granted even if a caller named it.
        return FreshRepository(exists=True, blocked_reason="repository_organization_mismatch")

    writable = _is_writable(payload, token_can_administer=token_can_administer)
    return FreshRepository(
        exists=True,
        blocked_reason=None if writable else "repository_not_writable",
        repository_id=str(repository_id),
        node_id=str(payload.get("node_id") or ""),
        name=str(payload.get("name") or ""),
        archived=bool(payload.get("archived")),
        writable=writable,
    )
