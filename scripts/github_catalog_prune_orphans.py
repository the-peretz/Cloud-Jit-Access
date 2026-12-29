"""One-off cleanup of orphaned ``SNAPSHOT#<gen>`` rows in CloudAccess-GitHubCatalog.

Usage (DRY-RUN by default; nothing is deleted without --apply):
    AWS_PROFILE=your-reviewed-profile AWS_DEFAULT_REGION=us-east-1 \\
        .venv/bin/python scripts/github_catalog_prune_orphans.py [--min-age-hours N] [--max-deletes-per-second N]

    ... scripts/github_catalog_prune_orphans.py --apply    # ONLY after the owner's explicit go

Parallel run: start M processes with ``--segment 0..M-1 --total-segments M`` (each scans one
DynamoDB segment; the delete rate is per process; every JSON line then carries ``"segment"``).

Runbook: docs/runbooks/github-catalog-retention.md.

After contract release 1 the legacy pointers are FROZEN (no longer advanced), so this script
only finds orphans older than the frozen floor. Removing the frozen generations themselves is
the later data step, not this script.

A row is an orphan only if ALL hold:
  * pk is ``SNAPSHOT#<int>`` and sk starts with ``REPO#`` or ``IDENTITY#``;
  * its generation is strictly older than EVERY generation the matching pointer
    names (CURRENT plus ``previous_generations``): CATALOG for ``REPO#``,
    IDENTITY for ``IDENTITY#``;
  * its generation is older than the age cutoff (default one hour).
Per-org partitions ``SNAPSHOT#<organization_id>#<generation>`` are skipped BY DESIGN:
the generation does not parse as an integer, so they land in the unrecognised count
and are never deleted by this script (it predates per-org layouts and checks only the
legacy primary-org pointers).
Never touched: ``CURRENT`` pointer rows, ``STATUS`` rows, a retained generation, a
newer still-staging generation, an unknown sk prefix, a non-integer generation.

Safety: both pointers are read with ConsistentRead at start (a missing pointer
exits 2, deleting nothing) and re-read immediately before every delete batch. A pointer
that is missing or moved BACKWARDS aborts the run (exit 3). Pointers advance every
sync, so an ADVANCE is normal: the protected set (CURRENT plus previous_generations
of both pointers) is recomputed and the batch is filtered against it. Deletes go through BatchWriteItem with
bounded UnprocessedItems retries, at a fixed items/second budget. Output is
counts and generation numbers only, never row attributes. Resumable: re-run it.

Exit: 0 clean, 1 something left unprocessed, 2 a pointer is missing, 3 a pointer went missing or backwards mid-run.
"""

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from src.github_jit.catalog import CATALOG_POINTER_PK, CATALOG_POINTER_SK, IDENTITY_POINTER_SK  # noqa: E402

DEFAULT_TABLE = "CloudAccess-GitHubCatalog"
SNAPSHOT_PREFIX = "SNAPSHOT#"
#: sk prefix -> the pointer that owns it.
PREFIX_POINTER = {"REPO#": CATALOG_POINTER_SK, "IDENTITY#": IDENTITY_POINTER_SK}
BATCH_SIZE = 25
MAX_UNPROCESSED_RETRIES = 8
PROGRESS_EVERY = 100_000
BACKOFF_BASE_SECONDS = 0.1
BACKOFF_CAP_SECONDS = 5.0

EXIT_OK, EXIT_UNPROCESSED, EXIT_MISSING_POINTER, EXIT_POINTER_MOVED = 0, 1, 2, 3


class PointerMissing(Exception):
    pass


class PointerMoved(Exception):
    """A pointer is missing or moved backwards: the run is no longer safe."""


@dataclass
class PrefixStats:
    orphans: int = 0
    skipped: int = 0  # rows of this prefix that are retained, staging or too young
    generations: set[int] = field(default_factory=set)

    def summary(self, prefix: str) -> dict:
        return {
            "prefix": prefix,
            "orphans": self.orphans,
            "distinct_generations": len(self.generations),
            "oldest": min(self.generations) if self.generations else None,
            "newest": max(self.generations) if self.generations else None,
            "skipped": self.skipped,
        }


def _pointer_state(client, table: str, sk: str) -> tuple[int, tuple[int, ...]]:
    response = client.get_item(TableName=table, Key={"pk": CATALOG_POINTER_PK, "sk": sk}, ConsistentRead=True)
    item = response.get("Item")
    if not item:
        raise PointerMissing(sk)
    generation = int(item["generation"])
    previous = tuple(int(g) for g in (item.get("previous_generations") or []))
    return generation, previous


def _read_pointers(client, table: str) -> dict[str, tuple[int, tuple[int, ...]]]:
    return {prefix: _pointer_state(client, table, sk) for prefix, sk in PREFIX_POINTER.items()}


def _floor(state: tuple[int, tuple[int, ...]]) -> int:
    generation, previous = state
    return min((generation, *previous))


def _scan_keys(client, table: str, segment: tuple[int, int] | None = None) -> Iterator[dict]:
    """Stream ``{pk, sk}`` pairs page by page; never holds the table in memory.

    ``segment=(n, total)`` scans only parallel-scan segment ``n`` of ``total``.
    """
    kwargs: dict = {"TableName": table, "ProjectionExpression": "pk, sk"}
    if segment is not None:
        kwargs["Segment"], kwargs["TotalSegments"] = segment
    while True:
        page = client.scan(**kwargs)
        yield from page.get("Items", [])
        last = page.get("LastEvaluatedKey")
        if not last:
            return
        kwargs["ExclusiveStartKey"] = last


def _classify(item: dict, thresholds: dict[str, int]) -> tuple[str | None, int | None, bool]:
    """``(prefix, generation, is_orphan)``; prefix/generation None when unrecognised."""
    pk, sk = str(item.get("pk", "")), str(item.get("sk", ""))
    if not pk.startswith(SNAPSHOT_PREFIX):
        return None, None, False
    try:
        generation = int(pk[len(SNAPSHOT_PREFIX) :])
    except ValueError:
        return None, None, False
    for prefix in PREFIX_POINTER:
        if sk.startswith(prefix):
            return prefix, generation, generation < thresholds[prefix]
    return None, None, False


class _Pacer:
    """Fixed items/second budget: each batch earns the time it should take."""

    def __init__(self, rate: float, sleep: Callable[[float], None], clock: Callable[[], float]) -> None:
        self._rate, self._sleep, self._clock = rate, sleep, clock
        self._next = clock()

    def spend(self, items: int) -> None:
        self._next += items / self._rate
        delay = self._next - self._clock()
        if delay > 0:
            self._sleep(delay)
        else:
            self._next = self._clock()  # never bank a burst after a slow call


def _delete_batch(client, table: str, keys: list[dict], sleep: Callable[[float], None]) -> int:
    """BatchWriteItem the keys; returns how many were still unprocessed."""
    requests = [{"DeleteRequest": {"Key": {"pk": k["pk"], "sk": k["sk"]}}} for k in keys]
    for attempt in range(MAX_UNPROCESSED_RETRIES):
        response = client.batch_write_item(RequestItems={table: requests})
        requests = (response.get("UnprocessedItems") or {}).get(table) or []
        if not requests:
            return 0
        if attempt < MAX_UNPROCESSED_RETRIES - 1:
            sleep(min(BACKOFF_BASE_SECONDS * (2**attempt), BACKOFF_CAP_SECONDS))
    return len(requests)


def run(
    client,
    *,
    table: str,
    apply: bool,
    min_age_hours: float,
    max_deletes_per_second: float,
    now: datetime,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    out: Callable[[str], None],
    segment: tuple[int, int] | None = None,
) -> int:
    raw_out = out
    if segment is not None:

        def out(line: str) -> None:
            raw_out(json.dumps({**json.loads(line), "segment": segment[0]}))

    try:
        start_state = _read_pointers(client, table)
    except PointerMissing as missing:
        out(json.dumps({"error": "pointer_missing", "pointer": str(missing), "deleted": 0}))
        return EXIT_MISSING_POINTER

    # Computed ONCE: pointers only advance, so these floors stay safe.
    age_cutoff = int((now - timedelta(hours=min_age_hours)).timestamp() * 1_000_000)
    floors = {prefix: _floor(state) for prefix, state in start_state.items()}
    thresholds = {prefix: min(floor, age_cutoff) for prefix, floor in floors.items()}
    out(
        json.dumps(
            {
                "mode": "apply" if apply else "dry-run",
                "floor_REPO": floors["REPO#"],
                "floor_IDENTITY": floors["IDENTITY#"],
                "age_cutoff": age_cutoff,
            }
        )
    )

    stats = {prefix: PrefixStats() for prefix in PREFIX_POINTER}
    unrecognised = non_snapshot = 0
    deleted = unprocessed = 0
    next_progress = PROGRESS_EVERY
    pacer = _Pacer(max_deletes_per_second, sleep, clock)
    pending: list[dict] = []
    last_state = start_state
    protected_skipped = 0

    def flush() -> None:
        nonlocal deleted, unprocessed, next_progress
        if not pending:
            return
        nonlocal last_state, protected_skipped
        try:
            state = _read_pointers(client, table)
        except PointerMissing as missing:
            raise PointerMoved(f"pointer {missing} is missing") from missing
        for prefix, (generation, _previous) in state.items():
            if generation < last_state[prefix][0]:
                raise PointerMoved(f"pointer for {prefix} moved backwards")
        last_state = state
        # Pointers advance every sync, so re-derive what is protected NOW:
        # CURRENT plus previous_generations of BOTH pointers.
        protected = {g for generation, previous in state.values() for g in (generation, *previous)}
        batch = [row for row in pending if int(str(row["pk"])[len(SNAPSHOT_PREFIX) :]) not in protected]
        protected_skipped += len(pending) - len(batch)
        pending.clear()
        if not batch:
            return
        left = _delete_batch(client, table, batch, sleep)
        deleted += len(batch) - left
        unprocessed += left
        pacer.spend(len(batch))
        if deleted >= next_progress:
            out(json.dumps({"progress_deleted": deleted, "unprocessed": unprocessed}))
            next_progress = (deleted // PROGRESS_EVERY + 1) * PROGRESS_EVERY

    aborted = False
    try:
        for item in _scan_keys(client, table, segment):
            prefix, generation, is_orphan = _classify(item, thresholds)
            if prefix is None or generation is None:
                if str(item.get("pk", "")).startswith(SNAPSHOT_PREFIX):
                    unrecognised += 1
                else:
                    non_snapshot += 1
                continue
            if not is_orphan:
                stats[prefix].skipped += 1
                continue
            stats[prefix].orphans += 1
            stats[prefix].generations.add(generation)
            if apply:
                pending.append(item)
                if len(pending) >= BATCH_SIZE:
                    flush()
        if apply:
            flush()
    except PointerMoved as moved:
        aborted = True
        out(
            json.dumps(
                {"error": "pointer_unsafe", "reason": str(moved), "deleted": deleted, "unprocessed": unprocessed}
            )
        )

    for prefix, prefix_stats in stats.items():
        out(json.dumps(prefix_stats.summary(prefix)))
    out(
        json.dumps(
            {
                "non_snapshot_rows": non_snapshot,
                "unrecognised_rows": unrecognised,
                "deleted": deleted,
                "protected_skipped": protected_skipped,
                "unprocessed": unprocessed,
            }
        )
    )
    if aborted:
        return EXIT_POINTER_MOVED
    return EXIT_UNPROCESSED if unprocessed else EXIT_OK


def main(
    argv: list[str] | None = None,
    *,
    client=None,
    now: datetime | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--table", default=DEFAULT_TABLE)
    parser.add_argument("--apply", action="store_true", help="actually delete (default: dry-run)")
    parser.add_argument("--min-age-hours", type=float, default=1.0)
    parser.add_argument(
        "--max-deletes-per-second",
        type=float,
        default=400.0,
        help="delete budget PER PROCESS (N parallel segments multiply it by N)",
    )
    parser.add_argument("--segment", type=int, help="parallel-scan segment N (0-based); needs --total-segments")
    parser.add_argument("--total-segments", type=int, help="parallel-scan segment count M; needs --segment")
    args = parser.parse_args(argv)
    segment = None
    if (args.segment is None) != (args.total_segments is None):
        parser.error("--segment and --total-segments must be given together")
    if args.segment is not None:
        if not 1 <= args.total_segments <= 1_000_000:
            parser.error("--total-segments must be between 1 and 1000000")
        if not 0 <= args.segment < args.total_segments:
            parser.error("--segment must satisfy 0 <= segment < total-segments")
        segment = (args.segment, args.total_segments)
    if args.max_deletes_per_second <= 0 or args.min_age_hours < 0:
        parser.error("--max-deletes-per-second must be > 0 and --min-age-hours >= 0")
    if client is None:
        import boto3

        client = boto3.resource("dynamodb").meta.client
    return run(
        client,
        table=args.table,
        apply=args.apply,
        min_age_hours=args.min_age_hours,
        max_deletes_per_second=args.max_deletes_per_second,
        now=now or datetime.now(UTC),
        sleep=sleep,
        clock=clock,
        out=print,
        segment=segment,
    )


if __name__ == "__main__":
    sys.exit(main())
