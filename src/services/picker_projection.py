"""Publishes the account-picker projection for one provider after a verified sync.

Lean by contract: stdlib, src.config, src.core.account_picker and src.services.dynamo only.
Every write is generation-fenced, and a failed publication never raises into the sync.
"""

import logging
import time
from dataclasses import dataclass, field
from typing import Literal, Sequence

from src.core.account_picker import (
    OVERSIZE_BYTES,
    RECOVERY_BYTES,
    SHRINK_MIN_PREVIOUS,
    SHRINK_RATIO,
    SIZE_WARN_BYTES,
    ParsedProjection,
    ProjectionInvalid,
    build_projection_item,
    build_tombstone_item,
    classify_rows,
    item_size_bytes,
    parse_projection,
    projection_key,
)
from src.services.dynamo import batch_get_accounts_consistent, get_config_value, put_config_value_if_newer

PublishOutcome = Literal[
    "written",
    "skipped_empty",
    "skipped_incomplete",
    "skipped_stage_failed",
    "refused_shrink",
    "refused_not_newer",
    "tombstoned_oversize",
    "error",
]

_SKIP_OUTCOMES = {"empty": "skipped_empty", "stage_failed": "skipped_stage_failed"}

logger = logging.getLogger(__name__)


def now_generation_us() -> int:
    return time.time_ns() // 1_000


@dataclass
class _Report:
    outcome: str
    rows: int = 0
    table_rows: int = 0
    size_bytes: int = 0
    excluded: dict[str, int] = field(default_factory=dict)


def _read_previous(provider: str) -> ParsedProjection | None:
    raw = get_config_value(projection_key(provider), consistent=True)
    if raw is None:
        return None
    try:
        return parse_projection(raw, provider)
    except ProjectionInvalid:
        # No baseline from an unreadable row; the generation fence still guards the write.
        return None


def _write(provider: str, item: dict, *, force: bool, outcome: str, report: _Report) -> _Report:
    if not put_config_value_if_newer(projection_key(provider), item, force=force):
        return _Report("refused_not_newer", report.rows, report.table_rows, report.size_bytes, report.excluded)
    return _Report(outcome, report.rows, report.table_rows, report.size_bytes, report.excluded)


def _publish(provider: str, fetched_ids: Sequence[str], generation: int, force: bool) -> _Report:
    ids = list(fetched_ids)
    if not ids:
        return _Report("skipped_empty")
    # Checked before any AWS call: a non-string id must never reach DynamoDB.
    if not all(isinstance(account_id, str) for account_id in ids):
        return _Report("skipped_incomplete")

    previous = _read_previous(provider)
    rows, missing = batch_get_accounts_consistent(ids)
    if missing or any(row.get("cloud_provider") != provider for row in rows):
        return _Report("skipped_incomplete")
    found = {row.get("account_id") for row in rows}
    if any(account_id not in found for account_id in ids):
        return _Report("skipped_incomplete")

    classified = classify_rows(rows, provider)
    candidate = build_projection_item(provider, classified, generation=generation)
    size = item_size_bytes(candidate)
    report = _Report(
        outcome="written",
        rows=len(classified.entries),
        table_rows=classified.table_rows,
        size_bytes=size,
        excluded=classified.excluded,
    )

    if size > OVERSIZE_BYTES:
        tombstone = build_tombstone_item(
            provider, generation=generation, table_rows=classified.table_rows, size_bytes=size
        )
        return _write(provider, tombstone, force=force, outcome="tombstoned_oversize", report=report)

    if not force:
        if previous is not None and previous.state == "unavailable" and size > RECOVERY_BYTES:
            tombstone = build_tombstone_item(
                provider, generation=generation, table_rows=classified.table_rows, size_bytes=size
            )
            return _write(provider, tombstone, force=False, outcome="tombstoned_oversize", report=report)

        if (
            previous is not None
            and previous.state == "ok"
            and previous.valid_rows >= SHRINK_MIN_PREVIOUS
            and len(classified.entries) < SHRINK_RATIO * previous.valid_rows
        ):
            return _Report("refused_shrink", report.rows, report.table_rows, report.size_bytes, report.excluded)

    return _write(provider, candidate, force=force, outcome="written", report=report)


def _log(provider: str, report: _Report) -> None:
    if report.size_bytes > SIZE_WARN_BYTES:
        logger.warning(
            "picker_projection_size_high provider=%s bytes=%d limit=%d",
            provider,
            report.size_bytes,
            SIZE_WARN_BYTES,
        )
    excluded = ",".join(f"{code}={count}" for code, count in sorted(report.excluded.items())) or "-"
    logger.info(
        "picker_projection_publish provider=%s outcome=%s rows=%d table_rows=%d bytes=%d excluded=%s",
        provider,
        report.outcome,
        report.rows,
        report.table_rows,
        report.size_bytes,
        excluded,
    )


def publish_picker_projection(
    provider: str,
    fetched_ids: Sequence[str],
    *,
    build_started_us: int | None = None,
    force: bool = False,
) -> PublishOutcome:
    generation = build_started_us if build_started_us is not None else now_generation_us()
    try:
        report = _publish(provider, fetched_ids, generation, force)
    except Exception as error:
        # Class name only: the message can carry account ids or names.
        logger.error("picker_projection_error provider=%s exception=%s", provider, type(error).__name__)
        report = _Report("error")
    _log(provider, report)
    return report.outcome


def note_publication_skipped(provider: str, reason: Literal["empty", "stage_failed"]) -> PublishOutcome:
    report = _Report(_SKIP_OUTCOMES[reason])
    _log(provider, report)
    return report.outcome
