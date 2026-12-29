"""LIFE-11: a read-only weekly report of access renewed back to back for more than a week.

Under ``auto_approve`` a person can chain short grants so that access never lapses. That is not a fault; the report
is a prompt for an admin to review it. It reads bounded pages of the ``by_status`` index, writes nothing, and puts
the people and grants in the admin DM only (the channel line is canned).
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Iterable, NamedTuple

from src.models.request import AccessRequest
from src.services.dynamo import query_requests_by_status_created_after
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

CONTINUOUS_HOLD_DAYS = 7
GAP_TOLERANCE = timedelta(minutes=60)
#: Rows are read by ``created_at``; a chain reported must have lasted 7 days, with slack for a long final grant.
READ_WINDOW = timedelta(days=9)
MAX_PAGES_PER_STATUS = 50
REPORT_STATUSES = ("approved", "expired", "revoked")
REPORT_REASON = "continuous_hold_report"
INCOMPLETE_REASON = "continuous_hold_report_incomplete"
#: Slack caps a message near 40,000 characters; stay well inside it.
MAX_DETAIL_CHARS = 3500
INCOMPLETE_LINE = "(incomplete: a status read hit its page cap)"
#: A capped read is newest first, so it drops the oldest rows and chains can fall under 7 days: always say so.
INCOMPLETE_ONLY_DETAIL = "report incomplete: read cap reached"
READ_CAPPED_EVENT = "cloud_access.continuous_hold.read_capped"


class HoldChain(NamedTuple):
    user_email: str
    cloud_provider: str
    account_id: str
    permission: str
    started_at: datetime
    rows: int


def _instant(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None


def _interval(row: AccessRequest) -> tuple[datetime, datetime] | None:
    if row.grant_kind == "agent_session" or row.cloud_provider == "github":
        return None
    expires = _instant(row.expires_at)
    if expires is None:
        return None
    start = _instant(row.granted_at) or _instant(row.resolved_at) or _instant(row.created_at)
    if start is None:
        return None
    end = (_instant(row.revoked_at) or expires) if row.status == "revoked" else expires
    return start, end


def continuous_holds(rows: Iterable[AccessRequest], *, now: datetime) -> list[HoldChain]:
    groups: dict[tuple, list[tuple[datetime, datetime, bool]]] = {}
    for row in rows:
        interval = _interval(row)
        if interval is None:
            continue
        key = (
            (row.user_email or "").strip().casefold(),
            row.cloud_provider,
            (row.account_id or "").strip(),
            row.permission,
        )
        groups.setdefault(key, []).append((interval[0], interval[1], row.status == "approved" and interval[1] > now))
    chains: list[HoldChain] = []
    threshold = timedelta(days=CONTINUOUS_HOLD_DAYS)
    for (email, provider, account, permission), intervals in groups.items():
        intervals.sort(key=lambda item: item[0])
        start, end, live = intervals[0]
        count = 1

        def close() -> None:
            if live and now - start >= threshold:
                chains.append(HoldChain(email, provider, account, permission, start, count))

        for next_start, next_end, next_live in intervals[1:]:
            if next_start <= end + GAP_TOLERANCE:
                end, live, count = max(end, next_end), live or next_live, count + 1
                continue
            close()
            start, end, live, count = next_start, next_end, next_live, 1
        close()
    return sorted(chains, key=lambda chain: chain.started_at)


def _read(status: str, created_after: str) -> tuple[list[AccessRequest], bool]:
    rows: list[AccessRequest] = []
    start_key = None
    for _ in range(MAX_PAGES_PER_STATUS):
        page, start_key = query_requests_by_status_created_after(status, created_after, start_key=start_key)
        rows.extend(page)
        if start_key is None:
            return rows, False
    return rows, True


def _detail(chains: list[HoldChain], *, now: datetime, truncated: bool) -> str:
    lines: list[str] = []
    size = 0
    for index, chain in enumerate(chains):
        days = (now - chain.started_at).days
        line = (
            f"{chain.user_email} | {chain.cloud_provider} | {chain.account_id} | {chain.permission} | "
            f"≥{days} days | {chain.rows}"
        )
        footer = f"... and {len(chains) - index} more"
        if size + len(line) + 1 + len(footer) + len(INCOMPLETE_LINE) + 2 > MAX_DETAIL_CHARS:
            lines.append(footer)
            break
        lines.append(line)
        size += len(line) + 1
    if truncated:
        lines.append(INCOMPLETE_LINE)
    return "\n".join(lines)


def run_continuous_hold_report(*, now: datetime | None = None, client=None) -> dict:
    now = now or datetime.now(timezone.utc)
    created_after = (now - READ_WINDOW).isoformat()
    rows: list[AccessRequest] = []
    truncated = False
    for status in REPORT_STATUSES:
        status_rows, capped = _read(status, created_after)
        rows.extend(status_rows)
        truncated = truncated or capped
    chains = continuous_holds(rows, now=now)
    if truncated:
        logger.warning("%s", READ_CAPPED_EVENT)
    if chains:
        notify_operators(client, reason=REPORT_REASON, detail=_detail(chains, now=now, truncated=truncated))
    elif truncated:
        notify_operators(client, reason=INCOMPLETE_REASON, detail=INCOMPLETE_ONLY_DETAIL)
    logger.info("continuous_hold.report reported=%d truncated=%s", len(chains), truncated)
    return {"reported": len(chains), "truncated": truncated}
