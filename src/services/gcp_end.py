"""What Google Cloud does when a grant ends (GCP plan Task 10, spec 5.3 and 5.6).

Registered with ``lane_end`` and run only after a removal succeeded. It is alert-only: it never removes or repairs
anything. It reports a removal that found the bot's binding edited, duplicated or missing, and, for an elevated grant,
the entries that changed in the project's access list between the baseline read before the add and the list the removal
returned.

Alert details go to the admin DMs and carry the project id, the request id and the changed entries. Entries are never
logged at INFO or above.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from src.core.gcp import BINDING_TITLE_PREFIX, expiry_expression, is_request_id
from src.core.lanes import LANE_LIVE_STATUSES, lane_alert_names
from src.services import lane_baseline
from src.services.dynamo import get_access_request
from src.services.lane_end import register_end_handler
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

PROVIDER_ID = "gcp"

#: True: an absent binding is alerted only while the grant has not yet expired (Google may drop an expired
#: conditional binding itself). False: every first removal of a confirmed grant that finds nothing alerts.
#: Probe P5: Google does not drop expired conditional bindings (still listed minutes after expiry), so False.
ABSENT_ALERT_ONLY_BEFORE_EXPIRY = False

#: Lines of changed entries one ``access_list_changed`` DM carries (the drift report uses the same cap).
_DM_LINE_CAP = 40
#: Characters of one entry line (a title or expression is human-controlled).
_DM_ENTRY_CHARS = 300

_ENTRY_FIELDS = ("role", "member", "title", "expression")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _expires_epoch(row) -> int | None:
    expires_at = getattr(row, "expires_at", None)
    if not isinstance(expires_at, str) or not expires_at:
        return None
    try:
        parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(parsed.timestamp()) if parsed.tzinfo is not None else None


def _key(entry: dict) -> str:
    return json.dumps([entry.get(field) for field in _ENTRY_FIELDS], default=str)


def _describe(entry: dict) -> str:
    text = " | ".join(f"{field}={entry.get(field)!r}" for field in _ENTRY_FIELDS)
    return text if len(text) <= _DM_ENTRY_CHARS else text[:_DM_ENTRY_CHARS] + "..."


def _bot_wrote(row) -> bool:
    """True when the bot put this row's binding on the project (confirmed add) or took it off (removed)."""
    return bool(getattr(row, "lane_add_confirmed_at", None)) or getattr(row, "lane_end_outcome", None) == "removed"


class _Own:
    """Whether an entry is the bot's own.

    Not on the title alone: anyone who can edit the project's policy can copy a ``cab-jit <id>`` title onto a binding of
    their own. The entry must match, exactly, what the row it names was granted (role, member, expiry), on this project,
    and that row must be this request or one that still holds access. On the baseline side only, a sibling that ended
    during this grant (its binding confirmed at the add, or removed at the end) is also the bot's own.
    """

    def __init__(self, project_id: str, request_id: str):
        self._project_id = project_id
        self._request_id = request_id
        self._cache: dict[str, object] = {}

    def __call__(self, entry: dict, *, baseline: bool = False) -> bool:
        title = entry.get("title")
        if not isinstance(title, str) or not title.startswith(BINDING_TITLE_PREFIX):
            return False
        tagged_id = title[len(BINDING_TITLE_PREFIX) :]
        if not is_request_id(tagged_id):
            return False
        if tagged_id not in self._cache:
            self._cache[tagged_id] = get_access_request(tagged_id)
        row = self._cache[tagged_id]
        if row is None or getattr(row, "cloud_provider", None) != PROVIDER_ID:
            return False
        if getattr(row, "account_id", None) != self._project_id:
            return False
        if tagged_id != self._request_id:
            # Only a BASELINE entry may name a sibling that ended during this grant (the bot removed it). An AFTER
            # entry must name a row that still holds access, or re-adding a past grant's exact binding would be excused.
            live = getattr(row, "status", None) in LANE_LIVE_STATUSES
            if not (live or (baseline and _bot_wrote(row))):
                return False
        return entry_matches_row(entry, row)


def entry_matches_row(entry: dict, row) -> bool:
    """True when the entry is exactly what the bot wrote for ``row``: its role, its member and its expiry expression.

    Members compare lower-cased on both sides. Shared with the drift report (``gcp_drift``).
    """
    expected = _expected_held(row)
    member = entry.get("member")
    expected_member = expected["members"][0]
    return (
        entry.get("role") == expected["role"]
        and isinstance(member, str)
        and isinstance(expected_member, str)
        and member.lower() == expected_member.lower()
        and expected["expression"] is not None
        and entry.get("expression") == expected["expression"]
    )


def _diff(before: list[dict], after: list[dict], own: _Own) -> tuple[list[dict], list[dict]]:
    before = [e for e in before if isinstance(e, dict) and not own(e, baseline=True)]
    after = [e for e in after if isinstance(e, dict) and not own(e)]
    before_keys = {_key(e) for e in before}
    after_keys = {_key(e) for e in after}
    return [e for e in after if _key(e) not in before_keys], [e for e in before if _key(e) not in after_keys]


def _expected_held(row) -> dict:
    epoch = _expires_epoch(row)
    return {
        "role": row.provider_permission_id,
        "members": [getattr(row, "lane_member", None) or row.provider_principal_id],
        "expression": expiry_expression(epoch) if epoch is not None else None,
    }


def _held_differs(held: dict, row) -> bool:
    expected = _expected_held(row)
    members = held.get("members")
    if not isinstance(members, list):
        return True
    return (
        held.get("role") != expected["role"]
        or held.get("expression") != expected["expression"]
        or sorted(map(str, members)) != sorted(expected["members"])
    )


def handle(request_id: str, result: dict, *, first_attempt: bool, client) -> None:
    row = get_access_request(request_id)
    if row is None:
        raise LookupError("request row not found")
    project_id = row.account_id
    lane_names = lane_alert_names(PROVIDER_ID)
    outcome = result.get("lane_outcome")
    held = result.get("lane_held")
    duplicates = result.get("lane_duplicates")
    entries = result.get("lane_entries")
    head = f"Project {project_id}, request {request_id}, requester {getattr(row, 'user_email', None)}."

    alerts: list[tuple[str, str]] = []
    if outcome == "removed" and isinstance(held, dict) and _held_differs(held, row):
        alerts.append(
            (
                "binding_changed",
                f"{head} The bot removed a binding with role {held.get('role')!r}, members {held.get('members')!r} and "
                f"expression {held.get('expression')!r}; it expected {_expected_held(row)!r}.",
            )
        )
    if isinstance(duplicates, int) and duplicates > 1:
        alerts.append(("binding_duplicated", f"{head} {duplicates} bindings carried the bot's request title."))
    if outcome == "absent" and first_attempt and getattr(row, "lane_add_confirmed_at", None):
        epoch = _expires_epoch(row)
        expired = epoch is not None and _now().timestamp() >= epoch
        if not (ABSENT_ALERT_ONLY_BEFORE_EXPIRY and expired):
            alerts.append(("binding_missing", f"{head} The grant's add was confirmed, but no binding was found."))

    try:
        baseline = lane_baseline.load_baseline(request_id)
    except Exception as error:
        # The binding alerts above must still go out; the comparison is lost until the baseline reads again.
        baseline = None
        logger.error("gcp_end.baseline_load_failed request_id=%s exception_class=%s", request_id, type(error).__name__)
    compared = baseline is not None and entries is not None
    complete = True
    if baseline is not None and entries is None:
        logger.info("gcp_end.no_after_list request_id=%s", request_id)
    if compared:
        added, removed = _diff(baseline, entries, _Own(project_id, request_id))
        if added or removed:
            # The person the alert watches controls the added side's size, so removals are listed first, each section
            # is capped on its own, and the counts are always stated in full.
            removed_lines = [f"  {_describe(e)}" for e in removed]
            added_lines = [f"  {_describe(e)}" for e in added]
            half = _DM_LINE_CAP // 2
            removed_budget = max(half, _DM_LINE_CAP - len(added_lines))
            removed_shown, removed_more = removed_lines[:removed_budget], max(0, len(removed_lines) - removed_budget)
            added_budget = _DM_LINE_CAP - len(removed_shown)
            added_shown, added_more = added_lines[:added_budget], max(0, len(added_lines) - added_budget)
            lines = [
                head,
                f"Access-list entries changed while the grant was active: {len(added)} added, {len(removed)} removed "
                "(the bot's own are left out).",
                "removed:",
                *removed_shown,
            ]
            if removed_more:
                lines.append(f"... and {removed_more} more removed")
            lines += ["added:", *added_shown]
            if added_more:
                lines.append(f"... and {added_more} more added")
            if removed_more or added_more:
                complete = False
                lines.append(
                    "Some entries are not listed: check the project's IAM policy and Cloud Audit Logs for the full diff."
                )
            alerts.append(("access_list_changed", "\n".join(lines)))

    if alerts and client is None:
        logger.warning(
            "gcp_end.no_client request_id=%s reasons=%s", request_id, ",".join(reason for reason, _ in alerts)
        )
        return
    delivered = True
    for reason, detail in alerts:
        try:
            delivered = (
                bool(notify_operators(client, reason=reason, detail=detail, lane_names=lane_names)) and delivered
            )
        except Exception as error:
            delivered = False
            logger.error("gcp_end.alert_failed reason=%s exception_class=%s", reason, type(error).__name__)
    if compared and delivered and complete:
        lane_baseline.delete_baseline(request_id)


register_end_handler(PROVIDER_ID, handle)
