"""Compare a tenant's tagged Azure assignments with live grants, without making any Azure writes."""

import time
from datetime import datetime
from functools import partial
from itertools import product

from src.core import azure, provider_catalog
from src.core.lanes import lane_timing
from src.services import lane_cleanup, lane_drift
from src.services.dynamo import get_accounts_by_provider
from src.services.providers import get_provider

_CONFIRMED_STATUSES = frozenset({"granted", "finalizing", "approved"})


def _now_ms() -> int:
    return int(time.time() * 1000)


class AzureDriftAdapter(lane_drift.LaneAdapter):
    def __init__(self, provider_id: str, deadline_ms: int):
        self.provider_id = provider_id
        self.deadline_ms = deadline_ms
        self._members: dict[tuple[str, str], list[str]] = {}

    def groups(self) -> list[tuple[str, str]]:
        subscriptions = sorted(row["account_id"] for row in get_accounts_by_provider(self.provider_id))
        provider = get_provider(self.provider_id)
        # A live grant can outlast its Config entry even when Azure returns no assignment.
        members = {pair: [] for pair in product(subscriptions, azure.ALLOWED_ROLE_DEFINITION_IDS)}
        size = azure.DRIFT_SUBSCRIPTIONS_PER_CALL
        for offset in range(0, len(subscriptions), size):
            if _now_ms() >= self.deadline_ms:
                raise TimeoutError
            chunk = subscriptions[offset : offset + size]
            for assignment in provider.list_assignments(chunk, deadline_ms=self.deadline_ms):
                pair = assignment["subscription_id"], assignment["role_definition_id"]
                members.setdefault(pair, []).append(assignment["user"])
        self._members = members
        return sorted(members)

    def list_members(self, scope: str, group: str, *, deadline_ms: int) -> list[str]:
        return self._members[scope, group]

    def live_rows(self, *, created_after: str, deadline_ms: int) -> tuple[list, bool]:
        return lane_cleanup.iter_lane_live_rows(
            self.provider_id, created_after=created_after, max_pages=lane_drift.DRIFT_MAX_PAGES, deadline_ms=deadline_ms
        )

    def membership_of(self, row) -> tuple[str, str, str] | None:
        if not (row.account_id and row.provider_permission_id and row.provider_principal_id):
            return None
        return row.account_id, row.provider_permission_id, azure.user_key(row.provider_principal_id)

    def expect_member(self, row, now: datetime) -> bool:
        confirmed = lane_cleanup._parse(row.lane_add_confirmed_at)
        return (
            row.status in _CONFIRMED_STATUSES
            and confirmed is not None
            and (now - confirmed).total_seconds() >= lane_timing(self.provider_id).confirmed_grant_min_age_seconds
        )


def run(*, client, now: datetime, provider_id: str) -> dict:
    deadline_ms = int(now.timestamp() * 1000) + lane_drift.DRIFT_RUN_SECONDS * 1000
    return lane_drift.run_with_adapter(
        client=client, now=now, provider_id=provider_id, adapter=AzureDriftAdapter(provider_id, deadline_ms)
    )


for entry in provider_catalog.all_providers():
    if entry.lane == "azure":
        lane_drift.register_runner(entry.id, partial(run, provider_id=entry.id))
