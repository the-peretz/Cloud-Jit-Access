"""Oracle Cloud adapter for the lane drift report (spec 5.1a).

Groups are the JIT groups in ``oci_group_ids`` (role -> tenancy -> group id), listed through the lane proxy; a
discrepancy is keyed ``(tenancy, group id, user id, direction)``. The live-row walk is Task 9's shared
``iter_lane_live_rows``, bounded only by the run deadline.

Import shape (F-IMP): the proxy is reached only through ``get_provider``; nothing here imports ``lane_proxy`` or
``oci_identity``.
"""

from __future__ import annotations

from datetime import datetime

from src.core.lanes import lane_timing
from src.services import lane_cleanup
from src.services.dynamo import get_config_value
from src.services.lane_drift import DRIFT_MAX_PAGES, LaneAdapter, register_adapter
from src.services.providers import get_provider

PROVIDER_ID = "oci"
#: Rows past this status have a confirmed add: processing and grant_pending are still being decided.
_CONFIRMED_STATUSES = frozenset({"granted", "finalizing", "approved"})


class OciDriftAdapter(LaneAdapter):
    def groups(self) -> list[tuple[str, str]]:
        group_ids = get_config_value("oci_group_ids") or {}
        found = {
            (tenancy, group_id)
            for by_tenancy in group_ids.values()
            if isinstance(by_tenancy, dict)
            for tenancy, group_id in by_tenancy.items()
            if isinstance(group_id, str) and group_id
        }
        return sorted(found)

    def list_members(self, scope: str, group: str, *, deadline_ms: int) -> list[str]:
        return get_provider(PROVIDER_ID).list_members(scope, group, deadline_ms=deadline_ms)

    def live_rows(self, *, created_after: str, deadline_ms: int) -> tuple[list, bool]:
        return lane_cleanup.iter_lane_live_rows(
            PROVIDER_ID, created_after=created_after, max_pages=DRIFT_MAX_PAGES, deadline_ms=deadline_ms
        )

    def membership_of(self, row) -> tuple[str, str, str] | None:
        if not (row.account_id and row.provider_permission_id and row.provider_principal_id):
            return None
        return row.account_id, row.provider_permission_id, row.provider_principal_id

    def expect_member(self, row, now: datetime) -> bool:
        confirmed = lane_cleanup._parse(row.lane_add_confirmed_at)
        return (
            row.status in _CONFIRMED_STATUSES
            and confirmed is not None
            and (now - confirmed).total_seconds() >= lane_timing(PROVIDER_ID).confirmed_grant_min_age_seconds
        )


register_adapter(PROVIDER_ID, OciDriftAdapter())
