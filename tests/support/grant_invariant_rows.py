"""Shared deterministic rows for the grant-invariant sweep tests."""

from dataclasses import replace
from datetime import datetime, timezone

from tests.support.coverage_store import grant_row

NOW_COVERED = datetime(2026, 10, 7, 12, 0, tzinfo=timezone.utc)
NOW_UNCOVERED = datetime(2026, 10, 7, 17, 0, tzinfo=timezone.utc)

CASEY = replace(
    grant_row("a0000001", expires_in=None, now=NOW_COVERED, email="casey@example.test"),
    expires_at="2026-09-30T21:24:18+00:00",
    created_at="2026-09-30T00:00:00+00:00",
)
COVERER = replace(
    grant_row("a0000002", expires_in=None, now=NOW_COVERED, email="casey@example.test"),
    expires_at="2026-10-07T16:39:08+00:00",
    created_at="2026-10-07T04:39:08+00:00",
    scheduler_name="revoke-a0000002",
    scheduler_arn=("arn:aws:scheduler:us-east-1:900000000007:schedule/cloud-access-bot/revoke-a0000002"),
)
ROBIN = replace(
    grant_row(
        "a0000003",
        expires_in=None,
        scheduled=False,
        now=NOW_COVERED,
        email="casey@example.test",
        cloud_provider="tencent",
        account_id="900000000002",
        permission="AdminPermissions",
        principal=None,
        permission_set=None,
    ),
    expires_at=None,
    scheduler_name=None,
    scheduler_arn=None,
)
STUCK = replace(
    grant_row(
        "a0000004",
        expires_in=None,
        status="processing",
        scheduled=False,
        now=NOW_COVERED,
        email="casey@example.test",
        cloud_provider="tencent",
        account_id="900000000001",
        permission="AdminPermissions",
        principal=None,
        permission_set=None,
    ),
    processing_started_at="2026-08-11T05:43:40+00:00",
    expires_at=None,
    scheduler_name=None,
    scheduler_arn=None,
)
