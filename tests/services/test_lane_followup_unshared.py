"""The follow-up remove of a lane whose grants do not share one membership never stands down for a twin."""

import dataclasses
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import provider_catalog
from src.models.request import AccessRequest
from src.services import lane_cleanup

NOW = datetime.now(timezone.utc)
EVENT = {
    "action": "lane_followup_remove",
    "request_id": "r1",
    "provider": "oci",
    "account_id": "DEFAULT",
    "provider_principal_id": "u1",
    "provider_permission_id": "g1",
}


def _live_twin() -> AccessRequest:
    return AccessRequest.from_item(
        {
            "request_id": "r2",
            "user_email": "alice@example.com",
            "slack_user_id": "U1",
            "account_id": "DEFAULT",
            "cloud_provider": "oci",
            "permission": "Admin",
            "justification": "j",
            "status": "granted",
            "created_at": (NOW - timedelta(minutes=5)).isoformat(),
            "provider_principal_id": "u1",
            "provider_permission_id": "g1",
            "expires_at": (NOW + timedelta(hours=3)).isoformat(),
        }
    )


@pytest.fixture
def lane_fake():
    twin = _live_twin()
    with (
        patch.object(
            lane_cleanup, "query_requests_by_status_created_after", side_effect=lambda s, *a, **k: ([twin], None)
        ),
        patch.object(lane_cleanup, "get_access_request", return_value=twin),
        patch.object(lane_cleanup, "get_provider") as get_provider,
        patch.object(lane_cleanup, "notify_operators", return_value=True),
    ):
        get_provider.return_value.revoke_role.return_value = {"success": True, "error": None}
        yield get_provider.return_value


@pytest.fixture
def unshared_oci(monkeypatch):
    entry = dataclasses.replace(provider_catalog.get("oci"), shared_membership=False)
    monkeypatch.setitem(provider_catalog._BY_ID, "oci", entry)


def test_followup_removes_even_when_another_live_row_has_the_same_ids(unshared_oci, lane_fake):
    result = lane_cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1)

    assert result["result"] == "removed"
    lane_fake.revoke_role.assert_called_once()


def test_followup_still_stands_down_for_a_shared_lane(lane_fake):
    result = lane_cleanup.process_lane_followup_remove(EVENT, client=MagicMock(), deadline_ms=1)

    assert result["result"] == "skipped_holder"
    lane_fake.revoke_role.assert_not_called()
