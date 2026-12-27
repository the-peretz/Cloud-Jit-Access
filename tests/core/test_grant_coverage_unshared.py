"""A lane whose grants do not share one membership never lets a twin cover or hold an expiry."""

import dataclasses
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from src.core import grant_coverage, provider_catalog
from src.core.provider_catalog import shares_membership
from src.models.request import AccessRequest
from tests.support.coverage_store import NOW, CoverageStore, grant_row


@pytest.fixture
def store():
    data = CoverageStore()
    with (
        patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=data.query),
        patch.object(grant_coverage, "get_access_request", side_effect=data.get),
        patch.object(grant_coverage, "_utc_now", return_value=NOW),
    ):
        yield data


@pytest.fixture
def unshared_oci(monkeypatch):
    entry = dataclasses.replace(provider_catalog.get("oci"), shared_membership=False)
    monkeypatch.setitem(provider_catalog._BY_ID, "oci", entry)


def _find(row):
    return grant_coverage.find_covering_grant(
        request_id=row.request_id,
        user_email=row.user_email,
        account_id=row.account_id,
        permission=row.permission,
        cloud_provider=row.cloud_provider,
        expires_at=row.expires_at,
        provider_principal_id=row.provider_principal_id,
        provider_permission_id=row.provider_permission_id,
    )


def _pair(store):
    earlier = grant_row("earlier", expires_in=timedelta(0), cloud_provider="oci")
    later = grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10), cloud_provider="oci")
    store.rows.update({"earlier": earlier, "later": later})
    return earlier, later


def test_no_covering_grant_when_membership_is_not_shared(unshared_oci, store):
    earlier, _ = _pair(store)

    assert _find(earlier) is None
    assert store.queries == []


def test_shared_default_is_unchanged(store):
    earlier, later = _pair(store)

    covering = _find(earlier)

    assert covering is not None and covering.request_id == later.request_id


def _sibling_request(provider):
    return AccessRequest(
        request_id="req",
        user_email="user@example.com",
        slack_user_id="U1",
        account_id="123",
        cloud_provider=provider,
        permission="ReadOnly",
        justification="t",
        status="approved",
        created_at="2026-09-30T09:00:00+00:00",
    )


def _in_flight_twin(provider):
    return dataclasses.replace(
        _sibling_request(provider),
        request_id="sib",
        status="processing",
        processing_started_at=(datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(),
    )


def test_no_transient_sibling_when_membership_is_not_shared(unshared_oci):
    twin = _in_flight_twin("oci")
    with patch.object(grant_coverage, "query_requests_by_status", return_value=([twin], None)) as query:
        assert grant_coverage.transient_identical_sibling(_sibling_request("oci")) is None
    query.assert_not_called()


def test_a_shared_lane_still_finds_its_transient_sibling():
    twin = _in_flight_twin("oci")
    with patch.object(grant_coverage, "query_requests_by_status", return_value=([twin], None)):
        assert grant_coverage.transient_identical_sibling(_sibling_request("oci")) == twin


def test_unknown_provider_counts_as_shared():
    assert shares_membership("github") is True
    assert shares_membership("oci") is True


def test_entry_defaults():
    entry = provider_catalog.get("oci")
    assert entry.shared_membership is True and entry.users_sync is True
