import logging
from datetime import timedelta
from unittest.mock import patch

import pytest

from src.core import grant_coverage
from src.core.grant_coverage import CoverageTruncated
from tests.support.coverage_store import (
    NOW,
    CoverageStore,
    grant_row,
)


@pytest.fixture
def store():
    data = CoverageStore()
    with (
        patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=data.query),
        patch.object(grant_coverage, "get_access_request", side_effect=data.get),
        patch.object(grant_coverage, "_utc_now", return_value=NOW),
    ):
        yield data


def _find(row, **extra):
    return grant_coverage.find_covering_grant(
        request_id=row.request_id,
        user_email=row.user_email,
        account_id=row.account_id,
        permission=row.permission,
        cloud_provider=row.cloud_provider,
        expires_at=row.expires_at,
        provider_principal_id=row.provider_principal_id,
        provider_permission_id=row.provider_permission_id,
        **extra,
    )


def _truncating_store(store, monkeypatch):
    monkeypatch.setattr(grant_coverage, "COVERAGE_PAGE_SIZE", 1)
    monkeypatch.setattr(grant_coverage, "COVERAGE_MAX_PAGES", 2)
    earlier = grant_row("earlier", expires_in=timedelta(0), created_ago=timedelta(hours=5))
    for index in range(3):
        store.rows[f"noise-{index}"] = grant_row(
            f"noise-{index}",
            expires_in=timedelta(hours=11),
            account_id="1",
            created_ago=timedelta(minutes=index + 1),
        )
    store.rows["earlier"] = earlier
    store.rows["later"] = grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(hours=4))
    return earlier


def test_truncation_raises_only_when_asked(store, monkeypatch, caplog):
    earlier = _truncating_store(store, monkeypatch)

    with caplog.at_level(logging.WARNING, logger="src.core.grant_coverage"):
        with pytest.raises(CoverageTruncated):
            _find(earlier, raise_on_truncation=True)
    assert "grant_coverage.walk_truncated" in caplog.text


def test_truncation_without_the_argument_still_answers_none(store, monkeypatch):
    earlier = _truncating_store(store, monkeypatch)

    assert _find(earlier) is None
    assert _find(earlier, raise_on_truncation=False) is None


def test_a_complete_walk_never_raises(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    store.rows["earlier"] = earlier
    assert _find(earlier, raise_on_truncation=True) is None

    store.rows["later"] = grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10))
    covering = _find(earlier, raise_on_truncation=True)
    assert covering is not None and covering.request_id == "later"
