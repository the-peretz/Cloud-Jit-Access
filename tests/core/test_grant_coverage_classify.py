from datetime import timedelta
from unittest.mock import patch

import pytest

from src.core import grant_coverage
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


def _classify(row, **overrides):
    args = {
        "request_id": row.request_id,
        "user_email": row.user_email,
        "account_id": row.account_id,
        "permission": row.permission,
        "cloud_provider": row.cloud_provider,
        "expires_at": row.expires_at,
        "provider_principal_id": row.provider_principal_id,
        "provider_permission_id": row.provider_permission_id,
    }
    args.update(overrides)
    return grant_coverage.classify_coverage(**args)


def test_classify_returns_covered_with_the_confirmed_row(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11))
    store.rows.update({earlier.request_id: earlier, later.request_id: later})

    result = _classify(earlier)

    assert result.kind == "covered"
    assert result.covering == later
    assert store.reads == [("later", True)]


def test_classify_returns_uncovered_on_a_complete_empty_walk(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    store.rows[earlier.request_id] = earlier

    result = _classify(earlier)

    assert result.kind == "uncovered"
    assert result.covering is None


@pytest.mark.parametrize(
    "cause",
    [
        "truncated",
        "query_raises",
        "get_raises",
        "empty_email",
        "empty_account",
        "whitespace_account",
        "empty_permission",
        "empty_provider",
        "none_email",
    ],
)
def test_classify_coverage_maps_truncation_and_exceptions_to_unknown(store, monkeypatch, cause):
    row = grant_row("earlier", expires_in=timedelta(0))
    if cause == "truncated":
        monkeypatch.setattr(grant_coverage, "COVERAGE_MAX_PAGES", 1)
        monkeypatch.setattr(grant_coverage, "COVERAGE_PAGE_SIZE", 1)
        for i in range(3):
            noise = grant_row(f"noise-{i}", expires_in=timedelta(hours=1), account_id=f"other-{i}")
            store.rows[noise.request_id] = noise
    elif cause == "query_raises":
        store.query = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("query"))
        monkeypatch.setattr(grant_coverage, "query_requests_by_status_created_after", store.query)
    elif cause == "get_raises":
        later = grant_row("later", expires_in=timedelta(hours=1))
        store.rows[later.request_id] = later
        store.get = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("get"))
        monkeypatch.setattr(grant_coverage, "get_access_request", store.get)
    invalid_identity = {
        "empty_email": {"user_email": ""},
        "empty_account": {"account_id": ""},
        "whitespace_account": {"account_id": " \t "},
        "empty_permission": {"permission": ""},
        "empty_provider": {"cloud_provider": ""},
        "none_email": {"user_email": None},
    }
    result = _classify(row, **invalid_identity.get(cause, {}))

    assert result.kind == "unknown"
    assert result.covering is None
    if cause in invalid_identity:
        assert store.queries == []


def test_expires_at_none_is_valid_and_uses_now_as_the_threshold(store):
    row = grant_row("earlier", expires_in=None)
    coverer = grant_row("later", expires_in=timedelta(hours=1))
    store.rows.update({row.request_id: row, coverer.request_id: coverer})

    result = _classify(row, expires_at=None)

    assert result.kind == "covered"
    assert result.covering == coverer


def test_expires_at_none_does_not_accept_a_coverer_already_expired_at_now(store):
    row = grant_row("earlier", expires_in=None)
    expired_coverer = grant_row("expired", expires_in=-timedelta(hours=1))
    store.rows.update({row.request_id: row, expired_coverer.request_id: expired_coverer})

    result = _classify(row, expires_at=None)

    assert result.kind == "uncovered"
    assert result.covering is None


def test_classify_uses_the_now_it_is_given(store):
    row = grant_row("earlier", expires_in=timedelta(0))
    coverer = grant_row("later", expires_in=timedelta(hours=1))
    store.rows.update({row.request_id: row, coverer.request_id: coverer})

    result = _classify(row, now=NOW + timedelta(hours=2))

    assert result.kind == "uncovered"


@pytest.mark.parametrize(
    ("created_ago", "expected_kind"),
    [
        (timedelta(hours=23), "covered"),
        (timedelta(hours=25), "uncovered"),
    ],
)
def test_classify_uses_now_for_the_30_day_lookback(store, created_ago, expected_kind):
    row = grant_row("earlier", expires_in=timedelta(0))
    coverer = grant_row(
        "later",
        expires_in=timedelta(days=40),
        created_ago=created_ago,
    )
    store.rows.update({row.request_id: row, coverer.request_id: coverer})

    result = _classify(row, now=NOW + timedelta(days=29))

    assert result.kind == expected_kind
    assert result.covering == (coverer if expected_kind == "covered" else None)


def test_classify_failed_log_includes_only_exception_class(store, monkeypatch, caplog):
    secret_email = "person@example.com"

    def raise_with_email(*args, **kwargs):
        raise ValueError(f"query failed for {secret_email}")

    monkeypatch.setattr(grant_coverage, "query_requests_by_status_created_after", raise_with_email)
    row = grant_row("earlier", expires_in=timedelta(0))

    result = _classify(row)

    assert result.kind == "unknown"
    assert "grant_coverage.classify_failed request_id=earlier exception_class=ValueError" in caplog.text
    assert secret_email not in caplog.text


@pytest.fixture
def pool_account(store):
    """The row's account is a sandbox pool account with the work queue enabled (the only state that reads leases)."""
    from src.core.sandbox import work_hook

    previous = work_hook.registered()
    work_hook.register(lambda *a, **k: None, lambda: True)
    with patch.object(grant_coverage.sandbox_gate, "is_sandbox_pool_account", return_value=True):
        yield
    work_hook.register(*previous)


def test_classify_maps_an_unreadable_pool_lease_to_unknown_not_uncovered(store, pool_account):
    """Drift mapping 1: the walk could not look at the lease, so it cannot say nothing covers the grant."""
    row = grant_row("earlier", expires_in=timedelta(0))
    store.rows[row.request_id] = row
    with patch.object(
        grant_coverage.sandbox_lease_store, "current_lease_for_account", side_effect=RuntimeError("ddb down")
    ):
        assert _classify(row).kind == "unknown"
        # find_covering_grant keeps its fail-open-to-delete contract: unreadable lease means no coverage.
        assert (
            grant_coverage.find_covering_grant(
                request_id=row.request_id,
                user_email=row.user_email,
                account_id=row.account_id,
                permission=row.permission,
                cloud_provider=row.cloud_provider,
                expires_at=row.expires_at,
                provider_principal_id=row.provider_principal_id,
                provider_permission_id=row.provider_permission_id,
            )
            is None
        )


def test_classify_maps_a_raising_pool_check_to_unknown(store, monkeypatch):
    """Drift mapping 2: the pool check itself failed; it propagates from find_covering_grant, unknown here."""
    from src.core.sandbox import work_hook

    previous = work_hook.registered()
    work_hook.register(lambda *a, **k: None, lambda: True)
    row = grant_row("earlier", expires_in=timedelta(0))
    store.rows[row.request_id] = row
    try:
        with patch.object(grant_coverage.sandbox_gate, "is_sandbox_pool_account", side_effect=RuntimeError("down")):
            assert _classify(row).kind == "unknown"
    finally:
        work_hook.register(*previous)


def test_classify_maps_a_provider_that_does_not_share_assignments_to_uncovered(store, monkeypatch):
    """Drift mapping 3: nothing can cover a non-shared membership, and that is proven, not unknown."""
    import dataclasses

    from src.core import provider_catalog

    entry = dataclasses.replace(provider_catalog.get("oci"), shared_membership=False)
    monkeypatch.setitem(provider_catalog._BY_ID, "oci", entry)
    row = grant_row("earlier", expires_in=timedelta(0), cloud_provider="oci")
    store.rows[row.request_id] = row

    result = _classify(row)

    assert (result.kind, result.covering) == ("uncovered", None)
    assert store.queries == []
