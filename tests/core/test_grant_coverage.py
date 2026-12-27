import logging
from datetime import timedelta
from unittest.mock import patch

import pytest

from src.core import grant_coverage
from tests.support.coverage_store import (
    ACCOUNT,
    NOW,
    PERMISSION,
    PERMISSION_SET,
    PRINCIPAL,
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


def _add(store, *rows):
    for row in rows:
        store.rows[row.request_id] = row


def test_a_later_approved_grant_on_the_same_assignment_covers(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=10))
    _add(store, earlier, later)

    covering = _find(earlier)

    assert covering is not None and covering.request_id == "later"
    assert store.reads == [("later", True)]


def test_the_query_is_one_bounded_walk_of_the_approved_partition(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    _add(store, earlier)

    assert _find(earlier) is None
    assert store.queries == [("approved", (NOW - timedelta(days=30)).isoformat(), 100, None)]


def test_the_email_matches_by_casefold(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11), email="Joel@Acme.Example")
    _add(store, earlier, later)

    assert _find(earlier).request_id == "later"


@pytest.mark.parametrize(
    "differs",
    [
        {"email": "dana@acme.example"},
        {"account_id": "900000001002"},
        {"permission": "ReadOnlyAccess"},
        {"cloud_provider": "aws-gov"},
        {"permission_set": "arn:aws:sso:::permissionSet/ssoins-1/ps-OTHER"},
        {"principal": None, "permission_set": None},
        {"scheduled": False},
        {"grant_kind": "agent_session"},
    ],
    ids=lambda d: ",".join(d),
)
def test_a_different_assignment_or_an_unscheduled_row_never_covers(store, differs):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    other = grant_row("other", expires_in=timedelta(hours=11), **differs)
    _add(store, earlier, other)

    assert _find(earlier) is None


@pytest.mark.parametrize("expires_in", [timedelta(0), -timedelta(minutes=5), None])
def test_an_equal_earlier_or_missing_expiry_never_covers(store, expires_in):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    other = grant_row("other", expires_in=expires_in)
    _add(store, earlier, other)

    assert _find(earlier) is None


def test_a_later_row_whose_expiry_has_already_passed_does_not_cover_a_late_fire(store):
    # The earlier row's schedule fired 2 h late; the "later" row expired 1 h ago
    # and is merely waiting on its own revoke -- it covers nothing now.
    earlier = grant_row("earlier", expires_in=-timedelta(hours=2))
    later = grant_row("later", expires_in=-timedelta(hours=1))
    _add(store, earlier, later)

    assert _find(earlier) is None


@pytest.mark.parametrize("status", ["revoked", "expired", "denied", "failed", "grant_pending", "granted", "finalizing"])
def test_only_approved_covers(store, status):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    other = grant_row("other", expires_in=timedelta(hours=11), status=status)
    _add(store, earlier, other)

    assert _find(earlier) is None


def test_the_row_being_revoked_never_covers_itself(store):
    alone = grant_row("alone", expires_in=timedelta(hours=11))
    _add(store, alone)

    assert _find(alone) is None


def test_a_stale_index_hit_the_consistent_read_contradicts_does_not_cover(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11), status="revoked")
    _add(store, earlier, later)
    store.index_view["later"] = grant_row("later", expires_in=timedelta(hours=11))  # GSI still says approved

    assert _find(earlier) is None
    assert store.reads == [("later", True)]


def test_a_contradicted_hit_does_not_stop_the_walk(store):
    earlier = grant_row("earlier", expires_in=timedelta(0), created_ago=timedelta(hours=2))
    stale = grant_row("stale", expires_in=timedelta(hours=11), status="revoked", created_ago=timedelta(minutes=5))
    real = grant_row("real", expires_in=timedelta(hours=6), created_ago=timedelta(minutes=30))
    _add(store, earlier, stale, real)
    store.index_view["stale"] = grant_row("stale", expires_in=timedelta(hours=11), created_ago=timedelta(minutes=5))

    assert _find(earlier).request_id == "real"


def test_snapshot_absent_on_both_sides_matches_by_name(store):
    earlier = grant_row("earlier", expires_in=timedelta(0), principal=None, permission_set=None)
    later = grant_row("later", expires_in=timedelta(hours=11), principal=None, permission_set=None)
    _add(store, earlier, later)

    assert _find(earlier).request_id == "later"


def test_a_coverer_on_a_later_page_is_found(store, monkeypatch):
    monkeypatch.setattr(grant_coverage, "COVERAGE_PAGE_SIZE", 1)
    earlier = grant_row("earlier", expires_in=timedelta(0), created_ago=timedelta(hours=3))
    noise = grant_row(
        "noise", expires_in=timedelta(hours=11), account_id="111111111111", created_ago=timedelta(minutes=1)
    )
    later = grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(hours=2))
    _add(store, earlier, noise, later)

    assert _find(earlier).request_id == "later"
    assert len(store.queries) == 2


def test_a_truncated_walk_answers_none_and_says_so(store, monkeypatch, caplog):
    monkeypatch.setattr(grant_coverage, "COVERAGE_PAGE_SIZE", 1)
    monkeypatch.setattr(grant_coverage, "COVERAGE_MAX_PAGES", 2)
    earlier = grant_row("earlier", expires_in=timedelta(0), created_ago=timedelta(hours=5))
    for index in range(3):
        _add(
            store,
            grant_row(
                f"noise-{index}",
                expires_in=timedelta(hours=11),
                account_id="1",
                created_ago=timedelta(minutes=index + 1),
            ),
        )
    _add(store, earlier, grant_row("later", expires_in=timedelta(hours=11), created_ago=timedelta(hours=4)))

    with caplog.at_level(logging.WARNING, logger="src.core.grant_coverage"):
        assert _find(earlier) is None
    assert len(store.queries) == 2
    assert "grant_coverage.walk_truncated" in caplog.text


def test_a_coverer_created_before_the_lookback_is_not_seen(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    ancient = grant_row("ancient", expires_in=timedelta(hours=11), created_ago=timedelta(days=31))
    _add(store, earlier, ancient)

    assert _find(earlier) is None


def test_a_query_failure_propagates_after_exactly_one_call():
    calls = []

    def boom(*args, **kwargs):
        calls.append(args)
        raise RuntimeError("throttled")

    row = grant_row("earlier", expires_in=timedelta(0))
    with (
        patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=boom),
        patch.object(grant_coverage, "_utc_now", return_value=NOW),
        pytest.raises(RuntimeError),
    ):
        _find(row)
    assert len(calls) == 1


def test_incomplete_identity_never_queries(store):
    assert (
        grant_coverage.find_covering_grant(
            request_id="x",
            user_email="",
            account_id=ACCOUNT,
            permission=PERMISSION,
            cloud_provider="aws",
            expires_at=NOW.isoformat(),
            provider_principal_id=PRINCIPAL,
            provider_permission_id=PERMISSION_SET,
        )
        is None
    )
    assert store.queries == []


def test_a_row_never_covers_itself_even_when_the_caller_passes_an_earlier_expiry(store):
    stored = grant_row("same", expires_in=timedelta(hours=11))
    _add(store, stored)

    covering = grant_coverage.find_covering_grant(
        request_id="same",
        user_email=stored.user_email,
        account_id=stored.account_id,
        permission=stored.permission,
        cloud_provider=stored.cloud_provider,
        expires_at=(NOW + timedelta(hours=1)).isoformat(),
        provider_principal_id=stored.provider_principal_id,
        provider_permission_id=stored.provider_permission_id,
    )

    assert covering is None


def test_a_row_that_expires_before_this_one_never_covers_even_if_still_in_the_future(store):
    # Threshold is the later of "now" and this row's own expiry: a row ending
    # at +1 h cannot keep the assignment alive for one that runs to +2 h.
    this_one = grant_row("this", expires_in=timedelta(hours=2))
    sooner = grant_row("sooner", expires_in=timedelta(hours=1))
    _add(store, this_one, sooner)

    assert _find(this_one) is None


def test_a_candidate_with_a_naive_expiry_never_covers(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    naive = grant_row("naive", expires_in=timedelta(hours=11))
    naive.expires_at = "2026-10-02T00:00:00"
    _add(store, earlier, naive)

    assert _find(earlier) is None


# --- sandbox pool accounts (Plan 2 Task 5a, H2): only the current lease's rows protect an assignment -------


def _current_lease(**overrides):
    lease = {
        "lease_id": "L2",
        "account_id": ACCOUNT,
        "status": "active",
        "expires_at": (NOW + timedelta(days=3)).isoformat(),
    }
    lease.update(overrides)
    return lease


@pytest.fixture
def queue_on():
    """The work queue is ENABLED: the only state in which coverage reads the pool catalog (R5-22)."""
    from src.core.sandbox import work_hook

    previous = work_hook.registered()
    work_hook.register(lambda *a, **k: None, lambda: True)
    yield
    work_hook.register(*previous)


@pytest.fixture
def pool(store, queue_on):
    """ACCOUNT is a pool account whose current lease is L2; yields the lease-store mock."""
    with (
        patch.object(grant_coverage.sandbox_gate, "is_sandbox_pool_account", return_value=True),
        patch.object(
            grant_coverage.sandbox_lease_store, "current_lease_for_account", return_value=_current_lease()
        ) as lease_read,
    ):
        yield lease_read


def _bound(row, lease_id):
    row.sandbox_lease_id = lease_id
    return row


def test_coverage_ignores_other_lease_rows(store, pool):
    earlier = _bound(grant_row("earlier", expires_in=timedelta(0)), "L1")
    stale_owner = _bound(grant_row("stale", expires_in=timedelta(hours=11)), "L1")  # an older lease's row
    unbound = grant_row("unbound", expires_in=timedelta(hours=11))
    _add(store, earlier, stale_owner, unbound)

    assert _find(earlier) is None


def test_a_current_lease_row_covers_a_pool_assignment(store, pool):
    earlier = _bound(grant_row("earlier", expires_in=timedelta(0)), "L1")
    owner = _bound(grant_row("owner", expires_in=timedelta(hours=11)), "L2")
    _add(store, earlier, owner)

    covering = _find(earlier)

    assert covering is not None and covering.request_id == "owner"
    pool.assert_called_with(ACCOUNT)


@pytest.mark.parametrize(
    "lease",
    [
        None,
        _current_lease(status="frozen"),
        _current_lease(status="ended"),
        _current_lease(expires_at=(NOW - timedelta(minutes=1)).isoformat()),
        _current_lease(expires_at="soon"),
        _current_lease(account_id="900000001002"),
    ],
    ids=["no lease", "frozen", "ended", "lease expired", "lease expiry unparseable", "lease of another account"],
)
def test_no_open_current_lease_means_no_pool_coverage(store, pool, lease):
    pool.return_value = lease
    earlier = _bound(grant_row("earlier", expires_in=timedelta(0)), "L1")
    owner = _bound(grant_row("owner", expires_in=timedelta(hours=11)), "L2")
    _add(store, earlier, owner)

    assert _find(earlier) is None


def test_a_lease_read_error_means_no_coverage_so_the_expiry_deletes_as_before(store, pool):
    pool.side_effect = RuntimeError("table unreadable")
    earlier = _bound(grant_row("earlier", expires_in=timedelta(0)), "L1")
    owner = _bound(grant_row("owner", expires_in=timedelta(hours=11)), "L2")
    _add(store, earlier, owner)

    assert _find(earlier) is None


def test_a_pool_owner_must_still_pass_the_existing_expiry_aware_checks(store, pool):
    earlier = _bound(grant_row("earlier", expires_in=timedelta(hours=2)), "L1")
    sooner = _bound(grant_row("sooner", expires_in=timedelta(hours=1)), "L2")  # owns the pair but ends first
    _add(store, earlier, sooner)

    assert _find(earlier) is None


def test_a_non_pool_account_never_reads_the_lease_table(store):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11))
    _add(store, earlier, later)

    with patch.object(
        grant_coverage.sandbox_lease_store, "current_lease_for_account", side_effect=AssertionError("not a pool")
    ):
        assert _find(earlier).request_id == "later"


def test_a_pool_catalog_read_error_means_no_coverage(store, queue_on):
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11))
    _add(store, earlier, later)

    with patch.object(grant_coverage.sandbox_gate, "is_sandbox_pool_account", side_effect=RuntimeError("down")):
        with pytest.raises(RuntimeError):
            _find(earlier)  # propagates: the caller's existing handling deletes as before


def test_with_the_queue_disabled_coverage_never_reads_the_pool_catalog(store):
    """R5-22: the default test state is a disabled queue; a throttled accounts table cannot touch coverage."""
    earlier = grant_row("earlier", expires_in=timedelta(0))
    later = grant_row("later", expires_in=timedelta(hours=11))
    _add(store, earlier, later)

    with patch.object(
        grant_coverage.sandbox_gate, "is_sandbox_pool_account", side_effect=AssertionError("must not be read")
    ):
        assert _find(earlier).request_id == "later"
