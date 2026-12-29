from src.models.request import AccessRequest
from src.services.dynamo import get_access_request, mark_invariant_alerted, save_access_request

T1 = "2026-10-08T12:00:00+00:00"
T2 = "2026-10-08T13:00:00+00:00"


def _seed(moto_table, request_id="r-mark"):
    save_access_request(
        AccessRequest(
            request_id=request_id,
            user_email="user@example.com",
            slack_user_id="U1",
            account_id="123",
            cloud_provider="aws",
            permission="ReadOnly",
            justification="test",
            status="approved",
            created_at=T1,
        )
    )
    return request_id


def test_first_mark_wins_and_a_second_with_stale_previous_loses(moto_access_requests_table):
    request_id = _seed(moto_access_requests_table)

    assert mark_invariant_alerted(request_id, kind="D1", alerted_at=T1, previous_at=None, previous_kind=None) is True
    assert mark_invariant_alerted(request_id, kind="D1", alerted_at=T2, previous_at=None, previous_kind=None) is False

    row = get_access_request(request_id, consistent=True)
    assert row.invariant_alerted_at == T1
    assert row.invariant_alerted_kind == "D1"


def test_a_kind_change_mark_wins_with_matching_previous(moto_access_requests_table):
    request_id = _seed(moto_access_requests_table)
    assert mark_invariant_alerted(request_id, kind="D1", alerted_at=T1, previous_at=None, previous_kind=None)

    assert mark_invariant_alerted(request_id, kind="D5", alerted_at=T2, previous_at=T1, previous_kind="D2") is False
    assert mark_invariant_alerted(request_id, kind="D5", alerted_at=T2, previous_at=T1, previous_kind="D1") is True

    row = get_access_request(request_id, consistent=True)
    assert row.invariant_alerted_at == T2
    assert row.invariant_alerted_kind == "D5"


def test_mark_on_a_missing_row_returns_false_and_creates_nothing(moto_access_requests_table):
    assert (
        mark_invariant_alerted("no-such-row", kind="D1", alerted_at=T1, previous_at=None, previous_kind=None) is False
    )
    assert get_access_request("no-such-row", consistent=True) is None


def _seed_marked(request_id, *, alerted_at, alerted_kind):
    save_access_request(
        AccessRequest(
            request_id=request_id,
            user_email="user@example.com",
            slack_user_id="U1",
            account_id="123",
            cloud_provider="aws",
            permission="ReadOnly",
            justification="test",
            status="approved",
            created_at=T1,
            invariant_alerted_at=alerted_at,
            invariant_alerted_kind=alerted_kind,
        )
    )


def test_a_half_set_mark_with_only_the_timestamp_is_claimable_and_not_an_error(moto_access_requests_table):
    _seed_marked("half-at", alerted_at=T1, alerted_kind=None)

    assert mark_invariant_alerted("half-at", kind="D1", alerted_at=T2, previous_at=T1, previous_kind=None) is True
    assert mark_invariant_alerted("half-at", kind="D1", alerted_at=T2, previous_at=T1, previous_kind=None) is False

    row = get_access_request("half-at", consistent=True)
    assert (row.invariant_alerted_at, row.invariant_alerted_kind) == (T2, "D1")


def test_a_half_set_mark_with_only_the_kind_is_claimable_and_not_an_error(moto_access_requests_table):
    _seed_marked("half-kind", alerted_at=None, alerted_kind="D1")

    assert mark_invariant_alerted("half-kind", kind="D5", alerted_at=T2, previous_at=None, previous_kind="D1") is True
    assert mark_invariant_alerted("half-kind", kind="D5", alerted_at=T2, previous_at=None, previous_kind="D1") is False


def test_a_stale_read_of_a_half_set_mark_loses(moto_access_requests_table):
    _seed_marked("half-stale", alerted_at=T1, alerted_kind=None)

    # The caller read "no mark" but the row now carries a timestamp: the claim must lose.
    assert mark_invariant_alerted("half-stale", kind="D1", alerted_at=T2, previous_at=None, previous_kind=None) is False
    assert get_access_request("half-stale", consistent=True).invariant_alerted_at == T1


def test_a_kind_only_half_set_mark_read_as_no_mark_loses(moto_access_requests_table):
    _seed_marked("half-kind-stale", alerted_at=None, alerted_kind="D1")

    # The caller read "no mark" (both None), but the row now carries a kind: the claim must lose.
    assert (
        mark_invariant_alerted("half-kind-stale", kind="D5", alerted_at=T2, previous_at=None, previous_kind=None)
        is False
    )
    row = get_access_request("half-kind-stale", consistent=True)
    assert (row.invariant_alerted_at, row.invariant_alerted_kind) == (None, "D1")


def test_two_racing_ticks_with_the_same_stale_full_read_cannot_both_page(moto_access_requests_table):
    _seed_marked("race-row", alerted_at=T1, alerted_kind="D1")
    # Both racing ticks read the same full mark (T1, D1); the 24 h re-alert path applies to both.
    assert mark_invariant_alerted("race-row", kind="D1", alerted_at=T2, previous_at=T1, previous_kind="D1") is True
    assert mark_invariant_alerted("race-row", kind="D1", alerted_at=T2, previous_at=T1, previous_kind="D1") is False
    assert get_access_request("race-row", consistent=True).invariant_alerted_at == T2
