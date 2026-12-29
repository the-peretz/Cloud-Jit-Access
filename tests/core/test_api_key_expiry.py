from datetime import datetime, timezone

import pytest

from src.core.api_keys import api_key_expires_at, api_key_is_expired

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def test_expiry_defaults_to_created_at_plus_90_days():
    rec = {"created_at": "2026-12-01T00:00:00+00:00"}
    assert api_key_expires_at(rec) == datetime(2027, 3, 1, tzinfo=timezone.utc)


def test_stored_expiry_cannot_extend_past_max_age():
    rec = {"created_at": "2026-12-01T00:00:00+00:00", "expires_at": "2099-01-01T00:00:00+00:00"}
    assert api_key_expires_at(rec) == datetime(2027, 3, 1, tzinfo=timezone.utc)


def test_an_earlier_stored_expiry_wins():
    rec = {"created_at": "2026-12-01T00:00:00+00:00", "expires_at": "2026-12-05T00:00:00+00:00"}
    assert api_key_is_expired(rec, NOW) is True


@pytest.mark.parametrize("created", [None, "", "yesterday", 17, "2026-12-01T00:00:00"])  # last one is naive
def test_missing_or_unusable_created_at_fails_closed(created):
    assert api_key_expires_at({"created_at": created}) is None
    assert api_key_is_expired({"created_at": created}, NOW) is True


def test_missing_created_at_key_fails_closed():
    assert api_key_is_expired({}, NOW) is True


def test_unparseable_stored_expiry_fails_closed():
    assert api_key_is_expired({"created_at": "2026-12-01T00:00:00+00:00", "expires_at": "soon"}, NOW) is True


def test_naive_stored_expiry_fails_closed():
    rec = {"created_at": "2026-12-01T00:00:00+00:00", "expires_at": "2027-01-01T00:00:00"}
    assert api_key_expires_at(rec) is None


def test_boundary_instant_is_expired():
    rec = {"created_at": "2026-09-09T12:00:00+00:00"}  # + 90 d == NOW
    assert api_key_is_expired(rec, NOW) is True


def test_one_second_before_boundary_is_valid():
    rec = {"created_at": "2026-09-09T12:00:01+00:00"}
    assert api_key_is_expired(rec, NOW) is False
