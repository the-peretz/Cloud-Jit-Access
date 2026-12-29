"""Throttling of the API-key ``last_used`` write in ``consume_rate_limit``."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from src.security import api_key_authority
from tests.security.test_api_key_authority_expiry import seed, tables  # noqa: F401


def _spy(monkeypatch):
    calls = []
    real = api_key_authority._table

    class Spy:
        def __init__(self, table):
            self._t = table
            self.name = table.name

        def update_item(self, **kwargs):
            calls.append((self._t.name, kwargs))
            return self._t.update_item(**kwargs)

        def __getattr__(self, item):
            return getattr(self._t, item)

    monkeypatch.setattr(api_key_authority, "_table", lambda legacy=False: Spy(real(legacy=legacy)))
    return calls


def _bucket_updates(calls):
    return [c for c in calls if "last_used" in c[1].get("UpdateExpression", "")]


def test_fresh_api_key_last_used_issues_no_update_call(tables, monkeypatch):  # noqa: F811
    key = seed(tables, "protected-keys", last_used=(datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat())
    calls = _spy(monkeypatch)
    assert api_key_authority.consume_rate_limit(key.key_id) is True
    assert _bucket_updates(calls) == []


def test_stale_api_key_last_used_is_rewritten_once(tables, monkeypatch):  # noqa: F811
    stale = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    key = seed(tables, "protected-keys", last_used=stale)
    calls = _spy(monkeypatch)
    assert api_key_authority.consume_rate_limit(key.key_id) is True
    assert len(_bucket_updates(calls)) == 1
    stored = tables.Table("protected-keys").get_item(Key={"key_id": key.key_id})["Item"]["last_used"]
    assert stored > stale
    # An immediate second call is inside the hour: no further write.
    assert api_key_authority.consume_rate_limit(key.key_id) is True
    assert len(_bucket_updates(calls)) == 1


def test_missing_last_used_is_written(tables, monkeypatch):  # noqa: F811
    key = seed(tables, "protected-keys")
    calls = _spy(monkeypatch)
    api_key_authority.consume_rate_limit(key.key_id)
    assert len(_bucket_updates(calls)) == 1


def test_legacy_key_last_used_is_read_from_the_legacy_table(tables, monkeypatch):  # noqa: F811
    fresh = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    fresh_key = seed(tables, "legacy-keys", last_used=fresh)
    stale_key = seed(tables, "legacy-keys", last_used=(datetime.now(timezone.utc) - timedelta(hours=3)).isoformat())
    calls = _spy(monkeypatch)
    api_key_authority.consume_rate_limit(fresh_key.key_id)
    assert _bucket_updates(calls) == []
    api_key_authority.consume_rate_limit(stale_key.key_id)
    updates = _bucket_updates(calls)
    assert [name for name, _ in updates] == ["legacy-keys"]
