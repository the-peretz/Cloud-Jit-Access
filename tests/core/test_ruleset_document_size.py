"""The ruleset document is capped at 300 KB, and an edit that shrinks it always passes.

DynamoDB refuses an item over 400 KB with a ``ValidationException`` (a 500). Past
the cap only GROWTH is refused, so an already-large ruleset is never locked.
"""

from __future__ import annotations

import logging

import pytest

from src.core import policies

ADMIN = "admin@acme.example"


def _rules(n_users: int) -> list[dict]:
    return [
        {
            "rule_id": "r_big",
            "action": "allow",
            "enabled": True,
            "providers": ["aws"],
            "accounts": ["*"],
            "permissions": ["ReadOnlyAccess"],
            "principal": {"users": [f"u{i}@acme.example" for i in range(n_users)]},
        }
    ]


def _build(n_users: int, *, current=None, updated_by: str = ADMIN) -> dict:
    return policies.build_ruleset_document(
        "deny",
        _rules(n_users),
        expected_version=1 if current else None,
        updated_by=updated_by,
        current=current,
    )


OVER = 15_000


def _oversize_current(updated_by: str = ADMIN) -> dict:
    # Built through the same function with no cap in play: patch the cap away.
    from unittest.mock import patch

    with patch.object(policies, "MAX_RULESET_DOCUMENT_BYTES", 10**9):
        return _build(OVER, updated_by=updated_by)


def test_a_document_over_the_cap_is_refused():
    with pytest.raises(ValueError, match="too large"):
        _build(OVER)


def test_a_document_under_the_cap_is_accepted():
    assert _build(100)["rules"][0]["rule_id"] == "r_big"


def test_a_shrinking_edit_of_an_already_oversize_document_is_accepted():
    current = _oversize_current()
    assert policies.ruleset_document_bytes(current) > policies.MAX_RULESET_DOCUMENT_BYTES
    assert _build(OVER - 1, current=current)["version"] == 2


def test_a_growing_edit_of_an_oversize_document_is_refused():
    current = _oversize_current()
    with pytest.raises(ValueError, match="too large"):
        _build(OVER + 1, current=current)


def test_a_content_neutral_edit_by_a_longer_email_is_accepted_when_oversize():
    current = _oversize_current()
    longer = "x" * 40 + ADMIN
    assert _build(OVER, current=current, updated_by=longer)["updated_by"] == longer


def test_the_size_is_logged_on_every_build(caplog):
    with caplog.at_level(logging.INFO, logger="src.core.policies"):
        _build(3)
    assert "ruleset.document_bytes=" in caplog.text


def test_the_size_counts_compact_utf8_and_content_only_drops_stamps():
    doc = {"version": 1, "updated_at": "t", "updated_by": "u", "default_action": "é", "rules": []}
    assert policies.ruleset_document_bytes(doc) == len(
        b'{"version":1,"updated_at":"t","updated_by":"u","default_action":"\xc3\xa9","rules":[]}'
    )
    assert policies.ruleset_document_bytes(doc, content_only=True) == len(b'{"default_action":"\xc3\xa9","rules":[]}')
