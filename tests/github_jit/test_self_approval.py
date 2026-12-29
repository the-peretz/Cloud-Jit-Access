"""`src.github_jit.self_approval`'s pure helpers.

Both call sites (the boundary's `ApproverPolicy` and the authority's step-3
re-check) share these -- see the self-approval design section 3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

import pytest
from src.github_jit.requester_ids import WEB_PREFIX, is_email_actor
from src.github_jit.self_approval import norm_email, requester_emails


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("alice@example.test", "alice@example.test"),
        ("  ALICE@EXAMPLE.TEST  ", "alice@example.test"),
        ("Alice@Example.Test\t", "alice@example.test"),
        (None, ""),
        ("", ""),
        ("   ", ""),
    ],
)
def test_norm_email(value, expected):
    assert norm_email(value) == expected


@pytest.mark.parametrize(
    ("actor_id", "expected"),
    [
        ("web:alice@example.test", True),
        (f"{WEB_PREFIX}anything", True),
        ("mcp:alice@example.test", True),
        ("U_SLACK_ID", False),
        ("", False),
        (None, False),
    ],
)
def test_is_email_actor(actor_id, expected):
    assert is_email_actor(actor_id) is expected


def test_requester_emails_reads_an_mcp_actor():
    intent = _FakeIntent(
        intent_id="i-1",
        actor_id="mcp:Alice@Example.Test",
        identity=_FakeIdentity(actor_id="mcp:Alice@Example.Test", evidence_ref="saml:alice@example.test"),
    )
    assert requester_emails(intent) == frozenset({"alice@example.test"})


@dataclass(frozen=True)
class _FakeIdentity:
    actor_id: str
    evidence_ref: str


@dataclass(frozen=True)
class _FakeIntent:
    intent_id: str
    actor_id: str
    identity: "_FakeIdentity" = field(default=None)


NOW = datetime(2026, 9, 28, tzinfo=UTC)


def test_web_actor_email_is_included():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alice@example.test", identity=_FakeIdentity("web:alice@example.test", "")
    )
    assert requester_emails(intent) == frozenset({"alice@example.test"})


def test_saml_evidence_ref_is_included():
    intent = _FakeIntent(
        intent_id="i1", actor_id="U_SLACK", identity=_FakeIdentity("U_SLACK", "saml:alice@example.test")
    )
    assert requester_emails(intent) == frozenset({"alice@example.test"})


def test_non_saml_evidence_ref_is_ignored():
    intent = _FakeIntent(intent_id="i1", actor_id="U_SLACK", identity=_FakeIdentity("U_SLACK", "saml-evidence-1"))
    assert requester_emails(intent) == frozenset()


def test_blanks_are_dropped():
    intent = _FakeIntent(intent_id="i1", actor_id="web:", identity=_FakeIdentity("web:", ""))
    assert requester_emails(intent) == frozenset()


def test_union_with_the_evaluation_email():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alice@example.test", identity=_FakeIdentity("web:alice@example.test", "")
    )
    result = requester_emails(intent, evaluation={"requester_email": "Alice@Example.Test"})
    assert result == frozenset({"alice@example.test", "alice@example.test"})


def test_evaluation_none_is_safe():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alice@example.test", identity=_FakeIdentity("web:alice@example.test", "")
    )
    assert requester_emails(intent, evaluation=None) == frozenset({"alice@example.test"})


def test_evaluation_missing_requester_email_key_is_safe():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alice@example.test", identity=_FakeIdentity("web:alice@example.test", "")
    )
    assert requester_emails(intent, evaluation={}) == frozenset({"alice@example.test"})


def test_all_three_sources_normalise_before_union():
    intent = _FakeIntent(
        intent_id="i1",
        actor_id="web:  Alice@Example.Test",
        identity=_FakeIdentity("web:  Alice@Example.Test", "saml:Alice@Example.Test"),
    )
    result = requester_emails(intent, evaluation={"requester_email": "ALICE@EXAMPLE.TEST"})
    assert result == frozenset({"alice@example.test"})
