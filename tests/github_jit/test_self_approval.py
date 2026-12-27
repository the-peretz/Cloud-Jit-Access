"""`src.github_jit.self_approval`'s pure helpers.

Both call sites (the boundary's `ApproverPolicy` and the authority's step-3
re-check) share these -- see the self-approval design section 3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

import pytest
from src.github_jit.self_approval import (
    WEB_ACTOR_PREFIX,
    is_web_actor,
    norm_email,
    requester_emails,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("alexm.smith@acme.example", "alexm.smith@acme.example"),
        ("  ALEXM.SMITH@ACME.EXAMPLE  ", "alexm.smith@acme.example"),
        ("Alexm.Smith@Acme.Example\t", "alexm.smith@acme.example"),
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
        ("web:alexm@acme.example", True),
        (f"{WEB_ACTOR_PREFIX}anything", True),
        ("U_SLACK_ID", False),
        ("", False),
        (None, False),
    ],
)
def test_is_web_actor(actor_id, expected):
    assert is_web_actor(actor_id) is expected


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
        intent_id="i1", actor_id="web:alexm@acme.example", identity=_FakeIdentity("web:alexm@acme.example", "")
    )
    assert requester_emails(intent) == frozenset({"alexm@acme.example"})


def test_saml_evidence_ref_is_included():
    intent = _FakeIntent(
        intent_id="i1", actor_id="U_SLACK", identity=_FakeIdentity("U_SLACK", "saml:alexm@acme.example")
    )
    assert requester_emails(intent) == frozenset({"alexm@acme.example"})


def test_non_saml_evidence_ref_is_ignored():
    intent = _FakeIntent(intent_id="i1", actor_id="U_SLACK", identity=_FakeIdentity("U_SLACK", "saml-evidence-1"))
    assert requester_emails(intent) == frozenset()


def test_blanks_are_dropped():
    intent = _FakeIntent(intent_id="i1", actor_id="web:", identity=_FakeIdentity("web:", ""))
    assert requester_emails(intent) == frozenset()


def test_union_with_the_evaluation_email():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alexm@acme.example", identity=_FakeIdentity("web:alexm@acme.example", "")
    )
    result = requester_emails(intent, evaluation={"requester_email": "Alexm.Alt@Acme.Example"})
    assert result == frozenset({"alexm@acme.example", "alexm.alt@acme.example"})


def test_evaluation_none_is_safe():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alexm@acme.example", identity=_FakeIdentity("web:alexm@acme.example", "")
    )
    assert requester_emails(intent, evaluation=None) == frozenset({"alexm@acme.example"})


def test_evaluation_missing_requester_email_key_is_safe():
    intent = _FakeIntent(
        intent_id="i1", actor_id="web:alexm@acme.example", identity=_FakeIdentity("web:alexm@acme.example", "")
    )
    assert requester_emails(intent, evaluation={}) == frozenset({"alexm@acme.example"})


def test_all_three_sources_normalise_before_union():
    intent = _FakeIntent(
        intent_id="i1",
        actor_id="web:  Alexm.Smith@Acme.Example",
        identity=_FakeIdentity("web:  Alexm.Smith@Acme.Example", "saml:Alexm.Smith@Acme.Example"),
    )
    result = requester_emails(intent, evaluation={"requester_email": "ALEXM.SMITH@ACME.EXAMPLE"})
    assert result == frozenset({"alexm.smith@acme.example"})
