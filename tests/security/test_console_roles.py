"""Console role document parsing and per-request scope resolution (boundary only)."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from src.security.admin_gate import AdminWriteRefused
from src.security.console_roles import (
    ConsoleRolesInvalid,
    diff_roles,
    levels_for,
    roles_from_document,
    validate_roles_payload,
    with_console_role_scopes,
)
from src.security.policy_authority import ProtectedDocument
from tests.github_jit.test_admin_workflow_write_boundary import protected as _sibling_protected
from tests.support.web_assertions import AssertionMinter

NOW = datetime(2026, 12, 1, tzinfo=UTC)

DOC = {
    "roles": [
        {
            "id": "key-manager",
            "name": "Key manager",
            "description": "",
            "permissions": {"api_keys": "edit", "account_sync": "read"},
            "members": ["dana@example.com"],
        },
        {
            "id": "rules-viewer",
            "name": "Rules viewer",
            "description": "",
            "permissions": {"rules": "read", "account_sync": "edit"},
            "members": ["dana@example.com"],
        },
    ]
}


@pytest.fixture(name="protected")
def _protected(monkeypatch):
    generator = _sibling_protected.__wrapped__(monkeypatch)
    store = next(generator)
    try:
        yield store
    finally:
        next(generator, None)


def human(email, **overrides):
    # ``identity`` never touches KMS; calling it unbound avoids a nested moto context
    # that would reset the protected store's backend.
    ident = AssertionMinter.identity(None, email=email)
    return dataclasses.replace(ident, **overrides)


def test_highest_level_per_area_across_roles():
    assert levels_for(roles_from_document(DOC), " Dana@Example.COM ") == {
        "api_keys": "edit",
        "rules": "read",
        "scim_tokens": "none",
        "account_sync": "edit",
    }


def test_members_are_matched_casefolded_and_stripped_on_both_sides():
    doc = {"roles": [{**DOC["roles"][0], "members": ["  DANA@Example.com "]}]}
    assert levels_for(roles_from_document(doc), "dana@example.com")["api_keys"] == "edit"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {"roles": {}},
        {"roles": [{"id": "x"}]},
        {"roles": [{**DOC["roles"][0], "permissions": {"audit": "read"}}]},
        {"roles": [{**DOC["roles"][0], "permissions": {"rules": "write"}}]},
    ],
)
def test_malformed_documents_are_rejected(bad):
    with pytest.raises(ConsoleRolesInvalid):
        roles_from_document(bad)


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_a_member_gains_exactly_their_scopes(protected, console_roles_flag_state):
    protected.put("console_roles", DOC, expected_version=None, updated_by="admin@example.com", now=NOW)
    out = with_console_role_scopes(human("dana@example.com"), store=protected)
    assert {s for s in out.scopes if s.startswith("console:")} == {
        "console:api_keys:read",
        "console:api_keys:edit",
        "console:rules:read",
        "console:account_sync:read",
        "console:account_sync:edit",
    }
    assert out.is_admin is False


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_a_non_member_is_unchanged(protected, console_roles_flag_state):
    protected.put("console_roles", DOC, expected_version=None, updated_by="admin@example.com", now=NOW)
    assert with_console_role_scopes(human("eve@example.com"), store=protected) == human("eve@example.com")


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_an_absent_document_is_unchanged(protected, console_roles_flag_state):
    assert with_console_role_scopes(human("dana@example.com"), store=protected) == human("dana@example.com")


@pytest.mark.parametrize("console_roles_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_or_killed_adds_nothing_and_reads_nothing(console_roles_flag_state):
    store = Mock()
    out = with_console_role_scopes(human("dana@example.com"), store=store)
    assert out == human("dana@example.com")
    store.read_optional.assert_not_called()


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize(
    "who", [dict(agent_context=True), dict(first_party=False), dict(actor_type="api_key"), dict(is_admin=True)]
)
def test_non_eligible_principals_are_never_resolved(console_roles_flag_state, who):
    store = Mock()
    assert with_console_role_scopes(human("dana@example.com", **who), store=store) == human("dana@example.com", **who)
    store.read_optional.assert_not_called()


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("failure", [RuntimeError("ddb"), "invalid"])
def test_a_read_failure_never_blocks_sign_in(console_roles_flag_state, failure, caplog):
    store = Mock()
    if failure == "invalid":
        store.read_optional.return_value = ProtectedDocument(
            "console_roles", {"roles": "nope"}, 1, NOW, "a@example.com"
        )
    else:
        store.read_optional.side_effect = failure
    assert with_console_role_scopes(human("dana@example.com"), store=store) == human("dana@example.com")
    assert "security.console_roles.resolve_failed actor=dana@example.com" in caplog.text


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_removal_takes_effect_on_the_next_request(protected, console_roles_flag_state):
    protected.put("console_roles", DOC, expected_version=None, updated_by="admin@example.com", now=NOW)
    assert any(
        s.startswith("console:") for s in with_console_role_scopes(human("dana@example.com"), store=protected).scopes
    )
    emptied = {"roles": [{**r, "members": ["someone@example.com"]} for r in DOC["roles"]]}
    protected.put("console_roles", emptied, expected_version=1, updated_by="admin@example.com", now=NOW)
    out = with_console_role_scopes(human("dana@example.com"), store=protected)
    assert not any(s.startswith("console:") for s in out.scopes)


def test_the_api_never_imports_the_boundary_only_resolver():
    import pathlib

    api_dir = pathlib.Path(__file__).resolve().parents[2] / "src" / "api"
    files = list(api_dir.rglob("*.py"))
    assert api_dir.is_dir() and files, "src/api not found; the guard would be vacuous"
    offenders = [str(path) for path in files if "console_roles" in path.read_text()]
    assert offenders == []


ROLE = {
    "id": "key-manager",
    "name": "Key manager",
    "description": "",
    "permissions": {"api_keys": "edit"},
    "members": ["dana@example.com"],
}
KM = ROLE
RV = {
    "id": "rules-viewer",
    "name": "Rules viewer",
    "description": "",
    "permissions": {"rules": "read"},
    "members": ["omer@example.com"],
}


def test_canonicalises_members_and_drops_none_levels():
    [r] = validate_roles_payload(
        [
            {
                "id": "key-manager",
                "name": " Key manager ",
                "permissions": {"api_keys": "edit", "rules": "none"},
                "members": ["Dana@Example.com ", "dana@example.com", "omer@example.com"],
            }
        ]
    )
    assert r == {
        "id": "key-manager",
        "name": "Key manager",
        "description": "",
        "permissions": {"api_keys": "edit"},
        "members": ["dana@example.com", "omer@example.com"],
    }


@pytest.mark.parametrize(
    "roles",
    [
        "x",
        [dict(ROLE, id=f"r{i}", name=f"n{i}") for i in range(51)],
        [dict(ROLE, id="Key Manager")],
        [ROLE, dict(ROLE, name="other")],
        [ROLE, dict(ROLE, id="b", name="KEY MANAGER")],
        [dict(ROLE, name="x" * 61)],
        [dict(ROLE, name="  ")],
        [dict(ROLE, description="x" * 301)],
        [dict(ROLE, permissions={"audit": "read"})],
        [dict(ROLE, permissions={"rules": "write"})],
        [dict(ROLE, members=["not-an-email"])],
        [dict(ROLE, members=[f"u{i}@example.com" for i in range(201)])],
        [dict(ROLE, extra=1)],
        ["a-string-role"],
        [dict(ROLE, permissions=["rules"])],
        [dict(ROLE, members="dana@example.com")],
        [dict(ROLE, name=5)],
        [dict(ROLE, members=[5])],
        [dict(ROLE, id=True)],
        [dict(ROLE, description=None)],
        [dict(ROLE, permissions={"rules": True})],
    ],
)
def test_rejects_invalid(roles):
    with pytest.raises(AdminWriteRefused) as e:
        validate_roles_payload(roles)
    assert e.value.code == "invalid_request"


def test_limits_are_inclusive():
    roles = [dict(ROLE, id=f"r{i}", name=f"n{i}", members=[]) for i in range(50)]
    roles[0] = dict(
        roles[0],
        name="x" * 60,
        description="d" * 300,
        members=[f"u{i}@example.com" for i in range(200)],
    )
    out = validate_roles_payload(roles)
    assert len(out) == 50
    assert len(out[0]["members"]) == 200
    assert len(out[0]["name"]) == 60 and len(out[0]["description"]) == 300


def test_members_over_limit_counted_after_dedupe():
    members = [f"u{i}@example.com" for i in range(200)] * 2
    [r] = validate_roles_payload([dict(ROLE, members=members)])
    assert len(r["members"]) == 200


def test_diff_reports_roles_and_members():
    assert diff_roles([KM], [dict(KM, members=["omer@example.com"]), RV]) == {
        "roles_added": ["rules-viewer"],
        "roles_removed": [],
        "roles_changed": [],
        "members_added": {"key-manager": ["omer@example.com"], "rules-viewer": RV["members"]},
        "members_removed": {"key-manager": ["dana@example.com"]},
    }


def test_diff_reports_changed_and_removed_roles():
    assert diff_roles(
        [KM, RV],
        [dict(KM, name="Keys", permissions={"api_keys": "read"})],
    ) == {
        "roles_added": [],
        "roles_removed": ["rules-viewer"],
        "roles_changed": ["key-manager"],
        "members_added": {},
        "members_removed": {"rules-viewer": RV["members"]},
    }


def _email(n: int, total: int) -> str:
    local = "u" * (total - len("@example.com") - len(str(n))) + str(n)
    return f"{local}@example.com"


def test_email_length_boundary():
    assert validate_roles_payload([dict(ROLE, members=[_email(1, 254)])])
    for bad in (_email(1, 255), "a" * 100_000 + "@example.com"):
        with pytest.raises(AdminWriteRefused) as e:
            validate_roles_payload([dict(ROLE, members=[bad])])
        assert e.value.code == "invalid_request"


@pytest.mark.parametrize("bad", ["a@b.com\nextra", "a@b.com extra", "a@b\n.com"])
def test_member_pattern_is_a_full_match(bad):
    with pytest.raises(AdminWriteRefused):
        validate_roles_payload([dict(ROLE, members=[bad])])


def test_raw_member_list_bounded_before_dedupe():
    with pytest.raises(AdminWriteRefused) as e:
        validate_roles_payload([dict(ROLE, members=["a@example.com"] * 1001)])
    assert e.value.code == "invalid_request"
    assert validate_roles_payload([dict(ROLE, members=["a@example.com"] * 1000)])[0]["members"] == ["a@example.com"]


def test_oversized_document_rejected():
    roles = [dict(ROLE, id=f"r{i}", name=f"n{i}", members=[_email(j, 250) for j in range(200)]) for i in range(50)]
    with pytest.raises(AdminWriteRefused) as e:
        validate_roles_payload(roles)
    assert e.value.code == "invalid_request"


def test_validated_payload_round_trips_through_the_reader():
    result = validate_roles_payload(
        [
            {
                "id": "key-manager",
                "name": "Key manager",
                "permissions": {"api_keys": "edit", "rules": "none"},
                "members": ["Dana@Example.com"],
            }
        ]
    )
    roles = roles_from_document({"roles": result})
    assert roles[0].description == ""
    assert levels_for(roles, "dana@example.com") == {
        "api_keys": "edit",
        "rules": "none",
        "scim_tokens": "none",
        "account_sync": "none",
    }


def test_diff_changed_id_is_remove_plus_add_and_member_change_is_not_changed():
    d = diff_roles([KM], [dict(KM, id="keys")])
    assert d["roles_removed"] == ["key-manager"] and d["roles_added"] == ["keys"] and d["roles_changed"] == []
    d = diff_roles([KM], [dict(KM, members=["omer@example.com"])])
    assert d["roles_changed"] == []
