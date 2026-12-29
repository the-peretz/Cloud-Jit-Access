"""Console role document parsing and per-request scope resolution (boundary only)."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from src.security.admin_gate import AdminWriteRefused
from src.security.console_roles import (
    ConsoleRolesInvalid,
    _stored_form,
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


NO_VIEWS = {"audit": "none", "workflows": "none", "requests": "none", "sandboxes": "none"}
ALL_VIEWS = {"audit": "read", "workflows": "read", "requests": "read", "sandboxes": "read"}


def test_highest_level_per_area_across_roles():
    """The map lists every area, so it grew by the four view areas on 2026-12-23."""
    assert levels_for(roles_from_document(DOC), " Dana@Example.COM ") == {
        "api_keys": "edit",
        "rules": "read",
        "scim_tokens": "none",
        "account_sync": "edit",
        **NO_VIEWS,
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
        [dict(ROLE, permissions={"billing": "read"})],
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
    """``audit: read`` became valid on 2026-12-23 (view area); the unknown area example is ``billing``."""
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
    """The level map lists every area, so it grew by the four view areas on 2026-12-23."""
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
        **NO_VIEWS,
    }


def test_diff_changed_id_is_remove_plus_add_and_member_change_is_not_changed():
    d = diff_roles([KM], [dict(KM, id="keys")])
    assert d["roles_removed"] == ["key-manager"] and d["roles_added"] == ["keys"] and d["roles_changed"] == []
    d = diff_roles([KM], [dict(KM, members=["omer@example.com"])])
    assert d["roles_changed"] == []


# --- View-only areas -----------------------------------------------------------


@pytest.mark.parametrize("area", list(ALL_VIEWS))
def test_a_view_area_at_edit_is_accepted_on_save(area):
    [r] = validate_roles_payload([dict(ROLE, permissions={area: "edit"})])
    assert r["permissions"] == {area: "edit"}


def test_view_areas_at_read_are_accepted_and_none_is_dropped():
    [r] = validate_roles_payload([dict(ROLE, permissions={**ALL_VIEWS, "audit": "none"})])
    assert r["permissions"] == {"workflows": "read", "requests": "read", "sandboxes": "read"}


def test_view_permissions_is_not_an_accepted_payload_key():
    with pytest.raises(AdminWriteRefused) as e:
        validate_roles_payload([dict(ROLE, view_permissions={"audit": "read"})])
    assert e.value.code == "invalid_request"


def test_the_reader_merges_view_permissions_into_permissions():
    [role] = roles_from_document({"roles": [{**ROLE, "view_permissions": {"audit": "read"}}]})
    assert role.permissions == {"api_keys": "edit", "audit": "read"}
    assert levels_for([role], "dana@example.com")["audit"] == "read"


def test_a_document_with_no_view_permissions_still_loads():
    [role] = roles_from_document({"roles": [ROLE]})
    assert role.permissions == {"api_keys": "edit"}


@pytest.mark.parametrize(
    "view",
    [{"audit": "edit"}, {"billing": "read"}, {"rules": "read"}, {"audit": "write"}, ["audit"], None],
)
def test_malformed_view_permissions_are_rejected(view):
    with pytest.raises(ConsoleRolesInvalid):
        roles_from_document({"roles": [{**ROLE, "view_permissions": view}]})


def test_diff_reports_a_view_only_change():
    assert diff_roles([KM], [dict(KM, permissions={**KM["permissions"], "audit": "read"})])["roles_changed"] == [
        "key-manager"
    ]


@pytest.mark.parametrize("console_roles_flag_state", ["on"], indirect=True)
def test_a_view_grant_is_signed_as_a_read_scope(protected, console_roles_flag_state):
    doc = {"roles": [{**ROLE, "permissions": {}, "view_permissions": {"audit": "read"}}]}
    protected.put("console_roles", doc, expected_version=None, updated_by="admin@example.com", now=NOW)
    out = with_console_role_scopes(human("dana@example.com"), store=protected)
    assert {s for s in out.scopes if s.startswith("console:")} == {"console:audit:read"}


# --- Edit on the four admin-page areas: the stored form ------------------------

OLD_SETTINGS = ("api_keys", "rules", "scim_tokens", "account_sync")
OLD_VIEWS = ("audit", "workflows", "requests", "sandboxes")


def _released_reader(value):
    """The stored-document rules of the release at 587fd9f2, frozen. Do not update this with the code."""
    assert isinstance(value, dict) and isinstance(value.get("roles"), list)
    out = []
    for raw in value["roles"]:
        assert isinstance(raw, dict)
        permissions = raw.get("permissions")
        view_permissions = raw.get("view_permissions", {})
        assert isinstance(permissions, dict) and isinstance(raw.get("members"), list)
        assert isinstance(view_permissions, dict)
        for stored, allowed in ((permissions, OLD_SETTINGS), (view_permissions, OLD_VIEWS)):
            for area, level in stored.items():
                assert area in allowed, area
                assert level in (("none", "read") if area in OLD_VIEWS else ("none", "read", "edit")), level
        out.append({**permissions, **view_permissions})
    return out


def test_edit_on_a_view_area_is_stored_as_read_plus_edit_areas():
    [role] = validate_roles_payload(
        [dict(ROLE, permissions={"rules": "edit", "workflows": "edit", "requests": "edit", "audit": "read"})]
    )
    stored = _stored_form(role)
    assert stored["permissions"] == {"rules": "edit"}
    assert stored["view_permissions"] == {"workflows": "read", "requests": "read", "audit": "read"}
    assert stored["edit_areas"] == ["requests", "workflows"]
    [merged] = roles_from_document({"roles": [stored]})
    assert merged.permissions == role["permissions"]


@pytest.mark.parametrize("permissions", [{}, {"audit": "read"}, {"rules": "edit"}])
def test_edit_areas_is_absent_when_no_view_area_is_at_edit(permissions):
    [role] = validate_roles_payload([dict(ROLE, permissions=permissions)])
    assert "edit_areas" not in _stored_form(role)


def test_the_released_reader_reads_a_new_document_with_edit_as_read():
    everything = {**dict.fromkeys(OLD_SETTINGS, "edit"), **dict.fromkeys(OLD_VIEWS, "edit")}
    roles = validate_roles_payload([dict(ROLE, permissions=everything)])
    [seen] = _released_reader({"roles": [_stored_form(r) for r in roles]})
    assert seen == {**dict.fromkeys(OLD_SETTINGS, "edit"), **dict.fromkeys(OLD_VIEWS, "read")}


@pytest.mark.parametrize(
    "view,edit_areas",
    [
        ({"audit": "read"}, "audit"),
        ({"audit": "read"}, None),
        ({"audit": "read"}, {"audit": "edit"}),
        ({"audit": "read"}, [1]),
        ({"audit": "read"}, [["audit"]]),
        ({"audit": "read"}, [{"a": 1}]),
        ({"audit": "read"}, ["audit", "audit"]),
        ({"audit": "read"}, ["billing"]),
        ({}, ["requests"]),
        ({"requests": "none"}, ["requests"]),
        ({}, ["rules"]),
    ],
)
def test_malformed_edit_areas_are_rejected(view, edit_areas):
    with pytest.raises(ConsoleRolesInvalid):
        roles_from_document({"roles": [{**ROLE, "view_permissions": view, "edit_areas": edit_areas}]})


def test_edit_areas_is_not_an_accepted_payload_key():
    with pytest.raises(AdminWriteRefused) as e:
        validate_roles_payload([dict(ROLE, edit_areas=["requests"])])
    assert e.value.code == "invalid_request"


def test_diff_reports_a_read_to_edit_change():
    before = dict(KM, permissions={"requests": "read"})
    after = dict(KM, permissions={"requests": "edit"})
    assert diff_roles([before], [after])["roles_changed"] == ["key-manager"]
