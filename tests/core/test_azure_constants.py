import ast
from decimal import Decimal
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

import pytest

from src.core import azure
from tests.support.azure_roles import ROLES

SUB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
RID = "12345678-1234-1234-1234-123456789abc"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
RBAC_ADMIN = "f58310d9-a9f6-439a-9e8d-f62e7b41a168"


def test_tenant_ids_are_pinned_and_distinct():
    assert azure.TENANT_IDS == {
        "azure-primary": "10000000-0000-4000-8000-000000000001",
        "azure-dev": "10000000-0000-4000-8000-000000000002",
        "azure-research": "10000000-0000-4000-8000-000000000003",
    }
    assert len(set(azure.TENANT_IDS.values())) == 3


def test_core_azure_imports_nothing_from_src():
    for node in ast.walk(ast.parse(Path("src/core/azure.py").read_text())):
        if isinstance(node, ast.ImportFrom):
            assert not node.level and (node.module or "").split(".")[0] != "src"
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "src" for alias in node.names)


@pytest.mark.parametrize(
    "email,expected",
    [
        ("User@Acme.example ", "user@acme.example"),
        ("a+x@acme.example", "a+x@acme.example"),
        ("a@acme.example.evil.com", None),
        ("a@evil.com@acme.example", None),
        ("@acme.example", None),
        ("a@example.net", None),
        ("", None),
        (None, None),
    ],
)
def test_source_email_and_tenant_upn_refuse_lookalikes(email, expected):
    assert azure.source_email(email) == expected
    upn = azure.tenant_upn(email, "example.net")
    assert upn == (expected.split("@")[0] + "@example.net" if expected else None)


def test_user_key_matches_across_domains():
    assert azure.user_key("A+X@acme.example") == azure.user_key("a+x@example.net") == "a+x"


def test_assignment_name_is_deterministic_and_case_blind():
    upn = "name@example.net"
    name = azure.assignment_name(SUB, upn, READER)
    namespace = uuid5(NAMESPACE_URL, "https://cloud-access-bot/azure/role-assignment")
    assert name == str(uuid5(namespace, f"{SUB}|{upn}|{READER}"))
    assert name == azure.assignment_name(SUB.upper(), "Name@example.net", READER.upper())
    assert azure.is_guid(name)
    assert name != azure.assignment_name(SUB, upn, CONTRIBUTOR)
    assert name != azure.assignment_name(SUB, "other@example.net", READER)
    assert name != azure.assignment_name(RID, upn, READER)
    assert azure.ASSIGNMENT_TAG == "cab-jit"


def test_only_supported_builtins_are_allowed():
    assert azure.ALLOWED_ROLE_DEFINITION_IDS == set(ROLES.values())
    assert azure.FORBIDDEN_ROLE_DEFINITION_IDS == {RBAC_ADMIN}
    assert azure.role_definition_allowed(READER)
    assert azure.role_definition_allowed(CONTRIBUTOR)
    for role_id in (RBAC_ADMIN, SUB, "x", None, []):
        assert not azure.role_definition_allowed(role_id)


def test_operation_id_round_trip():
    parts = dict(provider_id="azure-dev", account_id=SUB, permission_id=READER, request_id=RID)
    op = azure.build_lane_operation_id(**parts, principal_id="x", expires_epoch=1)
    assert op == f"azure:azure-dev:{SUB}:{READER}:{RID}"
    assert azure.parse_lane_operation_parts(op) == parts
    for bad in (
        op.replace("azure-dev", "oci"),
        op.replace("azure:", "oci:"),
        op + ":extra",
        op.replace(SUB, SUB.upper()),
        op.replace(READER, "x"),
        op.replace(RID, RID + "\n"),
    ):
        assert azure.parse_lane_operation_parts(bad) is None


def test_clamp_refuses_swapped_ids_and_caps_hours():
    ids = {"Reader": READER, "Owner": READER}
    limits = {"Reader": {"max_hours": Decimal("8")}, "Owner": {"max_hours": 1}}
    role = {"name": "Reader", "duration_hours": 99}
    capped = azure.clamp_azure_role(role, ids, limits)
    assert capped == {"name": "Reader", "duration_hours": 8}
    assert isinstance(capped["duration_hours"], int)
    assert role["duration_hours"] == 99
    assert azure.clamp_azure_role({"name": "Owner", "duration_hours": 1}, ids, limits) is None
    assert azure.clamp_azure_role(role, {"Reader": ROLES["Owner"]}, limits) is None
    assert azure.clamp_azure_role(role, {}, limits) is None
    assert azure.clamp_azure_role(role, ids, {}) is None


@pytest.mark.parametrize(
    "limit",
    [
        None,
        {},
        {"max_hours": 0},
        {"max_hours": -1},
        {"max_hours": "1"},
        {"max_hours": Decimal("1.5")},
        {"max_hours": 1.5},
        {"max_hours": True},
        {"max_hours": float("inf")},
        {"max_hours": Decimal("NaN")},
    ],
)
def test_clamp_requires_a_positive_numeric_limit(limit):
    role = {"name": "Reader", "duration_hours": 2}
    assert azure.clamp_azure_role(role, {"Reader": READER}, {"Reader": limit}) is None


def test_tenant_bindings_require_known_distinct_providers_and_ids():
    tenant = "10000000-0000-4000-8000-000000000001"
    item = f'"azure-dev":"{tenant}"'
    assert azure._tenant_ids("{" + item + "}") == {"azure-dev": tenant}
    for raw in (
        "",
        "null",
        "[]",
        '{"azure-dev":false}',
        '{"azure-dev":"bad"}',
        f'{{"aws":"{tenant}"}}',
        f"{{{item},{item}}}",
        f'{{{item},"azure-primary":"{tenant}"}}',
    ):
        assert azure._tenant_ids(raw) == {}


def test_source_domains_refuse_partial_or_wildcard_config():
    assert azure._source_domains("A.Example, b.example") == ("a.example", "b.example")
    for raw in ("", "*.example", "a.example,", "a.example,b..example", "@a.example", "a-.example"):
        assert azure._source_domains(raw) == ()
