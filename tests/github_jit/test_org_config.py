"""Parsers for GITHUB_ORGANIZATIONS and GITHUB_APPS (pure, no environment)."""

import ast
import pathlib
import sys

import pytest

from src.github_jit.org_config import (
    GitHubOrganization,
    OrgConfigError,
    parse_apps,
    parse_organizations,
)

ARN = "arn:aws:secretsmanager:us-east-1:900000000007:secret:cloud-access-bot/github-app-private-key-ABC123"
TWO = "10000001:acmesecurity,100000002:acme-playground"
_FAKE_PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


def test_parses_two_orgs_in_list_order():
    cfg = parse_organizations(TWO)
    assert cfg.ids == ("10000001", "100000002")
    assert cfg.primary == GitHubOrganization("10000001", "acmesecurity")
    assert cfg.login_for("100000002") == "acme-playground"
    assert "999" not in cfg
    assert "10000001" in cfg
    assert cfg.login_for("999") is None
    assert len(cfg) == 2


def test_one_org_is_a_valid_config():
    assert len(parse_organizations("10000001:acmesecurity")) == 1


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "10000001",
        "10000001:",
        ":acmesecurity",
        "O_kgDO:acmesecurity",
        "10000001:https://github.com/x",
        "10000001:acmesecurity,",
        "10000001:acmesecurity, 100000002:acme-playground",
        "10000001:-bad",
        "10000001:" + "a" * 40,
    ],
)
def test_malformed_organizations_fail_fast(raw):
    with pytest.raises(OrgConfigError):
        parse_organizations(raw)


@pytest.mark.parametrize("raw", ["1:a,1:b", "1:a,2:a", "1:a,2:A"])
def test_duplicate_ids_or_logins_fail_fast(raw):
    with pytest.raises(OrgConfigError):
        parse_organizations(raw)


def test_surrounding_whitespace_on_the_whole_value_is_stripped():
    assert parse_organizations(" 1:a \n").ids == ("1",)


def test_apps_parse_with_colons_in_the_arn():
    cfg = parse_organizations(TWO)
    apps = parse_apps(f"10000001:3000001:{ARN}", organizations=cfg)
    assert apps["10000001"].app_id == "3000001"
    assert apps["10000001"].secret_arn == ARN
    with pytest.raises(TypeError):
        apps["x"] = None  # type: ignore[index]


@pytest.mark.parametrize(
    "raw",
    [
        f"10000001:48x:{ARN}",
        "10000001:3000001:arn:aws:s3:::bucket",
        f"10000001:3000001:{_FAKE_PEM_HEADER}",
        f"10000001:3000001:{ARN},10000001:3000002:{ARN}",
        f"999:3000001:{ARN}",
        "",
    ],
)
def test_malformed_apps_fail_fast(raw):
    with pytest.raises(OrgConfigError):
        parse_apps(raw, organizations=parse_organizations(TWO))


def test_an_org_without_an_app_is_allowed_at_parse_time():
    cfg = parse_organizations(TWO)
    apps = parse_apps(f"10000001:3000001:{ARN}", organizations=cfg)
    assert "100000002" not in apps


def test_error_messages_never_echo_the_arn():
    cfg = parse_organizations(TWO)
    with pytest.raises(OrgConfigError) as exc:
        parse_apps(f"10000001:48x:{ARN}", organizations=cfg)
    assert "secretsmanager" not in str(exc.value)
    assert "GITHUB_APPS" in str(exc.value)


def test_app_repr_never_shows_the_arn():
    app = parse_apps(f"10000001:3000001:{ARN}", organizations=parse_organizations(TWO))["10000001"]
    assert "secretsmanager" not in repr(app)


def test_the_module_is_stdlib_only_and_reads_no_environment():
    path = pathlib.Path(__file__).resolve().parents[2] / "src" / "github_jit" / "org_config.py"
    tree = ast.parse(path.read_text())
    stdlib = set(sys.stdlib_module_names)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert (node.module or "").split(".")[0] in stdlib
        elif isinstance(node, ast.Attribute):
            assert node.attr != "environ"
        elif isinstance(node, ast.Name):
            assert node.id != "environ"
