"""The two surface flags, each ANDed with the intake flag, read fresh per call."""

import boto3
import pytest
from moto import mock_aws

from src.core import flags, kill_switches
from src.security import web_github

TABLE = "CloudAccess-KillSwitches"

PREDICATES = [
    (web_github.web_requests_enabled, web_github.WEB_REQUESTS_FLAG, "github_jit.web_requests"),
    (web_github.mcp_requests_enabled, web_github.MCP_REQUESTS_FLAG, "github_jit.mcp_requests"),
]
PARAMS = pytest.mark.parametrize("predicate,flag,name", PREDICATES, ids=["web", "mcp"])


@pytest.fixture(autouse=True)
def _real_kill_switch_seam(monkeypatch):
    """Undo conftest's blanket kill-switch stub so the registry kill path is real."""
    monkeypatch.setenv("KILL_SWITCHES_TABLE", TABLE)
    kill_switches.reset_cache()
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield resource
    kill_switches.reset_cache()


def _set(monkeypatch, name, value):
    monkeypatch.setenv(flags.env_var_name(name), value)


@PARAMS
def test_flag_constants(predicate, flag, name):
    assert flag == name


@PARAMS
def test_off_when_never_enabled(monkeypatch, predicate, flag, name):
    _set(monkeypatch, "github_jit.accept_requests", "true")
    monkeypatch.delenv(flags.env_var_name(name), raising=False)
    assert predicate() is False


@PARAMS
def test_on_when_enabled_and_intake_on(monkeypatch, predicate, flag, name):
    _set(monkeypatch, "github_jit.accept_requests", "true")
    _set(monkeypatch, name, "true")
    assert predicate() is True


@PARAMS
def test_off_when_killed(_real_kill_switch_seam, monkeypatch, predicate, flag, name):
    _set(monkeypatch, "github_jit.accept_requests", "true")
    _set(monkeypatch, name, "true")
    assert predicate() is True
    _real_kill_switch_seam.Table(TABLE).put_item(
        Item={"flag_name": name, "killed": True, "reason": "t", "by": "t", "at": "t"}
    )
    kill_switches.reset_cache()
    assert predicate() is False


@PARAMS
def test_off_when_intake_is_off_even_if_surface_on(monkeypatch, predicate, flag, name):
    _set(monkeypatch, "github_jit.accept_requests", "false")
    _set(monkeypatch, name, "true")
    assert predicate() is False
