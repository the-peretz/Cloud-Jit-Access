import ast
import inspect
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.services import scheduler

SCHEDULE_GROUP = scheduler.SCHEDULE_GROUP


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [("ok", True), ("ResourceNotFoundException", False), ("ThrottlingException", None), ("RuntimeError", None)],
)
def test_schedule_exists_maps_not_found_to_false_and_other_errors_to_none(outcome, expected, caplog):
    client = MagicMock()
    if outcome == "ok":
        client.get_schedule.return_value = {}
    elif outcome == "RuntimeError":
        client.get_schedule.side_effect = RuntimeError("unexpected")
    else:
        client.get_schedule.side_effect = ClientError({"Error": {"Code": outcome, "Message": "x"}}, "GetSchedule")
    with patch("src.services.scheduler.boto3.client", return_value=client):
        assert scheduler.revocation_schedule_exists("revoke-r1") is expected
    if expected is None:
        assert "schedule_exists_unknown exception_class=" in caplog.text
        assert "unexpected" not in caplog.text
        assert '"Message": "x"' not in caplog.text


def test_schedule_exists_queries_the_revoke_group(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("SCHEDULE_GROUP", raising=False)
    client = MagicMock()
    with patch("src.services.scheduler.boto3.client", return_value=client) as make_client:
        scheduler.revocation_schedule_exists("revoke-r1")
    make_client.assert_called_once_with("scheduler", region_name="us-east-1")
    client.get_schedule.assert_called_once_with(Name="revoke-r1", GroupName=SCHEDULE_GROUP)
    assert SCHEDULE_GROUP == "cloud-access-bot"


def test_schedule_exists_uses_the_configured_group(monkeypatch):
    monkeypatch.setenv("SCHEDULE_GROUP", "another-project")
    client = MagicMock()
    with patch("src.services.scheduler.boto3.client", return_value=client):
        assert scheduler.revocation_schedule_exists("revoke-r1") is True
    client.get_schedule.assert_called_once_with(Name="revoke-r1", GroupName="another-project")


def test_schedule_exists_only_reads_aws_region_from_environment():
    source = inspect.getsource(scheduler.revocation_schedule_exists)
    tree = ast.parse(source)
    names = set()

    def add_env_name(args, marker):
        if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
            names.add(args[0].value)
        else:
            names.add(marker)

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                names.add(node.slice.value)
            else:
                names.add("<dynamic os.environ subscript>")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "environ"
                and node.func.attr == "get"
            ):
                add_env_name(node.args, "<dynamic os.environ call>")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os" and node.func.attr == "getenv":
                add_env_name(node.args, "<dynamic os.getenv>")
            if isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "environ":
                add_env_name(node.args, "<dynamic os.environ call>")
    assert names == {"AWS_REGION"}
