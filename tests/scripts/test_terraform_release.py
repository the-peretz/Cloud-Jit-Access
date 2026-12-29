import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from scripts import terraform_release as adapter


@pytest.fixture
def clients(monkeypatch):
    sts = Mock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    lam = Mock()
    lam.get_alias.return_value = {"FunctionVersion": "11"}
    monkeypatch.setattr(adapter.boto3, "client", {"sts": sts, "lambda": lam}.__getitem__)
    monkeypatch.setenv("JIT_RELEASE_ACCOUNT", "123456789012")
    monkeypatch.setenv("JIT_RELEASE_SHA", "a" * 40)
    monkeypatch.setenv("JIT_RELEASE_VERSIONS", json.dumps({adapter.release.MAIN: "12"}))
    return lam


@pytest.mark.parametrize("function", [adapter.release.MAIN, *adapter.release.LANE_FUNCTIONS])
def test_apply_promotes_reviewed_versions_using_live_aliases(clients, monkeypatch, function):
    monkeypatch.setenv("JIT_RELEASE_VERSIONS", json.dumps({function: "12"}))

    def deploy(args):
        assert args[:3] == ["deploy", "--sha", "a" * 40]
        for key, value in (("before", "11"), ("aliases", "live"), ("versions", "12")):
            path = Path(args[args.index(f"--{key}-json") + 1])
            assert json.loads(path.read_text()) == {function: value}
        return 0

    monkeypatch.setattr(adapter.release, "main", deploy)
    assert adapter.promote() == 0
    clients.get_alias.assert_called_once_with(FunctionName=function, Name="live")


@pytest.mark.parametrize("key,value", [
    ("JIT_RELEASE_ACCOUNT", "000000000000"),
    ("JIT_RELEASE_VERSIONS", '{"github-broker-grant":"12"}'),
    ("JIT_RELEASE_SHA", "unknown"),
])
def test_invalid_promotion_stops_before_alias_access(clients, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(adapter.release.ReleaseError):
        adapter.promote()
    clients.get_alias.assert_not_called()


@pytest.mark.parametrize("version", ["$LATEST", "0", "01", "1\n", None])
def test_invalid_publish_version_stops_before_alias_access(clients, monkeypatch, version):
    monkeypatch.setenv("JIT_RELEASE_VERSIONS", json.dumps({adapter.release.MAIN: version}))
    with pytest.raises(adapter.release.ReleaseError):
        adapter.promote()
    clients.get_alias.assert_not_called()
