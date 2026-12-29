"""The boundary runtime hook (cycle 2a): ``handlers/github_jit`` reaches the
boundary's getters through a registration, never by importing the boundary."""

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from src.handlers import boundary_runtime

REPO_ROOT = Path(__file__).parents[2]


@pytest.fixture
def restore_runtime():
    # The boundary registers ONCE, at import. A reset left in place would make
    # every later test in this process that reaches a GitHub JIT boundary site
    # raise "not registered".
    saved = boundary_runtime._runtime
    try:
        yield
    finally:
        boundary_runtime._runtime = saved


def test_current_raises_when_unregistered(restore_runtime):
    boundary_runtime._reset_for_tests()

    with pytest.raises(RuntimeError, match="boundary runtime not registered"):
        boundary_runtime.current()


_IMPORT_PROBE = textwrap.dedent(
    """
    import dataclasses
    import json
    import src.app_identity_boundary as b
    from src.handlers import boundary_runtime

    runtime = boundary_runtime.current()
    print("RUNTIME_JSON" + json.dumps({
        "config_token": runtime.config()["SLACK_BOT_TOKEN"],
        "fields": sorted(f.name for f in dataclasses.fields(runtime)),
    }))
    """
)


def test_importing_boundary_registers_runtime():
    # A FRESH interpreter: in this process the boundary was imported long ago.
    # Direct Slack secrets and no SSM_* variable keep src.config off the network.
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONPATH": str(REPO_ROOT),
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "SLACK_BOT_TOKEN": "xoxb-probe",
        "SLACK_SIGNING_SECRET": "probe-secret",
    }
    completed = subprocess.run(
        [sys.executable, "-c", _IMPORT_PROBE],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    line = next(line for line in completed.stdout.splitlines() if line.startswith("RUNTIME_JSON"))
    state = json.loads(line[len("RUNTIME_JSON") :])

    assert state == {
        "config_token": "xoxb-probe",
        "fields": sorted(
            ["slack_client", "gateway", "bounded_dynamodb", "decision_stores", "modal_metadata_key", "config"]
        ),
    }


def test_runtime_is_late_bound_so_boundary_patches_apply():
    import src.app_identity_boundary  # noqa: F401  (registers the runtime)

    sentinel_gateway = object()
    sentinel_client = object()
    sentinel_pair = (object(), object())
    sentinel_stores = {"authority_store": object()}
    with (
        patch("src.app_identity_boundary._get_gateway", return_value=sentinel_gateway),
        patch("src.app_identity_boundary._get_slack_client", return_value=sentinel_client),
        patch("src.app_identity_boundary._bounded_dynamodb", return_value=sentinel_pair),
        patch("src.app_identity_boundary._get_decision_stores", return_value=sentinel_stores) as stores,
        patch("src.app_identity_boundary._github_modal_metadata_key", return_value=b"k" * 32),
        patch("src.app_identity_boundary._config", return_value={"SLACK_BOT_TOKEN": "xoxb-patched"}),
    ):
        runtime = boundary_runtime.current()
        assert runtime.gateway() is sentinel_gateway
        assert runtime.slack_client() is sentinel_client
        assert runtime.bounded_dynamodb() is sentinel_pair
        assert runtime.decision_stores(bounded=True) is sentinel_stores
        stores.assert_called_once_with(bounded=True)
        assert runtime.modal_metadata_key() == b"k" * 32
        assert runtime.config()["SLACK_BOT_TOKEN"] == "xoxb-patched"
