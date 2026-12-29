"""Release tooling for the lane functions (spec 5.1a "Release").

A lane is a pure executor with exactly two direct callers and no deploy-hook invoke grant, so it is the one
function family exempt from the BeforeAllowTraffic / AfterAllowTraffic readiness hook, and it shifts LAST. Its
readiness is read with the CI credentials (`readiness_sha`, `cmd_status`), never through the hook.
"""

from __future__ import annotations

import io
import json

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

import scripts.release as release
from src.core import provider_catalog

OCI_LANE = "cloud-access-bot-oci-lane"
AZURE_LANE = "cloud-access-bot-azure-lane"
GCP_LANE = "cloud-access-bot-gcp-lane"
SHA = "a" * 40
OLD_SHA = "1" * 40


def _args(**kwargs):
    return type("Args", (), kwargs)()


def _payload(body: dict) -> dict:
    encoded = json.dumps(body).encode()
    return {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(encoded), len(encoded))}


@pytest.fixture
def codedeploy():
    client = boto3.client(
        "codedeploy", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    with Stubber(client) as stub:
        yield client, stub


@pytest.fixture
def lambda_client():
    client = boto3.client(
        "lambda", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    with Stubber(client) as stub:
        yield client, stub


def _hook_names(spec: dict) -> set[str]:
    return {k for entry in spec.get("Hooks", []) for k in entry}


def test_the_exemption_set_is_derived_from_the_catalog_lanes():
    lanes = {e.lane for e in provider_catalog.all_providers() if e.lane}
    assert lanes == {"oci", "gcp", "azure"}
    assert release.HOOK_EXEMPT_FUNCTIONS == {f"cloud-access-bot-{lane}-lane" for lane in lanes}
    assert release.LAST_FUNCTIONS == tuple(sorted(release.HOOK_EXEMPT_FUNCTIONS))


def test_only_lane_is_hook_exempt():
    assert release.HOOK_EXEMPT_FUNCTIONS == {OCI_LANE, GCP_LANE, AZURE_LANE}
    assert {OCI_LANE, GCP_LANE, AZURE_LANE} <= set(release.ALL_FUNCTIONS)
    for function in release.ALL_FUNCTIONS:
        spec = json.loads(
            release.build_appspec(
                function=function, alias="live", current_version="1", target_version="2", hook_function="h"
            )
        )
        if function in (OCI_LANE, GCP_LANE, AZURE_LANE):
            assert "Hooks" not in spec
        else:
            assert _hook_names(spec) == {"BeforeAllowTraffic", "AfterAllowTraffic"}, function


@pytest.mark.parametrize("function", [f for f in release.ALL_FUNCTIONS if f not in (OCI_LANE, GCP_LANE, AZURE_LANE)])
def test_rollback_keeps_hooks_for_every_other_function(function, codedeploy, lambda_client):
    cd_client, _ = codedeploy
    lam_client, _ = lambda_client
    with pytest.raises(release.ReleaseError, match="--hook-function"):
        release.cmd_rollback(
            _args(function=function, to_version="8", reason="x", hook_function=""),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )


def test_rollback_of_lane_reads_readiness_and_deploys_without_hooks(codedeploy, lambda_client):
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": OCI_LANE, "Name": "live"})
    lam_stub.add_response(
        "invoke",
        _payload({"ok": True, "git_sha": OLD_SHA}),
        {"FunctionName": f"{OCI_LANE}:8", "InvocationType": "RequestResponse", "Payload": ANY},
    )
    cd_stub.add_response(
        "create_deployment",
        {"deploymentId": "d-RB"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": OCI_LANE,
            "revision": ANY,
            "description": f"{OLD_SHA} rollback lane regressed",
        },
    )
    cd_stub.add_response(
        "get_deployment", {"deploymentInfo": {"deploymentId": "d-RB", "status": "Succeeded"}}, {"deploymentId": "d-RB"}
    )
    seen = []
    real = release.build_appspec

    def spy(**kwargs):
        seen.append(kwargs["hook_function"])
        return real(**kwargs)

    orig = release.build_appspec
    release.build_appspec = spy
    try:
        code = release.cmd_rollback(
            _args(function=OCI_LANE, to_version="8", reason="lane regressed", hook_function=release.HOOK_FUNCTION),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )
    finally:
        release.build_appspec = orig
    assert code == 0
    assert seen == [None]
    cd_stub.assert_no_pending_responses()
    lam_stub.assert_no_pending_responses()


def test_rollback_of_lane_with_an_empty_hook_function_is_allowed(codedeploy, lambda_client):
    """The exemption, not the argument, decides: no hook is passed for the lane either way."""
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": OCI_LANE, "Name": "live"})
    lam_stub.add_response("invoke", _payload({"ok": True, "git_sha": OLD_SHA}))
    cd_stub.add_response("create_deployment", {"deploymentId": "d-RB"})
    cd_stub.add_response("get_deployment", {"deploymentInfo": {"deploymentId": "d-RB", "status": "Succeeded"}})
    assert (
        release.cmd_rollback(
            _args(function=OCI_LANE, to_version="8", reason="r", hook_function=""),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )
        == 0
    )


def _inputs(tmp_path, functions):
    (tmp_path / "before.json").write_text(json.dumps({f: "1" for f in functions}))
    (tmp_path / "versions.json").write_text(json.dumps({f: "2" for f in functions}))
    (tmp_path / "aliases.json").write_text(json.dumps({f: "live" for f in functions}))
    return _args(
        versions_json=str(tmp_path / "versions.json"),
        aliases_json=str(tmp_path / "aliases.json"),
        before_json=str(tmp_path / "before.json"),
        sha=SHA,
        only="",
        no_hooks=False,
        reason="",
        hook_function=release.HOOK_FUNCTION,
    )


class _Recorder:
    """A CodeDeploy fake recording the order deployments are created and finished."""

    def __init__(self, fail_for=()):
        self.events: list[tuple[str, str]] = []
        self.fail_for = set(fail_for)
        self._by_id: dict[str, str] = {}

    def create_deployment(self, **kwargs):
        function = kwargs["deploymentGroupName"]
        dep_id = f"d-{function}"
        self._by_id[dep_id] = function
        self.events.append(("create", function))
        return {"deploymentId": dep_id}

    def get_deployment(self, deploymentId):
        function = self._by_id[deploymentId]
        failed = function in self.fail_for
        self.events.append(("failed" if failed else "done", function))
        return {
            "deploymentInfo": {
                "deploymentId": deploymentId,
                "status": "Failed" if failed else "Succeeded",
                "errorInformation": {"message": "alarm"},
            }
        }


def test_lane_shifts_last(tmp_path):
    functions = list(release.ALL_FUNCTIONS)
    rec = _Recorder()
    assert release.cmd_deploy(_inputs(tmp_path, functions), codedeploy=rec, sleep=lambda _s: None) == 0
    creates = [f for kind, f in rec.events if kind == "create"]
    assert creates[-1] == OCI_LANE
    lane_create = rec.events.index(("create", OCI_LANE))
    finished_before = {f for kind, f in rec.events[:lane_create] if kind == "done"}
    assert finished_before == set(functions) - {OCI_LANE}


def test_lane_failure_leaves_shared_functions_deployed(tmp_path):
    functions = list(release.ALL_FUNCTIONS)
    rec = _Recorder(fail_for={OCI_LANE})
    with pytest.raises(release.ReleaseError, match="ended Failed"):
        release.cmd_deploy(_inputs(tmp_path, functions), codedeploy=rec, sleep=lambda _s: None)
    done = {f for kind, f in rec.events if kind == "done"}
    assert done == set(functions) - {OCI_LANE}
    assert not any(kind == "create" and f != OCI_LANE and ("done", f) not in rec.events for kind, f in rec.events)


def test_a_shared_failure_means_the_lane_never_starts(tmp_path):
    functions = list(release.ALL_FUNCTIONS)
    rec = _Recorder(fail_for={"cloud-access-bot-grant-worker"})
    with pytest.raises(release.ReleaseError):
        release.cmd_deploy(_inputs(tmp_path, functions), codedeploy=rec, sleep=lambda _s: None)
    assert ("create", OCI_LANE) not in rec.events


def test_deployment_order_puts_lanes_in_their_own_last_group():
    sequential, parallel, last = release.deployment_order(
        {"cloud-access-bot-api": "2", "cloud-access-bot-revoke": "2", OCI_LANE: "2"}
    )
    assert sequential == ["cloud-access-bot-api"]
    assert parallel == ["cloud-access-bot-revoke"]
    assert last == [OCI_LANE]


def test_status_lists_the_lane(capsys):
    class Lam:
        def get_alias(self, FunctionName, Name):
            return {"FunctionVersion": "77" if FunctionName == OCI_LANE else "5"}

        def invoke(self, **kwargs):
            return {"Payload": io.BytesIO(json.dumps({"ok": True, "git_sha": SHA}).encode())}

        def list_provisioned_concurrency_configs(self, FunctionName):
            return {}

    class Cd:
        def list_deployments(self, **kwargs):
            return {"deployments": []}

    assert release.cmd_status(_args(), lambda_client=Lam(), codedeploy=Cd()) == 0
    lane_rows = [line for line in capsys.readouterr().out.splitlines() if OCI_LANE in line]
    assert len(lane_rows) == 1
    assert "77" in lane_rows[0].split()


def test_record_aliases_default_includes_lane():
    args = release.build_parser().parse_args(["record-aliases", "--out", "before.json"])
    assert OCI_LANE in args.functions.split(",")
    assert args.functions.split(",") == release.ALL_FUNCTIONS


def _lane_rollback(lam_client, cd_client, **kw):
    return release.cmd_rollback(
        _args(function=OCI_LANE, to_version="8", reason="r", hook_function=release.HOOK_FUNCTION),
        codedeploy=cd_client,
        lambda_client=lam_client,
        sleep=lambda _s: None,
        **kw,
    )


def test_lane_rollback_refuses_a_target_that_is_not_ready(codedeploy, lambda_client):
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": OCI_LANE, "Name": "live"})
    lam_stub.add_response("invoke", _payload({"ok": False, "git_sha": OLD_SHA}))
    with pytest.raises(release.ReleaseError, match="earlier version whose readiness is ok") as raised:
        _lane_rollback(lam_client, cd_client)
    assert "cannot target a version" in str(raised.value)  # break-glass is named only to rule it out
    cd_stub.assert_no_pending_responses()  # no create_deployment was attempted


def test_lane_rollback_refuses_a_missing_ok_field(codedeploy, lambda_client):
    cd_client, _ = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": OCI_LANE, "Name": "live"})
    lam_stub.add_response("invoke", _payload({"git_sha": OLD_SHA}))
    with pytest.raises(release.ReleaseError, match="not ready"):
        _lane_rollback(lam_client, cd_client)


def test_lane_rollback_proceeds_when_ready_with_a_sha(codedeploy, lambda_client):
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": OCI_LANE, "Name": "live"})
    lam_stub.add_response("invoke", _payload({"ok": True, "git_sha": OLD_SHA}))
    cd_stub.add_response("create_deployment", {"deploymentId": "d-RB"})
    cd_stub.add_response("get_deployment", {"deploymentInfo": {"deploymentId": "d-RB", "status": "Succeeded"}})
    assert _lane_rollback(lam_client, cd_client) == 0


def test_shared_rollback_does_not_gate_on_ok(codedeploy, lambda_client):
    """Shared functions keep their hook as the gate; the script-side ok check is lane-only."""
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    fn = "cloud-access-bot-grant-worker"
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": fn, "Name": "live"})
    lam_stub.add_response("invoke", _payload({"ok": False, "git_sha": OLD_SHA}))
    cd_stub.add_response("create_deployment", {"deploymentId": "d-RB"})
    cd_stub.add_response("get_deployment", {"deploymentInfo": {"deploymentId": "d-RB", "status": "Succeeded"}})
    assert (
        release.cmd_rollback(
            _args(function=fn, to_version="8", reason="r", hook_function=release.HOOK_FUNCTION),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )
        == 0
    )


def test_break_glass_deploy_of_the_lane_runs_no_readiness_gate(tmp_path):
    """break-glass.yml reaches release.py as `deploy --no-hooks`; that path never invokes readiness."""

    class NoInvoke:
        def get_alias(self, **kw):  # pragma: no cover - not reached
            raise AssertionError("no lambda call expected")

        def invoke(self, **kw):  # pragma: no cover
            raise AssertionError("readiness must not be read on break-glass")

    args = _inputs(tmp_path, [OCI_LANE])
    args.no_hooks = True
    args.reason = "hook wrong"
    rec = _Recorder()
    assert release.cmd_deploy(args, codedeploy=rec, lambda_client=NoInvoke(), sleep=lambda _s: None) == 0
    assert ("create", OCI_LANE) in rec.events
