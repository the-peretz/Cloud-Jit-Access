"""scripts/release.py drives every alias move in production. The ordering and
the AppSpec are the two things a mistake in is invisible until traffic moves,
so both are pinned here against a stubbed CodeDeploy.

NO AWS CALLS. Every client is built with a fake region and driven by
botocore's Stubber, which asserts the exact parameters of each call IN ORDER
-- which is precisely what makes it able to pin "api's deployment finished
before the boundary's started".
"""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

import scripts.release as release

SHA = "e4a0b3c8716f665426fb2debd17be4b04f35ccb3"
OLD_SHA = "1111111111111111111111111111111111111111"

#: The hook is imported the same way tests/deploy/test_hook_handler.py does:
#: by path, because deploy/hook/ is deliberately not part of any package (it
#: must never be able to import application code). The round-trip test below
#: needs BOTH sides of the description contract in one process.
_HOOK_PATH = Path(__file__).parents[2] / "deploy" / "hook" / "handler.py"


def _load_hook():
    spec = importlib.util.spec_from_file_location("deploy_hook_handler_for_release_tests", _HOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hook = _load_hook()


@pytest.fixture
def codedeploy():
    client = boto3.client(
        "codedeploy",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    with Stubber(client) as stub:
        yield client, stub


@pytest.fixture
def lambda_client():
    client = boto3.client(
        "lambda",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    with Stubber(client) as stub:
        yield client, stub


def _payload(body: dict) -> dict:
    encoded = json.dumps(body).encode()
    return {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(encoded), len(encoded))}


def _args(**kwargs):
    return type("Args", (), kwargs)()


# ---------------------------------------------------------------------------
# The AppSpec
# ---------------------------------------------------------------------------


def test_appspec_names_current_and_target_and_both_hooks():
    spec = json.loads(
        release.build_appspec(
            function="cloud-access-bot-api",
            alias="live",
            current_version="41",
            target_version="42",
            hook_function="cloud-access-bot-deploy-hook",
        )
    )
    assert spec["version"] == "0.0"
    props = spec["Resources"][0]["cloud-access-bot-api"]["Properties"]
    assert props["Name"] == "cloud-access-bot-api"
    assert props["CurrentVersion"] == "41"
    assert props["TargetVersion"] == "42"
    assert props["Alias"] == "live"
    hooks = {k for hook_entry in spec["Hooks"] for k in hook_entry}
    assert hooks == {"BeforeAllowTraffic", "AfterAllowTraffic"}
    assert all(name == "cloud-access-bot-deploy-hook" for entry in spec["Hooks"] for name in entry.values())


def test_break_glass_appspec_has_no_hooks_at_all():
    spec = json.loads(
        release.build_appspec(
            function="cloud-access-bot-grant-worker",
            alias="live",
            current_version="7",
            target_version="8",
            hook_function=None,
        )
    )
    assert "Hooks" not in spec or spec["Hooks"] == [], (
        "break-glass means no hooks; an empty-but-present Hooks list is accepted by CodeDeploy but reads as an oversight"
    )


def test_the_application_name_is_the_terraform_one_not_the_bare_project_name():
    """aws_codedeploy_app.releases is `"${var.project_name}-releases"`. A bare
    "cloud-access-bot" here is an ApplicationDoesNotExistException at the
    first create_deployment of a release window -- after the apply, with the
    cold window already open."""
    assert release.APPLICATION == "cloud-access-bot-releases"


# ---------------------------------------------------------------------------
# The description contract, and its round trip through the hook
# ---------------------------------------------------------------------------


def test_the_hook_reads_back_the_sha_release_py_writes_for_a_rollback():
    """THE DISCRIMINATOR for the description contract. release.py defines the
    string, deploy/hook/handler.py parses it, and the two live in different
    packages that never import each other -- so only a test that feeds one
    into the other catches a drift in token order."""
    description = release.rollback_description(OLD_SHA, "api regressed on auth")

    assert hook.expected_sha(description) == OLD_SHA


def test_the_hook_reads_back_the_sha_release_py_writes_for_a_normal_release():
    assert hook.expected_sha(release.release_description(SHA)) == SHA


def test_a_rollback_description_puts_the_sha_first_and_the_marker_second():
    """The hook takes token[0] verbatim (ruling P3-R2), so a marker-first
    description would compare the literal "rollback" to git_sha and fail every
    rollback. Special-casing the marker inside the hook is the alternative the
    brief bans -- it would put release-script vocabulary inside the component
    the release script is gated by."""
    description = release.rollback_description(OLD_SHA, "api regressed on auth")

    assert description == f"{OLD_SHA} rollback api regressed on auth"
    assert description.split()[0] == OLD_SHA


def test_a_break_glass_description_names_the_marker_and_the_reason():
    assert release.break_glass_description("hook itself is wrong") == "break-glass hook itself is wrong"


def test_a_reasonless_rollback_still_says_so_rather_than_trailing_whitespace():
    assert release.rollback_description(OLD_SHA, "") == f"{OLD_SHA} rollback no reason given"


def test_a_non_sha_release_description_is_refused():
    """readiness falls back to "unknown" when GIT_SHA is unset in the image.
    Letting that through would make the hook compare "unknown" to "unknown"
    and report Succeeded -- a vacuous pass of the one check that catches a
    stale image."""
    with pytest.raises(release.ReleaseError, match="not a 40-hex git SHA"):
        release.release_description("unknown")
    with pytest.raises(release.ReleaseError, match="not a 40-hex git SHA"):
        release.rollback_description("", "some reason")


# ---------------------------------------------------------------------------
# Ordering
# ---------------------------------------------------------------------------


def test_slack_path_deploys_callee_first_and_sequentially():
    'Test slack path deploys callee first and sequentially.'
    order = release.deployment_order(
        {
            "cloud-access-bot-main": "70",
            "cloud-access-bot-slack-boundary": "3",
            "cloud-access-bot-api": "42",
            "cloud-access-bot-grant-worker": "8",
            "cloud-access-bot-revoke": "12",
        }
    )
    sequential, parallel, last = order
    assert last == []
    assert sequential == [
        "cloud-access-bot-grant-worker",
        "cloud-access-bot-api",
        "cloud-access-bot-slack-boundary",
        "cloud-access-bot-main",
    ]
    assert set(parallel) == {"cloud-access-bot-revoke"}


def test_a_function_whose_version_did_not_change_is_skipped():
    changed = release.changed_functions(
        before={"cloud-access-bot-api": "42", "cloud-access-bot-revoke": "12"},
        after={"cloud-access-bot-api": "43", "cloud-access-bot-revoke": "12"},
    )
    assert changed == {"cloud-access-bot-api": "43"}


def test_a_no_op_release_still_deploys_because_the_version_moved():
    """P3-R21/Task 16's "no-op release" is a no-op in CODE, not in version:
    the drill republishes (an env-var change, or a cold-window commit A), so
    the version DOES move and the function IS deployed -- which is the whole
    point, because that deployment is what exercises the hook. Only a function
    terraform did not republish at all is skipped."""
    changed = release.changed_functions(
        before={"cloud-access-bot-grant-worker": "8"},
        after={"cloud-access-bot-grant-worker": "9"},
    )

    assert changed == {"cloud-access-bot-grant-worker": "9"}


def test_a_function_absent_before_the_apply_is_a_first_cutover_not_a_deployment():
    """FIRST CUTOVER. A function in release_versions but not in the pre-apply
    record had no `live` alias when record-aliases ran: THIS apply created it,
    already pointing at the version terraform just published. There is no
    alias to shift, and CodeDeploy would reject a deployment whose
    CurrentVersion it cannot name.

    changed_functions still reports it -- the version did move -- so the
    split happens afterwards, which keeps "did the version change" and "is
    there an alias to shift" as two separate questions."""
    changed = release.changed_functions(before={}, after={"cloud-access-bot-agent-vend": "4"})
    assert changed == {"cloud-access-bot-agent-vend": "4"}

    deployable, first_cutovers = release.partition_first_cutovers(changed, {})

    assert deployable == {}
    assert first_cutovers == ["cloud-access-bot-agent-vend"]


def test_a_function_with_a_pre_apply_record_is_deployable_not_a_first_cutover():
    deployable, first_cutovers = release.partition_first_cutovers(
        {"cloud-access-bot-api": "43"}, {"cloud-access-bot-api": "42"}
    )

    assert deployable == {"cloud-access-bot-api": "43"}
    assert first_cutovers == []


def test_the_first_cutover_of_every_function_deploys_nothing_and_exits_zero(tmp_path, codedeploy, lambda_client):
    """The shape of the very first real release: Tasks 5-10 each create their
    function's alias in the same apply that adds its outputs entry, so the
    pre-apply record is empty for it. Creating a deployment here is an error;
    exiting 0 having shifted nothing is correct."""
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    args = _write_deploy_inputs(
        tmp_path,
        before={},
        after={"cloud-access-bot-agent-vend": "4"},
        aliases={"cloud-access-bot-agent-vend": "live"},
    )
    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "4"},
        {"FunctionName": "cloud-access-bot-agent-vend", "Name": "live"},
    )

    exit_code = release.cmd_deploy(args, codedeploy=cd_client, lambda_client=lam_client, sleep=lambda _s: None)

    assert exit_code == 0
    cd_stub.assert_no_pending_responses()  # no create_deployment was queued or made
    lam_stub.assert_no_pending_responses()


def test_a_missing_pre_apply_record_on_an_already_serving_alias_is_refused(tmp_path, codedeploy, lambda_client):
    """The alias exists and serves something OTHER than the just-published
    version, so it was not created by this apply -- record-aliases simply did
    not run. Deploying with a guessed CurrentVersion could shift traffic off a
    version nobody inspected."""
    cd_client, _cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    args = _write_deploy_inputs(
        tmp_path,
        before={},
        after={"cloud-access-bot-api": "43"},
        aliases={"cloud-access-bot-api": "live"},
    )
    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "41"},
        {"FunctionName": "cloud-access-bot-api", "Name": "live"},
    )

    with pytest.raises(release.ReleaseError, match="record-aliases must run BEFORE terraform apply"):
        release.cmd_deploy(args, codedeploy=cd_client, lambda_client=lam_client, sleep=lambda _s: None)


def test_a_private_worker_goes_through_the_parallel_branch(tmp_path, codedeploy):
    """The three no-PC workers deploy in parallel after the Slack path. Run
    with a single worker so Stubber's ordered queue stays deterministic --
    what is under test is that the parallel branch executes and waits, not the
    interleaving of two threads."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-grant-worker": "7"},
        after={"cloud-access-bot-grant-worker": "8"},
        aliases={"cloud-access-bot-grant-worker": "live"},
    )
    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-GW"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-grant-worker",
            "revision": ANY,
            "description": SHA,
        },
    )
    stub.add_response(
        "get_deployment",
        {"deploymentInfo": {"deploymentId": "d-GW", "status": "Succeeded"}},
        {"deploymentId": "d-GW"},
    )

    assert release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None) == 0
    stub.assert_no_pending_responses()


def test_a_failing_parallel_worker_propagates_rather_than_being_swallowed(tmp_path, codedeploy):
    """future.result() re-raises. A ThreadPoolExecutor whose futures are never
    resolved reports success for a deployment that failed."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-revoke": "11"},
        after={"cloud-access-bot-revoke": "12"},
        aliases={"cloud-access-bot-revoke": "live"},
    )
    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-RV"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-revoke",
            "revision": ANY,
            "description": SHA,
        },
    )
    stub.add_response(
        "get_deployment",
        {"deploymentInfo": {"deploymentId": "d-RV", "status": "Stopped"}},
        {"deploymentId": "d-RV"},
    )

    with pytest.raises(release.ReleaseError, match="ended Stopped"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)


# ---------------------------------------------------------------------------
# The two terraform output maps
# ---------------------------------------------------------------------------


def test_matching_version_and_alias_maps_yield_the_alias_per_function():
    assert release.reconcile_maps({"a": "1", "b": "2"}, {"a": "live", "b": "live"}) == {"a": "live", "b": "live"}


def test_a_key_in_one_output_map_but_not_the_other_is_refused():
    """Both maps are written by the same apply. A key in one and not the other
    means a function is about to be deployed with a guessed alias name, or an
    alias nobody deploys -- both silent-wrong-traffic shapes."""
    with pytest.raises(release.ReleaseError, match="only in release_versions=\\['b'\\]"):
        release.reconcile_maps({"a": "1", "b": "2"}, {"a": "live"})


def test_empty_output_maps_deploy_nothing_and_exit_zero(tmp_path, capsys):
    """Task-2 F3. Both outputs are `{}` until a cutover task populates them;
    zero deployments is correct, and must read as a decision rather than as a
    workflow that quietly did nothing."""
    for name in ("versions.json", "aliases.json", "before.json"):
        (tmp_path / name).write_text("{}")

    exit_code = release.cmd_deploy(
        _args(
            versions_json=str(tmp_path / "versions.json"),
            aliases_json=str(tmp_path / "aliases.json"),
            before_json=str(tmp_path / "before.json"),
            sha=SHA,
            only="",
            no_hooks=False,
            reason="",
            hook_function=release.HOOK_FUNCTION,
        ),
        codedeploy=None,
    )

    assert exit_code == 0
    assert "nothing to deploy" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# create_deployment
# ---------------------------------------------------------------------------


def test_create_deployment_sends_the_sha_as_the_description(codedeploy):
    client, stub = codedeploy
    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-ABC"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-api",
            "revision": ANY,
            "description": SHA,
        },
    )
    dep_id = release.create_deployment(
        client,
        function="cloud-access-bot-api",
        alias="live",
        current_version="41",
        target_version="42",
        description=SHA,
        hook_function="cloud-access-bot-deploy-hook",
    )
    assert dep_id == "d-ABC"
    stub.assert_no_pending_responses()


def test_the_deployment_group_name_is_the_literal_function_name(codedeploy):
    """P3-R14: local.release_functions is keyed by the AWS function name and
    each deployment group is named for its key, so the group name IS the
    function name -- no translation table that could drift."""
    client, stub = codedeploy
    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-MAIN"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-main",
            "revision": ANY,
            "description": ANY,
        },
    )
    release.create_deployment(
        client,
        function="cloud-access-bot-main",
        alias="live",
        current_version="72",
        target_version="73",
        description=SHA,
        hook_function=release.HOOK_FUNCTION,
    )
    stub.assert_no_pending_responses()


def test_rollback_refuses_a_newer_version_before_readiness_or_deployment(codedeploy, lambda_client):
    cd_client, _ = codedeploy
    lam_client, lam_stub = lambda_client
    lam_stub.add_response("get_alias", {"FunctionVersion": "9"}, {"FunctionName": release.API, "Name": "live"})
    # No invoke or CodeDeploy responses. Either call would fail the test.
    with pytest.raises(release.ReleaseError, match="newer than live version 9"):
        release.cmd_rollback(
            _args(function=release.API, to_version="10", reason="incident", hook_function=release.HOOK_FUNCTION),
            codedeploy=cd_client,
            lambda_client=lam_client,
        )
    lam_stub.assert_no_pending_responses()


def test_rollback_targets_an_older_version_with_hooks_on(codedeploy, lambda_client):
    """The full rollback path: the target's SHA is LOOKED UP by invoking
    readiness on `<function>:<version>`, so the hook's comparison stays
    meaningful rather than bypassed, and the AppSpec keeps both hooks."""
    cd_client, cd_stub = codedeploy
    lam_client, lam_stub = lambda_client

    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "9"},
        {"FunctionName": "cloud-access-bot-grant-worker", "Name": "live"},
    )
    lam_stub.add_response(
        "invoke",
        _payload({"ok": True, "git_sha": OLD_SHA}),
        {
            "FunctionName": "cloud-access-bot-grant-worker:8",
            "InvocationType": "RequestResponse",
            "Payload": ANY,
        },
    )
    cd_stub.add_response(
        "create_deployment",
        {"deploymentId": "d-RB"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-grant-worker",
            "revision": ANY,
            # EXACT, not ANY: the description IS the contract under test.
            "description": f"{OLD_SHA} rollback api regressed on auth",
        },
    )
    cd_stub.add_response(
        "get_deployment",
        {"deploymentInfo": {"deploymentId": "d-RB", "status": "Succeeded"}},
        {"deploymentId": "d-RB"},
    )

    exit_code = release.cmd_rollback(
        _args(
            function="cloud-access-bot-grant-worker",
            to_version="8",
            reason="api regressed on auth",
            hook_function=release.HOOK_FUNCTION,
        ),
        codedeploy=cd_client,
        lambda_client=lam_client,
        sleep=lambda _s: None,
    )

    assert exit_code == 0
    cd_stub.assert_no_pending_responses()
    lam_stub.assert_no_pending_responses()


def test_a_rollback_to_a_version_reporting_an_unusable_sha_is_refused(codedeploy, lambda_client):
    """ "unknown" on both sides of the hook's comparison passes vacuously. A
    version that cannot identify its own code is not a rollback target."""
    cd_client, _cd_stub = codedeploy
    lam_client, lam_stub = lambda_client

    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "9"},
        {"FunctionName": "cloud-access-bot-grant-worker", "Name": "live"},
    )
    lam_stub.add_response(
        "invoke",
        _payload({"ok": True, "git_sha": "unknown"}),
        {
            "FunctionName": "cloud-access-bot-grant-worker:8",
            "InvocationType": "RequestResponse",
            "Payload": ANY,
        },
    )

    with pytest.raises(release.ReleaseError, match="not a 40-hex git SHA"):
        release.cmd_rollback(
            _args(
                function="cloud-access-bot-grant-worker",
                to_version="8",
                reason="x",
                hook_function=release.HOOK_FUNCTION,
            ),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )


def test_a_rollback_to_a_version_that_does_not_answer_is_refused(codedeploy, lambda_client):
    cd_client, _cd_stub = codedeploy
    lam_client, lam_stub = lambda_client

    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "9"},
        {"FunctionName": "cloud-access-bot-grant-worker", "Name": "live"},
    )
    lam_stub.add_client_error("invoke", service_error_code="ResourceNotFoundException")

    with pytest.raises(release.ReleaseError, match="refusing to roll back"):
        release.cmd_rollback(
            _args(
                function="cloud-access-bot-grant-worker",
                to_version="8",
                reason="x",
                hook_function=release.HOOK_FUNCTION,
            ),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )


# ---------------------------------------------------------------------------
# The deploy command, end to end against a stubbed CodeDeploy
# ---------------------------------------------------------------------------


def _write_deploy_inputs(tmp_path, *, before, after, aliases):
    (tmp_path / "before.json").write_text(json.dumps(before))
    (tmp_path / "versions.json").write_text(json.dumps(after))
    (tmp_path / "aliases.json").write_text(json.dumps(aliases))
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


def test_the_slack_path_waits_for_each_deployment_before_starting_the_next(tmp_path, codedeploy):
    """Stubber's queue is ORDERED, so this pins the interleaving and not just
    the set: api is created AND reaches Succeeded before the boundary's
    deployment is created. A concurrent or reordered implementation consumes
    the responses out of order and fails."""
    client, stub = codedeploy
    functions = ["cloud-access-bot-api", "cloud-access-bot-slack-boundary"]
    args = _write_deploy_inputs(
        tmp_path,
        before={f: "1" for f in functions},
        after={f: "2" for f in functions},
        aliases={f: "live" for f in functions},
    )

    for function in functions:
        dep_id = f"d-{function}"
        stub.add_response(
            "create_deployment",
            {"deploymentId": dep_id},
            {
                "applicationName": "cloud-access-bot-releases",
                "deploymentGroupName": function,
                "revision": ANY,
                "description": SHA,
            },
        )
        stub.add_response(
            "get_deployment",
            {"deploymentInfo": {"deploymentId": dep_id, "status": "Succeeded"}},
            {"deploymentId": dep_id},
        )

    assert release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None) == 0
    stub.assert_no_pending_responses()


def test_break_glass_deploys_with_no_hooks_and_a_break_glass_description(tmp_path, codedeploy):
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "1"},
        after={"cloud-access-bot-api": "2"},
        aliases={"cloud-access-bot-api": "live"},
    )
    args.no_hooks = True
    args.reason = "the hook itself is wrong"
    args.sha = ""

    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-BG"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-api",
            "revision": ANY,
            "description": "break-glass the hook itself is wrong",
        },
    )
    stub.add_response(
        "get_deployment",
        {"deploymentInfo": {"deploymentId": "d-BG", "status": "Succeeded"}},
        {"deploymentId": "d-BG"},
    )

    assert release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None) == 0
    stub.assert_no_pending_responses()


# ---------------------------------------------------------------------------
# P3-R30: a break-glass that shifts nothing must refuse, loudly
#
# The failure scenario is a wrong dropdown pick at 3 a.m. Six near-identical
# function names; the operator picks `...CloudAccessFunction-ExampleFunc1`
# meaning `...slack-boundary`. main's alias already serves its published
# version, so `changed` filters to empty -- and on exit 0 the break-glass
# workflow's job SUCCEEDS and notify-success posts "BREAK GLASS - readiness
# gate SKIPPED - ...:live now serves vN" to ops Slack. The responder reads a
# green line naming a skipped safety gate, believes the shift happened, and
# the investigation moves on.
#
# The asymmetry is the whole ruling: a normal release that changes nothing is
# legitimate (a docs-only merge, a terraform-only release, the very first
# cutover), so `deploy` keeps exit 0 there. Break-glass is only ever dispatched
# BECAUSE something must move right now; "nothing moved" is never the intent.
# ---------------------------------------------------------------------------


def test_a_break_glass_that_shifts_nothing_exits_non_zero(tmp_path, codedeploy, capsys):
    """The `--only` wrong-pick case: the named function's alias already serves
    the published version, so there is no alias move to make."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-main": "68"},
        after={"cloud-access-bot-main": "68"},
        aliases={"cloud-access-bot-main": "live"},
    )
    args.no_hooks = True
    args.reason = "the hook itself is wrong"
    args.sha = ""
    args.only = "cloud-access-bot-main"

    with pytest.raises(release.ReleaseError) as excinfo:
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)

    message = str(excinfo.value)
    # The message must name the function AND the version the alias already
    # serves: at 3 a.m. "nothing to deploy" is what sends an operator looking
    # in the wrong place. "68" is the answer to "did I pick the wrong one?".
    assert "cloud-access-bot-main" in message
    assert "68" in message
    # The refusal fires BEFORE the "BREAK GLASS: deploying with NO readiness
    # hooks" banner, which is correct: nothing is being deployed, so a banner
    # announcing a hookless deploy would itself be misleading. The refusal
    # message carries the marker instead.
    assert "BREAK GLASS" in message
    stub.assert_no_pending_responses()  # nothing was created
    assert capsys.readouterr().out == ""


def test_a_normal_release_that_shifts_nothing_still_exits_zero(tmp_path, codedeploy, capsys):
    """The other half of P3-R30. A push that republished nothing (docs-only,
    or a terraform-only release) is a legitimate green. Only the hookless path
    treats "nothing moved" as a failure."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "9"},
        after={"cloud-access-bot-api": "9"},
        aliases={"cloud-access-bot-api": "live"},
    )

    assert release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None) == 0
    assert "nothing to deploy" in capsys.readouterr().out
    stub.assert_no_pending_responses()


def test_a_break_glass_against_empty_release_outputs_exits_non_zero(tmp_path, codedeploy):
    """The second reachable exit-0 branch: `release_versions` itself is empty.
    Legitimate before the first cutover, never legitimate under --no-hooks."""
    client, _stub = codedeploy
    args = _write_deploy_inputs(tmp_path, before={}, after={}, aliases={})
    args.no_hooks = True
    args.reason = "x"
    args.sha = ""

    with pytest.raises(release.ReleaseError, match="release_versions"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)


def test_a_break_glass_whose_only_change_is_a_first_cutover_exits_non_zero(tmp_path, codedeploy, lambda_client):
    """The third reachable exit-0 branch. A first cutover has no traffic to
    shift -- correct for a normal release, and still a refusal here: the
    operator dispatched break-glass to MOVE something."""
    cd_client, _cd_stub = codedeploy
    lam_client, lam_stub = lambda_client
    args = _write_deploy_inputs(
        tmp_path,
        before={},
        after={"cloud-access-bot-agent-vend": "4"},
        aliases={"cloud-access-bot-agent-vend": "live"},
    )
    args.no_hooks = True
    args.reason = "x"
    args.sha = ""
    lam_stub.add_response(
        "get_alias",
        {"FunctionVersion": "4"},
        {"FunctionName": "cloud-access-bot-agent-vend", "Name": "live"},
    )

    with pytest.raises(release.ReleaseError):
        release.cmd_deploy(args, codedeploy=cd_client, lambda_client=lam_client, sleep=lambda _s: None)


def test_the_break_glass_refusal_exits_two_rather_than_raising_a_traceback(tmp_path):
    """main() turns a ReleaseError into a sentence and exit 2. The break-glass
    workflow's `shift` step relies on the NON-ZERO exit: it is what makes the
    job fail, which is what suppresses notify-success's "gate SKIPPED" line
    and fires notify-failure instead."""
    for name, body in (
        ("before.json", {"cloud-access-bot-api": "9"}),
        ("versions.json", {"cloud-access-bot-api": "9"}),
        ("aliases.json", {"cloud-access-bot-api": "live"}),
    ):
        (tmp_path / name).write_text(json.dumps(body))

    exit_code = release.main(
        [
            "deploy",
            "--versions-json",
            str(tmp_path / "versions.json"),
            "--aliases-json",
            str(tmp_path / "aliases.json"),
            "--before-json",
            str(tmp_path / "before.json"),
            "--no-hooks",
            "--reason",
            "the hook itself is wrong",
            "--only",
            "cloud-access-bot-api",
        ]
    )
    assert exit_code == 2


def test_a_failed_deployment_raises_rather_than_continuing_to_the_caller(tmp_path, codedeploy):
    """The callee failed. Continuing to the caller is exactly the shape the
    ordering rule exists to prevent."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "1", "cloud-access-bot-slack-boundary": "1"},
        after={"cloud-access-bot-api": "2", "cloud-access-bot-slack-boundary": "2"},
        aliases={"cloud-access-bot-api": "live", "cloud-access-bot-slack-boundary": "live"},
    )
    stub.add_response(
        "create_deployment",
        {"deploymentId": "d-API"},
        {
            "applicationName": "cloud-access-bot-releases",
            "deploymentGroupName": "cloud-access-bot-api",
            "revision": ANY,
            "description": SHA,
        },
    )
    stub.add_response(
        "get_deployment",
        {
            "deploymentInfo": {
                "deploymentId": "d-API",
                "status": "Failed",
                "errorInformation": {"message": "readiness reported Failed"},
            }
        },
        {"deploymentId": "d-API"},
    )

    with pytest.raises(release.ReleaseError, match="ended Failed"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)

    # The boundary's deployment was never created: no unconsumed response for
    # it was queued, and the stub has none pending.
    stub.assert_no_pending_responses()


def test_a_deployment_still_in_progress_is_polled_until_it_succeeds(codedeploy):
    client, stub = codedeploy
    for status in ("Created", "InProgress", "Succeeded"):
        stub.add_response(
            "get_deployment",
            {"deploymentInfo": {"deploymentId": "d-1", "status": status}},
            {"deploymentId": "d-1"},
        )

    slept = []
    release.wait_successful(client, "d-1", sleep=slept.append)

    assert slept == [15, 15], "each non-terminal status must be followed by exactly one poll interval"
    stub.assert_no_pending_responses()


def test_a_deploy_without_a_valid_sha_is_refused_before_any_api_call(tmp_path, codedeploy):
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "1"},
        after={"cloud-access-bot-api": "2"},
        aliases={"cloud-access-bot-api": "live"},
    )
    args.sha = "unknown"

    with pytest.raises(release.ReleaseError, match="not a 40-hex git SHA"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)

    stub.assert_no_pending_responses()


# ---------------------------------------------------------------------------
# cleanup
# ---------------------------------------------------------------------------


def test_cleanup_keeps_the_newest_three_versions():
    to_delete = release.versions_to_prune(["1", "2", "3", "4", "5", "6"], keep=3, alias_version="5")
    assert "5" not in to_delete, "never delete the version the alias serves"
    assert set(to_delete) == {"1", "2", "3"}


def test_cleanup_never_prunes_the_alias_version_even_if_it_is_old():
    to_delete = release.versions_to_prune(["1", "2", "3", "4", "5", "6"], keep=3, alias_version="2")
    assert "2" not in to_delete


def _cleanup_args(tmp_path, *, released, only="", keep=3):
    (tmp_path / "versions.json").write_text(json.dumps(released))
    return _args(versions_json=str(tmp_path / "versions.json"), keep=keep, only=only)


def test_cleanup_leaves_a_non_shifted_function_entirely_alone(tmp_path, lambda_client):
    """REVIEW I1. The apply publishes new versions for ALL six functions and
    terraform creates PC on each new version (skip_destroy = true), but a
    `--only` release shifts just one alias. For every OTHER function the
    alias still serves the OLD version while a brand-new, terraform-MANAGED
    PC config sits on the new one.

    An unfiltered cleanup reads alias_version = old, sees the new version's
    PC as `qualifier != alias_version`, and deletes it -- destroying
    terraform-managed capacity (state drift: the next plan wants it back) and
    leaving the OLD version's PC, the capacity actually serving traffic, as
    the unmanaged survivor. This is exactly operator step 4, the recommended
    *safest* first run.

    Stubber is the discriminator: it raises on any UNEXPECTED call, so
    queueing responses for api alone proves main and boundary are never even
    described, let alone mutated.
    """
    client, stub = lambda_client

    # Only api shifted. main and slack-boundary were published but not shifted.
    stub.add_response(
        "get_alias",
        {"FunctionVersion": "9"},
        {"FunctionName": "cloud-access-bot-api", "Name": release.ALIAS},
    )
    stub.add_response(
        "list_provisioned_concurrency_configs",
        {
            "ProvisionedConcurrencyConfigs": [
                {"FunctionArn": "arn:aws:lambda:us-east-1:1:function:cloud-access-bot-api:8"},
                {"FunctionArn": "arn:aws:lambda:us-east-1:1:function:cloud-access-bot-api:9"},
            ]
        },
        {"FunctionName": "cloud-access-bot-api"},
    )
    # The superseded one only -- version 9 is what the alias serves.
    stub.add_response(
        "delete_provisioned_concurrency_config",
        {},
        {"FunctionName": "cloud-access-bot-api", "Qualifier": "8"},
    )
    stub.add_response(
        "list_versions_by_function",
        {"Versions": [{"Version": "$LATEST"}, {"Version": "8"}, {"Version": "9"}]},
        {"FunctionName": "cloud-access-bot-api"},
    )

    args = _cleanup_args(
        tmp_path,
        released={
            "cloud-access-bot-api": "9",
            "cloud-access-bot-main": "40",
            "cloud-access-bot-slack-boundary": "12",
        },
        only="cloud-access-bot-api",
    )
    assert release.cmd_cleanup(args, lambda_client=client) == 0

    # No response was queued for main or the boundary. If cleanup touched
    # either, Stubber would already have raised above.
    stub.assert_no_pending_responses()


def test_cleanup_skips_a_function_whose_alias_did_not_move_even_without_only(tmp_path, lambda_client):
    """The self-guard, independent of --only: if the alias does not serve the
    version this release published, that function did not shift in this run
    and its superseded-PC arithmetic is against the wrong baseline. Deleting
    on that basis is what I1 describes. This holds even when the workflow
    forgets to pass --only, so the dangerous path is closed at the source
    rather than only at the caller."""
    client, stub = lambda_client

    # The alias serves 5, but this release published 9: main did not shift.
    stub.add_response(
        "get_alias",
        {"FunctionVersion": "5"},
        {"FunctionName": "cloud-access-bot-main", "Name": release.ALIAS},
    )

    args = _cleanup_args(tmp_path, released={"cloud-access-bot-main": "9"})
    assert release.cmd_cleanup(args, lambda_client=client) == 0

    # Crucially: no list_provisioned_concurrency_configs and no delete were
    # queued, so reaching either would have raised.
    stub.assert_no_pending_responses()


def test_cleanup_still_prunes_the_function_that_did_shift(tmp_path, lambda_client):
    """The guard must not turn cleanup into a no-op: the orphan PC it deletes
    costs about $39/month per main version, and terraform never removes one
    (skip_destroy). A function whose alias DOES serve the released version is
    cleaned exactly as before."""
    client, stub = lambda_client

    stub.add_response(
        "get_alias",
        {"FunctionVersion": "9"},
        {"FunctionName": "cloud-access-bot-api", "Name": release.ALIAS},
    )
    stub.add_response(
        "list_provisioned_concurrency_configs",
        {
            "ProvisionedConcurrencyConfigs": [
                {"FunctionArn": "arn:aws:lambda:us-east-1:1:function:cloud-access-bot-api:7"},
            ]
        },
        {"FunctionName": "cloud-access-bot-api"},
    )
    stub.add_response(
        "delete_provisioned_concurrency_config",
        {},
        {"FunctionName": "cloud-access-bot-api", "Qualifier": "7"},
    )
    stub.add_response(
        "list_versions_by_function",
        {"Versions": [{"Version": str(v)} for v in range(1, 10)]},
        {"FunctionName": "cloud-access-bot-api"},
    )
    for version in ("1", "2", "3", "4", "5", "6"):
        stub.add_response(
            "delete_function",
            {},
            {"FunctionName": "cloud-access-bot-api", "Qualifier": version},
        )

    args = _cleanup_args(tmp_path, released={"cloud-access-bot-api": "9"}, only="cloud-access-bot-api")
    assert release.cmd_cleanup(args, lambda_client=client) == 0
    stub.assert_no_pending_responses()


def test_cleanup_accepts_only_and_the_cli_exposes_it():
    """The workflow passes the same --only to deploy and to cleanup; a
    cleanup parser without it would make the workflow die at argparse."""
    parser = release.build_parser()
    args = parser.parse_args(["cleanup", "--versions-json", "v", "--only", "cloud-access-bot-api"])
    assert args.only == "cloud-access-bot-api"
    # Still optional: a full release passes no --only at all.
    assert parser.parse_args(["cleanup", "--versions-json", "v"]).only == ""


# ---------------------------------------------------------------------------
# The CLI surface
# ---------------------------------------------------------------------------


def test_every_documented_subcommand_parses():
    parser = release.build_parser()
    parser.parse_args(["record-aliases", "--functions", "a,b", "--out", "x.json"])
    parser.parse_args(["deploy", "--versions-json", "v", "--aliases-json", "a", "--before-json", "b", "--sha", SHA])
    parser.parse_args(["rollback", "--function", "f", "--to-version", "8", "--reason", "why"])
    parser.parse_args(["cleanup", "--versions-json", "v"])
    parser.parse_args(["status"])


def test_deploy_requires_the_aliases_map():
    """Without it the script would guess "live" for every function rather than
    reading the alias terraform actually declared."""
    with pytest.raises(SystemExit):
        release.build_parser().parse_args(["deploy", "--versions-json", "v", "--before-json", "b", "--sha", SHA])


def test_a_refusal_exits_non_zero_without_a_traceback(tmp_path, capsys):
    (tmp_path / "versions.json").write_text(json.dumps({"a": "1"}))
    (tmp_path / "aliases.json").write_text(json.dumps({}))
    (tmp_path / "before.json").write_text(json.dumps({}))

    exit_code = release.main(
        [
            "deploy",
            "--versions-json",
            str(tmp_path / "versions.json"),
            "--aliases-json",
            str(tmp_path / "aliases.json"),
            "--before-json",
            str(tmp_path / "before.json"),
            "--sha",
            SHA,
        ]
    )

    assert exit_code == 2
    assert "disagree" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Fix round 1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["$LATEST", "live", "v42", "0", "-1", "1.0", "4 2", ""])
def test_a_rollback_target_that_is_not_a_positive_version_number_is_refused(bad):
    """I1. `--to-version` is interpolated straight into the readiness invoke
    (`<fn>:<qualifier>`) and into the AppSpec's TargetVersion, so a free
    string reaches AWS unchecked.

    `$LATEST` is the dangerous one: it ANSWERS readiness (it is real,
    unversioned code), so every downstream refusal passes and the deployment
    targets a mutable qualifier on a PC-pinned alias -- an unpinned target no
    version publish holds still, and one that cannot carry Provisioned
    Concurrency at all. `0` is not a Lambda version (they start at 1), and
    `v42`/`1.0`/`4 2` are typos that would otherwise fail later and more
    confusingly, as a ResourceNotFound inside the readiness refusal.

    Enforced by argparse's `type=`, so it fires while parsing -- before any
    client is constructed, let alone called.
    """
    parser = release.build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["rollback", "--function", "cloud-access-bot-api", "--to-version", bad])


@pytest.mark.parametrize("good", ["1", "8", "42", "1234"])
def test_a_positive_version_number_is_accepted_as_a_rollback_target(good):
    args = release.build_parser().parse_args(["rollback", "--function", "cloud-access-bot-api", "--to-version", good])

    assert args.to_version == good


def test_a_break_glass_description_still_carries_the_sha_for_audit():
    """M1 / P3-R28. No hook parses this string, but the deployment record of
    the one path that SKIPPED the gate is the record most worth being able to
    trace back to a commit."""
    assert release.break_glass_description("hook is wrong", sha=SHA) == f"{SHA} break-glass hook is wrong"


def test_a_break_glass_description_without_a_sha_still_names_the_marker():
    """--no-hooks does not require --sha (the gate is off precisely because
    something is too broken to gate), so the SHA-less shape must stay valid."""
    assert release.break_glass_description("hook is wrong") == "break-glass hook is wrong"


def test_an_empty_hook_function_is_refused_unless_no_hooks_is_set(tmp_path, codedeploy):
    """M2. A falsy --hook-function makes build_appspec omit Hooks entirely, so
    the readiness gate is skipped while the description still looks like a
    normal gated release and the BREAK GLASS banner never prints. Break-glass
    must have exactly one door."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "1"},
        after={"cloud-access-bot-api": "2"},
        aliases={"cloud-access-bot-api": "live"},
    )
    args.hook_function = ""

    with pytest.raises(release.ReleaseError, match="--no-hooks"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)

    stub.assert_no_pending_responses()


def test_an_empty_hook_function_is_refused_on_a_rollback_too(codedeploy, lambda_client):
    cd_client, _cd_stub = codedeploy
    lam_client, _lam_stub = lambda_client

    with pytest.raises(release.ReleaseError, match="--hook-function"):
        release.cmd_rollback(
            _args(function="cloud-access-bot-api", to_version="8", reason="x", hook_function=""),
            codedeploy=cd_client,
            lambda_client=lam_client,
            sleep=lambda _s: None,
        )


def test_a_deployment_that_never_finishes_is_a_refusal_not_a_traceback(codedeploy):
    """M4. Every other failure in this module reaches the operator as one
    sentence via main()'s ReleaseError handler; a bare TimeoutError would
    print a stack trace instead."""
    client, stub = codedeploy
    stub.add_response(
        "get_deployment",
        {"deploymentInfo": {"deploymentId": "d-1", "status": "InProgress"}},
        {"deploymentId": "d-1"},
    )

    with pytest.raises(release.ReleaseError, match="did not finish within"):
        release.wait_successful(client, "d-1", timeout_s=0, sleep=lambda _s: None)


def test_a_typod_only_is_refused_rather_than_silently_deploying_nothing(tmp_path, codedeploy):
    """M7. A name not in release_versions used to filter `changed` down to
    the empty set, print "nothing to deploy", exit 0 -- and the workflow
    would post a SUCCESS summary. An operator who asked for a release would
    be told it worked while nothing shipped."""
    client, stub = codedeploy
    args = _write_deploy_inputs(
        tmp_path,
        before={"cloud-access-bot-api": "1"},
        after={"cloud-access-bot-api": "2"},
        aliases={"cloud-access-bot-api": "live"},
    )
    args.only = "cloud-access-bot-apiii"

    with pytest.raises(release.ReleaseError, match="not in release_versions"):
        release.cmd_deploy(args, codedeploy=client, sleep=lambda _s: None)

    stub.assert_no_pending_responses()


def test_a_typod_only_is_refused_by_cleanup_too(tmp_path, lambda_client):
    client, stub = lambda_client
    args = _cleanup_args(tmp_path, released={"cloud-access-bot-api": "2"}, only="cloud-access-bot-nope")

    with pytest.raises(release.ReleaseError, match="not in release_versions"):
        release.cmd_cleanup(args, lambda_client=client)

    stub.assert_no_pending_responses()


def test_record_aliases_defaults_to_every_release_function():
    """M2. The deploy workflow no longer carries a second copy of the
    function list; ALL_FUNCTIONS is the single source."""
    args = release.build_parser().parse_args(["record-aliases", "--out", "before.json"])
    assert args.functions.split(",") == release.ALL_FUNCTIONS


def test_status_distinguishes_optional_lanes_from_missing_shared_aliases(lambda_client, codedeploy, capsys):
    lam, stub = lambda_client
    for function in release.ALL_FUNCTIONS:
        stub.add_client_error(
            "get_alias",
            service_error_code="ResourceNotFoundException",
            expected_params={"FunctionName": function, "Name": release.ALIAS},
        )
    assert release.cmd_status(_args(), lambda_client=lam, codedeploy=codedeploy[0]) == 0
    rows = capsys.readouterr().out.splitlines()[1:]
    for function, row in zip(release.ALL_FUNCTIONS, rows, strict=True):
        assert row.startswith(function)
        expected = "optional alias absent" if function in release.LANE_FUNCTIONS else "ERROR: ResourceNotFoundException"
        assert expected in row
