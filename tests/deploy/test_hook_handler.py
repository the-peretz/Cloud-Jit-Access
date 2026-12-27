"""The CodeDeploy lifecycle hook, decided by botocore Stubber.

WHY STUBBER AND NOT MOTO. moto does not implement
PutLifecycleEventHookExecutionStatus or GetDeploymentTarget, and the
decisions here ARE the API conversation: which qualifier is invoked, what
is compared, and what status is reported. Stubber asserts the exact
parameters of each call in order, which is the property under test.

THE THREE DECISIONS THIS MODULE MAKES, each one a lesson:

  * BeforeAllowTraffic invokes `<function>:<TargetVersion>` -- the VERSION,
    never the alias. Lesson 3: verify the qualifier the caller will invoke,
    not a different one that happens to be healthy.
  * It compares git_sha against the SHA in the deployment description.
    Readiness returning "ok" for the WRONG code is the shape that let a
    stale image ship.
  * Anything unexpected reports Failed. A hook that cannot decide must not
    let traffic through -- CodeDeploy also treats no report within one hour
    as a failure, and a fast explicit Failed is strictly better.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from botocore.stub import ANY, Stubber

HOOK_PATH = Path(__file__).parents[2] / "deploy" / "hook" / "handler.py"


def _load_hook():
    """Import the hook by path.

    deploy/hook/ is packaged by terraform's archive_file and is deliberately
    NOT part of the src package: it must never be able to import
    application code, because a hook that shared the application image
    would roll back every release after the one that broke it.
    """
    spec = importlib.util.spec_from_file_location("deploy_hook_handler", HOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hook = _load_hook()

DEPLOYMENT_ID = "d-ABCDEF123"
HOOK_EXECUTION_ID = "hook-exec-1"
FUNCTION = "cloud-access-bot-main"
SHA = "e4a0b3c8716f665426fb2debd17be4b04f35ccb3"

APPSPEC = json.dumps(
    {
        "version": 0.0,
        "Resources": [
            {
                FUNCTION: {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {"Name": FUNCTION, "Alias": "live", "CurrentVersion": "72", "TargetVersion": "73"},
                }
            }
        ],
        "Hooks": [{"BeforeAllowTraffic": "cloud-access-bot-deploy-hook"}],
    }
)


APPLICATION = "cloud-access-bot-releases"

#: The AppSpec's sha256 as CodeDeploy reports it -- a hash, never the body.
APPSPEC_SHA256 = "84c52cd8f0b1e2a3c4d5e67890abcdef0123456789abcdef0123456789abcdef"

REVISION = {"revisionType": "AppSpecContent", "appSpecContent": {"sha256": APPSPEC_SHA256}}


def _get_deployment_response(description: str = SHA) -> dict:
    """GetDeployment: applicationName, the description, and the revision
    DESCRIPTOR (hash only). No AppSpec body -- see REVISION."""
    return {
        "deploymentInfo": {
            "deploymentId": DEPLOYMENT_ID,
            "applicationName": APPLICATION,
            "description": description,
            "revision": dict(REVISION),
        }
    }


def _get_application_revision_response(appspec: str = APPSPEC) -> dict:
    """GetApplicationRevision: the ONLY response carrying `content`."""
    return {
        "applicationName": APPLICATION,
        "revision": {
            "revisionType": "AppSpecContent",
            "appSpecContent": {"content": appspec, "sha256": APPSPEC_SHA256},
        },
    }


def _stub_the_appspec(cd: Stubber, *, appspec: str = APPSPEC, description: str = SHA) -> None:
    """Both calls `_deployment` makes, in the order it makes them.

    Stubber is ORDERED, so these must be registered consecutively at the
    point the handler reaches them.
    """
    cd.add_response(
        "get_deployment", _get_deployment_response(description=description), {"deploymentId": DEPLOYMENT_ID}
    )
    cd.add_response(
        "get_application_revision",
        _get_application_revision_response(appspec),
        {"applicationName": APPLICATION, "revision": dict(REVISION)},
    )


def _invoke_response(payload: dict) -> dict:
    import io

    return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(payload).encode())}


READY = {
    "ok": True,
    "git_sha": SHA,
    "handler_imported": True,
    "missing_env": [],
    "missing_protected_docs": [],
    "flags_ok": True,
}


def test_the_appspec_names_the_function_and_the_target_version():
    """Parsed as JSON, not YAML: the managed python3.12 runtime ships boto3
    and no PyYAML, and the deploy workflow writes appSpecContent as JSON
    for exactly that reason."""
    name, target = hook.parse_appspec(APPSPEC)

    assert name == FUNCTION
    assert target == "73"


def test_before_allow_traffic_invokes_the_target_version_not_the_alias():
    """LESSON 3, the single most important assertion in this module."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response(
            "invoke",
            _invoke_response(READY),
            {"FunctionName": FUNCTION, "Qualifier": "73", "Payload": ANY, "InvocationType": "RequestResponse"},
        )

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Succeeded"


def test_before_allow_traffic_fails_when_readiness_is_not_ok():
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    not_ready = {**READY, "ok": False, "missing_protected_docs": ["admin_emails"]}

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response("invoke", _invoke_response(not_ready))

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_before_allow_traffic_fails_on_a_sha_mismatch():
    """Readiness saying ok about the WRONG code is exactly how a stale
    image ships while every check looks green."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd, description="deadbeef" * 5)
        lam.add_response("invoke", _invoke_response(READY))

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_a_function_error_from_the_invoke_fails_the_hook():
    """A Lambda that raises returns StatusCode 200 with FunctionError set.
    Reading only StatusCode would call a crashing version ready."""
    import io

    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response(
            "invoke",
            {
                "StatusCode": 200,
                "FunctionError": "Unhandled",
                "Payload": io.BytesIO(b'{"errorMessage": "Runtime.ImportModuleError"}'),
            },
        )

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_an_unparseable_appspec_fails_rather_than_raising():
    """A hook that raises reports nothing, and CodeDeploy waits an hour
    before failing the deployment on timeout. An explicit Failed is
    strictly better than the same outcome an hour later."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client):
        _stub_the_appspec(cd, appspec="not json at all")

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_the_appspec_is_read_from_get_application_revision_not_get_deployment():
    """THE 2026-09-15 REGRESSION, recorded shapes end to end.

    GetDeployment carries NO `content` key -- only the AppSpec's sha256 --
    exactly as the real API returned it for deployment d-9O17A5YPL. The body
    comes back from GetApplicationRevision, keyed by the applicationName and
    the revision descriptor the GetDeployment response itself supplied.

    Reading `["content"]` off GetDeployment raised KeyError on every hook
    run, so the first CodeDeploy-gated production release failed
    BeforeAllowTraffic with `hook.appspec_unreadable` while api:19 was
    healthy and its git SHA matched. The suite was green throughout because
    the fixture invented a `content` key the service never returns.
    """
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    appspec = json.dumps(
        {
            "version": 0.0,
            "Resources": [
                {
                    "cloud-access-bot-api": {
                        "Type": "AWS::Lambda::Function",
                        "Properties": {
                            "Name": "cloud-access-bot-api",
                            "Alias": "live",
                            "CurrentVersion": "18",
                            "TargetVersion": "19",
                        },
                    }
                }
            ],
            "Hooks": [{"BeforeAllowTraffic": "cloud-access-bot-deploy-hook"}],
        }
    )

    with Stubber(codedeploy) as cd:
        deployment = _get_deployment_response()
        assert "content" not in deployment["deploymentInfo"]["revision"]["appSpecContent"], (
            "the recorded GetDeployment response must carry the sha256 ONLY"
        )
        cd.add_response("get_deployment", deployment, {"deploymentId": DEPLOYMENT_ID})
        cd.add_response(
            "get_application_revision",
            _get_application_revision_response(appspec),
            {"applicationName": APPLICATION, "revision": dict(REVISION)},
        )

        assert hook._deployment(DEPLOYMENT_ID, codedeploy=codedeploy) == ("cloud-access-bot-api", "19", SHA)

    cd.assert_no_pending_responses()


def test_an_unreadable_application_revision_fails_rather_than_raising(caplog):
    """GetApplicationRevision is a second API call, so it is a second way to
    fail -- an AccessDenied (its IAM grant is scoped to the APPLICATION arn,
    not the deployment-group arn the rest of the hook policy uses) or a
    missing revision must land on the same fail-closed path as a malformed
    AppSpec: Failed, logged as hook.appspec_unreadable, never an exception
    out of the hook."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with caplog.at_level("ERROR"), Stubber(codedeploy) as cd, Stubber(lambda_client):
        cd.add_response("get_deployment", _get_deployment_response(), {"deploymentId": DEPLOYMENT_ID})
        cd.add_client_error(
            "get_application_revision",
            service_error_code="RevisionDoesNotExistException",
            http_status_code=400,
        )

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"
    assert "hook.appspec_unreadable" in caplog.text


def test_after_allow_traffic_probes_through_the_alias():
    """The mirror image of BeforeAllowTraffic: once traffic has moved, the
    thing worth proving is that the ALIAS every caller invokes serves the
    new version."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response(
            "invoke",
            _invoke_response(READY),
            {"FunctionName": FUNCTION, "Qualifier": "live", "Payload": ANY, "InvocationType": "RequestResponse"},
        )

        status = hook.after_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Succeeded"


def test_after_allow_traffic_fails_for_a_function_with_no_sanctioned_probe(monkeypatch, caplog):
    """The dispatch table is load-bearing: a function missing from
    AFTER_TRAFFIC_PROBE, or mapped to a probe kind this module does not
    implement, must fail rather than silently falling through to
    readiness-via-alias for a function nobody sanctioned it for.

    DISCRIMINATING BY CONSTRUCTION: an invoke response that would report
    Succeeded is queued on the Stubber. If the dispatch check were deleted
    (falling through to _evaluate unconditionally), that invoke would be
    consumed and the test would see "Succeeded" -- so this cannot pass by
    accident the way an empty Stubber raising UnStubbedResponseError into
    _probe's catch-all would.

    Stubber.assert_no_pending_responses() asserts the OPPOSITE of what we
    want here (it passes when the queue is EMPTY, i.e. everything queued
    WAS consumed) -- calling it would assert the invoke happened, which is
    exactly the outcome under test as a failure mode. The correct
    assertion is that the queued response is still unconsumed: `Stubber`
    exposes no public accessor for that, so this reads `lam._queue`
    directly and documents the reason rather than silently relying on
    public API that does not exist for this purpose.
    """
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    monkeypatch.setitem(hook.AFTER_TRAFFIC_PROBE, FUNCTION, "gateway_auth_test")

    with caplog.at_level("ERROR"), Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response(
            "invoke",
            _invoke_response(READY),
            {"FunctionName": FUNCTION, "Qualifier": "live", "Payload": ANY, "InvocationType": "RequestResponse"},
        )

        status = hook.after_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

        assert len(lam._queue) == 1, "the queued invoke must go unconsumed -- dispatch must never reach _evaluate"

    assert status == "Failed"
    assert any("hook.after_traffic.unknown_probe" in record.message for record in caplog.records)


def test_after_allow_traffic_fails_for_a_function_missing_from_the_table(caplog):
    """A function absent from AFTER_TRAFFIC_PROBE entirely -- not just
    mapped to an unimplemented kind -- must also fail closed. Same
    discriminating shape as the sibling test above: a READY invoke is
    queued and must go unconsumed."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    unlisted_function = "cloud-access-bot-not-in-the-table"
    appspec = json.dumps(
        {
            "version": 0.0,
            "Resources": [
                {
                    unlisted_function: {
                        "Type": "AWS::Lambda::Function",
                        "Properties": {
                            "Name": unlisted_function,
                            "Alias": "live",
                            "CurrentVersion": "1",
                            "TargetVersion": "2",
                        },
                    }
                }
            ],
        }
    )

    with caplog.at_level("ERROR"), Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd, appspec=appspec)
        lam.add_response(
            "invoke",
            _invoke_response(READY),
            {
                "FunctionName": unlisted_function,
                "Qualifier": "live",
                "Payload": ANY,
                "InvocationType": "RequestResponse",
            },
        )

        status = hook.after_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

        assert len(lam._queue) == 1, "the queued invoke must go unconsumed -- dispatch must never reach _evaluate"

    assert status == "Failed"
    assert any("hook.after_traffic.unknown_probe" in record.message for record in caplog.records)


def test_the_handler_reports_its_verdict_to_codedeploy():
    """The report IS the contract. A hook that decides correctly and never
    calls PutLifecycleEventHookExecutionStatus fails the deployment on the
    one-hour timeout."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        cd.add_response(
            "list_deployment_targets",
            {"targetIds": [FUNCTION]},
            {"deploymentId": DEPLOYMENT_ID},
        )
        cd.add_response(
            "get_deployment_target",
            {
                "deploymentTarget": {
                    "deploymentTargetType": "LambdaTarget",
                    "lambdaTarget": {
                        "lifecycleEvents": [
                            {"lifecycleEventName": "BeforeAllowTraffic", "status": "InProgress"},
                            {"lifecycleEventName": "AfterAllowTraffic", "status": "Pending"},
                        ]
                    },
                }
            },
            {"deploymentId": DEPLOYMENT_ID, "targetId": FUNCTION},
        )
        _stub_the_appspec(cd)
        lam.add_response("invoke", _invoke_response(READY))
        cd.add_response(
            "put_lifecycle_event_hook_execution_status",
            {"lifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            {
                "deploymentId": DEPLOYMENT_ID,
                "lifecycleEventHookExecutionId": HOOK_EXECUTION_ID,
                "status": "Succeeded",
            },
        )

        result = hook.handler(
            {"DeploymentId": DEPLOYMENT_ID, "LifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            None,
            codedeploy=codedeploy,
            lambda_client=lambda_client,
        )

    assert result["status"] == "Succeeded"


def test_pc_reconcile_reports_an_orphaned_configuration():
    """Spec 4.6. skip_destroy means a failed cleanup leaves an old version
    warm at about $39/month. This reports; it never deletes."""
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {
                "ProvisionedConcurrencyConfigs": [
                    {"FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:73", "Status": "READY"},
                    {"FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:72", "Status": "READY"},
                ]
            },
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert result["checked"] == 1
    assert any("72" in anomaly for anomaly in result["anomalies"])


def test_pc_reconcile_is_quiet_when_exactly_one_config_matches_the_alias():
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {
                "ProvisionedConcurrencyConfigs": [
                    {"FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:73", "Status": "READY"}
                ]
            },
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert result["anomalies"] == []


def test_pc_reconcile_is_quiet_when_the_config_is_qualified_by_the_alias_itself():
    """R1: today's shape (phase 2) is a PC config whose qualifier is the
    `live` alias name itself, not a version number. That is healthy too."""
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {
                "ProvisionedConcurrencyConfigs": [
                    {
                        "FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:live",
                        "Status": "READY",
                    }
                ]
            },
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert result["anomalies"] == []


def test_pc_reconcile_reports_a_version_qualified_mismatch():
    """A config qualified by a version number, but NOT the one the alias
    currently points to, is an anomaly regardless of shape."""
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {
                "ProvisionedConcurrencyConfigs": [
                    {"FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:72", "Status": "READY"}
                ]
            },
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert len(result["anomalies"]) == 1
    assert "72" in result["anomalies"][0]


def test_pc_reconcile_reports_zero_configs_as_an_anomaly():
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {"ProvisionedConcurrencyConfigs": []},
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert len(result["anomalies"]) == 1


def test_pc_reconcile_reports_two_configs_as_an_anomaly_even_if_one_matches():
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client) as lam, Stubber(cloudwatch) as cw:
        lam.add_response(
            "list_provisioned_concurrency_configs",
            {
                "ProvisionedConcurrencyConfigs": [
                    {"FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:73", "Status": "READY"},
                    {
                        "FunctionArn": f"arn:aws:lambda:us-east-1:900000001001:function:{FUNCTION}:live",
                        "Status": "READY",
                    },
                ]
            },
            {"FunctionName": FUNCTION},
        )
        lam.add_response(
            "get_alias", {"FunctionVersion": "73", "Name": "live"}, {"FunctionName": FUNCTION, "Name": "live"}
        )
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[FUNCTION], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert len(result["anomalies"]) == 1


def test_pc_reconcile_never_deletes_anything():
    """Deletion stays a reviewed workflow step (spec 4.6). Asserted on the
    source text: a Stubber test cannot prove the ABSENCE of a call it was
    never asked to stub."""
    source = HOOK_PATH.read_text()

    assert "delete_provisioned_concurrency_config" not in source
    assert "delete_function" not in source
    assert "update_alias" not in source


def test_pc_reconcile_treats_an_empty_function_list_as_an_anomaly():
    """An unset PC_RECONCILE_FUNCTIONS must not report metric=0 and look
    healthy -- that is silent degradation, not a passing check."""
    lambda_client = boto3.client("lambda", region_name="us-east-1")
    cloudwatch = boto3.client("cloudwatch", region_name="us-east-1")

    with Stubber(lambda_client), Stubber(cloudwatch) as cw:
        cw.add_response("put_metric_data", {})

        result = hook.pc_reconcile(functions=[], lambda_client=lambda_client, cloudwatch=cloudwatch)

    assert result["anomalies"] != []


def test_before_allow_traffic_fails_when_the_deployment_has_no_description():
    """No description means no SHA to compare against. Skipping the check
    would report Succeeded for readiness that never identified the code."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd, description="")
        lam.add_response("invoke", _invoke_response(READY))

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_the_hook_module_imports_nothing_but_the_managed_runtime():
    """Standalone by design (4.3): a hook sharing the application image
    would roll back every later release, including the one fixing the
    hook. This walks BOTH `import` and `from ... import` forms -- the
    brief's own grep only covers `ast.Import` and would miss a `from`."""
    import ast

    tree = ast.parse(HOOK_PATH.read_text())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])

    assert roots <= {"__future__", "json", "logging", "os", "boto3", "botocore"}
    assert "src" not in roots


def test_the_invoke_client_config_exceeds_readiness_timeout_and_never_retries():
    """Readiness on the boundary is bounded at ~5s; the hook's invoke config
    must allow comfortably more than that, and must not let botocore retry
    a readiness call against a Lambda that already ran once."""
    assert hook._INVOKE_CONFIG.read_timeout >= 30
    assert hook._INVOKE_CONFIG.retries == {"total_max_attempts": 1}
    assert hook._lambda_client().meta.config.read_timeout >= 30


def test_every_after_traffic_probe_function_uses_an_implemented_probe():
    """    Checks against hook.IMPLEMENTED_PROBES, the same set after_allow_traffic
    dispatches against, rather than a literal duplicated here -- so the two
    can never drift apart.
    """
    assert hook.AFTER_TRAFFIC_PROBE
    for function_name, probe in hook.AFTER_TRAFFIC_PROBE.items():
        assert probe in hook.IMPLEMENTED_PROBES, f"{function_name} uses unimplemented probe {probe!r}"


@pytest.mark.parametrize("payload", ["hello", [1, 2], 123, None])
def test_a_non_dict_readiness_payload_fails_rather_than_crashing(payload):
    """A well-formed JSON scalar or list is not a readiness result --
    `result.get("ok")` would raise on it. Must be Failed, not a crash and
    not a false Succeeded."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        _stub_the_appspec(cd)
        lam.add_response("invoke", _invoke_response(payload))

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Failed"


def test_probe_catches_an_invoke_exception_and_fails_rather_than_raising():
    """invoke() itself can raise (ReadTimeoutError past the 30s config, a
    ClientError such as ResourceNotFoundException for a bad qualifier).
    _probe must not rely on an outer try/except to turn that into Failed."""

    class _ExplodingLambdaClient:
        def invoke(self, **kwargs):
            raise TimeoutError("simulated read timeout")

    result = hook._probe(FUNCTION, "73", lambda_client=_ExplodingLambdaClient())

    assert result is None


def test_before_allow_traffic_fails_when_the_invoke_itself_raises():
    """The same failure surfaced through the public before_allow_traffic
    path, not just _probe in isolation."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")

    class _ExplodingLambdaClient:
        def invoke(self, **kwargs):
            raise TimeoutError("simulated read timeout")

    with Stubber(codedeploy) as cd:
        _stub_the_appspec(cd)

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=_ExplodingLambdaClient())

    assert status == "Failed"


def test_handler_reports_failed_when_the_before_after_logic_raises():
    """An exception inside the before/after decision must still produce
    exactly one PutLifecycleEventHookExecutionStatus call, reporting
    Failed -- not propagate and leave CodeDeploy waiting an hour."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")

    class _ExplodingLambdaClient:
        def invoke(self, **kwargs):
            raise RuntimeError("boom")

    with Stubber(codedeploy) as cd:
        cd.add_response(
            "list_deployment_targets",
            {"targetIds": [FUNCTION]},
            {"deploymentId": DEPLOYMENT_ID},
        )
        cd.add_response(
            "get_deployment_target",
            {
                "deploymentTarget": {
                    "deploymentTargetType": "LambdaTarget",
                    "lambdaTarget": {
                        "lifecycleEvents": [
                            {"lifecycleEventName": "BeforeAllowTraffic", "status": "InProgress"},
                        ]
                    },
                }
            },
            {"deploymentId": DEPLOYMENT_ID, "targetId": FUNCTION},
        )
        _stub_the_appspec(cd)
        cd.add_response(
            "put_lifecycle_event_hook_execution_status",
            {"lifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            {
                "deploymentId": DEPLOYMENT_ID,
                "lifecycleEventHookExecutionId": HOOK_EXECUTION_ID,
                "status": "Failed",
            },
        )

        result = hook.handler(
            {"DeploymentId": DEPLOYMENT_ID, "LifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            None,
            codedeploy=codedeploy,
            lambda_client=_ExplodingLambdaClient(),
        )

    assert result["status"] == "Failed"
    cd.assert_no_pending_responses()


def test_handler_lets_a_failed_status_report_itself_raise():
    """If PutLifecycleEventHookExecutionStatus itself throws, that must
    propagate out of handler() rather than being swallowed -- CodeDeploy
    times the event out on a missing report rather than treating a
    reporting failure as a silent success."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client) as lam:
        cd.add_response(
            "list_deployment_targets",
            {"targetIds": [FUNCTION]},
            {"deploymentId": DEPLOYMENT_ID},
        )
        cd.add_response(
            "get_deployment_target",
            {
                "deploymentTarget": {
                    "deploymentTargetType": "LambdaTarget",
                    "lambdaTarget": {
                        "lifecycleEvents": [
                            {"lifecycleEventName": "BeforeAllowTraffic", "status": "InProgress"},
                        ]
                    },
                }
            },
            {"deploymentId": DEPLOYMENT_ID, "targetId": FUNCTION},
        )
        _stub_the_appspec(cd)
        lam.add_response("invoke", _invoke_response(READY))
        cd.add_client_error(
            "put_lifecycle_event_hook_execution_status",
            service_error_code="InvalidLifecycleEventHookExecutionStatusException",
            service_message="simulated report failure",
        )

        from botocore.exceptions import ClientError

        with pytest.raises(ClientError):
            hook.handler(
                {"DeploymentId": DEPLOYMENT_ID, "LifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
                None,
                codedeploy=codedeploy,
                lambda_client=lambda_client,
            )


def test_an_unknown_lifecycle_event_fails_closed_rather_than_defaulting_to_before(caplog):
    """current_lifecycle_event() returning None (or any value that is
    neither known lifecycle name) must not silently probe the target
    version and report Succeeded -- that would report on a hook run whose
    actual lifecycle stage was never confirmed.

    DISCRIMINATING BY CONSTRUCTION: get_deployment is wired (via a thin
    proxy, see _CodeDeploySpy below) to RETURN a deployment that WOULD
    evaluate to "Succeeded" if before_allow_traffic ran -- so a reverted
    `else` branch that falls through to before_allow_traffic would produce
    "Succeeded", not an accidental "Failed" from an unstubbed call. Plain
    Stubber can't express "this call is wired to succeed, but must never
    happen" because its queue requires calls in the exact order stubbed,
    and get_deployment / invoke must NOT be called at all on the correct
    path -- so this uses a small proxy object with a Mock for the one
    method under test (get_deployment) and asserts it was never called,
    same idea for the Lambda invoke.
    """
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")

    class _CodeDeploySpy:
        """Proxies list_deployment_targets/get_deployment_target/
        put_lifecycle_event_hook_execution_status to a real Stubber-backed
        client; get_deployment is a bare Mock, wired to return a
        deployment that WOULD lead to "Succeeded" so the assertion below
        actually discriminates."""

        def __init__(self, real):
            self._real = real
            self.get_deployment = Mock(return_value=_get_deployment_response())

        def __getattr__(self, name):
            return getattr(self._real, name)

    class _LambdaSpy:
        """invoke is a bare Mock wired to return READY -- if reached, the
        hook would evaluate this as Succeeded."""

        def __init__(self):
            self.invoke = Mock(return_value=_invoke_response(READY))

    codedeploy_spy = _CodeDeploySpy(codedeploy)
    lambda_spy = _LambdaSpy()

    with caplog.at_level("ERROR"), Stubber(codedeploy) as cd:
        cd.add_response(
            "list_deployment_targets",
            {"targetIds": [FUNCTION]},
            {"deploymentId": DEPLOYMENT_ID},
        )
        cd.add_response(
            "get_deployment_target",
            {
                "deploymentTarget": {
                    "deploymentTargetType": "LambdaTarget",
                    "lambdaTarget": {
                        "lifecycleEvents": [
                            {"lifecycleEventName": "BeforeAllowTraffic", "status": "Pending"},
                            {"lifecycleEventName": "AfterAllowTraffic", "status": "Pending"},
                        ]
                    },
                }
            },
            {"deploymentId": DEPLOYMENT_ID, "targetId": FUNCTION},
        )
        cd.add_response(
            "put_lifecycle_event_hook_execution_status",
            {"lifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            {
                "deploymentId": DEPLOYMENT_ID,
                "lifecycleEventHookExecutionId": HOOK_EXECUTION_ID,
                "status": "Failed",
            },
        )

        result = hook.handler(
            {"DeploymentId": DEPLOYMENT_ID, "LifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            None,
            codedeploy=codedeploy_spy,
            lambda_client=lambda_spy,
        )

    codedeploy_spy.get_deployment.assert_not_called()
    lambda_spy.invoke.assert_not_called()
    assert result["status"] == "Failed"
    assert any("hook.unknown_lifecycle_event" in record.message for record in caplog.records)


def test_a_payload_read_failure_fails_the_probe_rather_than_raising():
    """response["Payload"].read() is itself a network read (a
    StreamingBody) and can raise a BotoCoreError such as
    IncompleteReadError. The docstring's "None on any transport-level
    failure" must hold for a connection that dies mid-read, not just for
    invoke() raising outright."""

    class _ExplodingPayload:
        def read(self):
            raise OSError("simulated incomplete read")

    class _StubLambdaClient:
        def invoke(self, **kwargs):
            return {"StatusCode": 200, "Payload": _ExplodingPayload()}

    result = hook._probe(FUNCTION, "73", lambda_client=_StubLambdaClient())

    assert result is None


def test_the_outer_guard_reports_failed_when_codedeploy_itself_errors():
    """A client error surfacing from list_deployment_targets (or any other
    CodeDeploy call inside the try block) must still be reported as
    exactly one Failed status -- not propagate unreported and leave
    CodeDeploy to time the hook execution out after an hour.

    MUTATION CHECK (recorded in the report): deleting the outer
    try/except around this block makes this test fail with an
    unhandled ClientError, proving the guard is load-bearing rather than
    redundant with _probe's inner catches."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    lambda_client = boto3.client("lambda", region_name="us-east-1")

    with Stubber(codedeploy) as cd, Stubber(lambda_client):
        cd.add_client_error(
            "list_deployment_targets",
            service_error_code="InvalidDeploymentIdException",
            service_message="simulated CodeDeploy outage",
        )
        cd.add_response(
            "put_lifecycle_event_hook_execution_status",
            {"lifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            {
                "deploymentId": DEPLOYMENT_ID,
                "lifecycleEventHookExecutionId": HOOK_EXECUTION_ID,
                "status": "Failed",
            },
        )

        result = hook.handler(
            {"DeploymentId": DEPLOYMENT_ID, "LifecycleEventHookExecutionId": HOOK_EXECUTION_ID},
            None,
            codedeploy=codedeploy,
            lambda_client=lambda_client,
        )

    assert result["status"] == "Failed"
    cd.assert_no_pending_responses()


# ---------------------------------------------------------------------------
# The deployment-description contract (ruling P3-R2, Task 12)
# ---------------------------------------------------------------------------
#
# The description is a whitespace-separated line whose FIRST token is the SHA
# the target version must report. Before Task 12 the hook compared the WHOLE
# description to git_sha, so every description carrying human context after
# the SHA -- i.e. every rollback -- failed with a sha_mismatch naming the
# reason text. These pin the parser against the three shapes
# scripts/release.py actually emits.


def test_expected_sha_reads_a_bare_release_sha_unchanged():
    """The normal release shape: the description IS the SHA, nothing else."""
    assert hook.expected_sha(SHA) == SHA


def test_expected_sha_reads_the_sha_from_a_rollback_description():
    """`<sha> rollback <reason words>` -- the reason must not reach the
    comparison. A whole-description compare would have produced
    `sha_mismatch expected='<sha> rollback api regressed on auth'`."""
    assert hook.expected_sha(f"{SHA} rollback api regressed on auth") == SHA


def test_expected_sha_does_not_crash_on_a_break_glass_description():
    """`break-glass <reason>` runs NO hook at all -- its AppSpec carries no
    Hooks key -- so this parser only sees it if someone hand-creates such a
    deployment with hooks. It must not raise; yielding the marker makes the
    comparison fail closed, which is the correct outcome for a deployment
    whose whole point was to skip the gate."""
    assert hook.expected_sha("break-glass hook itself is wrong, cannot wait for a revert") == "break-glass"


def test_expected_sha_puts_the_marker_after_the_sha_not_before():
    """WHY THE ROLLBACK MARKER FOLLOWS THE SHA. A marker-first description
    (`rollback <sha> <reason>`) tokenises to the literal "rollback", which
    matches no git_sha, so every rollback would fail at the sha comparison.
    The hook is deliberately dumb here -- special-casing the marker would put
    release-script knowledge inside the component the release script is
    supposed to be gated by -- so scripts/release.py emits the SHA first."""
    assert hook.expected_sha(f"rollback {SHA} some reason") == "rollback"


def test_expected_sha_is_empty_for_an_empty_or_missing_description():
    """Empty stays empty so _evaluate's no_expected_sha branch (Failed, not
    skipped) keeps firing. None is the shape GetDeployment returns when a
    deployment carries no description at all."""
    assert hook.expected_sha("") == ""
    assert hook.expected_sha("   ") == ""
    assert hook.expected_sha(None) == ""


def test_before_allow_traffic_accepts_a_rollback_description(monkeypatch):
    """End to end through the hook: a rollback's multi-word description
    reaches _evaluate as the bare SHA and the deployment is allowed."""
    codedeploy = boto3.client("codedeploy", region_name="us-east-1")
    with Stubber(codedeploy) as cd:
        _stub_the_appspec(cd, description=f"{SHA} rollback api regressed on auth")
        lambda_client = Mock()
        lambda_client.invoke.return_value = _invoke_response({"ok": True, "git_sha": SHA})

        status = hook.before_allow_traffic(DEPLOYMENT_ID, codedeploy=codedeploy, lambda_client=lambda_client)

    assert status == "Succeeded"
