"""Provider DELETE calls route to the revoke Lambda (2026-09-01 minimal
public-exposure reduction, spec step 3). The revoke Lambda already holds
provider delete authority, the provider secrets and the org-role assumption,
so spec 3.1 assigns "provider delete" to it rather than to a third worker.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src import app_revoke
from src.core.flags import env_var_name
from src.services import grant_execution


def _request():
    return SimpleNamespace(
        request_id="req-1",
        status="approved",
        cloud_provider="tencent",
        user_email="user@example.com",
        account_id="900000001004",
        permission="ReadOnly",
        provider_principal_id="pid-1",
        provider_permission_id="perm-1",
    )


def test_revoke_seam_is_off_when_the_env_var_is_absent(monkeypatch):
    monkeypatch.delenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, raising=False)
    monkeypatch.delenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), raising=False)

    assert grant_execution.revoke_worker_enabled() is False


def test_revoke_goes_direct_when_the_seam_is_off(monkeypatch):
    monkeypatch.delenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, raising=False)
    monkeypatch.delenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), raising=False)
    calls = []

    def _revoke(email, account_id, permission, **kwargs):
        calls.append((email, account_id, permission, kwargs))
        return {"success": True, "error": None}

    result = grant_execution.execute_revoke_role(
        SimpleNamespace(revoke_role=_revoke), _request(), {"provider_principal_id": "pid-1"}
    )

    assert result == {"success": True, "error": None}
    assert calls == [("user@example.com", "900000001004", "ReadOnly", {"provider_principal_id": "pid-1"})]


def test_the_function_name_alone_does_not_enable_the_seam(monkeypatch):
    """Regression pin: REVOKE_LAMBDA_NAME is already set on the api Lambda
    TODAY for scim_deprovision's unrelated enqueue (api_v1.tf), and
    core.grants.revoke runs on that same Lambda. If the function name alone
    enabled this seam, it would go live in production the instant this code
    deploys -- not stay dark until a separate flag is added, as every other
    seam in this module documents."""
    monkeypatch.setenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-revoke")
    monkeypatch.delenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), raising=False)

    assert grant_execution.revoke_worker_enabled() is False


def test_the_flag_set_to_false_does_not_enable_the_seam(monkeypatch):
    monkeypatch.setenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-revoke")
    monkeypatch.setenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), "false")

    assert grant_execution.revoke_worker_enabled() is False


def test_the_flag_set_to_blank_does_not_enable_the_seam(monkeypatch):
    monkeypatch.setenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-revoke")
    monkeypatch.setenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), "  ")

    assert grant_execution.revoke_worker_enabled() is False


def test_revoke_goes_through_the_worker_when_the_seam_is_on(monkeypatch):
    monkeypatch.setenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-revoke")
    monkeypatch.setenv(env_var_name(grant_execution.REVOKE_WORKER_FLAG), "true")

    def _must_not_run(*args, **kwargs):
        raise AssertionError("the direct provider call must not run when the seam is on")

    with patch(
        "src.services.grant_execution._invoke_revoke_worker", return_value={"success": True, "error": None}
    ) as invoke:
        result = grant_execution.execute_revoke_role(SimpleNamespace(revoke_role=_must_not_run), _request(), {})

    assert result == {"success": True, "error": None}
    invoke.assert_called_once_with("req-1")


def test_invoke_revoke_worker_names_the_live_qualifier(monkeypatch):
    """Review finding I0 (Task 7 fix round 1, ruling P3-R20). revoke now has a
    `live` alias (lambda.tf's aws_lambda_alias.revoke_live), but
    REVOKE_LAMBDA_NAME on both main and api still names the BARE function --
    only a resource reference changed, not the string's shape (it can't carry
    ":live" itself: scim_deprovision.py's invoke of this same variable sends
    its own separate Qualifier=, and "name:live" + Qualifier="live" is
    rejected by the Lambda API). So _invoke_revoke_worker must supply
    Qualifier="live" itself, the same way scim_deprovision does for its own
    call, or a manual/API-driven revoke lands on $LATEST -- un-canaried and
    outside CodeDeploy's rollback, exactly the case Task 6 solved for
    grant-worker (by a different mechanism, embedding ":live" in THAT env
    var's value -- not applicable here because REVOKE_LAMBDA_NAME has a
    second consumer that supplies its own Qualifier)."""
    monkeypatch.setenv(grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-revoke")
    client = MagicMock()
    body = {"StatusCode": 200, "Payload": MagicMock()}
    body["Payload"].read.return_value = json.dumps({"result": {"success": True, "error": None}}).encode("utf-8")
    client.invoke.return_value = body

    with patch("src.services.grant_execution.boto3.client", return_value=client):
        result = grant_execution._invoke_revoke_worker("req-1")

    assert result == {"success": True, "error": None}
    kwargs = client.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access-bot-revoke"
    assert kwargs["Qualifier"] == "live"
    assert kwargs["Qualifier"] == grant_execution.REVOKE_INVOKE_QUALIFIER


def test_scim_deprovision_path_is_unaffected_by_the_new_qualifier_constant(monkeypatch):
    """Regression pin for I0's fix: REVOKE_LAMBDA_NAME's OTHER consumer
    (src/services/scim_deprovision.py) sends its own
    Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live") independently,
    and must keep doing so untouched -- REVOKE_INVOKE_QUALIFIER is a NEW,
    separate constant scoped to grant_execution._invoke_revoke_worker only,
    never read by scim_deprovision. This asserts scim_deprovision's own
    invoke call still carries ITS qualifier convention, unaffected by the
    grant_execution change."""
    from src.services import scim_deprovision

    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
    monkeypatch.delenv("SELF_INVOKE_QUALIFIER", raising=False)
    client = MagicMock()
    client.invoke.return_value = {"StatusCode": 202}

    with patch("src.services.scim_deprovision.boto3.client", return_value=client):
        scim_deprovision.enqueue_scim_deprovision("scim-1", reason="deactivated")

    kwargs = client.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access-bot-revoke"
    # Unset SELF_INVOKE_QUALIFIER falls back to the code default "live" --
    # unrelated to and unaffected by grant_execution.REVOKE_INVOKE_QUALIFIER.
    assert kwargs["Qualifier"] == "live"
    assert kwargs["InvocationType"] == "Event"


def test_the_revoke_lambda_dispatches_the_provider_revoke_action():
    """The payload carries NO account_id, so the branch must sit before
    app_revoke's unconditional event["account_id"] read -- a branch any later
    would KeyError before it was reached (same reason scim_deprovision and
    agent_confirmation_timeout sit where they do)."""
    with patch("src.app_revoke.process_provider_revoke", return_value={"success": True, "error": None}) as handler:
        response = app_revoke.lambda_handler({"action": "provider_revoke", "request_id": "req-1"}, None)

    handler.assert_called_once_with("req-1", deadline_ms=None)
    assert response == {"statusCode": 200, "result": {"success": True, "error": None}}


def test_the_revoke_lambda_refuses_a_provider_revoke_with_no_request_id():
    response = app_revoke.lambda_handler({"action": "provider_revoke"}, None)

    assert response == {"statusCode": 400, "error_code": "bad_request"}
