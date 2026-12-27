import json
from unittest.mock import patch

import pytest

from src.core import agent_grants
from src.core.errors import PolicyViolation, ProviderDisabled
from src.core import flags, kill_switches


GOV_ACCOUNT = {"account_id": "123456789012", "cloud_provider": "aws-gov"}
GOV_REQUEST = {
    "user_email": "dev@acme.example",
    "slack_user_id": "U1",
    "provider": "aws-gov",
    "account_id": "123456789012",
    "scopes": ["s3-read"],
    "selectors": {"s3-read": ["golden-bucket"]},
    "reason": "inspect the GovCloud bucket",
}


def _set_gov_flag_state(monkeypatch, state):
    states = {
        "on": ("true", False),
        "never_enabled": ("false", False),
        "killed": ("true", True),
    }
    rollout, killed = states[state]
    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "provider.aws_gov")


@pytest.fixture(autouse=True)
def allow_rules(monkeypatch):
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", "arn:aws:lambda:us-east-1:123456789012:function:revoke")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::123456789012:role/scheduler")
    with (
        patch(
            "src.core.agent_grants.evaluate_request",
            return_value=type("Decision", (), {"action": "allow", "rule_id": "r"})(),
        ),
        patch("src.core.agent_grants.get_account", return_value=GOV_ACCOUNT),
        patch("src.core.agent_grants.create_one_shot_schedule"),
        patch("src.core.agent_grants.tombstones_service.is_grant_tombstoned", return_value=False),
    ):
        yield


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_create_agent_request_aws_gov_with_aws_scopes_succeeds(fake_dynamo, aws_gov_flag_state):
    request = agent_grants.create_agent_request(**GOV_REQUEST)
    facts = json.loads(request.request_facts_json)
    assert request.cloud_provider == "aws-gov"
    assert facts["provider"] == "aws-gov"
    policy = json.loads(facts["compiled_session_policy"])
    assert "arn:aws-us-gov:s3:::golden-bucket" in json.dumps(policy)


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_create_agent_request_refused_when_disabled_and_nothing_written(fake_dynamo, aws_gov_flag_state):
    with pytest.raises(ProviderDisabled):
        agent_grants.create_agent_request(**GOV_REQUEST)
    assert not fake_dynamo.requests
    assert not fake_dynamo.slots


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_create_agent_request_aws_gov_against_commercial_account_fails(fake_dynamo, aws_gov_flag_state):
    with patch("src.core.agent_grants.get_account", return_value={**GOV_ACCOUNT, "cloud_provider": "aws"}):
        with pytest.raises(PolicyViolation, match="belongs to provider 'aws', not 'aws-gov'"):
            agent_grants.create_agent_request(**GOV_REQUEST)


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("provider", ["aws", "aws-gov"])
def test_create_agent_request_unknown_scope_preserves_error_text(fake_dynamo, provider, aws_gov_flag_state):
    with patch(
        "src.core.agent_grants.get_account",
        return_value={"account_id": "123456789012", "cloud_provider": provider},
    ):
        with pytest.raises(PolicyViolation, match="^unknown scope: 'bogus'$"):
            agent_grants.create_agent_request(
                **{**GOV_REQUEST, "provider": provider, "scopes": ["bogus"], "selectors": {}}
            )


def test_create_agent_request_commercial_provider_against_gov_account_fails(fake_dynamo):
    with pytest.raises(PolicyViolation):
        agent_grants.create_agent_request(
            **{**GOV_REQUEST, "provider": "aws", "scopes": ["s3-read"], "selectors": {"s3-read": ["bucket"]}}
        )


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("decision", ["owner", "admin"])
def test_owner_and_admin_approve_refused_when_disabled_stays_pending(
    fake_dynamo, aws_gov_flag_state, decision, monkeypatch
):
    # Seed the pending row while the provider is enabled, then restore the
    # fixture's requested rollout/kill state before testing the approval gate.
    _set_gov_flag_state(monkeypatch, "on")
    if decision == "admin":
        with patch(
            "src.core.agent_grants.evaluate_request",
            return_value=type("Decision", (), {"action": "require_approval", "rule_id": "r"})(),
        ):
            request = agent_grants.create_agent_request(**GOV_REQUEST)
            request = agent_grants.owner_decision(request.request_id, "U1", approve=True)
        expected_status = "pending_admin_approval"
        monkeypatch.setattr(agent_grants, "get_admin_users", lambda: ["ADMIN"])
        actor = "ADMIN"
    else:
        request = agent_grants.create_agent_request(**GOV_REQUEST)
        expected_status = "pending_owner_confirmation"
        actor = "U1"

    _set_gov_flag_state(monkeypatch, aws_gov_flag_state)
    with pytest.raises(ProviderDisabled):
        if decision == "owner":
            agent_grants.owner_decision(request.request_id, actor, approve=True)
        else:
            agent_grants.admin_decision(request.request_id, actor, approve=True)
    assert fake_dynamo.requests[request.request_id].status == expected_status


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_admin_approve_aws_gov_succeeds_when_enabled(fake_dynamo, aws_gov_flag_state, monkeypatch):
    monkeypatch.setattr(agent_grants, "get_admin_users", lambda: ["ADMIN"])
    with patch(
        "src.core.agent_grants.evaluate_request",
        return_value=type("Decision", (), {"action": "require_approval", "rule_id": "r"})(),
    ):
        request = agent_grants.create_agent_request(**GOV_REQUEST)
        request = agent_grants.owner_decision(request.request_id, "U1", approve=True)
    assert request.status == "pending_admin_approval"
    approved = agent_grants.admin_decision(request.request_id, "ADMIN", approve=True)
    assert approved.status == "approved"


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize("decision", ["owner", "admin"])
def test_deny_is_allowed_when_provider_disabled(fake_dynamo, aws_gov_flag_state, decision, monkeypatch):
    # Seed a GovCloud request using the enabled state, then exercise the deny
    # path after switching only this test's real rollout/kill inputs.
    _set_gov_flag_state(monkeypatch, "on")
    if decision == "admin":
        monkeypatch.setattr(agent_grants, "get_admin_users", lambda: ["ADMIN"])
        with patch(
            "src.core.agent_grants.evaluate_request",
            return_value=type("Decision", (), {"action": "require_approval", "rule_id": "r"})(),
        ):
            request = agent_grants.create_agent_request(**GOV_REQUEST)
            request = agent_grants.owner_decision(request.request_id, "U1", approve=True)
        actor = "ADMIN"
    else:
        request = agent_grants.create_agent_request(**GOV_REQUEST)
        actor = "U1"
    _set_gov_flag_state(monkeypatch, aws_gov_flag_state)
    denied = (
        agent_grants.owner_decision(request.request_id, actor, approve=False)
        if decision == "owner"
        else agent_grants.admin_decision(request.request_id, actor, approve=False)
    )
    assert denied.status == "denied"
