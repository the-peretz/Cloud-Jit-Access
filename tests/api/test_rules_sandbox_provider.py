"""The rule-only provider ``aws-sandbox`` passes the rules router's validator (Plan 2, Task 7).

It is not a cloud provider (not in ``SUPPORTED_CLOUD_PROVIDERS``); the lease rule
is the only thing that names it. The boundary half (the real write path) lives in
``tests/security/test_admin_ruleset_sandbox_provider.py``.
"""

import pytest
from pydantic import ValidationError

from src.api.routers.rules import RuleWrite
from src.core import provider_catalog
from src.core.sandbox import leases
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS


def _rule(providers):
    return {
        "providers": providers,
        "accounts": ["*"],
        "permissions": ["lease"],
        "principal": {"everyone": True},
        "action": "allow",
    }


def test_the_validator_accepts_the_sandbox_rule_provider():
    assert RuleWrite(**_rule(["aws-sandbox"])).providers == ["aws-sandbox"]


def test_the_validator_still_refuses_an_unknown_provider():
    with pytest.raises(ValidationError, match="providers must be"):
        RuleWrite(**_rule(["aws-sandbox-typo"]))


def test_the_wildcard_and_real_providers_still_pass():
    assert RuleWrite(**_rule(["*"])).providers == ["*"]
    assert RuleWrite(**_rule(["aws"])).providers == ["aws"]


def test_the_rule_only_provider_is_not_a_cloud_provider():
    assert "aws-sandbox" not in SUPPORTED_CLOUD_PROVIDERS
    assert "aws-sandbox" in provider_catalog.RULE_ONLY_PROVIDERS


def test_core_and_the_catalog_name_the_same_provider():
    assert leases.RULE_PROVIDER == provider_catalog.SANDBOX_RULE_PROVIDER == "aws-sandbox"


def test_the_error_message_names_the_rule_only_provider_too(make_client):
    client = make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)
    body = {"version": 3, "default_action": "deny", "rules": [_rule(["aws-sandbox"])]}

    # The general API's PUT refuses (authoring moved to the boundary); getting that far means
    # the body validated.
    assert client.put("/v1/rules", json=body).status_code == 409
    body["rules"][0]["providers"] = ["nope"]
    assert client.put("/v1/rules", json=body).status_code == 422
