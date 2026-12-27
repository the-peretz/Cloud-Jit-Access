"""``github`` as a first-class provider name -- SITE BY SITE, with a DIRECTION.

Adding a provider to this platform is not one edit. It is eight, and they do
NOT all want the same answer. The temptation is to extend
``SUPPORTED_CLOUD_PROVIDERS`` and declare victory; that is precisely the shape
of change this file exists to refuse, because three of the sites must keep
REJECTING ``github`` even after it becomes a supported provider name.

THE DIRECTIONS, and why each is what it is:

* ACCEPT -- ``api/routers/rules.py`` (the rule writer), ``core/workflows.py``
  (workflow condition validation), ``api/routers/workflows.py`` (its API
  model), ``api/routers/accounts.py`` (the picker filter). Without the FIRST
  of these the feature is dead on arrival: design section 2 requires "explicit
  GitHub selectors" in the ruleset, and the API is the only way to author one.
  Task 2's live inventory shows ``rules_reaching_github: []`` -- every GitHub
  role evaluates deny by ``default_action`` with ``rule_id: null`` -- and no
  administrator can change that while the writer refuses the provider name.

* REJECT, with a GitHub-specific reason -- ``core/agent_grants.py`` (agent
  session credentials) and ``api/mcp_tools.py`` (the MCP request path). The
  spec's exclusion list names "agent credentials" outright, and there is no
  such thing as a GitHub session credential to mint. An MCP ``request_access``
  for github would create a public request row that only the AWS/Tencent/
  Alicloud execution path consumes -- an orphan at best.

* FAIL CLOSED WITHOUT REACHING GITHUB -- ``services/revocation.py``. It
  validates an ``available_roles`` catalog that no github row has and no
  github row will ever have (GitHub revocation is its own worker, Task 18).
  This test pins that a github account cannot slip through it, so that the
  moment someone hand-writes a github row into the accounts table the AWS
  revocation path still refuses to schedule against it.

* SYNC -- ``accounts.py``'s hand-maintained ``SUPPORTED_PROVIDERS`` tuple is
  deliberately separate from the frozenset (that module documents why: a
  frozenset has no stable iteration order and its fan-out order is
  load-bearing). "Deliberately separate" is exactly the shape that goes stale,
  so the pin below is what keeps the two honest.
"""

from __future__ import annotations

import pytest

from src.api.routers.accounts import SUPPORTED_PROVIDERS
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS


class TestTheProviderRegistry:
    def test_github_is_a_supported_provider_name(self):
        assert "github" in SUPPORTED_CLOUD_PROVIDERS

    def test_the_hand_maintained_tuple_stays_in_sync_with_the_frozenset(self):
        """The extend-the-frozenset fix silently misses ``accounts.py``.

        Asserts SET equality, not just membership: a provider removed from the
        tuple but left in the frozenset is the same bug in the other
        direction, and would make ``GET /v1/accounts`` with no filter silently
        stop fanning out to it while still accepting it as an explicit
        filter.
        """
        assert set(SUPPORTED_PROVIDERS) == set(SUPPORTED_CLOUD_PROVIDERS)

    def test_the_tuple_is_ordered_so_the_fan_out_is_deterministic(self):
        assert isinstance(SUPPORTED_PROVIDERS, tuple)
        assert len(SUPPORTED_PROVIDERS) == len(set(SUPPORTED_PROVIDERS))


class TestTheRuleWriterAcceptsGithub:
    """THE BLOCKER THAT MATTERS MOST. Without this the ruleset can never
    express a GitHub selector, so every GitHub request denies by default
    forever and no administrator can fix it through any supported door."""

    def test_a_github_rule_validates(self):
        from src.api.routers.rules import RuleWrite

        rule = RuleWrite(
            rule_id="r_github_read",
            providers=["github"],
            accounts=["R_kgDOAbCdEf"],
            permissions=["read"],
            principal={"everyone": True},
            action="allow",
        )
        assert rule.providers == ["github"]
        assert rule.accounts == ["R_kgDOAbCdEf"]

    def test_an_unknown_provider_is_still_refused(self):
        """The acceptance above must not have been achieved by deleting the
        check. A rule writer that accepts every string is not a validator."""
        from pydantic import ValidationError

        from src.api.routers.rules import RuleWrite

        with pytest.raises(ValidationError):
            RuleWrite(
                rule_id="r_nope",
                providers=["gitlab"],
                accounts=["*"],
                permissions=["read"],
                principal={"everyone": True},
                action="allow",
            )


class TestWorkflowConditionsAcceptGithub:
    def test_core_workflow_validation_accepts_a_github_condition(self):
        from src.core.workflows import _validate_conditions

        validated = _validate_conditions({"providers_in": ["github"]})
        assert validated["providers_in"] == ["github"]

    def test_core_workflow_validation_still_refuses_an_unknown_provider(self):
        from src.core.workflows import _validate_conditions

        with pytest.raises(ValueError):
            _validate_conditions({"providers_in": ["gitlab"]})

    def test_the_workflow_api_model_accepts_a_github_condition(self):
        from src.api.routers.workflows import WorkflowConditions

        conditions = WorkflowConditions(providers_in=["github"])
        assert conditions.providers_in == ["github"]

    def test_the_workflow_api_model_still_refuses_an_unknown_provider(self):
        from pydantic import ValidationError

        from src.api.routers.workflows import WorkflowConditions

        with pytest.raises(ValidationError):
            WorkflowConditions(providers_in=["gitlab"])


class TestTheAgentPathRejectsGithub:
    """Spec section 1 excludes agent credentials. ``github`` being a valid
    provider NAME must not make it a valid agent-session provider."""

    def test_an_agent_session_cannot_name_github(self):
        from src.core.agent_grants import PolicyViolation, _validate_provider_for_account

        with pytest.raises(PolicyViolation) as excinfo:
            _validate_provider_for_account("github", {"cloud_provider": "github", "account_id": "R_kgDOAbCdEf"})
        assert "github" in str(excinfo.value).lower()

    def test_the_rejection_is_not_merely_the_provider_mismatch_check(self):
        """A github account row whose ``cloud_provider`` AGREES with the
        request still must not pass. Without a dedicated exclusion the
        mismatch check above would pass it, and only the unsupported-provider
        check would remain -- which extending the frozenset just removed."""
        from src.core.agent_grants import PolicyViolation, _validate_provider_for_account

        with pytest.raises(PolicyViolation):
            _validate_provider_for_account("github", {"cloud_provider": "github", "account_id": "R_1"})

    def test_aws_still_passes(self):
        from src.core.agent_grants import _validate_provider_for_account

        _validate_provider_for_account("aws", {"cloud_provider": "aws", "account_id": "123456789012"})


class TestTheMcpRequestPathRejectsGithub:
    def test_mcp_refuses_a_github_provider(self):
        from src.api.mcp_tools import ToolError, _validated_provider

        with pytest.raises(ToolError) as excinfo:
            _validated_provider("github")
        assert "github" in str(excinfo.value).lower()

    def test_mcp_still_accepts_aws(self):
        from src.api.mcp_tools import _validated_provider

        assert _validated_provider("aws") == "aws"


class TestAwsRevocationNeverReachesGithub:
    """``validate_account_role_catalog`` is the AWS/Tencent/Alicloud expiry
    path. GitHub has its own revoke worker; this function must never
    successfully validate a github account, even now that the provider name
    is supported."""

    def test_a_github_account_is_refused_by_the_shared_role_catalog_validator(self):
        from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

        account = {
            "account_id": "R_kgDOAbCdEf",
            "cloud_provider": "github",
            # A catalog deliberately shaped so that ONLY a github-specific
            # refusal can reject it: non-empty, well-formed, time-limited.
            # If the only thing standing between github and the AWS expiry
            # path were `missing_roles`, a hand-written row like this one
            # would sail straight through.
            "available_roles": [{"name": "admin", "time_limited": True, "duration_hours": 12}],
        }
        with pytest.raises(RoleCatalogValidationError) as excinfo:
            validate_account_role_catalog(account, "github")
        assert excinfo.value.code == "unsupported_provider"

    def test_an_aws_account_still_validates(self):
        from src.services.revocation import validate_account_role_catalog

        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}],
        }
        roles = validate_account_role_catalog(account, "aws")
        assert roles[0]["name"] == "ReadOnly"


class TestThePermissionVocabulary:
    """GitHub's five roles are a CLOSED set fixed in code, not a config-table
    read. Every other provider's vocabulary lives in ``CloudAccess-Config``,
    which the general API can write -- a rule naming a permission an attacker
    can redefine is not a constraint (Task 8's own framing). GitHub has no
    reason to inherit that: its roles are defined by GitHub, cannot be
    extended by this deployment, and custom repository roles are out of
    scope."""

    def test_github_permission_names_are_the_five_github_roles(self):
        from src.github_jit.models import ROLE_ORDER

        from src.core.config import configured_permission_names

        assert configured_permission_names("github") == set(ROLE_ORDER)

    def test_the_github_vocabulary_does_not_consult_the_public_config_table(self):
        """Mutation guard: if this were served by ``_PERMISSION_CONFIG_KEYS``
        plus a config read, a config table returning something else would
        change the answer. It must not."""
        from unittest.mock import patch

        from src.github_jit.models import ROLE_ORDER

        from src.core.config import configured_permission_names

        with patch("src.core.config.get_config_value", return_value={"owner": "x"}) as read:
            assert configured_permission_names("github") == set(ROLE_ORDER)
        assert read.call_count == 0, "the github vocabulary must not depend on a writable config row"
