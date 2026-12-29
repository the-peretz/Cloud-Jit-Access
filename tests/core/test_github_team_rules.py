import pytest

from src.core import policies
from src.core.policies import evaluate_ruleset, validate_ruleset
from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER, RULE_ONLY_PROVIDERS
from src.security.admin_authoring import AdminWriteRefused
from src.security.policy_authority import RULESET_KEY

# The boundary writer's moto harness. ``protected`` is a fixture, so it is imported by name.
from tests.security.test_admin_ruleset_sandbox_provider import (
    _real_get_role_policy_item,
    _write,
    protected,  # noqa: F401
)


def rule(rule_id, action, providers, *, accounts=("*",), permissions=("*",)):
    return {
        "rule_id": rule_id,
        "enabled": True,
        "action": action,
        "providers": list(providers),
        "accounts": list(accounts),
        "permissions": list(permissions),
        "principal": {"everyone": True},
    }


def decide(*rules, default="deny", provider=GITHUB_TEAM_RULE_PROVIDER, account="42", permission="member"):
    return evaluate_ruleset(
        {"rules": list(rules), "default_action": default},
        email="a@example.com",
        group_ids=set(),
        live_group_ids=set(),
        provider=provider,
        account_id=account,
        permission=permission,
    )


def test_the_type_is_rule_only():
    assert GITHUB_TEAM_RULE_PROVIDER == "github-team"
    assert GITHUB_TEAM_RULE_PROVIDER in RULE_ONLY_PROVIDERS


@pytest.mark.parametrize("providers", [["*"], ["github"]])
@pytest.mark.parametrize("action", ["allow", "require_approval"])
def test_a_rule_that_does_not_name_teams_never_opens_one(providers, action):
    assert decide(rule("r1", action, providers)).action == "deny"


def test_a_skipped_wildcard_rule_does_not_hide_a_later_team_rule():
    decision = decide(rule("wide", "allow", ["*"]), rule("teams", "require_approval", ["github-team"]))
    assert (decision.action, decision.rule_id) == ("require_approval", "teams")


@pytest.mark.parametrize("accounts", [["*"], ["42"]])
def test_a_rule_naming_teams_applies_to_all_or_listed_teams(accounts):
    assert decide(rule("r1", "allow", ["github-team"], accounts=accounts)).action == "allow"


def test_a_team_id_outside_the_list_is_denied():
    assert decide(rule("r1", "allow", ["github-team"], accounts=["7"])).action == "deny"


def test_a_wildcard_deny_still_blocks_teams():
    decision = decide(rule("stop", "deny", ["*"]), rule("teams", "allow", ["github-team"]))
    assert (decision.action, decision.rule_id) == ("deny", "stop")


def test_no_match_is_a_deny_even_when_the_default_is_allow():
    assert decide(default="allow").action == "deny"


def test_repository_requests_still_match_wildcard_rules():
    assert decide(rule("r1", "allow", ["*"]), provider="github", permission="read").action == "allow"
    assert decide(rule("r1", "allow", ["github-team"]), provider="github", permission="read").action == "deny"


ACTIONS = ["allow", "require_approval", "deny"]


def team_rule(action="allow", *, providers=("github-team",), accounts=("123",), permissions=("member",)):
    return rule("r1", action, providers, accounts=accounts, permissions=permissions)


def refused(candidate, field):
    with pytest.raises(ValueError, match=rf"^rules\[0\]\.{field}\b") as error:
        validate_ruleset("deny", [candidate])
    return str(error.value)


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("accounts", [["123"], ["123", "456"], ["*"], [" 123 "]])
@pytest.mark.parametrize("permissions", [["member"], ["*"]])
def test_valid_team_rules(action, accounts, permissions):
    validate_ruleset("deny", [team_rule(action, accounts=accounts, permissions=permissions)])


# The last two are full-width and Arabic-Indic digits, which str.isdigit() and \d both accept.
BAD_ACCOUNTS = ["abc", "0", "012", "1.5", "-1", "+1", "1_000", "team/1", "1\n2", "\uff11\uff12", "\u0661"]


@pytest.mark.parametrize("account", BAD_ACCOUNTS)
def test_bad_accounts(account):
    refused(team_rule(accounts=[account]), "accounts")
    refused(team_rule(accounts=["123", account]), "accounts")


def test_the_team_id_pattern_does_not_pass_a_trailing_newline():
    assert policies._TEAM_ACCOUNT_ID.fullmatch("123")
    assert not policies._TEAM_ACCOUNT_ID.fullmatch("123\n")


@pytest.mark.parametrize("permissions", [["admin"], ["member", "admin"], ["Member"], ["member", "member"]])
def test_bad_permissions(permissions):
    refused(team_rule(permissions=permissions), "permissions")


@pytest.mark.parametrize(
    "providers",
    [["github-team", "github"], ["aws", " github-team "], ["github-team", "azure"], ["github-team", "github-team"]],
)
def test_team_mixed_with_another_provider(providers):
    refused(team_rule(providers=providers, accounts=["not-a-number"], permissions=["admin"]), "providers")


def test_a_padded_team_provider_cannot_dodge_the_check():
    refused(team_rule(providers=[" github-team "], accounts=["not-a-number"]), "accounts")


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("action", ACTIONS)
def test_disabled_and_deny_team_rules_are_checked_too(action, enabled):
    refused({**team_rule(action, accounts=["not-a-number"]), "enabled": enabled}, "accounts")


def test_the_error_does_not_echo_the_input():
    long = "x" * 500
    assert long not in refused(team_rule(accounts=[long]), "accounts")
    assert long not in refused(team_rule(permissions=[long]), "permissions")
    assert long not in refused(team_rule(providers=["github-team", long]), "providers")


@pytest.mark.parametrize("action", ["allow", "require_approval"])
def test_a_differently_cased_provider_is_not_a_team_rule(action):
    cased = rule("r1", action, ["GitHub-Team"], accounts=["not-a-number"], permissions=["admin"])
    validate_ruleset("allow", [cased])
    assert decide(cased, default="allow", account="not-a-number", permission="admin").action == "deny"
    assert decide({**cased, "accounts": ["*"], "permissions": ["*"]}, default="allow").action == "deny"


@pytest.mark.parametrize("providers", [["*"], ["github"], ["aws"]])
def test_other_rules_are_untouched(providers):
    validate_ruleset("deny", [rule("r1", "allow", providers, accounts=["not-a-number"], permissions=["admin"])])
    validate_ruleset("deny", [rule("r1", "allow", providers, accounts=["42"]), rule("r2", "deny", ["*"])])


def stored_projection():
    return _real_get_role_policy_item("ruleset")


def test_the_console_writer_refuses_a_bad_team_rule_and_stores_nothing(protected):  # noqa: F811
    before = protected.read(RULESET_KEY)

    with pytest.raises(AdminWriteRefused) as error:
        _write(protected, [team_rule(accounts=["not-a-number"], permissions=["admin"])])

    assert str(error.value).startswith("rules[0].accounts")
    assert error.value.code == "invalid_request"
    after = protected.read(RULESET_KEY)
    assert (after.version, after.value) == (before.version, before.value)
    assert stored_projection() is None


def test_the_console_writer_stores_a_good_team_rule(protected):  # noqa: F811
    _write(protected, [team_rule()])

    for document in (protected.read(RULESET_KEY).value, stored_projection()):
        assert [stored["providers"] for stored in document["rules"]] == [["github-team"]]
