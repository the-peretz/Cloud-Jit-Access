"""The requester-facing texts for policy refusals, per request kind."""

from __future__ import annotations

import pytest
from src.github_jit.policy_messages import policy_blocked_message
from src.github_jit.target_kinds import REPOSITORY, TEAM

#: Literals captured from the tree before the team texts moved here.
REPOSITORY_TEXTS = {
    "requester_inactive": (
        "Your directory account is no longer active, so repository access cannot be "
        "requested or granted. If you believe this is wrong, ask an operator to check "
        "your account status in the identity provider."
    ),
    "duration_catalog_unconfigured": (
        "GitHub duration limits have not been configured yet, so this role cannot be "
        "requested. An operator needs to seed the GitHub duration catalog."
    ),
    "duration_catalog_invalid": (
        "The GitHub duration catalog is misconfigured, so this role cannot be requested. "
        "An operator needs to correct the seeded duration catalog."
    ),
    "unknown_role": "That GitHub role is not one this system can grant. Please pick a different role.",
    "ineligible_request": (
        "You are not eligible for this repository access under the current access rules. "
        "If you need it, ask an administrator to review the GitHub access rules."
    ),
    "invalid_duration": "That duration can't be used. Choose one from the list.",
    "duration_above_maximum": "That is longer than the policy allows for this role. Choose a shorter duration.",
    "something_new": "This request was refused (something_new).",
}

TEAM_TEXTS = {
    "requester_inactive": (
        "Your directory account is no longer active, so team membership cannot be requested or "
        "granted. If you believe this is wrong, ask an operator to check your account status in "
        "the identity provider."
    ),
    "ineligible_request": (
        "You are not eligible for membership of this team under the current access rules. "
        "If you need it, ask an administrator to review the GitHub access rules."
    ),
    "duration_catalog_unconfigured": (
        "Duration limits for GitHub teams have not been configured yet, so membership cannot be "
        "requested. An operator needs to seed the duration catalog."
    ),
    "duration_catalog_invalid": (
        "The duration catalog for GitHub teams is misconfigured, so membership cannot be "
        "requested. An operator needs to correct it."
    ),
    "unknown_role": (
        "Team membership cannot be requested just now. An operator needs to check the duration catalog for GitHub teams."
    ),
    "invalid_duration": "That duration can't be used. Choose one from the list.",
    "duration_above_maximum": "That is longer than the policy allows for this team. Choose a shorter duration.",
    "team_blocked": "This team can't be requested through the bot.",
    "invalid_target": "This request was refused.",
    "something_new": "This request was refused.",
}


@pytest.mark.parametrize(("reason", "text"), REPOSITORY_TEXTS.items())
def test_repository_texts_keep_their_exact_bytes(reason, text):
    assert policy_blocked_message(reason) == text
    assert policy_blocked_message(reason, target_kind=REPOSITORY) == text


@pytest.mark.parametrize(("reason", "text"), TEAM_TEXTS.items())
def test_team_texts(reason, text):
    assert policy_blocked_message(reason, target_kind=TEAM) == text
