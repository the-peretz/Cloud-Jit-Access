"""The requester-facing text for a ``PolicyBlocked`` reason code, stdlib-only.

Split out of ``src/handlers/github_jit.py`` (Task 13) so that a module on the
Slack-ack boundary's own side -- ``src.security.submission_dispatch``, which
must reuse this exact per-reason text for a SUBMIT refusal (spec §3.4) -- does
not have to import the handlers module to get it. ``handlers/github_jit.py``
is a Slack Bolt adapter (imports ``slack_bolt``, ``slack_sdk``, and the rest
of the handler chain); a security-core module importing it just for a string
table would be a layering inversion the same shape ``cancellation_reasons.py``
(T9-R2) already fixed once for the cancellation vocabulary.

``handlers/github_jit.py`` re-exports ``policy_blocked_message`` from here so
every existing caller of ``src.handlers.github_jit.policy_blocked_message``
keeps working unchanged.
"""

from __future__ import annotations

#: Shown wherever temporary access is asked for or described.
KEEP_WORK_WARNING = (
    "Before access ends, push your work to the original repository or keep a local clone, "
    "because GitHub can delete forks of private repositories."
)

#: What each ``PolicyBlocked`` reason says to the REQUESTER, per reason.
#:
#: A MAP AND NOT ONE CATCH-ALL STRING, for the same argument that gave
#: ``requester_inactive`` its own reason code in the first place: "you no
#: longer have a directory account" and "an operator never mapped this role"
#: are different situations with different next actions, and flattening them
#: into "your request was refused" at the presentation layer would discard the
#: distinction one layer above where it was deliberately created.
#:
#: ``requester_inactive`` and ``ineligible_request`` are the two that fire on
#: an ORDINARY event -- every offboarded person with a pending request (or who
#: tries again after leaving), and every request the access rules deny --
#: so they name the cause plainly rather than hinting at it. The rest are
#: configuration errors a correctly-configured deployment never reaches, and
#: they say who can fix them.
POLICY_BLOCKED_MESSAGES = {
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
    "unknown_role": ("That GitHub role is not one this system can grant. Please pick a different role."),
    "invalid_duration": "That duration can't be used. Choose one from the list.",
    "duration_above_maximum": "That is longer than the policy allows for this role. Choose a shorter duration.",
    "ineligible_request": (
        "You are not eligible for this repository access under the current access rules. "
        "If you need it, ask an administrator to review the GitHub access rules."
    ),
}

#: The fallback, used ONLY for a reason this module has no message for. It
#: names the code so an operator reading a screenshot can still identify the
#: refusal, rather than seeing prose that could mean any of a dozen things.
POLICY_BLOCKED_FALLBACK = "This request was refused ({reason})."


#: The team words for ``PolicyBlocked`` reasons: the repository ones speak of
#: repositories, and their fallback shows the reason code.
TEAM_POLICY_BLOCKED_MESSAGES = {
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
    # Also the text of ``TeamRefused``, which reads it from here.
    "team_blocked": "This team can't be requested through the bot.",
}

#: The team fallback does not show the reason code.
TEAM_POLICY_BLOCKED_FALLBACK = "This request was refused."


def policy_blocked_message(reason: str, *, target_kind: str = "repository", maximum_hours: int | None = None) -> str:
    """The requester-facing text for one ``PolicyBlocked`` reason code."""
    if reason == "duration_above_maximum" and maximum_hours is not None:
        target = "team" if target_kind == "team" else "role"
        unit = "hour" if maximum_hours == 1 else "hours"
        return (
            f"That is longer than the policy allows for this {target}. The longest that can be requested "
            f"is {maximum_hours} {unit}. Choose a shorter duration."
        )
    if target_kind == "team":
        return TEAM_POLICY_BLOCKED_MESSAGES.get(reason, TEAM_POLICY_BLOCKED_FALLBACK)
    return POLICY_BLOCKED_MESSAGES.get(reason) or POLICY_BLOCKED_FALLBACK.format(reason=reason)
