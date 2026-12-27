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
    "ineligible_request": (
        "You are not eligible for this repository access under the current access rules. "
        "If you need it, ask an administrator to review the GitHub access rules."
    ),
}

#: The fallback, used ONLY for a reason this module has no message for. It
#: names the code so an operator reading a screenshot can still identify the
#: refusal, rather than seeing prose that could mean any of a dozen things.
POLICY_BLOCKED_FALLBACK = "This request was refused ({reason})."


def policy_blocked_message(reason: str) -> str:
    """The requester-facing text for one ``PolicyBlocked`` reason code."""
    return POLICY_BLOCKED_MESSAGES.get(reason) or POLICY_BLOCKED_FALLBACK.format(reason=reason)
