"""Pure identity helpers for the web-origin self-approval guard (R2).

Stdlib only -- no import of ``src.*`` beyond this module. Imported by BOTH the
boundary (``src.security.decision_dispatch.ApproverPolicy``) and the private
authority Lambda (``src.app_github_authority``), so it must stay a lean leaf:
``CLAUDE.md``'s import-closure gotcha means a heavier import here would fail
``tests/terraform``'s transitive env pins for the authority, which scans that
worker's whole first-party import closure.

A web-origin intent's requester email is
compared, case- and whitespace-insensitively, against the approver's email
resolved from Slack. Nothing here calls Slack or AWS -- this module only
shapes the strings both call sites compare.
"""

from __future__ import annotations

#: The prefix `create_from_web_boundary` (and its dead web seam) mints for a
#: web-origin `GrantIntent.actor_id`. `web:` is the ONLY non-Slack actor id
#: shape the codebase produces today (`GrantIntent` requires
#: `actor_id == identity.actor_id`, and both resolvers -- Slack modal and
#: web -- produce either a bare Slack user id or this prefixed form).
WEB_ACTOR_PREFIX = "web:"

#: The prefix both production identity resolvers write into
#: `VerifiedGitHubIdentity.evidence_ref` (`"saml:<email>"`).
SAML_EVIDENCE_PREFIX = "saml:"


def norm_email(value: str | None) -> str:
    """Normalise an email for comparison: strip whitespace, casefold.

    Deliberately does NOT strip `+tags` or dots -- rewriting addresses is out
    of scope, and doing so risks false matches across different people. A
    `None` or non-string input normalises to `""`, so callers can compare
    without a separate None-check.
    """
    if not isinstance(value, str):
        return ""
    return value.strip().casefold()


def is_web_actor(actor_id: str | None) -> bool:
    """Whether `actor_id` is the web-origin shape (`"web:<email>"`)."""
    return isinstance(actor_id, str) and actor_id.startswith(WEB_ACTOR_PREFIX)


def requester_emails(intent, evaluation: dict | None = None) -> frozenset[str]:
    """Every normalised email this intent's requester is known by.

    The union of:
      * `intent.actor_id`'s email, when it is web-origin (`"web:<email>"`);
      * `intent.identity.evidence_ref`'s email, when it is `"saml:<email>"`
        (a non-`saml:` evidence_ref is ignored -- its format is not
        guaranteed elsewhere, per `authority.py`'s own docstring);
      * `evaluation["requester_email"]`, when `evaluation` is given and that
        key is present -- the real corporate email `create_request` resolved
        (2026-09-27 fix), which is the most authoritative source at the
        authority.

    Blanks are dropped after normalising, so an intent with no resolvable
    email at all yields an EMPTY frozenset -- for example a `web:` actor
    whose email is blank after stripping, paired with a non-`saml:`
    evidence_ref (a `jumpcloud:` scheme, say). This function stays PURE and
    does not decide what an empty result means: `x in frozenset()` is
    `False`, so a caller that only membership-tests this result would treat
    "no known email" the same as "no match" -- i.e. it would ALLOW. Both of
    this module's callers (`ApproverPolicy.verify_not_requester` in
    `decision_dispatch.py`, and the authority's step-3 re-check in
    `app_github_authority.py`) check for an empty result EXPLICITLY, before
    ever doing a membership test, and refuse (`requester_unverified` /
    `approver_unverified` respectively) rather than allow. Any FUTURE caller
    of this function must do the same -- an empty result is not a "no
    match" signal, it is "cannot verify at all".

    Reachable at the BOUNDARY without any special construction: `intent`
    alone (no `evaluation` row) can already have a blank `web:` actor_id and
    a non-`saml:` evidence_ref -- `create_request`'s own guards
    (`RequesterIdentityInconsistent`) only run at CREATION time and do not
    retroactively protect every later reader of a `GrantIntent` a test
    double, a future caller, or a data-repair script might construct
    directly.
    """
    candidates: list[str] = []
    actor_id = getattr(intent, "actor_id", None)
    if is_web_actor(actor_id):
        candidates.append(actor_id[len(WEB_ACTOR_PREFIX) :])

    identity = getattr(intent, "identity", None)
    evidence_ref = getattr(identity, "evidence_ref", None)
    if isinstance(evidence_ref, str) and evidence_ref.startswith(SAML_EVIDENCE_PREFIX):
        candidates.append(evidence_ref[len(SAML_EVIDENCE_PREFIX) :])

    if evaluation:
        candidates.append(evaluation.get("requester_email") or "")

    return frozenset(norm_email(candidate) for candidate in candidates if norm_email(candidate))
