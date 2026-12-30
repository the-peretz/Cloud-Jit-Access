"""The cancellation-reason vocabulary, stdlib-only.

Split out of ``authority.py`` (T9-R2 review finding) so that pure modules
which only need the vocabulary -- ``decision_status.py`` today, followup
nudge closures later -- do not have to import ``authority.py``'s heavy chain
(``authority_store``, ``policy``, ``signing``) just to see this one
``frozenset``. ``authority.py`` re-exports ``CANCELLATION_REASONS`` from
here so every existing caller of ``src.github_jit.authority.
CANCELLATION_REASONS`` keeps working unchanged.
"""

from __future__ import annotations

CANCELLATION_REASONS = frozenset(
    {
        "denied",
        "withdrawn",
        "manual_revoke",
        "reevaluation_denied",
        "routing_tightened",
        "ineligible_request",
        "requester_inactive",
        "duration_invalid",
        "confirmation_expired",
        "approval_expired",
        "dispatch_expired",
        "dispatch_exhausted",
        "granting_paused",
        "cleanup_behind",
        "grant_failed",
    }
)
