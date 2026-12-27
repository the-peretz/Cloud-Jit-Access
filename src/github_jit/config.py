"""Validated GitHub JIT configuration -- the plan's "initial controls" as a
typed, checked object rather than scattered literals.

Every field is a positive int (bools rejected -- ``bool`` is an ``int``
subclass in Python; see ``src/core/workflows.py::_sort_key`` for the same
house pattern). The one non-independent field is
``ambiguous_call_quarantine_seconds``: the plan requires it be "at least 120
seconds AND strictly greater than configured worker timeout plus network
timeout and clock allowance" -- a validated RELATIONSHIP, not a standalone
constant, so a future edit that raises ``worker_timeout_seconds`` without
raising the quarantine fails construction instead of silently under-
quarantining an ambiguous write.
"""

from __future__ import annotations

import dataclasses

from src.security.store import DEFAULT_LEASE_SECONDS

#: Plan: "ambiguous-call quarantine at least 120 seconds".
_QUARANTINE_ABSOLUTE_FLOOR_SECONDS = 120


def _require_positive_int(value: int, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{field_name} must be an int, got {type(value).__name__}")  # noqa: TRY004 -- ValueError kept uniform across this model's construction-time validation
    if value <= 0:
        raise ValueError(f"{field_name} must be positive, got {value}")


@dataclasses.dataclass(frozen=True, kw_only=True)
class GitHubJitConfig:
    """``kw_only=True`` (not just a style choice): the five plan-named
    fields below carry the plan's literal defaults, so construction sites
    across Task 4+ do not need to restate them -- only
    ``clock_allowance_seconds`` and ``ambiguous_call_quarantine_seconds``
    are required (neither has a plan-given default; quarantine depends on
    clock_allowance so it cannot default independently). Keyword-only
    avoids having to reorder required-before-defaulted fields, and matches
    how every call site in this codebase already constructs config objects
    by keyword.
    """

    #: Plan: "catalog/identity sync every 300 seconds".
    catalog_sync_interval_seconds: int = 300
    #: Plan: "cached picker data maximum age 600 seconds".
    picker_cache_max_age_seconds: int = 600
    #: Plan: "execution authorization TTL 120 seconds".
    execution_authorization_ttl_seconds: int = 120
    #: Plan: "GitHub HTTP timeout 5 seconds".
    github_http_timeout_seconds: int = 5
    #: Plan: "worker timeout 30 seconds".
    worker_timeout_seconds: int = 30
    #: Not named with an exact value in the plan; the quarantine relationship
    #: below requires an explicit clock-skew allowance as one of its terms,
    #: so this is a first-class REQUIRED input (no default) rather than an
    #: inline literal folded into the relationship check.
    clock_allowance_seconds: int
    #: Plan: "ambiguous-call quarantine at least 120s AND strictly greater
    #: than worker timeout + network timeout + clock allowance" -- validated
    #: against the other fields in __post_init__ as TWO separate conditions,
    #: not just against the absolute floor. REQUIRED: it depends on
    #: clock_allowance_seconds, so it cannot have an independent default.
    ambiguous_call_quarantine_seconds: int
    #: Task 5 contract pt10. How long a worker's claim on one delivery in the
    #: evidence replay store stays exclusively its own. Defaults to the
    #: store's own constant so the two cannot drift, and is validated below
    #: to STRICTLY exceed worker_timeout_seconds: a lease that expires while
    #: the worker holding it is still running lets a successor take the claim
    #: over mid-flight, so the same decision gets authorized twice -- the
    #: exact failure the replay store exists to prevent.
    evidence_lease_seconds: int = DEFAULT_LEASE_SECONDS
    catalog_retained_generations: int = 3

    def __post_init__(self) -> None:
        for field_name in (
            "catalog_sync_interval_seconds",
            "picker_cache_max_age_seconds",
            "execution_authorization_ttl_seconds",
            "github_http_timeout_seconds",
            "worker_timeout_seconds",
            "clock_allowance_seconds",
            "ambiguous_call_quarantine_seconds",
            "evidence_lease_seconds",
            "catalog_retained_generations",
        ):
            _require_positive_int(getattr(self, field_name), f"GitHubJitConfig.{field_name}")
        if self.catalog_retained_generations < 2:
            raise ValueError(
                f"catalog_retained_generations ({self.catalog_retained_generations}) must be at least 2 "
                "-- CURRENT plus at least one superseded generation must always survive a publish"
            )

        component_sum = self.worker_timeout_seconds + self.github_http_timeout_seconds + self.clock_allowance_seconds
        # Two SEPARATE conditions per the plan's literal wording ("at least
        # 120 AND strictly greater than the sum") -- not
        # `<= max(floor, sum)`, which incorrectly rejects quarantine=120
        # when the component sum is small (e.g. 65). At quarantine=120 with
        # sum=65: 120 >= 120 passes, and 120 > 65 passes -- both hold, so
        # 120 must be ACCEPTED.
        if self.ambiguous_call_quarantine_seconds < _QUARANTINE_ABSOLUTE_FLOOR_SECONDS:
            raise ValueError(
                f"ambiguous_call_quarantine_seconds ({self.ambiguous_call_quarantine_seconds}) "
                f"must be at least {_QUARANTINE_ABSOLUTE_FLOOR_SECONDS}"
            )
        if self.ambiguous_call_quarantine_seconds <= component_sum:
            raise ValueError(
                "ambiguous_call_quarantine_seconds "
                f"({self.ambiguous_call_quarantine_seconds}) must be strictly greater than "
                f"worker_timeout_seconds ({self.worker_timeout_seconds}) + github_http_timeout_seconds "
                f"({self.github_http_timeout_seconds}) + clock_allowance_seconds "
                f"({self.clock_allowance_seconds}) = {component_sum}"
            )
        if self.evidence_lease_seconds <= self.worker_timeout_seconds:
            raise ValueError(
                f"evidence_lease_seconds ({self.evidence_lease_seconds}) must be strictly greater "
                f"than worker_timeout_seconds ({self.worker_timeout_seconds})"
            )
