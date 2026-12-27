"""Tests for src/github_jit/config.py -- the "initial controls" from the
implementation plan, as validated configuration rather than scattered
literals.

The discriminating tests below all assert the RELATIONSHIP between
quarantine and (worker_timeout + network_timeout + clock_allowance), not
just quarantine's own floor -- a future edit that lowers quarantine while
raising worker_timeout must fail loudly even if quarantine alone still looks
reasonable (>= 120).
"""

from __future__ import annotations

import pytest
from src.github_jit.config import GitHubJitConfig


def _config(**overrides) -> GitHubJitConfig:
    # Only the two fields with NO plan-given default are restated here
    # (clock_allowance_seconds has no plan value at all; quarantine depends
    # on clock_allowance so it cannot have an independent default either).
    # The other five fields must come from GitHubJitConfig's own defaults --
    # restating them here would be exactly the literal-scattering the
    # config module exists to prevent.
    defaults = {
        "clock_allowance_seconds": 30,
        "ambiguous_call_quarantine_seconds": 200,  # comfortably above both the 120 floor and the default component sum
    }
    defaults.update(overrides)
    return GitHubJitConfig(**defaults)


def test_default_shaped_config_is_valid():
    # Constructed from ONLY the two required fields -- proves the other five
    # plan-named fields have real dataclass defaults, not just doc comments.
    config = GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)
    assert config.catalog_sync_interval_seconds == 300
    assert config.picker_cache_max_age_seconds == 600
    assert config.execution_authorization_ttl_seconds == 120
    assert config.github_http_timeout_seconds == 5
    assert config.worker_timeout_seconds == 30


def test_quarantine_below_absolute_floor_rejected():
    with pytest.raises(ValueError, match="quarantine"):
        _config(
            worker_timeout_seconds=5,
            github_http_timeout_seconds=1,
            clock_allowance_seconds=1,
            ambiguous_call_quarantine_seconds=119,
        )


def test_quarantine_at_absolute_floor_with_small_components_is_accepted():
    """Off-by-one fix: the plan's rule is TWO separate conditions --
    quarantine >= 120 AND quarantine > component_sum -- not
    quarantine > max(120, component_sum). At exactly 120 with a small
    component sum (65), both conditions hold: 120 >= 120, and 120 > 65.
    A prior version of this test asserted quarantine=120 was REJECTED here,
    which encoded the off-by-one bug (`<= max(120, sum)` instead of the
    correct two-part rule) rather than testing the plan's actual wording."""
    config = _config(
        worker_timeout_seconds=30,
        github_http_timeout_seconds=5,
        clock_allowance_seconds=30,
        ambiguous_call_quarantine_seconds=120,
    )
    assert config.ambiguous_call_quarantine_seconds == 120


def test_quarantine_at_absolute_floor_equal_to_component_sum_is_rejected():
    # New boundary introduced by the off-by-one fix: quarantine=120 must
    # still fail when component_sum is ALSO 120 -- the floor alone is not
    # sufficient once the sum catches up to it.
    with pytest.raises(ValueError, match="quarantine"):
        _config(
            worker_timeout_seconds=60,
            github_http_timeout_seconds=30,
            clock_allowance_seconds=30,
            ambiguous_call_quarantine_seconds=120,
        )


def test_quarantine_must_be_strictly_greater_than_component_sum_even_above_120():
    """The discriminating case from the brief: raising worker_timeout can
    push the required sum above the 120s floor. quarantine=150 with
    worker_timeout=200 must fail even though 150 >= 120, because
    150 is not > (200 + network + clock)."""
    with pytest.raises(ValueError, match="quarantine"):
        _config(
            worker_timeout_seconds=200,
            github_http_timeout_seconds=5,
            clock_allowance_seconds=30,
            ambiguous_call_quarantine_seconds=150,
        )


def test_quarantine_equal_to_component_sum_is_rejected_not_strictly_greater():
    total = 30 + 5 + 30
    with pytest.raises(ValueError, match="quarantine"):
        _config(
            worker_timeout_seconds=30,
            github_http_timeout_seconds=5,
            clock_allowance_seconds=30,
            ambiguous_call_quarantine_seconds=total,
        )


def test_quarantine_one_second_above_component_sum_and_above_floor_is_accepted():
    total = 30 + 5 + 30
    quarantine = max(120, total) + 1
    config = _config(
        worker_timeout_seconds=30,
        github_http_timeout_seconds=5,
        clock_allowance_seconds=30,
        ambiguous_call_quarantine_seconds=quarantine,
    )
    assert config.ambiguous_call_quarantine_seconds == quarantine


@pytest.mark.parametrize(
    "field",
    [
        "catalog_sync_interval_seconds",
        "picker_cache_max_age_seconds",
        "execution_authorization_ttl_seconds",
        "github_http_timeout_seconds",
        "worker_timeout_seconds",
        "clock_allowance_seconds",
        "ambiguous_call_quarantine_seconds",
    ],
)
def test_non_positive_values_rejected(field):
    with pytest.raises(ValueError):
        _config(**{field: 0})
    with pytest.raises(ValueError):
        _config(**{field: -1})


def test_bool_rejected_as_int_everywhere():
    # House pattern (src/core/workflows.py::_sort_key): bool is an int
    # subclass in Python and must not silently pass isinstance(x, int).
    with pytest.raises(ValueError):
        _config(catalog_sync_interval_seconds=True)


def test_config_is_frozen():
    import dataclasses

    config = _config()
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.worker_timeout_seconds = 999  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Evidence replay lease (Task 5 contract pt10, assigned to Task 6)
# ---------------------------------------------------------------------------
#
# src/security/store.py's DEFAULT_LEASE_SECONDS had no validated relationship
# to worker_timeout_seconds. A lease shorter than the worker that holds it
# means a still-running worker's claim can be taken over by a successor while
# its own side effect is still in flight -- two workers authorizing the same
# decision, which is precisely what the replay store exists to prevent. The
# relationship is therefore validated at construction, exactly as the
# quarantine relationship above is.


def test_evidence_lease_defaults_to_the_store_module_constant():
    """The config default must not drift from the store's own default."""
    from src.security.store import DEFAULT_LEASE_SECONDS

    config = GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)
    assert config.evidence_lease_seconds == DEFAULT_LEASE_SECONDS


def test_evidence_lease_equal_to_worker_timeout_is_rejected():
    """Strictly greater, not >=: a lease that expires exactly as the worker's
    own budget runs out leaves no margin for the completion write itself."""
    with pytest.raises(ValueError, match="evidence_lease_seconds"):
        _config(worker_timeout_seconds=30, evidence_lease_seconds=30)


def test_evidence_lease_below_worker_timeout_is_rejected():
    with pytest.raises(ValueError, match="evidence_lease_seconds"):
        _config(worker_timeout_seconds=30, evidence_lease_seconds=29)


def test_evidence_lease_one_second_above_worker_timeout_is_accepted():
    config = _config(worker_timeout_seconds=30, evidence_lease_seconds=31)
    assert config.evidence_lease_seconds == 31


def test_raising_worker_timeout_past_a_previously_valid_lease_is_rejected():
    """The point of a validated RELATIONSHIP rather than two constants: a
    future edit that raises the worker timeout without raising the lease
    fails construction instead of silently under-leasing."""
    _config(worker_timeout_seconds=100, evidence_lease_seconds=120)
    with pytest.raises(ValueError, match="evidence_lease_seconds"):
        _config(worker_timeout_seconds=120, evidence_lease_seconds=120)


def test_evidence_lease_rejects_bool_and_non_positive():
    with pytest.raises(ValueError, match="evidence_lease_seconds"):
        _config(evidence_lease_seconds=True)
    with pytest.raises(ValueError, match="evidence_lease_seconds"):
        _config(evidence_lease_seconds=0)




def test_catalog_retained_generations_defaults_to_three():
    config = GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)
    assert config.catalog_retained_generations == 3


def test_catalog_retained_generations_below_floor_of_two_is_rejected():
    """At least one superseded generation must always survive a flip: a
    reader that read the OLD pointer a moment before the flip is still
    entitled to finish reading that generation's rows. Retaining only
    CURRENT (N=1) would let a prune race that read."""
    with pytest.raises(ValueError, match="catalog_retained_generations"):
        _config(catalog_retained_generations=1)


def test_catalog_retained_generations_at_floor_is_accepted():
    config = _config(catalog_retained_generations=2)
    assert config.catalog_retained_generations == 2


def test_catalog_retained_generations_rejects_bool_and_non_positive():
    with pytest.raises(ValueError, match="catalog_retained_generations"):
        _config(catalog_retained_generations=True)
    with pytest.raises(ValueError, match="catalog_retained_generations"):
        _config(catalog_retained_generations=0)
    with pytest.raises(ValueError, match="catalog_retained_generations"):
        _config(catalog_retained_generations=-1)
