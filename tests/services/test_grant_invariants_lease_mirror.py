from datetime import timedelta

from src.core.processing_lease import PROCESSING_LEASE_SECONDS
from src.services.grant_invariants import PROCESSING_LEASE


def test_the_sweep_lease_mirrors_the_core_lease():
    assert PROCESSING_LEASE == timedelta(seconds=PROCESSING_LEASE_SECONDS)
