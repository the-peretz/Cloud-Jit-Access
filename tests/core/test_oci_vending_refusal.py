"""Task 15 (F15-3): the vending refusal itself is Task 2's `test_oci_not_vendable`; this pins the lane-keyed shape."""

from src.core import vending
from src.core.provider_catalog import all_providers


def test_no_lane_provider_is_vendable():
    lanes = [entry.id for entry in all_providers() if entry.lane]
    assert {"oci", "gcp", "azure-primary", "azure-dev", "azure-research"} <= set(lanes)
    assert not set(lanes) & set(vending._DISPATCH)
