import pytest

from src.core import lanes, oci
from src.core.lanes import (
    LaneTiming,
    UnknownLane,
    is_lane_provider,
    lane_display_name,
    lane_operation_id,
    lane_provider_ids,
    lane_timing,
    parse_lane_operation_id,
)


def test_is_lane_provider():
    assert is_lane_provider("oci") is True
    assert is_lane_provider("aws") is False
    assert is_lane_provider("oracle") is False


def test_lane_provider_ids_come_from_the_catalog():
    assert lane_provider_ids() == ("oci", "gcp", "azure-primary", "azure-dev", "azure-research")


def test_lane_timing_for_oci_carries_the_oci_values():
    assert lane_timing("oci") == LaneTiming(
        add_window_seconds=oci.ADD_WINDOW_SECONDS,
        stamp_margin_seconds=oci.STAMP_MARGIN_SECONDS,
        followup_delay_seconds=oci.FOLLOWUP_DELAY_SECONDS,
        second_pass_delay_seconds=oci.SECOND_PASS_DELAY_SECONDS,
        confirmed_grant_min_age_seconds=oci.CONFIRMED_GRANT_MIN_AGE_SECONDS,
    )


@pytest.mark.parametrize("provider", ["aws", "nope"])
def test_lane_timing_refuses_a_non_lane_provider(provider):
    with pytest.raises(UnknownLane):
        lane_timing(provider)


def test_oci_operation_id_is_byte_identical_and_round_trips():
    parts = dict(account_id="TEST", permission_id="g", principal_id="u", expires_epoch=1700000000)
    op = lane_operation_id("oci", **parts)
    assert op == "oci:TEST:g:u:1700000000" == oci.operation_id("TEST", "g", "u", 1700000000)
    assert parse_lane_operation_id(op) == ("oci", parts)


@pytest.mark.parametrize(
    "bad", ["oci:TEST:g:u", "x:TEST:g:u:1", "oci:TEST:g:u:abc", "oci:TEST:g:u:1:2", "", None, "aws:T:g:u:1"]
)
def test_parse_lane_operation_id_rejects_malformed_and_unknown_lanes(bad):
    assert parse_lane_operation_id(bad) is None


def test_operation_id_refuses_a_non_lane_provider():
    with pytest.raises(UnknownLane):
        lane_operation_id("aws", account_id="a", permission_id="p", principal_id="u", expires_epoch=1)


def test_a_lane_with_no_values_module_is_refused():
    from dataclasses import replace
    from unittest.mock import patch

    other = replace(lanes._get_entry("oci"), id="il", lane="il")
    with patch.object(lanes, "_get_entry", return_value=other), pytest.raises(UnknownLane):
        lane_timing("il")


def test_article_and_short_name():
    assert lanes.lane_a_display_name("oci") == "An Oracle Cloud"
    assert lanes.lane_short_name("oci") == "Oracle"
    assert lanes.lane_short_name("zzz") == "zzz"


def test_display_name_comes_from_the_catalog_with_the_id_as_fallback():
    assert lane_display_name("oci") == "Oracle Cloud"
    assert lane_display_name("zzz") == "zzz"


def test_every_catalog_lane_is_registered_with_timing_and_operation_id_functions():
    """A lane added to the catalog without registering its values fails here, not in production."""
    from src.core.provider_catalog import all_providers

    for entry in all_providers():
        if entry.lane is None:
            continue
        registration = lanes._registration(entry.id)
        assert isinstance(registration.timing, LaneTiming)
        assert callable(registration.build_operation_id) and callable(registration.parse_operation_id)
        assert entry.lane in lanes._REGISTRY


def test_lane_modules_are_imported_statically():
    """No ``importlib``: every edge is visible to the closure walks."""
    import ast
    import pathlib

    tree = ast.parse(pathlib.Path(lanes.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    assert "importlib" not in imported
    assert "src.core.oci" in imported
    assert "src.core.gcp" in imported
    assert "src.core.azure" in imported
    assert {m for m in imported if m.startswith("src.")} <= {
        "src.core",
        "src.core.gcp",
        "src.core.azure",
        "src.core.oci",
        "src.core.provider_catalog",
        "src.core.provider_catalog.UnknownProvider",
        "src.core.provider_catalog.all_providers",
        "src.core.provider_catalog.get",
    }
