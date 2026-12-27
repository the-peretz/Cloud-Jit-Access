"""The four Oracle Cloud request-row fields survive a whole-row save, and revocation clears exactly two of them."""

from dataclasses import replace

from src.models.request import AccessRequest
from src.services.dynamo import REVOCATION_CLEARED_ATTRIBUTES

OCI_FIELDS = {
    "lane_add_until": "2026-11-19T10:02:00+00:00",
    "lane_end_requested_at": "2026-11-19T10:03:00+00:00",
    "lane_add_confirmed_at": "2026-11-19T10:01:00+00:00",
    "lane_alerted_at": "2026-11-19T10:04:00+00:00",
}


def _request(**extra) -> AccessRequest:
    base = AccessRequest.create("user@example.com", "U1", "DEFAULT", "oci", "Admin", "testing")
    return replace(base, **extra)


def test_request_oci_fields_round_trip():
    request = _request(**OCI_FIELDS)

    restored = AccessRequest.from_item(request.to_item())

    for name, value in OCI_FIELDS.items():
        assert getattr(restored, name) == value


def test_absent_oci_fields_stay_out_of_the_item():
    item = _request().to_item()

    for name in OCI_FIELDS:
        assert name not in item
        assert getattr(AccessRequest.from_item(item), name) is None


def test_revocation_clears_add_until_and_alerted_keeps_mark_and_confirmed():
    assert "lane_add_until" in REVOCATION_CLEARED_ATTRIBUTES
    assert "lane_alerted_at" in REVOCATION_CLEARED_ATTRIBUTES
    assert "lane_end_requested_at" not in REVOCATION_CLEARED_ATTRIBUTES
    assert "lane_add_confirmed_at" not in REVOCATION_CLEARED_ATTRIBUTES


def test_the_inline_remove_lists_clear_the_same_two_oci_fields():
    import inspect

    from src.services import dynamo

    for function in (dynamo.expire_request_for_matching_schedule, dynamo.expire_grant_pending_after_reconciliation):
        source = inspect.getsource(function)
        assert "lane_add_until" in source and "lane_alerted_at" in source, function.__name__
        assert "lane_end_requested_at" not in source and "lane_add_confirmed_at" not in source, function.__name__


def test_the_deprovision_markers_table_is_registered(monkeypatch):
    from src.config import TABLE_DEFAULTS, TABLE_MAP, get_table_name

    assert TABLE_MAP["deprovision_markers"] == "DEPROVISION_MARKERS_TABLE"
    monkeypatch.delenv("DEPROVISION_MARKERS_TABLE", raising=False)
    assert TABLE_DEFAULTS["deprovision_markers"] == "CloudAccess-DeprovisionMarkers"
    assert get_table_name("deprovision_markers") == "CloudAccess-DeprovisionMarkers"
