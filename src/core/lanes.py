"""Lane-neutral mechanism shared by every isolated cloud lane.

Catalog entries may share a ``lane`` value. What is shared (the timing lookup, the provider-dispatched
operation-id build and parse, the live-status set) lives here and is keyed by the provider id; the VALUES and the
id formats belong to each lane's own pure constants module (``core/oci.py`` for Oracle Cloud). This module imports
each such module statically and builds ``_REGISTRY`` from it, so the edge is visible to every closure walk. A lane
added to the catalog without an entry here fails ``tests/core/test_lanes.py``.

No I/O. Imports the flag-free provider catalog and the lanes' constants modules only.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from src.core import azure, gcp, oci
from src.core.provider_catalog import UnknownProvider, all_providers, get as _get_entry

#: A row in one of these statuses with ``expires_at > now`` still holds (or is about to hold) access.
LANE_LIVE_STATUSES = oci.OCI_LIVE_STATUSES


class UnknownLane(ValueError):
    """The provider id is not a lane-backed catalog entry, or its lane registered nothing."""


@dataclass(frozen=True)
class LaneTiming:
    add_window_seconds: int
    stamp_margin_seconds: int
    followup_delay_seconds: int
    second_pass_delay_seconds: int
    confirmed_grant_min_age_seconds: int


@dataclass(frozen=True)
class _LaneRegistration:
    timing: LaneTiming
    build_operation_id: Callable[..., str]
    parse_operation_id: Callable[[str], dict | None]
    short_name: str | None = None
    keyed_by_provider: bool = False


#: Catalog ``lane`` value -> that lane's values (which are also its operation-id prefix).
_REGISTRY: dict[str, _LaneRegistration] = {
    "oci": _LaneRegistration(
        timing=LaneTiming(
            add_window_seconds=oci.ADD_WINDOW_SECONDS,
            stamp_margin_seconds=oci.STAMP_MARGIN_SECONDS,
            followup_delay_seconds=oci.FOLLOWUP_DELAY_SECONDS,
            second_pass_delay_seconds=oci.SECOND_PASS_DELAY_SECONDS,
            confirmed_grant_min_age_seconds=oci.CONFIRMED_GRANT_MIN_AGE_SECONDS,
        ),
        build_operation_id=oci.build_lane_operation_id,
        parse_operation_id=oci.parse_lane_operation_parts,
        short_name=oci.LANE_SHORT_NAME,
    ),
    "gcp": _LaneRegistration(
        timing=LaneTiming(
            add_window_seconds=gcp.ADD_WINDOW_SECONDS,
            stamp_margin_seconds=gcp.STAMP_MARGIN_SECONDS,
            followup_delay_seconds=gcp.FOLLOWUP_DELAY_SECONDS,
            second_pass_delay_seconds=gcp.SECOND_PASS_DELAY_SECONDS,
            confirmed_grant_min_age_seconds=gcp.CONFIRMED_GRANT_MIN_AGE_SECONDS,
        ),
        build_operation_id=gcp.build_lane_operation_id,
        parse_operation_id=gcp.parse_lane_operation_parts,
        short_name=gcp.LANE_SHORT_NAME,
    ),
    "azure": _LaneRegistration(
        timing=LaneTiming(
            add_window_seconds=azure.ADD_WINDOW_SECONDS,
            stamp_margin_seconds=azure.STAMP_MARGIN_SECONDS,
            followup_delay_seconds=azure.FOLLOWUP_DELAY_SECONDS,
            second_pass_delay_seconds=azure.SECOND_PASS_DELAY_SECONDS,
            confirmed_grant_min_age_seconds=azure.CONFIRMED_GRANT_MIN_AGE_SECONDS,
        ),
        build_operation_id=azure.build_lane_operation_id,
        parse_operation_id=azure.parse_lane_operation_parts,
        short_name=azure.LANE_SHORT_NAME,
        keyed_by_provider=True,
    ),
}


def is_lane_provider(provider_id: str) -> bool:
    try:
        return _get_entry(provider_id).lane is not None
    except UnknownProvider:
        return False


def lane_provider_ids() -> tuple[str, ...]:
    return tuple(entry.id for entry in all_providers() if entry.lane)


def _registration(provider_id: str) -> _LaneRegistration:
    try:
        lane = _get_entry(provider_id).lane
    except UnknownProvider as error:
        raise UnknownLane(f"unknown provider: {provider_id!r}") from error
    if lane is None:
        raise UnknownLane(f"not a lane provider: {provider_id!r}")
    try:
        return _REGISTRY[lane]
    except KeyError as error:
        raise UnknownLane(f"lane {lane!r} registered no values") from error


def lane_timing(provider_id: str) -> LaneTiming:
    return _registration(provider_id).timing


def lane_operation_id(provider_id: str, *, request_id: str | None = None, **parts) -> str:
    """The reconciliation key a lane add is tracked by; the format is the lane's own."""
    registration = _registration(provider_id)
    if registration.keyed_by_provider:
        parts["provider_id"] = provider_id
    return registration.build_operation_id(request_id=request_id, **parts)


def parse_lane_operation_id(op: str) -> tuple[str, dict] | None:
    """``(provider_id, parts)`` for a well-formed operation id of a registered lane, else None.

    The first ``:`` segment is the lane value; the lane's own parser checks the rest.
    """
    if not isinstance(op, str):
        return None
    prefix = op.split(":", 1)[0]
    registration = _REGISTRY.get(prefix)
    if registration is None:
        return None
    parts = registration.parse_operation_id(op)
    if parts is None:
        return None
    if registration.keyed_by_provider:
        parts = parts.copy()
        provider_id = parts.pop("provider_id", None)
        if not isinstance(provider_id, str):
            return None
        try:
            entry = _get_entry(provider_id)
        except UnknownProvider:
            return None
        return (provider_id, parts) if entry.lane == prefix else None
    for entry in all_providers():
        if entry.lane == prefix:
            return entry.id, parts
    return None


def lane_display_name(provider_id: str) -> str:
    """The catalog display name for alert and requester text; the id itself for an unknown provider."""
    try:
        return _get_entry(provider_id).display_name
    except UnknownProvider:
        return provider_id


def lane_a_display_name(provider_id: str) -> str:
    """The display name with its indefinite article, capitalised for a sentence start: "An Oracle Cloud"."""
    name = lane_display_name(provider_id)
    return f"{'An' if name[:1].upper() in 'AEIOU' else 'A'} {name}"


def lane_short_name(provider_id: str) -> str:
    """The lane's short name for running text ("Oracle"); the display name when the lane registered none."""
    try:
        return _registration(provider_id).short_name or lane_display_name(provider_id)
    except UnknownLane:
        return lane_display_name(provider_id)


def lane_alert_names(provider_id: str | None) -> dict[str, str]:
    """The names a lane alert template (``ops_notify``) is filled with; generic when no valid lane is named.

    Computed by the caller so ``ops_notify`` (in every GitHub JIT worker's closure) imports no lane module.
    """
    if isinstance(provider_id, str) and is_lane_provider(provider_id):
        return {
            "provider": lane_display_name(provider_id),
            "a_provider": lane_a_display_name(provider_id),
            "lane_short": lane_short_name(provider_id),
        }
    return {"provider": "cloud lane", "a_provider": "A cloud lane", "lane_short": "cloud lane"}
