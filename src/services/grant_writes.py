"""The request-row transitions which can record a grant, checked against the de-provision marker.

Same names and arguments as their ``services.dynamo`` counterparts. ``processing -> granted``,
``grant_pending -> granted`` and ``finalizing -> approved`` are written in one transaction with the marker check
(``lane_request_store.update_request_unless_offboarded``); ``dynamo`` refuses to make them itself. Every other
transition is passed through to ``dynamo`` unchanged.

This module sits above both because ``lane_request_store`` imports ``dynamo``. Oracle Cloud rows take the
``lane_request_store.transition_lane_*`` transactions instead.
"""

from __future__ import annotations

from src.services import dynamo, lane_request_store


def transition_processing_request(request_id: str, *, attempt_id: str, status: str, **transition) -> bool:
    """``dynamo.transition_processing_request``, with ``-> granted`` refused after an offboarding."""
    if status != "granted":
        return dynamo.transition_processing_request(request_id, attempt_id=attempt_id, status=status, **transition)
    write = dynamo._provider_transition_write(
        request_id, expected_status="processing", attempt_id=attempt_id, status=status, **transition
    )
    return lane_request_store.update_request_unless_offboarded(request_id, **write)


def transition_grant_pending_request(
    request_id: str,
    *,
    attempt_id: str,
    operation_id: str,
    reconciliation_generation: int,
    reconciliation_owner: str,
    status: str,
    **transition,
) -> bool:
    """``dynamo.transition_grant_pending_request``, with ``-> granted`` refused after an offboarding."""
    fence = {
        "attempt_id": attempt_id,
        "reconciliation_generation": reconciliation_generation,
        "reconciliation_owner": reconciliation_owner,
        "status": status,
    }
    if status != "granted":
        return dynamo.transition_grant_pending_request(request_id, operation_id=operation_id, **fence, **transition)
    write = dynamo._provider_transition_write(
        request_id, expected_status="grant_pending", expected_operation_id=operation_id, **fence, **transition
    )
    return lane_request_store.update_request_unless_offboarded(request_id, **write)


def transition_request_status(
    request_id: str, *, expected_statuses: tuple[str, ...], status: str, **transition
) -> bool:
    """``dynamo.transition_request_status``, with ``finalizing -> approved`` refused after an offboarding."""
    if status != "approved" or set(expected_statuses) != {"finalizing"}:
        return dynamo.transition_request_status(
            request_id, expected_statuses=expected_statuses, status=status, **transition
        )
    write = dynamo._request_status_write(request_id, expected_statuses=expected_statuses, status=status, **transition)
    return lane_request_store.update_request_unless_offboarded(request_id, **write)
