"""A human's OWN new web/Slack request replaces their PENDING mcp/api request.

Vocabulary is "replace", never "supersede": master's superseded_by_request_id /
mark_request_superseded mean a FAILED duplicate whose identical sibling owns the
AWS assignment (#43), a different concept with its own readers.

Decision inputs: the blocking row's status, source and grant_kind; the NEW
row's source and self_submitted stamp; the rollout flag. Never origin_source
-- re-request ancestry is audit-only (2026-09-22), and gating on it re-creates
the inherited-floor bug.

The single write lives in services.submission_delivery._resolve_submission_snapshot
(threat model M1); core.requests.create_request only classifies.
"""

import logging
from dataclasses import dataclass
from uuid import NAMESPACE_URL, uuid5

from src.core import audit
from src.core.flags import is_enabled
from src.core.presenter import NULL_PRESENTER
from src.core.sources import REPLACEABLE_SOURCES, REPLACING_SOURCES
from src.models.request import AccessRequest
from src.services.dynamo import replace_pending_request_row
from src.services.notifications import send_request_replaced

logger = logging.getLogger(__name__)

REPLACE_FLAG = "requests.replace_automated_pending"


def replacement_permitted(blocking, *, new_source, new_self_submitted) -> bool:
    """May a new request from ``new_source`` replace ``blocking``? Fail closed.

    Every test is POSITIVE membership: the blocker must be exactly ``pending``,
    exactly an automated source, not an agent session; the new request must be
    exactly a human-interactive source and -- for web, where an admin may file
    on behalf of someone else -- carry a stored ``self_submitted is True``.
    Slack submissions are self by construction: the modal's slack_user_id is
    the submitter, and re_request refuses any clicker but the original
    requester (handlers/re_request.py).
    """
    if not is_enabled(REPLACE_FLAG):
        return False
    if blocking is None or getattr(blocking, "status", None) != "pending":
        return False
    if getattr(blocking, "grant_kind", None):
        return False
    if getattr(blocking, "source", None) not in REPLACEABLE_SOURCES:
        return False
    if new_source not in REPLACING_SOURCES:
        return False
    if new_source == "slack":
        return True
    return new_self_submitted is True


@dataclass(frozen=True)
class ReplaceOutcome:
    replaced: bool
    #: The row that beat a lost write, when it STILL blocks the new request
    #: (an admin's live processing claim, an un-alerted grant_pending, or a
    #: still-pending row the store's fence refused). The caller must refuse.
    still_blocking: AccessRequest | None = None


def replace_pending_request(*, blocking, new_request, actor, client, presenter=NULL_PRESENTER) -> ReplaceOutcome:
    """Withdraw ``blocking`` because ``new_request`` replaced it. One write, then side effects once.

    Admin wins, deterministically: the store serializes this write against
    approve's claim on the same item. On a lost write the winner comes back
    with the failure (ALL_OLD) and is judged by the duplicate guard's own row
    rule -- still blocking means the new request is refused; settled means it
    proceeds; already replaced by THIS request (a concurrent processor of the
    same submission) is a silent no-op. No re-read, no retry.

    Audit, DM and redraw run ONLY after a won write and never raise: the
    replacement is committed and a Slack or audit blip must not undo it.
    """
    # Deferred: core.requests imports this module at load time.
    from src.core.requests import row_blocks_new_request

    written, row = replace_pending_request_row(blocking.request_id, replaced_by_request_id=new_request.request_id)
    if not written:
        if row is None or row.replaced_by_request_id == new_request.request_id:
            return ReplaceOutcome(replaced=False)
        if row_blocks_new_request(row):
            logger.warning(
                "Replacement lost; the older request still blocks (blocking_request_id=%s, new_request_id=%s, blocking_status=%s)",
                row.request_id,
                new_request.request_id,
                row.status,
            )
            return ReplaceOutcome(replaced=False, still_blocking=row)
        return ReplaceOutcome(replaced=False)

    _emit_replaced_pair(row, new_request, actor)
    _tell_requester(client, row, new_request)
    _redraw_copies(presenter, row)
    return ReplaceOutcome(replaced=True)


def _emit_replaced_pair(old, new_request, actor) -> None:
    """M7: one row anchored to EACH request id, cross-linked, so an investigator
    starting from either finds the other."""
    sides = (
        (old.request_id, {"role": old.permission, "source": old.source, "replaced_by": new_request.request_id}),
        (
            new_request.request_id,
            {
                "role": new_request.permission,
                "source": new_request.source,
                "replaces": old.request_id,
                "replaced_source": old.source,
            },
        ),
    )
    for request_id, details in sides:
        try:
            audit.emit(
                "request.replaced",
                actor,
                "user",
                provider=old.cloud_provider,
                request_id=request_id,
                details={"account_id": old.account_id, **details},
            )
        except Exception:  # pragma: no cover - emit already swallows
            logger.warning("Audit emission raised unexpectedly for request.replaced (request_id=%s)", request_id)


def _tell_requester(client, old, new_request) -> None:
    try:
        send_request_replaced(
            client,
            slack_user_id=old.slack_user_id,
            client_msg_id=str(uuid5(NAMESPACE_URL, f"cloud-access-replaced:{old.request_id}:{new_request.request_id}")),
            old_request_id=old.request_id,
            old_role=old.permission,
            new_request_id=new_request.request_id,
            new_role=new_request.permission,
        )
    except Exception as error:
        logger.error(
            "Replaced-request DM failed (request_id=%s, exception_class=%s)", old.request_id, type(error).__name__
        )


def _redraw_copies(presenter, row) -> None:
    """Every stored Slack approval copy of the replaced row loses its buttons.
    Looked up by attribute (presenter doubles implement part of the protocol),
    and a failure never fails the replacement."""
    sync = getattr(presenter, "sync_copies", None)
    if not callable(sync):
        return
    try:
        sync(row)
    except Exception as error:
        logger.warning(
            "Could not redraw the replaced request's approval copies (request_id=%s, exception_class=%s)",
            row.request_id,
            type(error).__name__,
        )
