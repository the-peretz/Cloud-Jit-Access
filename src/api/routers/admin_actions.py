"""Admin mutations -- approve, deny, revoke.

Like ``write_requests``, this module is pure translation: authorize, validate
the body, call exactly one core entry point, translate the result or the
raised ``CoreError``. It contains no status logic, no Dynamo access, and no
Slack calls of its own.

**Who may call.** A full admin or an ``approvals:write`` key, as before, or a
console person holding ``requests: edit`` (``src.api.scopes.require_approver``).
Only the last of these is refused approving their own request, by core.

**Why approve/deny call ``*_for_actor`` and not the bare engines.**
``core.approvals.approve``/``deny`` are Slack-shaped -- they return ``None``
unconditionally and report request-not-found and wrong-status through the
presenter, which off Slack messages nobody (``StoredCopiesPresenter``'s
``notify_actor`` is a no-op), so those failures would be completely silent.
Calling them directly would answer 200 for a nonexistent request and 200 for
an already-denied one. ``approve_for_actor``/``deny_for_actor`` are core
wrappers that raise ``NotFound``/``InvalidState`` for exactly those cases;
the status rules live there, in core, not here. ``core.grants.revoke``
already raises and already returns its record, so it is called directly and
is NOT wrapped.

**Slack copies (issue #44).** The presenter is
``stored_copies_presenter(client)``: after core commits a decision it
redraws every stored Slack copy of the approval message (channel and admin
DMs), one ``chat.update`` each, tried once, failures logged. It never
messages anyone and can never fail the decision.

**Audit.** Core owns the SUCCESS emissions -- ``request.approved`` and
``request.denied`` come from ``core.approvals``' own emitters, and
``grant.revoked`` from inside ``core.grants.revoke``. This module therefore
emits ONLY the ``*_failed`` actions; emitting a success row here would
duplicate the audit trail, the exact defect the phase-4 duplicate-audit-row
fix removed. The principal's real ``actor_type`` reaches core's success emit
by being threaded through as an argument, not by a second emit here.
"""

import logging

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, field_validator

from src.api.audit_identity import audit_identity
from src.api.deps import get_slack_client
from src.api.routers.write_requests import source_for
from src.api.scopes import Approver, require_approver
from src.core.approvals import (
    DENIAL_REASON_MAX_LENGTH,
    approve_for_actor,
    deny_for_actor,
)
from src.core.audit import emit
from src.core.errors import CoreError
from src.core.grants import ACTIVE_GRANT_STATUSES, revoke
from src.services.approval_presenter import stored_copies_presenter

logger = logging.getLogger(__name__)

router = APIRouter(tags=["admin"])


class DenyBody(BaseModel):
    reason: str

    @field_validator("reason")
    @classmethod
    def _usable_reason(cls, value: str) -> str:
        """Strip THEN length-check, matching ``core.approvals.deny``'s own
        order exactly. Checking length before stripping would reject a
        max-length reason that merely has surrounding whitespace, which core
        would have accepted -- two different rules for one contract.
        """
        reason = value.strip() if isinstance(value, str) else ""
        if not reason:
            raise ValueError("reason must be a non-empty string")
        if len(reason) > DENIAL_REASON_MAX_LENGTH:
            raise ValueError(f"reason must be at most {DENIAL_REASON_MAX_LENGTH} characters")
        return reason


class RevokeBody(BaseModel):
    reason: str | None = None


class AdminActionResponse(BaseModel):
    request_id: str
    status: str


class RevokeResponse(AdminActionResponse):
    # Agent sessions only: credentials already issued keep working until they expire.
    issued_credentials_expire_at: str | None = None
    issued_credentials_unreadable: bool = False


def _audit_failure(
    action: str, principal, request_id: str, exc: CoreError, source: str, details: dict | None = None
) -> None:
    """One failure row. ``emit`` never raises, so a broken audit path can
    never mask the real error the caller is about to re-raise.

    Actor is ``audit_identity(principal)`` (key_id for an api_key caller,
    email for a human) -- NEVER ``principal.email`` directly, which for a key
    is the owner_email, not the key_id (see src/api/audit_identity.py).
    """
    actor, actor_type = audit_identity(principal)
    payload = {"code": exc.code, "message": str(exc), "source": source}
    if details:
        payload.update(details)
    emit(
        action,
        actor,
        actor_type,
        request_id=request_id,
        details=payload,
    )


@router.post(
    "/v1/requests/{request_id}/approve",
    response_model=AdminActionResponse,
    summary="Approve an access request",
)
def post_approve(
    request_id: str, approver: Approver = Depends(require_approver("POST /v1/requests/{request_id}/approve"))
):
    principal = approver.principal
    source = source_for(principal)
    # A console-role holder, or anyone acting through a registered client (the MCP
    # approve tool refuses the same), may not approve their own request.
    own_request_refused = approver.via_role or source == "mcp"
    # approver_id=principal.email is UNCHANGED here -- it is the STORED
    # approver identity on the request record and the Slack-visible approver
    # rendered by core/presenters, not an audit-only field. The audit-actor
    # gap this used to defer (api-key callers audited by owner_email instead
    # of key_id, indistinguishable from any other key that owner holds) is
    # now closed via the separate `actor=` kwarg core.approvals accepts
    # (Task 5): `audit_identity(principal)` returns the SAME (actor,
    # actor_type) pair `_audit_failure` below already uses for the failure
    # row, so success and failure rows for one caller now agree.
    audit_actor, _audit_actor_type = audit_identity(principal)
    try:
        client = get_slack_client()
        request = approve_for_actor(
            request_id=request_id,
            approver_id=principal.email,
            client=client,
            source=source,
            actor_type=principal.actor_type,
            actor=audit_actor,
            presenter=stored_copies_presenter(client),
            forbid_self_approval_by=principal.email if own_request_refused else None,
        )
    except CoreError as exc:
        _audit_failure("request.approve_failed", principal, request_id, exc, source)
        raise

    # request.approved is emitted by core (_emit_approval_audit), NOT here.
    return AdminActionResponse(request_id=request.request_id, status=request.status)


@router.post(
    "/v1/requests/{request_id}/deny",
    response_model=AdminActionResponse,
    summary="Deny an access request",
)
def post_deny(
    request_id: str,
    body: DenyBody,
    approver: Approver = Depends(require_approver("POST /v1/requests/{request_id}/deny")),
):
    principal = approver.principal
    source = source_for(principal)
    # approver_id=principal.email is UNCHANGED here -- see the identical note
    # in post_approve above; the audit-actor gap is closed the same way, via
    # the `actor=` kwarg.
    audit_actor, _audit_actor_type = audit_identity(principal)
    try:
        client = get_slack_client()
        request = deny_for_actor(
            request_id=request_id,
            approver_id=principal.email,
            reason=body.reason,
            client=client,
            source=source,
            actor_type=principal.actor_type,
            actor=audit_actor,
            presenter=stored_copies_presenter(client),
        )
    except CoreError as exc:
        _audit_failure("request.deny_failed", principal, request_id, exc, source, {"reason": body.reason})
        raise

    # request.denied is emitted by core (_emit_denial_audit), NOT here.
    return AdminActionResponse(request_id=request.request_id, status=request.status)


@router.post(
    "/v1/grants/{request_id}/revoke",
    response_model=RevokeResponse,
    response_model_exclude_defaults=True,
    summary="Revoke an active grant",
)
def post_revoke(
    request_id: str,
    response: Response,
    body: RevokeBody = RevokeBody(),
    approver: Approver = Depends(require_approver("POST /v1/grants/{request_id}/revoke")),
):
    principal = approver.principal
    source = source_for(principal)
    # core.grants.revoke's actor param is NOT uniformly display-free like the
    # comment here previously (incorrectly) claimed. Two different things
    # happen to it:
    #   - request.revoked_by (src/core/grants.py:328) IS write-only: verified
    #     by grep across web/, routers, handlers, presenters, and
    #     notifications -- nothing ever reads it back or renders it. No
    #     display-identity reason to keep it as owner_email for an api_key
    #     caller.
    #   - actor is ALSO interpolated directly into the requester's revoke DM
    #     (src/core/grants.py: `revoked by {format_actor_for_slack(actor)}`, via
    #     emit_access_ended, in both the text fallback and the Block Kit
    #     body). This already rendered as a literal, non-mention string for
    #     any non-Slack-user-id caller before this fix (an email doesn't
    #     resolve as a <@...> mention either) -- so switching it from
    #     owner_email to key_id does not regress rendering, it just changes
    #     which non-mention literal appears. A human-readable actor for
    #     non-Slack sources (api/web) is a Phase-6 follow-up, not this fix.
    # It also feeds the grant.revoked audit row directly (core emits that row
    # itself), which is squarely the audit-identity fix this change makes.
    #
    # actor_type is taken from the SAME (actor, actor_type) pair as
    # audit_actor, not principal.actor_type separately, so the two can never
    # independently drift -- see audit_identity's own docstring.
    audit_actor, audit_actor_type = audit_identity(principal)
    try:
        # First three arguments are POSITIONAL here, unlike approve/deny.
        request = revoke(
            request_id,
            audit_actor,
            source,
            client=get_slack_client(),
            reason=body.reason,
            actor_type=audit_actor_type,
        )
    except CoreError as exc:
        _audit_failure("grant.revoke_failed", principal, request_id, exc, source, {"reason": body.reason})
        raise

    # A pool-account grant is queued, not revoked: core returns the row still active. 202 says "accepted, not
    # done yet". With the work queue disabled the revoke ran inline, the row is revoked and this stays 200.
    if request.status in ACTIVE_GRANT_STATUSES:
        response.status_code = 202
        return AdminActionResponse(request_id=request.request_id, status="revoke_queued")

    # grant.revoked is emitted inside core.grants.revoke, NOT here.
    return RevokeResponse(
        request_id=request.request_id,
        status=request.status,
        issued_credentials_expire_at=request.issued_credentials_expire_at,
        issued_credentials_unreadable=request.issued_credentials_unreadable,
    )
