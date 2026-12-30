"""SCIM 2.0 ``/Users``: the six operations JumpCloud's connector drives.

Every route follows the same five beats, in this order:

    authorize (dependency) -> parse -> ONE store mutation -> audit -> optionally
    enqueue inside try/except -> serialize with media_type=application/scim+json

Reads (``store.get_user``) may accompany a mutation -- PATCH must know the PRIOR
``active`` value, and every route needs the 404 -- but there is never more than
one mutating store call per request.

The four decisions worth knowing before reading the code
========================================================

**1. Deactivation is PATCH, not DELETE.** Verified: removing a user from every
bound group makes JumpCloud send ``PATCH active=false`` rather than deleting
them. DELETE is implemented anyway (its Test Connection creates, updates and
then deletes a probe user), but the deactivation path is the one that matters
operationally.

**2. Profile edits arrive as PUT.** Also verified. So PUT -- not only PATCH --
can flip ``active`` to false, and both compare the resulting value against the
PRIOR one and enqueue a de-provision **only on a True -> False transition**. A
reactivation and a repeated ``active=false`` both enqueue nothing: the sweep is
expensive and re-running it on every idempotent re-PUT of an already-inactive
user would fan out a revocation storm for no state change.

**3. A failed enqueue NEVER fails the SCIM response.** Spec section 6: the
response goes out before any revocation work, so by the time the enqueue is
attempted the IdP's answer is already decided. A ``try/except Exception`` that
logs and continues is therefore correct rather than lazy -- the alternative
(500 to the IdP) makes JumpCloud retry the whole mutation and can suspend the
connector, which loses the identity signal entirely. The audit row is written
BEFORE the enqueue for the same reason: the durable record of "the IdP
deactivated this user" must not depend on the sweep being accepted.

**4. Unknown input attributes are accepted and ignored, never a 400.** SCIM
tolerance. ``nickName``, ``phoneNumbers``, an enterprise extension URN -- all
read straight past. What is NOT tolerated is an unsupported *filter*: see
``schemas.parse_eq_filter``'s docstring for why silently ignoring one would let
a Test Connection probe conclude the test user already exists and take over the
wrong account.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query, Request, Response

from src.api.scim import store
from src.api.scim.auth import require_scim_principal
from src.api.scim.errors import ScimError
from src.api.scim.patchops import parse_active_operations, parse_user_attribute_operations
from src.api.scim.responses import scim_json
from src.api.scim.schemas import list_response, parse_eq_filter, user_location, user_to_scim
from src.api.scim.wirelog import log_scim_operation
from src.core.audit import emit
from src.services.scim_deprovision import ALARM_TOKEN_EXTRA, DEPROVISION_LOST_EVENT, enqueue_scim_deprovision

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scim"], include_in_schema=False)

SCIM_ACTOR_TYPE = "scim"

#: ``count`` defaults to 100 and is capped at 200. JumpCloud's page-size
#: defaults are NOT documented, so these are conservative choices of ours,
#: advertised as ``filter.maxResults`` in the ServiceProviderConfig document so
#: the two cannot drift.
DEFAULT_COUNT = 100
MAX_COUNT = 200


def _require_object(payload) -> dict:
    if not isinstance(payload, dict):
        raise ScimError(400, "request body must be a JSON object", "invalidSyntax")
    return payload


async def _json_body(request: Request) -> dict:
    """Parse the body ourselves rather than via a Pydantic model.

    A Pydantic model would answer 422 with the /v1 validation envelope on any
    shape surprise -- unparseable by an IdP -- and would have to be declared
    ``extra="allow"`` anyway to honor the accept-and-ignore rule. Reading the
    raw dict keeps every failure on the SCIM error path.
    """
    try:
        payload = await request.json()
    except Exception:
        raise ScimError(400, "request body is not valid JSON", "invalidSyntax") from None
    return _require_object(payload)


def _primary_email(payload: dict) -> str | None:
    """The email to store, preferring ``emails`` then falling back to ``userName``.

    JumpCloud sets ``userName`` to the user's email and also sends ``emails`` as
    ``[{value, primary, type:"work"}]``, so the two normally agree. The primary
    entry wins when they do not, with the first entry as a second choice --
    ``userName`` is the last resort because an IdP that sends a real mailbox in
    ``emails`` and a login handle in ``userName`` should be joined to the
    platform by the mailbox.
    """
    emails = payload.get("emails")
    if isinstance(emails, list):
        candidates = [entry for entry in emails if isinstance(entry, dict)]
        for entry in candidates:
            if entry.get("primary") and isinstance(entry.get("value"), str):
                return entry["value"]
        for entry in candidates:
            if isinstance(entry.get("value"), str) and entry["value"].strip():
                return entry["value"]
    user_name = payload.get("userName")
    return user_name if isinstance(user_name, str) else None


def _name_parts(payload: dict) -> tuple[str | None, str | None]:
    name = payload.get("name")
    if not isinstance(name, dict):
        return None, None
    given = name.get("givenName")
    family = name.get("familyName")
    return (
        given if isinstance(given, str) and given.strip() else None,
        family if isinstance(family, str) and family.strip() else None,
    )


def _optional_text(payload: dict, key: str) -> str | None:
    value = payload.get(key)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _require_user_name(payload: dict) -> str:
    """``userName`` is the one attribute we genuinely cannot proceed without.

    It is the join key to the platform's ``user_email`` and the uniqueness key,
    so its absence is ``400``/``invalidValue`` rather than something to default.
    """
    user_name = payload.get("userName")
    if not isinstance(user_name, str) or not user_name.strip():
        raise ScimError(400, "userName is required", "invalidValue")
    return user_name.strip()


def _active_from_payload(payload: dict, default: bool) -> bool:
    """``active``, defaulting per RFC 7643 (a User is active unless told otherwise).

    Tolerant of a stringified boolean for the same reason the PatchOp
    interpreter is -- see ``patchops`` module docstring.
    """
    if "active" not in payload:
        return default
    value = payload["active"]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        folded = value.strip().casefold()
        if folded in {"false", "0", "no", "off"}:
            return False
        if folded in {"true", "1", "yes", "on"}:
            return True
    raise ScimError(400, "active must be a boolean", "invalidValue")


def _patched_attributes(existing: dict, changes: dict) -> dict:
    """What a PATCH really changes on ``existing``.

    When the stored address is the userName, a new userName that is an address
    moves it too, unless the same PATCH names an address of its own.
    """
    updates = dict(changes)
    user_name = updates.get("user_name")
    old_user_name = str(existing.get("user_name") or "").strip().lower()
    if "email" not in updates and user_name and "@" in user_name and old_user_name == existing.get("email"):
        updates["email"] = user_name
    if "email" in updates:
        updates["email"] = updates["email"].strip().lower()
    return {name: value for name, value in updates.items() if value != existing.get(name)}


def _audit(action: str, principal, *, scim_id: str, details: dict | None = None) -> None:
    """One audit row. ``actor`` is the principal's own ``scim-<token_id>``.

    ``emit`` never raises and never needs its return value (see its docstring),
    so there is nothing to handle here. ``actor_type="scim"``: the IdP did this,
    as opposed to the async worker's own revokes downstream, which are
    ``"system"`` (Task 12).
    """
    payload = {"scim_id": scim_id}
    if details:
        payload.update(details)
    emit(action, principal.actor, SCIM_ACTOR_TYPE, details=payload)


def _enqueue_deprovision(
    scim_id: str, *, reason: str, email: str | None, previous_emails=None, unclear_keys=None, held_since=None
) -> None:
    """Fire the async sweep. NEVER propagates -- see decision 3 in the module
    docstring. The response the IdP sees is already decided by this point."""
    try:
        extra = {"previous_emails": previous_emails} if previous_emails else {}
        if unclear_keys:
            extra["unclear_keys"] = unclear_keys
        if held_since:
            extra["held_since"] = held_since
        enqueue_scim_deprovision(scim_id, reason=reason, email=email, **extra)
    except Exception:
        # Keep exception details and directory identifiers out of the alarm.
        logger.error(
            "%s stage=enqueue reason=%s; failed to enqueue SCIM de-provisioning; the SCIM response is unaffected",
            DEPROVISION_LOST_EVENT,
            reason,
            extra=ALARM_TOKEN_EXTRA,
        )


def _email_key(email) -> str | None:
    return email.strip().casefold() if isinstance(email, str) and email.strip() else None


def _offboard_keys(request: Request, *, reason: str, email: str | None, **period) -> None:
    """Revoke the user's API keys. NEVER propagates; a failure logs the lost token."""
    try:
        hook = getattr(request.app.state, "offboard_api_keys", None)
        if hook is None:
            raise RuntimeError("API-key offboarding hook is not installed")
        hook(email, reason=reason, **period)
    except Exception:
        logger.error(
            "%s stage=api_keys reason=%s; API keys were not revoked; the SCIM response is unaffected",
            DEPROVISION_LOST_EVENT,
            reason,
            extra=ALARM_TOKEN_EXTRA,
        )


def _address_ownership(row: dict, *, reason: str) -> tuple:
    """``(current, earlier)`` address histories, never raising: a failed read logs the lost token."""
    try:
        return store.current_ownership(row), store.earlier_ownership(row)
    except Exception:
        logger.error(
            "%s stage=previous_addresses reason=%s; earlier addresses were not checked; "
            "the SCIM response is unaffected",
            DEPROVISION_LOST_EVENT,
            reason,
            extra=ALARM_TOKEN_EXTRA,
        )
        return None, []


def _offboard(request: Request, row: dict, *, reason: str) -> None:
    """Revoke the user's API keys, then enqueue the sweep. NEVER propagates.

    Keys go first so authentication dies before the slower sweep. A failed (or
    missing) key hook is logged with the lost-event token and the sweep still runs.
    Keys are held under the address they were created with, so earlier ones are
    covered too, within the time this person held them. So is the current one when
    somebody else held it before.
    """
    unclear: list[str] = []
    current, earlier = _address_ownership(row, reason=reason)
    for history in earlier:
        _offboard_keys(request, reason=reason, email=history.address, covers=history.covers, unclear=unclear)
    period = {} if current is None else {"covers": current.covers, "unclear": unclear}
    _offboard_keys(request, reason=reason, email=row.get("email"), **period)
    # The worker reads who else held the earlier addresses again, and reports what is left.
    _enqueue_deprovision(
        row["scim_id"],
        reason=reason,
        email=row.get("email"),
        previous_emails=row.get("previous_emails"),
        unclear_keys=unclear,
        # A deleted row is gone by the time the worker runs.
        held_since=row.get("email_since") if current is None else current.held_since,
    )


def _after_user_write(request: Request, principal, existing: dict, row: dict) -> None:
    """Audit one user change and end what it takes away."""
    scim_id = row["scim_id"]
    deactivated = bool(existing.get("active")) and not bool(row.get("active"))
    _audit("scim.user_deactivated" if deactivated else "scim.user_updated", principal, scim_id=scim_id)
    old_email = existing.get("email")
    if _email_key(old_email) not in (None, _email_key(row.get("email"))):
        # Every session under the old address ends, whoever takes it next; they sign in again.
        _enqueue_deprovision(
            scim_id,
            reason="address_changed",
            email=row.get("email"),
            previous_emails=[{"address": old_email, "until": row.get("updated_at")}],
        )
    if deactivated:
        # True -> False ONLY. A PUT that leaves an already-inactive user
        # inactive (the connector re-PUTs unchanged profiles routinely) must
        # not re-fan-out the sweep.
        _offboard(request, row, reason="deactivated")


def _normalize_paging(start_index: int | None, count: int | None) -> tuple[int, int]:
    """RFC 7644 3.4.2.4 paging, normalized HERE rather than in the store.

    ``startIndex`` below 1 clamps to 1 (*"a value less than 1 SHALL be
    interpreted as 1"*) -- and the clamped value is what the ListResponse must
    echo back, which is why the router owns it: the store returns only
    ``(page, total)`` and has no say in the number the client reads.
    ``count`` defaults to 100 and is capped at 200 (the store's docstring
    assigns the cap to the router deliberately).
    """
    resolved_index = 1 if start_index is None or start_index < 1 else int(start_index)
    if count is None:
        resolved_count = DEFAULT_COUNT
    else:
        resolved_count = max(0, min(int(count), MAX_COUNT))
    return resolved_index, resolved_count


@router.post("/scim/v2/Users", status_code=201)
async def create_user(request: Request, principal=Depends(require_scim_principal)):
    payload = await _json_body(request)
    user_name = _require_user_name(payload)
    email = _primary_email(payload)
    given_name, family_name = _name_parts(payload)

    try:
        row = store.create_user(
            user_name=user_name,
            email=email,
            active=_active_from_payload(payload, True),
            external_id=_optional_text(payload, "externalId"),
            display_name=_optional_text(payload, "displayName"),
            given_name=given_name,
            family_name=family_name,
        )
    except store.DuplicateUserName:
        # JumpCloud does lookup-before-create and so rarely reaches this, but
        # RFC 7644 3.12 fixes the shape and any other IdP expects it.
        raise ScimError(409, "a user with this userName already exists", "uniqueness") from None
    except ValueError as error:
        # The store's own validation (blank user_name / unusable email). Mapped
        # explicitly: unmapped it would reach the bare-Exception handler as a
        # 500, which tells an IdP admin nothing.
        raise ScimError(400, str(error), "invalidValue") from None

    _audit("scim.user_provisioned", principal, scim_id=row["scim_id"])
    document = user_to_scim(row)
    return scim_json(
        document,
        status_code=201,
        headers={"Location": user_location(document["id"])},
    )


@router.get("/scim/v2/Users")
def list_users(
    _principal=Depends(require_scim_principal),
    filter: str | None = Query(default=None),
    startIndex: int | None = Query(default=None),
    count: int | None = Query(default=None),
):
    # Raises 400/invalidFilter on anything but `userName eq "..."` -- never
    # silently widened to "list everything", which is the failure mode that
    # makes a Test Connection probe take over the wrong account.
    user_name = parse_eq_filter(filter, "userName")
    start_index, page_size = _normalize_paging(startIndex, count)
    rows, total = store.list_users(user_name=user_name, start_index=start_index, count=page_size)
    resources = [user_to_scim(row) for row in rows]
    return scim_json(list_response(resources, total, start_index, page_size))


@router.get("/scim/v2/Users/{scim_id}")
def get_user(scim_id: str, _principal=Depends(require_scim_principal)):
    row = store.get_user(scim_id)
    if row is None:
        raise ScimError(404, "user not found")
    return scim_json(user_to_scim(row))


@router.put("/scim/v2/Users/{scim_id}")
async def replace_user(scim_id: str, request: Request, principal=Depends(require_scim_principal)):
    payload = await _json_body(request)
    log_scim_operation("PUT", "Users")
    existing = store.get_user(scim_id)
    if existing is None:
        raise ScimError(404, "user not found")

    was_active = bool(existing.get("active"))
    user_name = _require_user_name(payload)
    given_name, family_name = _name_parts(payload)

    try:
        row = store.replace_user(
            scim_id,
            user_name=user_name,
            email=_primary_email(payload),
            active=_active_from_payload(payload, was_active),
            external_id=_optional_text(payload, "externalId"),
            display_name=_optional_text(payload, "displayName"),
            given_name=given_name,
            family_name=family_name,
        )
    except store.DuplicateUserName:
        raise ScimError(409, "a user with this userName already exists", "uniqueness") from None
    except ValueError as error:
        raise ScimError(400, str(error), "invalidValue") from None
    if row is None:
        # Raced with a delete between the read and the write.
        raise ScimError(404, "user not found")

    _after_user_write(request, principal, existing, row)
    return scim_json(user_to_scim(row))


@router.patch("/scim/v2/Users/{scim_id}")
async def patch_user(scim_id: str, request: Request, principal=Depends(require_scim_principal)):
    """Returns 200 with the full resource, always.

    RFC 7644 3.5.2 permits 204 and REQUIRES 200 when ``attributes`` was
    requested; always answering 200 is simpler than the conditional and is
    legal in both cases.
    """
    payload = await _json_body(request)
    log_scim_operation("PATCH", "Users")
    existing = store.get_user(scim_id)
    if existing is None:
        raise ScimError(404, "user not found")

    # Raises on a malformed PatchOp. Attributes we do not model are a no-op
    # 200, not an error, and specifically NOT a deactivation.
    requested_active = parse_active_operations(payload)
    updates = _patched_attributes(existing, parse_user_attribute_operations(payload))
    if requested_active is not None and requested_active != bool(existing.get("active")):
        updates["active"] = requested_active

    if not updates:
        # Nothing modeled changed: no mutation, no audit row for a non-event,
        # no enqueue. The resource is echoed back unchanged.
        return scim_json(user_to_scim(existing))

    # One write, so the profile and ``active`` change together or not at all.
    try:
        if set(updates) == {"active"}:
            row = store.set_user_active(scim_id, updates["active"])
        else:
            row = store.replace_user(scim_id, **updates)
    except store.DuplicateUserName:
        raise ScimError(409, "a user with this userName already exists", "uniqueness") from None
    except ValueError as error:
        raise ScimError(400, str(error), "invalidValue") from None
    if row is None:
        raise ScimError(404, "user not found")

    _after_user_write(request, principal, existing, row)
    return scim_json(user_to_scim(row))


@router.delete("/scim/v2/Users/{scim_id}", status_code=204)
def delete_user(scim_id: str, request: Request, principal=Depends(require_scim_principal)):
    """204 with a genuinely empty body (RFC 7644 3.6).

    The row is read BEFORE the delete because the sweep needs the email and it
    is unrecoverable afterwards.
    """
    existing = store.get_user(scim_id)
    if existing is None:
        raise ScimError(404, "user not found")
    email = existing.get("email")

    # Marker first, then delete: a deleted user must read as "present and
    # inactive" to the API-key mint check, not as "absent". Best effort; never
    # fails the IdP's response.
    # An earlier address is marked only if no other user holds or held it.
    unshared = [h.address for h in _address_ownership(existing, reason="deleted")[1] if not h.shared]
    for address in [email, *unshared]:
        try:
            store.write_user_tombstone(address)
        except Exception:
            logger.error("Failed to write the SCIM user tombstone; the SCIM response is unaffected")

    if not store.delete_user(scim_id):
        raise ScimError(404, "user not found")

    _audit("scim.user_deleted", principal, scim_id=scim_id)
    # A delete is an offboarding signal exactly like a deactivation, so it
    # always sweeps -- there is no prior state that could make it a no-op.
    # The row is gone, so its earlier addresses are passed on from the read above.
    _offboard(request, existing, reason="deleted")
    # Response, not scim_json: a 204 must carry no body at all, and a
    # JSONResponse would put "null" (four bytes) in it.
    return Response(status_code=204)
