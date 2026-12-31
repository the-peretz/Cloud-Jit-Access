"""AWS sandbox leases: the request and the one self-service extension.

Transport-agnostic. The api adapters reach the lease table ONLY through this
module (ruling 17): ``request_lease``, ``extend_lease``, ``mine`` and
``admin_page`` (the routes), ``sandbox_capability`` (``/v1/me``) and
``sandbox_labels`` (the leased-account label), each presenting an allow-listed
view (``present_lease``); they never import the store.

**Atomic and idempotent (spec R5, F4).** ``request_lease`` reads the
idempotency record FIRST, before the flag, the source, the directory or the
ruleset, so a retry of an accepted request returns its original outcome (even
a terminal one, even while paused, even after the holder's reservation was
released and a later lease created) and a different body under the same key is
an ``IdempotencyConflict``. A replay never creates work and never enqueues. A
new request is one DynamoDB transaction (the lease, the holder's one-open-lease
reservation, the idempotency record): a lost race re-reads the record to tell a
duplicate of this request (same fingerprint, returns the winner's lease; a
different one, ``IdempotencyConflict``) from a request that lost the slot to
another (``InvalidState``, the one-lease copy).

**The flag gates only acceptance** (``sandbox.leases``, spec R11): a NEW lease
and a NEW extension. A replay, the read view, accepted work, convergence and
notices never read it.

**Work goes through the queue, and a failure to enqueue is not fatal.** The
lease row is the durable truth: it stays ``requested`` (or the extension stays
``pending``) and convergence re-enqueues it. ``enqueue`` is injected
(``Enqueue``); ``default_enqueue`` calls the enqueuer the entrypoint registered with
``work_hook`` and raises when none is, so a caller that forgot to wire the queue is
logged at ERROR on every request rather than silently dropping the work. The message
group is ``work_hook.group_for_lease``: ``account#<id>`` once the lease has an account,
else ``lease#<id>``.

Holder emails are casefolded once at the boundary (``strip().casefold()``).
"""

import hashlib
import json
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Protocol
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from src.core import audit, policies
from src.core.errors import IdempotencyConflict, InvalidState, NotAuthorized, NotFound, PolicyViolation, Transient
from src.core.flags import is_enabled
from src.core.sandbox import team as team_dir  # not `team`: request_lease takes a `team` argument
from src.core.sandbox import work_hook
from src.services import sandbox_lease_store as store
from src.services.dynamo import get_account, get_accounts_by_provider, get_config_value

logger = logging.getLogger(__name__)

FLAG = "sandbox.leases"
#: The rule-only provider and permission the ruleset is asked about (spec C6).
RULE_PROVIDER = "aws-sandbox"
RULE_PERMISSION = "lease"
RULE_ACCOUNT = "*"

PROVISION_ACTION = "sandbox_provision"
EXTEND_ACTION = "sandbox_extend"
#: Web console sessions are OAuth principals, not Slack "user"s.
ACTOR_TYPE = "oauth_user"
#: How long after it ENDED the holder's last lease still shows in their view.
LAST_LEASE_VISIBLE = timedelta(days=30)

WEB_ONLY_MESSAGE = "A sandbox can only be requested by a signed-in person in the web console."
APPROVAL_UNSUPPORTED_MESSAGE = (
    "Sandbox requests that need approval aren't supported yet. "
    "Ask an admin to change the sandbox rule to allow or deny."
)
ONE_LEASE_MESSAGE = "You already have a sandbox. Find it under Sandbox › My sandbox."
NO_TEAM_MESSAGE = (
    "You're not in a team group in the directory, so a sandbox can't be tagged to a team. "
    "Ask IT to add you to your Team-… group."
)
PAUSED_MESSAGE = "New sandboxes are paused right now."
ALREADY_EXTENDED_MESSAGE = "This sandbox was already extended."
_DENIED_MESSAGE = "You are not eligible to request a sandbox."
_KEY_REQUIRED_MESSAGE = "An Idempotency-Key is required."
_KEY_REUSED_MESSAGE = "This Idempotency-Key has already been used. Send a new one."
_KEY_CONFLICT_MESSAGE = "This Idempotency-Key was already used with a different request."
_JUSTIFICATION_MESSAGE = "Tell us what you'll use the sandbox for: a justification is required."
_JIRA_MESSAGE = "The Jira ticket must be a key like RND-1234 or an https:// link."

_JIRA_PROJECT = re.compile(r"[A-Z][A-Z0-9]+")

#: view name -> (CloudAccess-Config key, default, integers only)
_TERMS = {
    "lease_days": ("sandbox_lease_days", 15, True),
    "extend_total_days": ("sandbox_extend_total_days", 30, True),
    "notice_usd": ("sandbox_notice_usd", 200, False),
    "freeze_usd": ("sandbox_freeze_usd", 400, False),
}


class Enqueue(Protocol):
    """``work.enqueue``'s shape (the sandbox FIFO work queue)."""

    def __call__(self, action: str, payload: dict, *, group: str) -> None: ...


class EnqueueUnavailable(Exception):
    """No work queue is wired into this call."""


def default_enqueue(action: str, payload: dict, *, group: str) -> None:
    """Enqueue through the function ``work_hook`` carries (the entrypoint registered ``work.enqueue``).

    Not through ``work.py``: core never imports it (ruling R5-1). ``QueueDisabled`` propagates and
    :func:`_enqueue` swallows it with every other failure; with nothing registered this raises
    :class:`EnqueueUnavailable`, so a caller that forgot to wire the queue is logged on every request.
    """
    enqueue = work_hook.enqueuer()
    if enqueue is None:
        raise EnqueueUnavailable("no sandbox work queue is wired into this call; pass enqueue=")
    enqueue(action, payload, group=group)


# --- Small helpers -------------------------------------------------------------


def _fold(email: Any) -> str:
    folded = email.strip().casefold() if isinstance(email, str) else ""
    if not folded:
        raise NotAuthorized("A signed-in holder is required.")
    return folded


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    """The store's fixed-width UTC form: ``kind-created-index`` sorts it as a string."""
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _audit(action: str, holder: str, details: dict) -> None:
    audit.emit(action, holder, ACTOR_TYPE, details=details)


def _require_key(idempotency_key: Any) -> str:
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise PolicyViolation(_KEY_REQUIRED_MESSAGE)
    return idempotency_key


def _require_accepting() -> None:
    if not is_enabled(FLAG):
        raise PolicyViolation(PAUSED_MESSAGE)


ISB_UNAVAILABLE_MESSAGE = (
    "Sandbox requests are temporarily unavailable: the sandbox service is not fully set up yet. "
    "An administrator has been told; please try again later."
)


def _require_isb_available() -> None:
    """Refuse a NEW request while the revoke side cannot build its ISB client.

    Accepting one would hold the holder's one-lease reservation on a lease that stays ``requested`` until someone
    fixes the configuration. The api cannot build the client itself (its ExternalId is in SSM, readable only by the
    revoke role), so it reads the marker the revoke side keeps fresh. A marker that cannot be read lets the request
    through: the lease then waits and the revoke side alerts, which is recoverable, where a refusal for a read
    error would be an outage of its own.
    """
    try:
        unavailable = store.isb_unavailable_recently(now=_now())
    except Exception as error:  # noqa: BLE001 -- see the docstring
        logger.warning(
            "Could not read the ISB availability marker; the request goes ahead (exception_class=%s)",
            type(error).__name__,
        )
        return
    if unavailable:
        raise Transient(ISB_UNAVAILABLE_MESSAGE, reason_code="sandbox_isb_unavailable")


def _enqueue(enqueue: Enqueue, action: str, lease: dict) -> None:
    """Hand the work to the queue. NEVER fatal: the row is the durable truth and
    convergence re-enqueues it. Logged at ERROR so an unwired or failing queue
    is visible, without the exception text."""
    try:
        enqueue(action, {"lease_id": lease["lease_id"]}, group=work_hook.group_for_lease(lease))
    except Exception as error:  # noqa: BLE001 -- see the docstring: any enqueue failure is non-fatal
        logger.error(
            "Could not enqueue sandbox work; convergence will pick it up (action=%s lease_id=%s exception_class=%s)",
            action,
            lease.get("lease_id"),
            type(error).__name__,
        )


def fingerprint(justification: Any, jira_ref: Any, team: Any) -> str:
    """sha256 over a canonical JSON of the request body AS SUPPLIED.

    Nothing is stripped or resolved first (``team`` is what the caller sent,
    not the team it resolved to), so two bodies are the same request only if
    they are the same bytes of intent.
    """
    canonical = json.dumps(
        {"justification": justification, "jira_ref": jira_ref, "team": team},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _replay(record: dict, expected_fingerprint: str) -> dict:
    if record.get("fingerprint") != expected_fingerprint:
        raise IdempotencyConflict(_KEY_CONFLICT_MESSAGE)
    lease = store.get_lease(record["lease_id"])
    if lease is None:
        raise InvalidState("That sandbox request is no longer available.")
    return lease


# --- Validation ----------------------------------------------------------------


def _clean_justification(justification: Any) -> str:
    if not isinstance(justification, str) or not justification.strip():
        raise PolicyViolation(_JUSTIFICATION_MESSAGE)
    return justification.strip()


def _clean_jira_ref(jira_ref: Any) -> str | None:
    if jira_ref is None:
        return None
    if not isinstance(jira_ref, str):
        raise PolicyViolation(_JIRA_MESSAGE)
    ref = jira_ref.strip()
    if not ref:
        return None
    project, _, number = ref.partition("-")
    if _JIRA_PROJECT.fullmatch(project) and number.isascii() and number.isdecimal():
        return ref
    if ref.startswith("https://") and not any(char.isspace() for char in ref) and urlsplit(ref).hostname:
        return ref
    raise PolicyViolation(_JIRA_MESSAGE)


def _resolve_team(holder: str, supplied: Any) -> str:
    teams = team_dir.teams_for(holder)
    if supplied is not None and not isinstance(supplied, str):
        raise PolicyViolation("The team must be text.")
    chosen = supplied.strip() if supplied else ""
    if not teams:
        _audit("sandbox.lease_refused", holder, {"reason": "no_team"})
        raise PolicyViolation(NO_TEAM_MESSAGE)
    if len(teams) == 1:
        if chosen and chosen != teams[0]:
            _audit("sandbox.lease_refused", holder, {"reason": "team_mismatch", "team": chosen})
            raise PolicyViolation(f"You can only request a sandbox for your own team ({teams[0]}).")
        return teams[0]
    if chosen not in teams:
        _audit("sandbox.lease_refused", holder, {"reason": "team_required", "team": chosen or None})
        raise PolicyViolation(f"Choose one of your teams: {', '.join(teams)}.")
    return chosen


def _require_rule_allows(holder: str) -> None:
    try:
        decision = policies.evaluate_request(holder, RULE_PROVIDER, RULE_ACCOUNT, RULE_PERMISSION)
    except Exception as error:  # noqa: BLE001 -- an unreadable ruleset must refuse (retryably), never allow
        logger.error("Could not evaluate the sandbox rule (exception_class=%s)", type(error).__name__)
        raise Transient(
            "Could not check your eligibility; try again shortly.", reason_code="ruleset_unavailable"
        ) from error
    if decision.action == "allow":
        return
    details = {"reason": decision.action, "rule_id": decision.rule_id}
    if decision.action == "require_approval":
        # Spec C6: approval is not built for leases in v1, so it is a refusal, not a pending state.
        _audit("sandbox.lease_refused", holder, details)
        raise PolicyViolation(APPROVAL_UNSUPPORTED_MESSAGE)
    _audit("sandbox.lease_refused", holder, {**details, "reason": "deny"})
    raise PolicyViolation(_DENIED_MESSAGE)


# --- Request -------------------------------------------------------------------


def request_lease(
    *,
    holder_email: str,
    source: str,
    justification: str,
    jira_ref: str | None,
    team: str | None,
    idempotency_key: str,
    enqueue: Enqueue = default_enqueue,
) -> dict:
    """Accept a sandbox request: returns the lease row (``requested``).

    Raises ``IdempotencyConflict`` (same key, different body), ``PolicyViolation``
    (paused, validation, team, ruleset), ``NotAuthorized`` (not the web),
    ``InvalidState`` (the holder already has a sandbox) and ``Transient`` (the
    directory or the ruleset could not be read, or the ISB client cannot be built).
    """
    holder = _fold(holder_email)
    key = _require_key(idempotency_key)
    body_fingerprint = fingerprint(justification, jira_ref, team)

    # 1. The idempotency lookup is first: a replay is never gated, never creates work.
    record = store.get_idempotency(holder, key)
    if record is not None:
        return _replay(record, body_fingerprint)

    # 2-3. Acceptance gates.
    _require_accepting()
    if source != "web":
        raise NotAuthorized(WEB_ONLY_MESSAGE)
    _require_isb_available()

    # 4-6. Validate, resolve the team, ask the ruleset.
    clean_justification = _clean_justification(justification)
    clean_jira_ref = _clean_jira_ref(jira_ref)
    chosen_team = _resolve_team(holder, team)
    _require_rule_allows(holder)

    # 7. One transaction: the lease, the holder's reservation and the idempotency record.
    lease = {
        "lease_id": str(uuid.uuid4()),
        "status": "requested",
        "holder_email": holder,
        "created_at": _iso(_now()),
        "team": chosen_team,
        "justification": clean_justification,
        "jira_ref": clean_jira_ref,
        "idempotency_key": key,
        "fingerprint": body_fingerprint,
        "source": "web",
    }
    lease = {name: value for name, value in lease.items() if value is not None}
    lease["notices"] = {}
    try:
        store.create_lease_with_reservation(
            lease, holder_email=holder, idempotency={"key": key, "fingerprint": body_fingerprint}
        )
    except store.ReservationTaken as lost:
        # Lost a race (or retried). The winning transaction wrote the idem record
        # with the holder's reservation, so a consistent re-read tells a duplicate
        # of THIS request (replay, or a conflict on a different body) from one
        # that lost the slot to another.
        record = store.get_idempotency(holder, key)
        if record is not None:
            return _replay(record, body_fingerprint)
        if isinstance(lost, store.IdempotencyKeyTaken):
            # The key's record is past its TTL but not yet deleted: not "you have a sandbox".
            raise InvalidState(_KEY_REUSED_MESSAGE) from lost
        if isinstance(lost, store.TransactionConflict):
            # The loser of a REAL concurrent transaction: the winner may not be visible yet.
            holder_row = store.get_holder(holder)
            if not (holder_row and holder_row.get("open_lease_id")):
                logger.warning("Sandbox request lost a transaction race with no visible winner; retryable")
                raise Transient(
                    "Your request collided with another one; try again.", reason_code="sandbox_request_conflict"
                ) from lost
        _audit("sandbox.lease_refused", holder, {"reason": "one_lease"})
        raise InvalidState(ONE_LEASE_MESSAGE) from lost

    # 8. Audit, then enqueue (not fatal: the row stays requested and convergence re-enqueues it).
    _audit(
        "sandbox.lease_requested",
        holder,
        {"lease_id": lease["lease_id"], "team": chosen_team, "jira_ref": clean_jira_ref},
    )
    _enqueue(enqueue, PROVISION_ACTION, lease)
    return lease


# --- Extension -----------------------------------------------------------------

_ABSENT = object()
#: DynamoDB codes for a plain write that lost to a transaction, or was throttled: retry, don't refuse.
_UPDATE_CONTENTION_CODES = frozenset(
    {"TransactionConflictException", "ProvisionedThroughputExceededException", "ThrottlingException"}
)


def _extension_replay_or_refusal(lease: dict, key: str) -> dict:
    extension = lease.get("extension", _ABSENT)
    if isinstance(extension, dict) and extension.get("key") == key:
        return lease
    raise InvalidState(ALREADY_EXTENDED_MESSAGE, current_status=lease.get("status"))


def extend_lease(
    *,
    holder_email: str,
    source: str,
    lease_id: str,
    idempotency_key: str,
    enqueue: Enqueue = default_enqueue,
) -> dict:
    """Ask for the one extension (to ``started_at`` + ``sandbox_extend_total_days``).

    The extension is recorded ``pending`` by a conditional write
    (``status = active AND attribute_not_exists(extension)``); the worker confirms it
    only when ISB reports the new expiry (R7). Returns the lease with its extension.
    """
    holder = _fold(holder_email)
    key = _require_key(idempotency_key)

    # 1. Ownership: someone else's lease is indistinguishable from a missing one.
    if not isinstance(lease_id, str) or not lease_id.strip():
        raise NotFound("Sandbox not found.")
    lease = store.get_lease(lease_id)
    if lease is None or str(lease.get("holder_email") or "").strip().casefold() != holder:
        raise NotFound("Sandbox not found.")

    # 2. A replay answers even while paused; a second key is refused.
    if "extension" in lease:
        return _extension_replay_or_refusal(lease, key)

    # 3. Acceptance gates.
    _require_accepting()
    if source != "web":
        raise NotAuthorized(WEB_ONLY_MESSAGE)

    status = lease.get("status")
    if status != "active":
        raise InvalidState("Only an active sandbox can be extended.", current_status=status)
    started_at = _parse(lease.get("started_at"))
    if started_at is None:
        logger.error("Active sandbox lease has no usable started_at (lease_id=%s)", lease_id)
        raise InvalidState("This sandbox has no start time yet; try again shortly.", current_status=status)

    # 4. The conditional write.
    total_days = _term("extend_total_days", strict=True)
    extension = {
        "key": key,
        "status": "pending",
        "target_expires_at": _iso(started_at + timedelta(days=total_days)),
        "requested_at": _iso(_now()),
        "attempts": 0,
    }
    contended: ClientError | None = None
    try:
        won = store.claim(
            lease_id,
            from_statuses={"active"},
            to_status="active",
            set_fields={"extension": extension},
            extra_condition="attribute_not_exists(#xext)",
            names={"#xext": "extension"},
        )
    except ClientError as error:
        # A plain write is rejected while a transaction (finish) holds the lease row:
        # an unknown outcome, resolved by the re-read below, never a raw 500.
        if error.response.get("Error", {}).get("Code") not in _UPDATE_CONTENTION_CODES:
            raise
        won, contended = False, error
    if not won:
        current = store.get_lease(lease_id)
        if current is None:
            raise NotFound("Sandbox not found.")
        if "extension" in current:
            return _extension_replay_or_refusal(current, key)
        if contended is not None:
            logger.warning("Sandbox extension lost a write race with no visible winner (lease_id=%s)", lease_id)
            raise Transient(
                "Your request collided with another change; try again.", reason_code="sandbox_request_conflict"
            ) from contended
        raise InvalidState("Only an active sandbox can be extended.", current_status=current.get("status"))

    # 5. Audit, then enqueue (not fatal: convergence picks up pending extensions).
    _audit(
        "sandbox.lease_extension_requested",
        holder,
        {"lease_id": lease_id, "target_expires_at": extension["target_expires_at"]},
    )
    _enqueue(enqueue, EXTEND_ACTION, lease)
    return {**lease, "extension": extension}


# --- Read view -----------------------------------------------------------------


def _term(name: str, *, strict: bool) -> int | float:
    """One sandbox term from config. A missing key is its default. A garbage or
    unreadable value RAISES when ``strict`` (it decides an extension's deadline) and
    falls back to the default, logged, when not (a display value)."""
    key, default, integers_only = _TERMS[name]
    try:
        raw = get_config_value(key)
    except Exception as error:  # noqa: BLE001
        if strict:
            raise Transient("Sandbox terms are unavailable.", reason_code="sandbox_terms_unavailable") from error
        logger.error("Could not read a sandbox term (key=%s exception_class=%s)", key, type(error).__name__)
        return default
    if raw is None:
        return default
    if isinstance(raw, Decimal):
        raw = int(raw) if raw == raw.to_integral_value() else float(raw)
    valid = (
        not isinstance(raw, bool)
        and (isinstance(raw, int) if integers_only else isinstance(raw, (int, float)))
        and raw > 0
    )
    if not valid:
        logger.error("Ignoring an invalid sandbox term (key=%s)", key)
        if strict:
            raise Transient("Sandbox terms are misconfigured.", reason_code="sandbox_terms_invalid")
        return default
    return raw


def _lease_ended_at(lease: dict) -> datetime | None:
    """When a terminal lease's visibility window starts: its ``expires_at`` (the
    end of an ended lease), else ``created_at`` (a lease that failed before it
    ever had an expiry). None when neither parses."""
    return _parse(lease.get("expires_at")) or _parse(lease.get("created_at"))


def visible_lease(holder_email: str) -> dict | None:
    "The lease the holder's console should show, or None."
    holder = _fold(holder_email)
    row = store.get_holder(holder)
    if not row:
        return None
    if row.get("open_lease_id"):
        return store.get_lease(row["open_lease_id"])
    if not row.get("last_lease_id"):
        return None
    lease = store.get_lease(row["last_lease_id"])
    if lease is None:
        return None
    ended_at = _lease_ended_at(lease)
    if ended_at is not None and _now() - ended_at <= LAST_LEASE_VISIBLE:
        return lease
    return None


def my_view(holder_email: str) -> dict:
    """What the holder's My sandbox page needs: the lease to show (``visible_lease``),
    their teams, the displayed terms, and whether new requests are being accepted.
    Never flag-gated: a paused system still reads.

    ``teams`` is ``None`` (unknown, retry) when the directory cannot be read, never
    ``[]``, which would read as "not in a team"; a directory blip must not hide a
    lease that is perfectly readable.
    """
    holder = _fold(holder_email)
    try:
        teams = team_dir.teams_for(holder)
    except Transient:
        teams = None
    return {
        "lease": visible_lease(holder),
        "teams": teams,
        "terms": {name: _term(name, strict=False) for name in _TERMS},
        "accepting": is_enabled(FLAG),
    }


# --- Presentation and the read helpers the api adapters call -------------------

PROVISIONING_DELAYED_AFTER = timedelta(minutes=30)
#: Admin list page size (the ``kind-created-index`` newest-first walk).
ADMIN_PAGE_SIZE = 50
#: A ceiling on the grant walk for one lease's "who has access" card.
_GRANT_PAGES = 20
_ADMIN_CURSOR_KEYS = frozenset({"pk", "kind", "created_at"})
#: DynamoDB codes that are load, not a refusal: the same retryable outcome as a lost transaction race.
_RETRYABLE_CODES = _UPDATE_CONTENTION_CODES | frozenset({"RequestLimitExceeded", "TransactionInProgressException"})


class InvalidCursor(ValueError):
    """The admin list's cursor is not one this list produced."""


def retryable_from(error: ClientError) -> Transient | None:
    """A throttle or contention ``ClientError`` as the retryable ``Transient``; None for any other code.

    The create transaction itself can be throttled at the top level, which the store lets propagate
    raw: the api edge calls this so that is a retryable 503, not a 500.
    """
    code = error.response.get("Error", {}).get("Code")
    if code in _RETRYABLE_CODES:
        logger.warning("Sandbox store throttled or contended (code=%s)", code)
        return Transient("The sandbox service is busy; try again shortly.", reason_code="sandbox_store_throttled")
    return None


def accepting() -> bool:
    """Whether NEW requests and extensions are accepted (the flag, read once)."""
    return is_enabled(FLAG)


def _spend(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return None
    return amount if amount == amount and amount not in (float("inf"), float("-inf")) else None


def present_lease(
    lease: dict, *, viewer_email: str | None = None, accepting: bool | None = None, grants: list[dict] | None = None
) -> dict:
    """The allow-listed view of a RAW store row: exactly the ``SandboxLease`` fields, nothing else.

    The raw row carries internals (``fingerprint``, ``idempotency_key``, ``notices``, the claims, the
    extension's key and attempt count) that must never reach a response, so this builds the view field by
    field instead of filtering. ``can_extend`` is the holder's, while accepting, on an active lease with no
    extension. ``grants`` is passed in (None = not loaded or unreadable).
    """
    extension = lease.get("extension")
    holder = str(lease.get("holder_email") or "").strip().casefold()
    viewer = viewer_email.strip().casefold() if isinstance(viewer_email, str) else ""
    open_to_accept = is_enabled(FLAG) if accepting is None else accepting
    created_at = _parse(lease.get("created_at"))
    delayed = (
        lease.get("status") == "provisioning"
        and created_at is not None
        and _now() - created_at > PROVISIONING_DELAYED_AFTER
    )
    return {
        "lease_id": lease.get("lease_id"),
        "status": lease.get("status"),
        "end_reason": lease.get("end_reason"),
        "holder_email": lease.get("holder_email"),
        "team": lease.get("team"),
        "account_id": lease.get("account_id"),
        "account_name": lease.get("account_name"),
        "justification": lease.get("justification"),
        "jira_ref": lease.get("jira_ref"),
        "created_at": lease.get("created_at"),
        "started_at": lease.get("started_at"),
        "expires_at": lease.get("expires_at"),
        "extension": (
            {"status": extension.get("status"), "target_expires_at": extension.get("target_expires_at")}
            if isinstance(extension, dict)
            else None
        ),
        "provisioning_delayed": bool(delayed),
        "can_extend": bool(
            lease.get("status") == "active"
            and "extension" not in lease
            and bool(viewer)
            and viewer == holder
            and open_to_accept
        ),
        "last_spend_usd": _spend(lease.get("last_spend_usd")),
        "last_spend_at": lease.get("last_spend_at"),
        "grants": grants,
    }


def _grants_for(lease: dict) -> list[dict]:
    """Who has bot access on this lease's account right now, each with their expiry.

    ``list_active_grants`` matches the account as a case-insensitive SUBSTRING, so every hit is
    re-matched exactly, and only grants stamped with THIS lease's id count (an older holder's grant on
    the reused account never shows). Walks every page: a short page is not the end (only a None cursor is).
    """
    from src.core import grants as core_grants

    account_id, lease_id = lease.get("account_id"), lease.get("lease_id")
    if not account_id or not lease_id:
        return []
    found: list[dict] = []
    cursor = None
    for _ in range(_GRANT_PAGES):
        page, cursor = core_grants.list_active_grants(account_id=account_id, limit=100, start_key=cursor)
        found.extend(
            {"email": grant.user_email, "role": grant.permission, "expires_at": grant.expires_at}
            for grant in page
            if grant.account_id == account_id and getattr(grant, "sandbox_lease_id", None) == lease_id
        )
        if cursor is None:
            return found
    raise Transient("Too many grants to list.", reason_code="sandbox_grants_unbounded")


def _default_role(lease: dict) -> str | None:
    """The first role the leased account offers (`sandbox_pool_roles` order), or None if not known."""
    if not lease.get("account_id"):
        return None
    try:
        roles = (get_account(lease["account_id"]) or {}).get("available_roles") or []
        return roles[0]["name"] if roles else None
    except Exception as error:  # noqa: BLE001 -- only preselects a form field
        logger.warning(
            "Could not read the sandbox account's roles (lease_id=%s exception_class=%s)",
            lease.get("lease_id"),
            type(error).__name__,
        )
        return None


def mine(holder_email: str) -> dict:
    """``my_view`` with the lease presented for its holder, and, while it is active, who has access.

    ``grants`` is None when it cannot be read (the card says "unknown"), never an empty list that
    would read as "nobody has access".
    """
    view = my_view(holder_email)
    raw = view["lease"]
    lease = None
    default_role = None
    if raw is not None:
        grants: list[dict] | None = []
        if raw.get("status") == "active":
            default_role = _default_role(raw)
            try:
                grants = _grants_for(raw)
            except Exception as error:  # noqa: BLE001 -- a display field: degrade to unknown, loudly
                logger.error(
                    "Could not list grants for a sandbox lease (lease_id=%s exception_class=%s)",
                    raw.get("lease_id"),
                    type(error).__name__,
                )
                grants = None
        lease = present_lease(raw, viewer_email=holder_email, accepting=view["accepting"], grants=grants)
    return {**view, "lease": lease, "default_role": default_role}


def _valid_cursor(start_key: dict | None) -> dict | None:
    if start_key is None:
        return None
    ok = (
        isinstance(start_key, dict)
        and set(start_key) == _ADMIN_CURSOR_KEYS
        and all(isinstance(value, str) for value in start_key.values())
        and start_key["kind"] == "lease"
        and start_key["pk"].startswith("lease#")
        and _parse(start_key["created_at"]) is not None
    )
    if not ok:
        raise InvalidCursor("The cursor is not valid.")
    return dict(start_key)


def _pool_account_ids() -> list[str]:
    rows = get_accounts_by_provider("aws")
    return [
        row["account_id"]
        for row in rows
        if row.get("sandbox_pool") is True and isinstance(row.get("account_id"), str) and row["account_id"]
    ]


def pool_summary() -> dict:
    """Pool health from the bot's own data: catalog rows marked ``sandbox_pool``, and which of them an
    open lease holds (each account's authoritative pointer, re-read). No ISB call. A read that fails
    leaves the unknown counts ``None``, never a wrong number."""
    unknown = {"total": None, "leased": None, "idle": None}
    try:
        pool = _pool_account_ids()
    except Exception as error:  # noqa: BLE001 -- the list itself is still worth returning
        logger.error("Could not read the sandbox pool catalog (exception_class=%s)", type(error).__name__)
        return unknown
    try:
        leased = 0
        for account_id in pool:
            lease = store.current_lease_for_account(account_id)
            if lease is not None and lease.get("status") in store.OPEN_STATUSES:
                leased += 1
    except Exception as error:  # noqa: BLE001
        logger.error("Could not read sandbox pool leases (exception_class=%s)", type(error).__name__)
        return {"total": len(pool), "leased": None, "idle": None}
    return {"total": len(pool), "leased": leased, "idle": len(pool) - leased}


def admin_page(start_key: dict | None) -> dict:
    """One newest-first page of every lease (the admin list), presented without grants, plus pool health.

    ``start_key`` is untrusted (an api cursor): it is shape-checked here (``InvalidCursor``), and a
    DynamoDB ``ValidationException`` for a key that does not belong to the index is the same refusal. A
    throttle is the retryable ``Transient``. Never flag-gated.
    """
    cursor = _valid_cursor(start_key)
    try:
        rows, next_key = store.list_leases_page(limit=ADMIN_PAGE_SIZE, start_key=cursor)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ValidationException":
            raise InvalidCursor("The cursor is not valid.") from error
        retryable = retryable_from(error)
        if retryable is not None:
            raise retryable from error
        raise
    open_to_accept = is_enabled(FLAG)
    return {
        "items": [present_lease(row, accepting=open_to_accept) for row in rows],
        "next_key": next_key,
        "pool": pool_summary(),
    }


def _isb_configured() -> bool:
    value = get_config_value("isb_api_url")
    return isinstance(value, str) and bool(value.strip())


def sandbox_capability(email: str, *, sees_all_leases: bool) -> dict:
    """``/v1/me``'s ``sandbox: {visible, accepting}``. Never raises: every read here is advisory.

    ``accepting`` is the flag. ``visible`` is wider so a rollback never hides running work: accepting,
    OR the caller has a lease the console should show (``visible_lease``: its one window rule), OR the
    caller may list every lease (admin or view role) and ISB is configured. A failed read counts as
    "not visible" for that clause only.
    """
    try:
        open_to_accept = is_enabled(FLAG)
    except Exception as error:  # noqa: BLE001
        logger.error("Could not read the sandbox flag (exception_class=%s)", type(error).__name__)
        open_to_accept = False
    visible = open_to_accept
    if not visible:
        try:
            visible = visible_lease(email) is not None
        except Exception as error:  # noqa: BLE001
            logger.error("Could not read the caller's sandbox lease (exception_class=%s)", type(error).__name__)
    if not visible and sees_all_leases:
        try:
            visible = _isb_configured()
        except Exception as error:  # noqa: BLE001
            logger.error("Could not read the ISB configuration (exception_class=%s)", type(error).__name__)
    return {"visible": bool(visible), "accepting": bool(open_to_accept)}


def sandbox_labels(account_ids) -> dict[str, dict]:
    """``{account_id: {holder_email, expires_at}}`` for the pool accounts a lease holds RIGHT NOW.

    Built from each account's authoritative pointer and the lease it names (``current_lease_for_account``,
    consistent reads), never from a GSI row. An account missing from the result is not listable: no active
    lease, an expiry that is missing, malformed or past, or a read that failed (the safe outcome).
    """
    labels: dict[str, dict] = {}
    for account_id in account_ids:
        try:
            lease = store.current_lease_for_account(account_id)
        except Exception as error:  # noqa: BLE001 -- hide this row rather than label it from a guess
            logger.error(
                "Could not read the lease of a pool account (account_id=%s exception_class=%s)",
                account_id,
                type(error).__name__,
            )
            continue
        if not lease or lease.get("status") != "active":
            continue
        expires_at = _parse(lease.get("expires_at"))
        if expires_at is None or expires_at <= _now():
            continue
        labels[account_id] = {"holder_email": lease.get("holder_email"), "expires_at": lease["expires_at"]}
    return labels
