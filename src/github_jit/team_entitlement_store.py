"""Which GitHub team memberships the bot gave, and whether one may be removed.

The safety rule: a permanent membership, or one that existed before the bot,
never reaches a removal. Every rule that guards it is part of the DynamoDB
write. The reads only choose which refusal reason to report.

One partition per person and team. ``GRANT#<grant_id>`` holds one grant and
``CURRENT`` serialises the work on that person and team.
"""

from __future__ import annotations

import dataclasses
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id

logger = logging.getLogger(__name__)

DUE_INDEX_NAME = "due-index"
SUBJECT_INDEX_NAME = "subject-index"

_DUE_SHARD = "0"
_CURRENT = "CURRENT"
_GRANT_PREFIX = "GRANT#"

_RESERVED = "reserved"
_ADDING = "adding"
_ACTIVE = "active"
_REMOVING = "removing"
_ENDED = "ended"
_FAILED = "failed"
_SUPERSEDED = "superseded"
_UNCLEAR = "unclear"
_UNFINISHED = (_RESERVED, _ADDING, _ACTIVE, _REMOVING)

_BUSY_ADD = "add"
_BUSY_REMOVE = "remove"

# Longer than the authority's redelivery window (about 8 min).
_RESERVED_DUE = timedelta(minutes=15)
_ADDING_DUE = timedelta(seconds=180)
_REMOVING_DUE = timedelta(minutes=5)

_SET_DUE = "#due_at = :due_at, #due_shard = :due_shard"
_REMOVE_BUSY = "#busy_grant_id, #busy_kind"
_HOLDS_LOCK = "#busy_grant_id = :grant"


class TeamStateConflict(Exception):
    """A change the stored rows do not allow. ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclasses.dataclass(frozen=True)
class TeamGrant:
    entitlement_key: str
    grant_id: str
    intent_id: str
    organization_id: str
    team_id: str
    github_user_id: str
    grant_mode: str
    state: str
    reason: str | None
    granted_at: datetime | None
    expires_at: datetime | None
    observed_absent_at: datetime | None
    schedule_name: str | None
    superseded_by: str | None
    attempts: int
    due_at: datetime | None
    updated_at: datetime


def _epoch(value: datetime) -> int:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return int(value.timestamp())


def _iso(value: datetime) -> str:
    _epoch(value)
    return value.astimezone(UTC).isoformat()


def _attribute(value: str | int) -> dict:
    return {"N": str(value)} if isinstance(value, int) else {"S": value}


def _text(item: dict, name: str) -> str | None:
    return item.get(name, {}).get("S")


def _number(item: dict, name: str) -> int | None:
    value = item.get(name, {}).get("N")
    return None if value is None else int(value)


def _moment(item: dict, name: str) -> datetime | None:
    value = _text(item, name)
    return None if value is None else datetime.fromisoformat(value)


def _instant(item: dict, name: str) -> datetime | None:
    value = _number(item, name)
    return None if value is None else datetime.fromtimestamp(value, UTC)


def _parse(item: dict) -> TeamGrant:
    return TeamGrant(
        entitlement_key=item["pk"]["S"],
        grant_id=item["grant_id"]["S"],
        intent_id=item["intent_id"]["S"],
        organization_id=item["organization_id"]["S"],
        team_id=item["team_id"]["S"],
        github_user_id=item["github_user_id"]["S"],
        grant_mode=_text(item, "grant_mode"),
        state=item["state"]["S"],
        reason=_text(item, "reason"),
        granted_at=_moment(item, "granted_at"),
        expires_at=_instant(item, "expires_at"),
        observed_absent_at=_moment(item, "observed_absent_at"),
        schedule_name=_text(item, "schedule_name"),
        superseded_by=_text(item, "superseded_by"),
        attempts=_number(item, "attempts"),
        due_at=_instant(item, "due_at"),
        updated_at=_moment(item, "updated_at"),
    )


def _arguments(expressions: tuple[str, ...], values: dict) -> dict:
    """Declare exactly the names and values the expressions use; DynamoDB
    refuses a request that declares more. ``#x`` always means attribute ``x``.
    """
    text = " ".join(expressions)
    arguments: dict = {"ExpressionAttributeNames": {f"#{n}": n for n in re.findall(r"#(\w+)", text)}}
    used = set(re.findall(r":(\w+)", text))
    if used:
        arguments["ExpressionAttributeValues"] = {f":{n}": _attribute(values[n]) for n in used}
    return arguments


def _state_refusal(grant: dict | None, *states: str) -> str | None:
    if grant is None:
        return "not_found"
    return None if _text(grant, "state") in states else "wrong_state"


def _mode_refusal(grant: dict | None) -> str | None:
    if grant is None:
        return "not_found"
    return None if _text(grant, "grant_mode") in (TEMPORARY, PERMANENT) else "unknown_mode"


def _lock_refusal(current: dict, grant_id: str) -> str | None:
    return None if _text(current, "busy_grant_id") == grant_id else "not_busy"


class TeamEntitlementStore:
    def __init__(self, *, table_name: str, region_name: str | None = None, dynamodb_client: Any = None) -> None:
        self._client = dynamodb_client or boto3.client("dynamodb", region_name=region_name)
        self._table_name = table_name

    # -- reservation -------------------------------------------------------

    def reserve(self, *, intent: TeamIntent, hours: int | None, now: datetime) -> tuple[TeamGrant, bool]:
        """Take the lock for one person and team. ``False`` means this grant
        was already recorded and nothing was written.
        """
        temporary = intent.grant_mode == TEMPORARY
        if temporary and (not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0):
            raise ValueError("a temporary grant needs hours as a positive int")
        if not temporary and hours is not None:
            raise ValueError("a permanent grant has no hours")
        key, grant_id = intent.entitlement_key(), team_grant_id(intent.intent_id)
        extra: dict = {"due_at": _epoch(now + _RESERVED_DUE), "due_shard": _DUE_SHARD}
        if temporary:
            extra["expires_at"] = _epoch(now) + hours * 3600

        free = "attribute_not_exists(#busy_grant_id)"
        if temporary:
            free += " AND attribute_not_exists(#temporary_grant_id)"
        writes = [
            self._new_grant(intent, _RESERVED, now, extra),
            self._update(
                key,
                _CURRENT,
                condition=free,
                expression="SET #busy_grant_id = :grant, #busy_kind = :add",
                grant=grant_id,
                add=_BUSY_ADD,
            ),
        ]
        try:
            self._client.transact_write_items(TransactItems=writes)
        except ClientError as error:
            self._reraise_unless_refused(error)
            grant, current = self._rows(key, grant_id)
            if grant is not None:
                return _parse(grant), False
            if _text(current, "busy_grant_id") is not None:
                busy = "removal_running" if _text(current, "busy_kind") == _BUSY_REMOVE else "add_running"
                raise TeamStateConflict(busy) from error
            if temporary and _text(current, "temporary_grant_id") is not None:
                raise TeamStateConflict("temporary_active") from error
            raise TeamStateConflict("contention") from error
        return self.read_grant(key, grant_id), True

    def record_refused(self, *, intent: TeamIntent, reason: str, now: datetime) -> TeamGrant:
        """Keep a refused request as a failed grant, leaving the lock alone."""
        key, grant_id = intent.entitlement_key(), team_grant_id(intent.intent_id)
        try:
            self._client.transact_write_items(TransactItems=[self._new_grant(intent, _FAILED, now, {"reason": reason})])
        except ClientError as error:
            self._reraise_unless_refused(error)
            if self.read_grant(key, grant_id) is None:
                raise TeamStateConflict("contention") from error
        return self.read_grant(key, grant_id)

    # -- the add -----------------------------------------------------------

    def record_schedule(self, entitlement_key: str, grant_id: str, *, schedule_name: str, now: datetime) -> TeamGrant:
        def why(grant, current):
            if grant is not None and _text(grant, "grant_mode") == PERMANENT:
                return "permanent"
            return _mode_refusal(grant) or _state_refusal(grant, _RESERVED)

        write = self._update_grant(
            entitlement_key,
            grant_id,
            now,
            condition="#state = :reserved AND #grant_mode = :temporary",
            sets="#schedule_name = :schedule_name",
            reserved=_RESERVED,
            temporary=TEMPORARY,
            schedule_name=schedule_name,
        )
        return self._commit(entitlement_key, grant_id, why, [write])

    def mark_adding(self, entitlement_key: str, grant_id: str, *, observed_absent: bool, now: datetime) -> TeamGrant:
        """Record that the add is about to be sent. A temporary grant needs the
        person to have been seen outside the team; that is what later allows
        removing them. A permanent grant may instead take over from a
        temporary one.
        """
        absent = observed_absent is True

        def why(grant, current):
            refusal = _mode_refusal(grant) or _state_refusal(grant, _RESERVED)
            if refusal:
                return refusal
            if _text(grant, "grant_mode") == TEMPORARY:
                if _text(grant, "schedule_name") is None:
                    return "not_scheduled"
                return None if absent else "not_observed_absent"
            return None if absent or _text(current, "temporary_grant_id") else "not_observed_absent"

        condition = "#state = :reserved AND #grant_mode = :permanent"
        sets = f"#state = :adding, {_SET_DUE}"
        if absent:
            condition = (
                "#state = :reserved AND (#grant_mode = :permanent"
                " OR (#grant_mode = :temporary AND attribute_exists(#schedule_name)))"
            )
            sets += ", #observed_absent_at = :now"
        writes = [
            self._update_grant(
                entitlement_key,
                grant_id,
                now,
                condition=condition,
                sets=sets,
                reserved=_RESERVED,
                adding=_ADDING,
                permanent=PERMANENT,
                temporary=TEMPORARY,
                due_at=_epoch(now + _ADDING_DUE),
                due_shard=_DUE_SHARD,
            )
        ]
        if not absent:
            writes.append(
                {
                    "ConditionCheck": {
                        "TableName": self._table_name,
                        "Key": self._key(entitlement_key, _CURRENT),
                        "ConditionExpression": "attribute_exists(#temporary_grant_id)",
                        **_arguments(("#temporary_grant_id",), {}),
                    }
                }
            )
        return self._commit(entitlement_key, grant_id, why, writes)

    def record_active(self, entitlement_key: str, grant_id: str, *, now: datetime) -> TeamGrant:
        def why(grant, current):
            return _mode_refusal(grant) or _state_refusal(grant, _ADDING) or _lock_refusal(current, grant_id)

        grant, current = self._rows(entitlement_key, grant_id)
        if refusal := why(grant, current):
            raise TeamStateConflict(refusal)
        mode = _text(grant, "grant_mode")
        sets = "#state = :active, #granted_at = :now"
        removes = ""
        if mode == TEMPORARY:
            sets += ", #due_at = #expires_at, #due_shard = :due_shard"
        else:
            removes = "#due_at, #due_shard"
        writes = [
            self._update_grant(
                entitlement_key,
                grant_id,
                now,
                condition="#state = :adding AND #grant_mode = :mode",
                sets=sets,
                removes=removes,
                adding=_ADDING,
                active=_ACTIVE,
                mode=mode,
                due_shard=_DUE_SHARD,
            )
        ]

        condition = _HOLDS_LOCK
        slot_removes = _REMOVE_BUSY
        values = {"grant": grant_id}
        if mode == TEMPORARY:
            slot = "#temporary_grant_id = :grant"
        else:
            slot = "#permanent_grant_id = :grant"
            temporary = _text(current, "temporary_grant_id")
            if temporary is None:
                condition += " AND attribute_not_exists(#temporary_grant_id)"
            else:
                condition += " AND #temporary_grant_id = :old"
                slot_removes += ", #temporary_grant_id"
                values["old"] = temporary
                writes.append(
                    self._update_grant(
                        entitlement_key,
                        temporary,
                        now,
                        condition="#state = :active AND #grant_mode = :temporary",
                        sets="#state = :superseded, #superseded_by = :by",
                        removes="#due_at, #due_shard",
                        active=_ACTIVE,
                        temporary=TEMPORARY,
                        superseded=_SUPERSEDED,
                        by=grant_id,
                    )
                )
        writes.append(
            self._update(
                entitlement_key,
                _CURRENT,
                condition=condition,
                expression=f"SET {slot} REMOVE {slot_removes}",
                **values,
            )
        )
        return self._commit(entitlement_key, grant_id, why, writes)

    def record_failed(
        self, entitlement_key: str, grant_id: str, *, from_state: str, reason: str, now: datetime
    ) -> TeamGrant:
        """``from_state`` is the state the caller saw. A delivery that saw
        ``reserved`` must not fail a grant whose add another one has since sent.
        """
        if from_state not in (_RESERVED, _ADDING):
            raise ValueError("from_state must be reserved or adding")

        def why(grant, current):
            return _state_refusal(grant, from_state) or _lock_refusal(current, grant_id)

        write = self._update_grant(
            entitlement_key,
            grant_id,
            now,
            condition="#state = :from_state",
            sets="#state = :failed, #reason = :reason",
            removes="#due_at, #due_shard",
            from_state=from_state,
            failed=_FAILED,
            reason=reason,
        )
        return self._commit(entitlement_key, grant_id, why, [write, self._release(entitlement_key, grant_id)])

    def record_unclear(self, entitlement_key: str, grant_id: str, *, now: datetime) -> TeamGrant:
        """A permanent add whose outcome is unknown. Nothing will undo it."""

        def why(grant, current):
            if refusal := _mode_refusal(grant):
                return refusal
            if _text(grant, "grant_mode") != PERMANENT:
                return "wrong_state"
            return _state_refusal(grant, _ADDING) or _lock_refusal(current, grant_id)

        write = self._update_grant(
            entitlement_key,
            grant_id,
            now,
            condition="#state = :adding AND #grant_mode = :permanent",
            sets="#state = :unclear",
            removes="#due_at, #due_shard",
            adding=_ADDING,
            permanent=PERMANENT,
            unclear=_UNCLEAR,
        )
        return self._commit(entitlement_key, grant_id, why, [write, self._release(entitlement_key, grant_id)])

    # -- the removal -------------------------------------------------------

    def begin_removal(
        self, entitlement_key: str, grant_id: str, *, reason: str, early: bool, now: datetime
    ) -> TeamGrant:
        """The only way into a removal. ``early`` skips the expiry time for an
        active grant and nothing else. The due time of a removal is its lease:
        no second removal of the grant starts before it.
        """
        at = _epoch(now)
        early = early is True

        def why(grant, current):
            if grant is None:
                return "not_found"
            mode, state = _text(grant, "grant_mode"), _text(grant, "state")
            if mode == PERMANENT:
                return "permanent"
            if mode != TEMPORARY:
                return "unknown_mode"
            if state == _SUPERSEDED or "superseded_by" in grant:
                return "superseded"
            if state in (_ENDED, _FAILED, _UNCLEAR):
                return "already_finished"
            if state not in (_ACTIVE, _ADDING, _REMOVING):
                return "wrong_state"
            if "observed_absent_at" not in grant:
                return "not_observed_absent"
            if _text(current, "busy_grant_id") not in (None, grant_id):
                return "removal_running" if _text(current, "busy_kind") == _BUSY_REMOVE else "add_running"
            waits_for = {_ACTIVE: None if early else "expires_at", _ADDING: "due_at", _REMOVING: "due_at"}[state]
            if waits_for:
                until = _number(grant, waits_for)
                if until is None or until > at:
                    return "not_due"
            return None

        active = "#state = :active" if early else "(#state = :active AND #expires_at <= :at)"
        writes = [
            self._update_grant(
                entitlement_key,
                grant_id,
                now,
                condition=(
                    "#grant_mode = :temporary AND attribute_not_exists(#superseded_by)"
                    " AND attribute_exists(#observed_absent_at)"
                    f" AND ({active} OR (#state IN (:adding, :removing) AND #due_at <= :at))"
                ),
                sets=f"#state = :removing, #reason = :reason, #attempts = #attempts + :one, {_SET_DUE}",
                temporary=TEMPORARY,
                removing=_REMOVING,
                active=_ACTIVE,
                adding=_ADDING,
                at=at,
                reason=reason,
                one=1,
                due_at=_epoch(now + _REMOVING_DUE),
                due_shard=_DUE_SHARD,
            ),
            self._update(
                entitlement_key,
                _CURRENT,
                condition=f"attribute_not_exists(#busy_grant_id) OR {_HOLDS_LOCK}",
                expression="SET #busy_grant_id = :grant, #busy_kind = :remove",
                grant=grant_id,
                remove=_BUSY_REMOVE,
            ),
        ]
        return self._commit(entitlement_key, grant_id, why, writes)

    def record_ended(
        self,
        entitlement_key: str,
        grant_id: str,
        *,
        reason: str,
        now: datetime,
        resolved_by: str | None = None,
        resolution_note: str | None = None,
    ) -> TeamGrant:
        """``resolved_by`` and ``resolution_note`` record an operator who ended it."""
        operator = {}
        if resolved_by is not None:
            operator = {"resolved_by": resolved_by, "resolution_note": resolution_note or ""}

        def why(grant, current):
            return _state_refusal(grant, _REMOVING) or _lock_refusal(current, grant_id)

        current = self.read_current(entitlement_key)
        if current.get("temporary_grant_id") == grant_id:
            condition = f"{_HOLDS_LOCK} AND #temporary_grant_id = :grant"
            removes = f"{_REMOVE_BUSY}, #temporary_grant_id"
        else:
            condition = (
                f"{_HOLDS_LOCK} AND (attribute_not_exists(#temporary_grant_id) OR #temporary_grant_id <> :grant)"
            )
            removes = _REMOVE_BUSY
        writes = [
            self._update_grant(
                entitlement_key,
                grant_id,
                now,
                condition="#state = :removing",
                sets=", ".join(["#state = :ended, #reason = :reason", *(f"#{name} = :{name}" for name in operator)]),
                removes="#due_at, #due_shard",
                removing=_REMOVING,
                ended=_ENDED,
                reason=reason,
                **operator,
            ),
            self._update(
                entitlement_key, _CURRENT, condition=condition, expression=f"REMOVE {removes}", grant=grant_id
            ),
        ]
        return self._commit(entitlement_key, grant_id, why, writes)

    def defer(
        self, entitlement_key: str, grant_id: str, *, due_at: datetime, now: datetime, reason: str | None = None
    ) -> TeamGrant:
        """Move the due time of unfinished work. An active permanent grant has
        no work left, so it never gets one. A given ``reason`` is stored in the
        same write.
        """
        if _epoch(due_at) <= _epoch(now):
            raise ValueError("due_at must be after now")

        def why(grant, current):
            if refusal := _mode_refusal(grant):
                return refusal
            if _text(grant, "grant_mode") == PERMANENT and _text(grant, "state") == _ACTIVE:
                return "permanent"
            return _state_refusal(grant, *_UNFINISHED)

        write = self._update_grant(
            entitlement_key,
            grant_id,
            now,
            condition=(
                "#state IN (:reserved, :adding, :active, :removing)"
                " AND (#grant_mode = :temporary OR (#grant_mode = :permanent AND #state <> :active))"
            ),
            sets=f"#attempts = #attempts + :one, {_SET_DUE}" + ("" if reason is None else ", #reason = :reason"),
            reason=reason,
            reserved=_RESERVED,
            adding=_ADDING,
            active=_ACTIVE,
            removing=_REMOVING,
            temporary=TEMPORARY,
            permanent=PERMANENT,
            one=1,
            due_at=_epoch(due_at),
            due_shard=_DUE_SHARD,
        )
        return self._commit(entitlement_key, grant_id, why, [write])

    # -- reads -------------------------------------------------------------

    def read_grant(self, entitlement_key: str, grant_id: str) -> TeamGrant | None:
        item = self._item(entitlement_key, _GRANT_PREFIX + grant_id)
        return None if item is None else _parse(item)

    def read_current(self, entitlement_key: str) -> dict:
        item = self._item(entitlement_key, _CURRENT) or {}
        return {name: value["S"] for name, value in item.items() if name not in ("pk", "sk")}

    def due(self, now: datetime, *, limit: int) -> list[tuple[str, str]]:
        found = self._query(
            DUE_INDEX_NAME,
            "#due_shard = :shard AND #due_at <= :now",
            {"shard": _DUE_SHARD, "now": _epoch(now)},
            limit=limit,
        )
        return [(item["pk"]["S"], item["sk"]["S"].removeprefix(_GRANT_PREFIX)) for item in found]

    def held_temporary_for_user(self, github_user_id: str) -> list[TeamGrant]:
        """The grants that each team's ``CURRENT`` names, while ``active`` or ``removing``; an
        overdue ``adding`` grant sent to removal is never named, so it is not held.

        The index query takes no limit: grant ids are random, so any page may hold the named
        one. Item reads grow with the number of teams, not with the history.
        """
        found = self._query(SUBJECT_INDEX_NAME, "#github_user_id = :user", {"user": github_user_id})
        held = []
        for key in dict.fromkeys(item["pk"]["S"] for item in found):
            current = self._item(key, _CURRENT) or {}
            grant_id = _text(current, "temporary_grant_id")
            if grant_id is None:
                # Naming none is normal. A value that is not a grant id is damage.
                if "temporary_grant_id" in current:
                    logger.error("github_jit.team_store.row_unreadable grant_id=CURRENT entitlement_key=%s", key)
                continue
            item = self._item(key, _GRANT_PREFIX + grant_id)
            try:
                grant = _parse(item or {})
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                # No exc_info: the exception text quotes stored values.
                logger.error("github_jit.team_store.row_unreadable grant_id=%s", grant_id)
                continue
            if grant.grant_mode == TEMPORARY and grant.state in (_ACTIVE, _REMOVING):
                held.append(grant)
            # The two reads are not one: the grant may just have ended or been replaced.
            elif grant.state not in (_ENDED, _SUPERSEDED):
                logger.error("github_jit.team_store.row_unreadable grant_id=%s", grant_id)
        return held

    def read_open_temporary(self, github_user_id: str) -> tuple[list[TeamGrant], int]:
        """The person's unfinished temporary grants, and how many rows had to be
        skipped. A skipped row is one that cannot be read, one that does not say
        whether it is temporary and is not finished, or a temporary one in an
        unknown state. It is logged and left out, so that it cannot hide the
        person's other grants from whoever is removing them.
        """
        grants, skipped = [], 0
        for found in self._query(SUBJECT_INDEX_NAME, "#github_user_id = :user", {"user": github_user_id}):
            grant_id = found["grant_id"]["S"]
            item = self._item(found["pk"]["S"], _GRANT_PREFIX + grant_id)
            if item is None:
                continue
            try:
                grant = _parse(item)
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                # No exc_info: the exception text quotes stored values.
                logger.error("github_jit.team_store.row_unreadable grant_id=%s", grant_id)
                skipped += 1
                continue
            if grant.grant_mode == TEMPORARY and grant.state in _UNFINISHED:
                grants.append(grant)
                continue
            if grant.grant_mode == PERMANENT:
                continue
            if grant.state not in (_ENDED, _FAILED, _SUPERSEDED):
                logger.error("github_jit.team_store.row_unreadable grant_id=%s", grant_id)
                skipped += 1
        return grants, skipped

    # -- helpers -----------------------------------------------------------

    def _query(self, index: str, condition: str, values: dict, *, limit: int | None = None) -> list[dict]:
        arguments = {
            "TableName": self._table_name,
            "IndexName": index,
            "KeyConditionExpression": condition,
            **_arguments((condition,), values),
        }
        items: list[dict] = []
        while limit is None or len(items) < limit:
            if limit is not None:
                arguments["Limit"] = limit - len(items)
            page = self._client.query(**arguments)
            items.extend(page["Items"])
            if "LastEvaluatedKey" not in page:
                break
            arguments["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        return items

    @staticmethod
    def _key(entitlement_key: str, sk: str) -> dict:
        return {"pk": {"S": entitlement_key}, "sk": {"S": sk}}

    def _item(self, entitlement_key: str, sk: str) -> dict | None:
        response = self._client.get_item(
            TableName=self._table_name, Key=self._key(entitlement_key, sk), ConsistentRead=True
        )
        return response.get("Item")

    def _rows(self, entitlement_key: str, grant_id: str) -> tuple[dict | None, dict]:
        return (
            self._item(entitlement_key, _GRANT_PREFIX + grant_id),
            self._item(entitlement_key, _CURRENT) or {},
        )

    def _new_grant(self, intent: TeamIntent, state: str, now: datetime, extra: dict) -> dict:
        grant_id = team_grant_id(intent.intent_id)
        key = intent.entitlement_key()
        fields = {
            "entitlement_key": key,
            "grant_id": grant_id,
            "intent_id": intent.intent_id,
            "organization_id": intent.organization_id,
            "team_id": intent.team_id,
            "github_user_id": intent.identity.github_user_id,
            "grant_mode": intent.grant_mode,
            "state": state,
            "attempts": 0,
            "updated_at": _iso(now),
            **extra,
        }
        item = self._key(key, _GRANT_PREFIX + grant_id)
        item.update({name: _attribute(value) for name, value in fields.items()})
        return {
            "Put": {
                "TableName": self._table_name,
                "Item": item,
                "ConditionExpression": "attribute_not_exists(#pk)",
                **_arguments(("#pk",), {}),
            }
        }

    def _update(self, entitlement_key: str, sk: str, *, condition: str, expression: str, **values) -> dict:
        return {
            "Update": {
                "TableName": self._table_name,
                "Key": self._key(entitlement_key, sk),
                "ConditionExpression": condition,
                "UpdateExpression": expression,
                **_arguments((condition, expression), values),
            }
        }

    def _update_grant(
        self,
        entitlement_key: str,
        grant_id: str,
        now: datetime,
        *,
        condition: str,
        sets: str,
        removes: str = "",
        **values,
    ) -> dict:
        """Every grant condition names ``#state``, so it fails on a missing row
        and an update can never create one.
        """
        expression = f"SET {sets}, #updated_at = :now"
        if removes:
            expression += f" REMOVE {removes}"
        return self._update(
            entitlement_key,
            _GRANT_PREFIX + grant_id,
            condition=condition,
            expression=expression,
            **{**values, "now": _iso(now)},
        )

    def _release(self, entitlement_key: str, grant_id: str) -> dict:
        return self._update(
            entitlement_key, _CURRENT, condition=_HOLDS_LOCK, expression=f"REMOVE {_REMOVE_BUSY}", grant=grant_id
        )

    def _commit(self, entitlement_key: str, grant_id: str, why, writes: list[dict]) -> TeamGrant:
        try:
            self._client.transact_write_items(TransactItems=writes)
        except ClientError as error:
            self._reraise_unless_refused(error)
            raise TeamStateConflict(why(*self._rows(entitlement_key, grant_id)) or "contention") from error
        return self.read_grant(entitlement_key, grant_id)

    @staticmethod
    def _reraise_unless_refused(error: ClientError) -> None:
        """Only a failed condition is a refusal. A transaction is also
        cancelled by a conflict or throttling, which the caller must retry.
        """
        if error.response.get("Error", {}).get("Code") != "TransactionCanceledException":
            raise error
        for reason in error.response.get("CancellationReasons") or []:
            if reason.get("Code") not in {"ConditionalCheckFailed", "None", None}:
                raise error
