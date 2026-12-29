"""The team grant store, against moto: DynamoDB's own condition evaluation is
what has to refuse, so nothing here fakes the table.
"""

import dataclasses
import re
from datetime import UTC, datetime, timedelta
from functools import partial

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.team_entitlement_store import (
    DUE_INDEX_NAME,
    SUBJECT_INDEX_NAME,
    TeamEntitlementStore,
    TeamGrant,
    TeamStateConflict,
)
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id

TABLE = "CloudAccess-GitHubTeamGrants"
STORE_LOGGER = "src.github_jit.team_entitlement_store"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:t")
FINISHED = {"ended", "failed", "superseded", "unclear"}
# (state, mode) -> the due time the store must hold, relative to NOW
DUE_AFTER = {
    ("reserved", TEMPORARY): timedelta(minutes=15),
    ("reserved", PERMANENT): timedelta(minutes=15),
    ("adding", TEMPORARY): timedelta(seconds=180),
    ("adding", PERMANENT): timedelta(seconds=180),
    ("active", TEMPORARY): 4 * HOUR,
    ("active", PERMANENT): None,
    ("removing", TEMPORARY): timedelta(minutes=5),
    ("ended", TEMPORARY): None,
    ("failed", TEMPORARY): None,
    ("failed", PERMANENT): None,
    ("superseded", TEMPORARY): None,
    ("unclear", PERMANENT): None,
}


def _intent(intent_id: str, mode: str = TEMPORARY, team_id: str = "123") -> TeamIntent:
    return TeamIntent(
        intent_id=intent_id,
        identity=IDENTITY,
        actor_id="U1",
        organization_id="10000001",
        team_id=team_id,
        grant_mode=mode,
        requested_duration_hours=4 if mode == TEMPORARY else None,
        justification="t",
        requested_at=NOW,
    )


KEY = _intent("x").entitlement_key()
T = team_grant_id("t1")
T2 = team_grant_id("t2")
P = team_grant_id("p1")


class _Client:
    """The real (moto) client, plus one hook that runs just before a write is
    forwarded, and a check moto does not make: DynamoDB rejects a request that
    declares an expression name or value it never uses.
    """

    def __init__(self, real):
        self.real = real
        self.before_write = None

    def __getattr__(self, name):
        return getattr(self.real, name)

    def transact_write_items(self, **kwargs):
        for item in kwargs["TransactItems"]:
            ((_, operation),) = item.items()
            text = " ".join(operation.get(k, "") for k in ("ConditionExpression", "UpdateExpression"))
            assert set(operation.get("ExpressionAttributeNames", {})) == set(re.findall(r"#\w+", text))
            assert set(operation.get("ExpressionAttributeValues", {})) == set(re.findall(r":\w+", text))
        hook, self.before_write = self.before_write, None
        if hook:
            hook()
        return self.real.transact_write_items(**kwargs)


@pytest.fixture
def client():
    with mock_aws():
        real = boto3.client("dynamodb", region_name="us-east-1")
        keys_only = {"ProjectionType": "KEYS_ONLY"}
        real.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": kind}
                for name, kind in (
                    ("pk", "S"),
                    ("sk", "S"),
                    ("due_shard", "S"),
                    ("due_at", "N"),
                    ("github_user_id", "S"),
                    ("grant_id", "S"),
                )
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": DUE_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": keys_only,
                },
                {
                    "IndexName": SUBJECT_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": "github_user_id", "KeyType": "HASH"},
                        {"AttributeName": "grant_id", "KeyType": "RANGE"},
                    ],
                    "Projection": keys_only,
                },
            ],
        )
        yield _Client(real)


@pytest.fixture
def store(client):
    return TeamEntitlementStore(table_name=TABLE, dynamodb_client=client)


def _raw(client, sk: str, key: str = KEY) -> dict | None:
    return client.real.get_item(TableName=TABLE, Key={"pk": {"S": key}, "sk": {"S": sk}}, ConsistentRead=True).get(
        "Item"
    )


def _rows(client, *grant_ids: str) -> list:
    return [_raw(client, "CURRENT")] + [_raw(client, f"GRANT#{g}") for g in grant_ids]


def _edit(client, sk: str, expression: str, **values: str) -> None:
    """Write a row behind the store's back."""
    extra = {"ExpressionAttributeValues": {f":{k}": {"S": v} for k, v in values.items()}} if values else {}
    client.real.update_item(
        TableName=TABLE, Key={"pk": {"S": KEY}, "sk": {"S": sk}}, UpdateExpression=expression, **extra
    )


def _force_state(client, grant_id: str, state: str) -> None:
    client.real.update_item(
        TableName=TABLE,
        Key={"pk": {"S": KEY}, "sk": {"S": f"GRANT#{grant_id}"}},
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":s": {"S": state}},
    )


def _refused(client, call, reason: str, *grant_ids: str) -> None:
    before = _rows(client, *grant_ids)
    with pytest.raises(TeamStateConflict) as refusal:
        call()
    assert refusal.value.reason == reason
    assert _rows(client, *grant_ids) == before


def _reserve(store, intent_id="t1", mode=TEMPORARY, now=NOW):
    return store.reserve(intent=_intent(intent_id, mode), hours=4 if mode == TEMPORARY else None, now=now)


def _adding(store, intent_id="t1", mode=TEMPORARY, observed_absent=True, now=NOW):
    grant_id = team_grant_id(intent_id)
    _reserve(store, intent_id, mode, now)
    if mode == TEMPORARY:
        store.record_schedule(KEY, grant_id, schedule_name=f"s-{intent_id}", now=now)
    return store.mark_adding(KEY, grant_id, observed_absent=observed_absent, now=now)


def _active(store, intent_id="t1", mode=TEMPORARY, observed_absent=True, now=NOW):
    _adding(store, intent_id, mode, observed_absent, now)
    return store.record_active(KEY, team_grant_id(intent_id), now=now)


def _removing(store, intent_id="t1"):
    _active(store, intent_id)
    return store.begin_removal(KEY, team_grant_id(intent_id), reason="expired", early=True, now=NOW)


def _in_state(store, state: str, mode: str) -> str:
    """Drive one grant into ``state`` through the store and return its id."""
    intent_id = "t1" if mode == TEMPORARY else "p1"
    grant_id = team_grant_id(intent_id)
    if state == "reserved":
        _reserve(store, intent_id, mode)
    elif state == "adding":
        _adding(store, intent_id, mode)
    elif state == "active":
        _active(store, intent_id, mode)
    elif state == "removing":
        _removing(store, intent_id)
    elif state == "ended":
        _removing(store, intent_id)
        store.record_ended(KEY, grant_id, reason="removed", now=NOW)
    elif state == "failed":
        _adding(store, intent_id, mode)
        store.record_failed(KEY, grant_id, from_state="adding", reason="github", now=NOW)
    elif state == "unclear":
        _adding(store, intent_id, mode)
        store.record_unclear(KEY, grant_id, now=NOW)
    else:
        assert state == "superseded"
        _active(store, intent_id)
        _active(store, "p1", PERMANENT, observed_absent=False)
    return grant_id


def _due_ids(store, at=NOW + timedelta(days=30), limit=50) -> list[str]:
    return [grant_id for _, grant_id in store.due(at, limit=limit)]


# -- the safety rules ---------------------------------------------------------


@pytest.mark.parametrize("state", ["reserved", "adding", "active", "failed", "unclear"])
@pytest.mark.parametrize("early", [True, False])
def test_no_path_from_a_permanent_grant_to_a_removal(client, store, state, early):
    grant_id = _in_state(store, state, PERMANENT)
    assert store.read_grant(KEY, grant_id).state == state
    for at in (NOW, NOW + timedelta(days=365)):
        call = partial(store.begin_removal, KEY, grant_id, reason="x", early=early, now=at)
        _refused(client, call, "permanent", grant_id)


@pytest.mark.parametrize("state", ["removing", "ended", "superseded"])
@pytest.mark.parametrize("early", [True, False])
def test_a_permanent_row_in_a_state_the_store_never_gives_it_is_still_not_removed(client, store, state, early):
    grant_id = _in_state(store, "active", PERMANENT)
    _force_state(client, grant_id, state)
    call = partial(store.begin_removal, KEY, grant_id, reason="x", early=early, now=NOW + timedelta(days=365))
    _refused(client, call, "permanent", grant_id)


@pytest.mark.parametrize("damage", ["REMOVE grant_mode", "SET grant_mode = :m"])
@pytest.mark.parametrize("state", ["adding", "active", "removing"])
def test_a_grant_without_a_mode_is_never_removed(client, store, damage, state):
    _in_state(store, state, TEMPORARY)
    values = {"m": "other"} if ":m" in damage else {}
    _edit(client, f"GRANT#{T}", damage, **values)
    assert store.read_grant(KEY, T).grant_mode == values.get("m")
    call = partial(store.begin_removal, KEY, T, reason="x", early=True, now=NOW + timedelta(days=1))
    _refused(client, call, "unknown_mode", T)


def test_the_store_has_only_these_methods():
    public = {name for name in dir(TeamEntitlementStore) if not name.startswith("_")}
    assert public == {
        "reserve",
        "record_refused",
        "record_schedule",
        "mark_adding",
        "record_active",
        "record_failed",
        "begin_removal",
        "record_ended",
        "record_unclear",
        "defer",
        "read_grant",
        "read_current",
        "due",
        "held_temporary_for_user",
        "read_open_temporary",
    }
    assert EntitlementStore not in TeamEntitlementStore.__mro__


def test_permanent_supersedes_temporary_then_expiry_does_nothing(client, store):
    _active(store)
    permanent = _active(store, "p1", PERMANENT, observed_absent=False)

    assert permanent.observed_absent_at is None
    temporary = store.read_grant(KEY, T)
    assert (temporary.state, temporary.superseded_by, temporary.due_at) == ("superseded", P, None)
    assert store.read_current(KEY) == {"permanent_grant_id": P}
    assert _due_ids(store) == []
    for early in (True, False):
        call = partial(store.begin_removal, KEY, T, reason="expired", early=early, now=NOW + 5 * HOUR)
        _refused(client, call, "superseded", T, P)


@pytest.mark.parametrize("early", [True, False])
def test_expiry_while_permanent_is_being_added_waits(client, store, early):
    _active(store)
    _reserve(store, "p1", PERMANENT)
    call = partial(store.begin_removal, KEY, T, reason="expired", early=early, now=NOW + 5 * HOUR)
    _refused(client, call, "add_running", T, P)


def test_permanent_waits_while_removal_runs_then_adds_again(client, store):
    _removing(store)
    _refused(client, lambda: _reserve(store, "p1", PERMANENT), "removal_running", T, P)

    store.record_ended(KEY, T, reason="removed", now=NOW)
    _reserve(store, "p1", PERMANENT)
    call = partial(store.mark_adding, KEY, P, observed_absent=False, now=NOW)
    _refused(client, call, "not_observed_absent", T, P)
    assert store.mark_adding(KEY, P, observed_absent=True, now=NOW).observed_absent_at == NOW


def test_an_old_permanent_record_does_not_protect_a_later_temporary(client, store):
    _active(store, "p1", PERMANENT)
    _active(store, "t2")
    removing = store.begin_removal(KEY, T2, reason="expired", early=False, now=NOW + 4 * HOUR)
    assert removing.state == "removing"
    store.record_ended(KEY, T2, reason="removed", now=NOW + 4 * HOUR)
    assert store.read_current(KEY) == {"permanent_grant_id": P}


@pytest.mark.parametrize("unknown_outcome", [False, True])
def test_failed_permanent_leaves_the_temporary_alone(client, store, unknown_outcome):
    _active(store)
    before = _raw(client, f"GRANT#{T}")
    _adding(store, "p1", PERMANENT, observed_absent=False)
    if unknown_outcome:
        store.record_unclear(KEY, P, now=NOW)
    else:
        store.record_failed(KEY, P, from_state="adding", reason="github", now=NOW)
    assert _raw(client, f"GRANT#{T}") == before
    assert store.read_current(KEY) == {"temporary_grant_id": T}
    assert store.due(NOW + 4 * HOUR, limit=10) == [(KEY, T)]


def test_a_second_permanent_replaces_the_slot(store):
    _active(store, "p1", PERMANENT)
    _active(store, "p2", PERMANENT)
    assert store.read_current(KEY) == {"permanent_grant_id": team_grant_id("p2")}


@pytest.mark.parametrize("method", ["record_ended", "record_active_permanent"])
def test_a_slot_holding_another_grant_is_left_alone(client, store, method):
    _removing(store)
    if method == "record_ended":
        _edit(client, "CURRENT", "SET temporary_grant_id = :g", g="g-other")
        store.record_ended(KEY, T, reason="removed", now=NOW)
        assert store.read_current(KEY) == {"temporary_grant_id": "g-other"}
    else:
        store.record_ended(KEY, T, reason="removed", now=NOW)
        _edit(client, "CURRENT", "SET permanent_grant_id = :g", g="g-other")
        _active(store, "p1", PERMANENT)
        assert store.read_current(KEY) == {"permanent_grant_id": P}


# -- reservation --------------------------------------------------------------


def test_a_second_reservation_is_refused(client, store):
    _, created = _reserve(store, "t1")
    assert created
    _refused(client, lambda: _reserve(store, "t2"), "add_running", T, T2)
    _refused(client, lambda: _reserve(store, "p1", PERMANENT), "add_running", T, P)


def test_a_rival_reservation_between_the_read_and_the_write_loses(client, store):
    rival = TeamEntitlementStore(table_name=TABLE, dynamodb_client=client.real)
    client.before_write = lambda: _reserve(rival, "t2")
    with pytest.raises(TeamStateConflict) as refusal:
        _reserve(store, "t1")
    assert refusal.value.reason == "add_running"
    assert _raw(client, f"GRANT#{T}") is None
    assert store.read_current(KEY)["busy_grant_id"] == T2


def test_the_same_intent_delivered_twice_at_once_wins_once(client, store):
    rival = TeamEntitlementStore(table_name=TABLE, dynamodb_client=client.real)
    client.before_write = lambda: _reserve(rival, "t1")
    grant, created = _reserve(store, "t1", now=NOW + HOUR)
    assert not created
    assert grant.expires_at == NOW + 4 * HOUR


def test_a_second_temporary_is_refused_on_record(client, store):
    _active(store)
    _refused(client, lambda: _reserve(store, "t2"), "temporary_active", T, T2)

    before = _rows(client, T)
    refused = store.record_refused(intent=_intent("t2"), reason="temporary_active", now=NOW)
    assert (refused.state, refused.reason, refused.due_at, refused.expires_at) == (
        "failed",
        "temporary_active",
        None,
        None,
    )
    assert _rows(client, T) == before
    assert T2 not in _due_ids(store)
    assert store.record_refused(intent=_intent("t2"), reason="other", now=NOW + HOUR) == refused

    active = _rows(client, T)
    assert store.record_refused(intent=_intent("t1"), reason="other", now=NOW).state == "active"
    assert _rows(client, T) == active


def test_replaying_a_reservation_keeps_the_expiry(client, store):
    first, created = _reserve(store, now=NOW + timedelta(microseconds=900000))
    assert created and first.expires_at == NOW + 4 * HOUR
    before = _rows(client, T)
    again, created = _reserve(store, now=NOW + HOUR)
    assert not created and again == first
    assert _rows(client, T) == before


@pytest.mark.parametrize(
    "mode,hours",
    [(TEMPORARY, None), (TEMPORARY, 0), (TEMPORARY, -1), (TEMPORARY, True), (TEMPORARY, 1.5), (PERMANENT, 4)],
)
def test_reserve_refuses_hours_that_disagree_with_the_mode(client, store, mode, hours):
    with pytest.raises(ValueError):
        store.reserve(intent=_intent("t1", mode), hours=hours, now=NOW)
    assert _rows(client, T) == [None, None]


def test_datetimes_must_be_timezone_aware(client, store):
    naive = datetime(2026, 12, 22, 12, 0)
    with pytest.raises(ValueError):
        _reserve(store, now=naive)
    _reserve(store)
    before = _rows(client, T)
    with pytest.raises(ValueError):
        store.defer(KEY, T, due_at=naive, now=NOW)
    with pytest.raises(ValueError):
        store.due(naive, limit=1)
    assert _rows(client, T) == before


# -- states and due times -----------------------------------------------------


@pytest.mark.parametrize("state,mode", list(DUE_AFTER))
def test_every_unfinished_state_has_a_due_time(client, store, state, mode):
    grant_id = _in_state(store, state, mode)
    grant = store.read_grant(KEY, grant_id)
    after = DUE_AFTER[(state, mode)]
    item = _raw(client, f"GRANT#{grant_id}")
    assert (grant.state, grant.grant_mode) == (state, mode)
    assert grant.due_at == (None if after is None else NOW + after)
    assert ("due_shard" in item, "due_at" in item) == (after is not None, after is not None)
    assert (grant_id in _due_ids(store)) == (after is not None)
    busy = store.read_current(KEY).get("busy_grant_id")
    assert (busy == grant_id) == (state in {"reserved", "adding", "removing"})
    if state in FINISHED:
        assert after is None


def test_a_whole_temporary_lifetime(store):
    grant, _ = _reserve(store)
    assert isinstance(grant, TeamGrant)
    assert (grant.entitlement_key, grant.grant_id, grant.intent_id) == (KEY, T, "t1")
    assert (grant.organization_id, grant.team_id, grant.github_user_id) == ("10000001", "123", "42")
    assert store.read_current(KEY) == {"busy_grant_id": T, "busy_kind": "add"}
    assert store.record_schedule(KEY, T, schedule_name="s-1", now=NOW).schedule_name == "s-1"
    store.mark_adding(KEY, T, observed_absent=True, now=NOW)
    active = store.record_active(KEY, T, now=NOW + timedelta(seconds=5))
    assert active.granted_at == NOW + timedelta(seconds=5)
    assert store.read_current(KEY) == {"temporary_grant_id": T}
    removing = store.begin_removal(KEY, T, reason="revoked", early=True, now=NOW + HOUR)
    assert (removing.attempts, removing.reason) == (1, "revoked")
    assert store.read_current(KEY) == {"temporary_grant_id": T, "busy_grant_id": T, "busy_kind": "remove"}
    ended = store.record_ended(KEY, T, reason="removed", now=NOW + HOUR)
    assert (ended.state, ended.reason, ended.granted_at) == ("ended", "removed", NOW + timedelta(seconds=5))
    assert ended.updated_at == NOW + HOUR
    assert store.read_current(KEY) == {}


def test_an_unfinished_removal_or_add_does_not_wait_for_expiry(client, store):
    _adding(store)
    due_at = NOW + timedelta(seconds=180)
    call = partial(store.begin_removal, KEY, T, reason="x", early=False, now=due_at - timedelta(seconds=1))
    _refused(client, call, "not_due", T)
    assert store.begin_removal(KEY, T, reason="x", early=False, now=due_at).state == "removing"

    lease = due_at + timedelta(minutes=5)
    call = partial(store.begin_removal, KEY, T, reason="x", early=False, now=lease - timedelta(seconds=1))
    _refused(client, call, "not_due", T)
    again = store.begin_removal(KEY, T, reason="x", early=False, now=lease)
    assert (again.state, again.attempts, again.due_at) == ("removing", 2, lease + timedelta(minutes=5))
    assert lease < NOW + 4 * HOUR


@pytest.mark.parametrize("early", [True, False])
def test_a_second_removal_is_refused_while_the_first_may_be_running(client, store, early):
    _removing(store)
    lease = NOW + timedelta(minutes=5)
    for at in (NOW, lease - timedelta(seconds=1)):
        call = partial(store.begin_removal, KEY, T, reason="y", early=early, now=at)
        _refused(client, call, "not_due", T)
    assert store.begin_removal(KEY, T, reason="y", early=early, now=lease).attempts == 2


@pytest.mark.parametrize("early", [True, False])
def test_two_retries_at_the_same_moment_have_one_winner(client, store, early):
    _removing(store)
    lease = NOW + timedelta(minutes=5)
    rival = TeamEntitlementStore(table_name=TABLE, dynamodb_client=client.real)
    seen = []

    def win():
        rival.begin_removal(KEY, T, reason="rival", early=early, now=lease)
        seen.extend(_rows(client, T))

    client.before_write = win
    with pytest.raises(TeamStateConflict) as refusal:
        store.begin_removal(KEY, T, reason="y", early=early, now=lease)
    assert refusal.value.reason == "not_due"
    assert seen and _rows(client, T) == seen
    assert store.read_grant(KEY, T).attempts == 2


def test_a_deferred_removal_waits_for_the_new_due_time(client, store):
    _removing(store)
    store.defer(KEY, T, due_at=NOW + HOUR, now=NOW)
    call = partial(store.begin_removal, KEY, T, reason="y", early=True, now=NOW + HOUR - timedelta(seconds=1))
    _refused(client, call, "not_due", T)
    assert store.begin_removal(KEY, T, reason="y", early=True, now=NOW + HOUR).state == "removing"


def test_an_active_temporary_waits_for_expiry(client, store):
    _active(store)
    call = partial(store.begin_removal, KEY, T, reason="x", early=False, now=NOW + 4 * HOUR - timedelta(seconds=1))
    _refused(client, call, "not_due", T)
    store.defer(KEY, T, due_at=NOW, now=NOW - HOUR)
    _refused(client, lambda: store.begin_removal(KEY, T, reason="x", early=False, now=NOW), "not_due", T)
    assert store.begin_removal(KEY, T, reason="x", early=False, now=NOW + 4 * HOUR).state == "removing"


def test_a_grant_never_marked_adding_is_not_removed(client, store):
    _reserve(store)
    store.record_schedule(KEY, T, schedule_name="s", now=NOW)
    mark = partial(store.mark_adding, KEY, T, observed_absent=False, now=NOW)
    _refused(client, mark, "not_observed_absent", T)
    remove = partial(store.begin_removal, KEY, T, reason="x", early=True, now=NOW + 5 * HOUR)
    _refused(client, remove, "wrong_state", T)


@pytest.mark.parametrize("state", ["adding", "active", "removing"])
def test_a_row_never_observed_absent_is_not_removed(client, store, state):
    _in_state(store, state, TEMPORARY)
    _edit(client, f"GRANT#{T}", "REMOVE observed_absent_at")
    call = partial(store.begin_removal, KEY, T, reason="x", early=True, now=NOW + 5 * HOUR)
    _refused(client, call, "not_observed_absent", T)


def test_another_holder_of_the_lock_stops_a_removal(client, store):
    _active(store)
    _edit(client, "CURRENT", "SET busy_grant_id = :g, busy_kind = :k", g="g-other", k="remove")
    call = partial(store.begin_removal, KEY, T, reason="x", early=True, now=NOW)
    _refused(client, call, "removal_running", T)


@pytest.mark.parametrize("state", ["ended", "failed", "unclear"])
def test_a_finished_temporary_is_already_finished(client, store, state):
    if state == "unclear":  # the store never writes this for a temporary grant
        _adding(store)
        _force_state(client, T, "unclear")
    else:
        _in_state(store, state, TEMPORARY)
    call = partial(store.begin_removal, KEY, T, reason="x", early=True, now=NOW + 5 * HOUR)
    _refused(client, call, "already_finished", T)


# -- a race between the read and the write ------------------------------------


@pytest.mark.parametrize("early", [True, False])
def test_a_permanent_grant_that_supersedes_just_before_the_removal_wins(client, store, early):
    _active(store)
    rival = TeamEntitlementStore(table_name=TABLE, dynamodb_client=client.real)
    seen = []

    def supersede():
        _active(rival, "p1", PERMANENT, observed_absent=False)
        seen.extend(_rows(client, T, P))

    client.before_write = supersede
    with pytest.raises(TeamStateConflict) as refusal:
        store.begin_removal(KEY, T, reason="expired", early=early, now=NOW + 5 * HOUR)
    assert refusal.value.reason == "superseded"
    assert seen and _rows(client, T, P) == seen


@pytest.mark.parametrize(
    "change,reason",
    [
        ("SET grant_mode = :v", "permanent"),
        ("SET superseded_by = :v", "superseded"),
        ("REMOVE observed_absent_at", "not_observed_absent"),
    ],
)
def test_each_removal_condition_is_part_of_the_write(client, store, change, reason):
    _active(store)
    seen = []

    def alter():
        _edit(client, f"GRANT#{T}", change, **({"v": PERMANENT} if ":v" in change else {}))
        seen.extend(_rows(client, T))

    client.before_write = alter
    with pytest.raises(TeamStateConflict) as refusal:
        store.begin_removal(KEY, T, reason="x", early=True, now=NOW)
    assert refusal.value.reason == reason
    assert seen and _rows(client, T) == seen


def test_a_refusal_the_stored_rows_no_longer_explain_is_contention(client, store):
    _active(store)
    rival = TeamEntitlementStore(table_name=TABLE, dynamodb_client=client.real)
    _reserve(rival, "p1", PERMANENT)
    real = client.real.transact_write_items

    def refuse_then_release(**kwargs):
        try:
            return real(**kwargs)
        finally:
            client.real.transact_write_items = real
            rival.record_failed(KEY, P, from_state="reserved", reason="x", now=NOW)

    client.real.transact_write_items = refuse_then_release
    with pytest.raises(TeamStateConflict) as refusal:
        store.begin_removal(KEY, T, reason="x", early=True, now=NOW)
    assert refusal.value.reason == "contention"
    assert store.read_grant(KEY, T).state == "active"


def test_a_temporary_grant_cannot_take_the_permanent_way_into_adding(client, store):
    _reserve(store)
    store.record_schedule(KEY, T, schedule_name="s", now=NOW)
    _edit(client, "CURRENT", "SET temporary_grant_id = :g", g="g-other")
    _refused(client, lambda: store.mark_adding(KEY, T, observed_absent=False, now=NOW), "not_observed_absent", T)


@pytest.mark.parametrize(
    "method,state,mode,sk,change,value,reason",
    [
        ("record_active", "adding", TEMPORARY, T, "SET #n = :v", ("state", "failed"), "wrong_state"),
        ("record_active", "adding", TEMPORARY, "CURRENT", "SET #n = :v", ("busy_grant_id", "g-other"), "not_busy"),
        ("record_active", "adding", PERMANENT, "CURRENT", "SET #n = :v", ("temporary_grant_id", T2), "contention"),
        ("record_ended", "removing", TEMPORARY, "CURRENT", "SET #n = :v", ("temporary_grant_id", T2), "contention"),
    ],
)
def test_a_row_changed_between_the_read_and_the_write_is_refused(
    client, store, method, state, mode, sk, change, value, reason
):
    grant_id = _in_state(store, state, mode)
    seen = []

    def alter():
        client.real.update_item(
            TableName=TABLE,
            Key={"pk": {"S": KEY}, "sk": {"S": sk if sk == "CURRENT" else f"GRANT#{sk}"}},
            UpdateExpression=change,
            ExpressionAttributeNames={"#n": value[0]},
            ExpressionAttributeValues={":v": {"S": value[1]}},
        )
        seen.extend(_rows(client, grant_id))

    client.before_write = alter
    with pytest.raises(TeamStateConflict) as refusal:
        _calls(store, grant_id)[method]()
    assert refusal.value.reason == reason
    assert seen and _rows(client, grant_id) == seen


@pytest.mark.parametrize("change", ["slot_replaced", "slot_emptied", "temporary_left_active"])
def test_supersession_is_pinned_to_what_was_read(client, store, change):
    _active(store)
    _adding(store, "p1", PERMANENT, observed_absent=False)
    seen = []

    def alter():
        if change == "slot_replaced":
            _edit(client, "CURRENT", "SET temporary_grant_id = :g", g=T2)
        elif change == "slot_emptied":
            _edit(client, "CURRENT", "REMOVE temporary_grant_id")
        else:
            _force_state(client, T, "removing")
        seen.extend(_rows(client, T, P))

    client.before_write = alter
    with pytest.raises(TeamStateConflict) as refusal:
        store.record_active(KEY, P, now=NOW)
    assert refusal.value.reason == "contention"
    assert seen and _rows(client, T, P) == seen


def test_a_temporary_slot_filled_between_the_read_and_the_write_is_not_overlooked(client, store):
    _adding(store, "p1", PERMANENT)
    seen = []

    def alter():
        _edit(client, "CURRENT", "SET temporary_grant_id = :g", g=T)
        seen.extend(_rows(client, P))

    client.before_write = alter
    with pytest.raises(TeamStateConflict) as refusal:
        store.record_active(KEY, P, now=NOW)
    assert refusal.value.reason == "contention"
    assert seen and _rows(client, P) == seen


@pytest.mark.parametrize("holder", ["g-other", None])
def test_ending_needs_the_lock_even_when_the_slot_is_not_this_grant(client, store, holder):
    _removing(store)
    _edit(client, "CURRENT", "REMOVE temporary_grant_id")
    if holder:
        _edit(client, "CURRENT", "SET busy_grant_id = :g", g=holder)
    else:
        _edit(client, "CURRENT", "REMOVE busy_grant_id")
    _refused(client, lambda: store.record_ended(KEY, T, reason="r", now=NOW), "not_busy", T)


# -- failing an add ------------------------------------------------------------


def test_a_stale_delivery_cannot_fail_a_grant_another_one_is_adding(client, store):
    _adding(store)  # delivery A
    call = partial(store.record_failed, KEY, T, from_state="reserved", reason="already_direct_member", now=NOW)
    _refused(client, call, "wrong_state", T)
    assert _due_ids(store) == [T]

    store.record_active(KEY, T, now=NOW)
    assert store.begin_removal(KEY, T, reason="expired", early=False, now=NOW + 4 * HOUR).state == "removing"


def test_failing_from_adding_needs_the_add_to_have_been_marked(client, store):
    _reserve(store)
    call = partial(store.record_failed, KEY, T, from_state="adding", reason="x", now=NOW)
    _refused(client, call, "wrong_state", T)
    assert store.record_failed(KEY, T, from_state="reserved", reason="x", now=NOW).state == "failed"


@pytest.mark.parametrize("from_state", ["active", "removing", "", None])
def test_only_a_reserved_or_adding_grant_can_be_named_as_failing(client, store, from_state):
    _active(store)
    before = _rows(client, T)
    with pytest.raises(ValueError):
        store.record_failed(KEY, T, from_state=from_state, reason="x", now=NOW)
    assert _rows(client, T) == before


# -- deferring -----------------------------------------------------------------


def test_an_active_permanent_grant_cannot_be_given_a_due_time(client, store):
    _active(store, "p1", PERMANENT)
    call = partial(store.defer, KEY, P, due_at=NOW + HOUR, now=NOW)
    _refused(client, call, "permanent", P)
    assert _due_ids(store) == []


@pytest.mark.parametrize("state", ["reserved", "adding"])
def test_an_unfinished_permanent_add_can_be_deferred(store, state):
    _in_state(store, state, PERMANENT)
    assert store.defer(KEY, P, due_at=NOW + 9 * HOUR, now=NOW).due_at == NOW + 9 * HOUR


@pytest.mark.parametrize("damage", ["REMOVE grant_mode", "SET grant_mode = :m"])
@pytest.mark.parametrize("state", ["reserved", "active", "ended"])
def test_a_grant_without_a_mode_is_not_deferred(client, store, damage, state):
    _in_state(store, state, TEMPORARY)
    _edit(client, f"GRANT#{T}", damage, **({"m": "other"} if ":m" in damage else {}))
    _refused(client, partial(store.defer, KEY, T, due_at=NOW + HOUR, now=NOW), "unknown_mode", T)


@pytest.mark.parametrize("offset", [timedelta(0), timedelta(microseconds=900000), -HOUR])
def test_defer_needs_a_due_time_after_now(client, store, offset):
    _removing(store)
    before = _rows(client, T)
    with pytest.raises(ValueError):
        store.defer(KEY, T, due_at=NOW + offset, now=NOW)
    assert _rows(client, T) == before


# -- every refusal ------------------------------------------------------------


def _calls(store, grant_id, from_state="adding"):
    return {
        "record_schedule": lambda: store.record_schedule(KEY, grant_id, schedule_name="n", now=NOW),
        "mark_adding": lambda: store.mark_adding(KEY, grant_id, observed_absent=True, now=NOW),
        "record_active": lambda: store.record_active(KEY, grant_id, now=NOW),
        "record_failed": lambda: store.record_failed(KEY, grant_id, from_state=from_state, reason="r", now=NOW),
        "begin_removal": lambda: store.begin_removal(KEY, grant_id, reason="r", early=True, now=NOW),
        "record_ended": lambda: store.record_ended(KEY, grant_id, reason="r", now=NOW),
        "record_unclear": lambda: store.record_unclear(KEY, grant_id, now=NOW),
        "defer": lambda: store.defer(KEY, grant_id, due_at=NOW + HOUR, now=NOW),
    }


@pytest.mark.parametrize("method", list(_calls(None, "")))
def test_a_missing_grant_is_not_found_and_nothing_is_created(client, store, method):
    _refused(client, _calls(store, T)[method], "not_found", T)
    assert _rows(client, T) == [None, None]


@pytest.mark.parametrize(
    "method,state,mode,reason",
    [
        ("record_schedule", "adding", TEMPORARY, "wrong_state"),
        ("record_schedule", "reserved", PERMANENT, "permanent"),
        ("mark_adding", "reserved", TEMPORARY, "not_scheduled"),
        ("mark_adding", "adding", TEMPORARY, "wrong_state"),
        ("record_active", "reserved", TEMPORARY, "wrong_state"),
        ("record_active", "active", PERMANENT, "wrong_state"),
        ("record_failed", "active", TEMPORARY, "wrong_state"),
        ("record_failed", "removing", TEMPORARY, "wrong_state"),
        ("begin_removal", "reserved", TEMPORARY, "wrong_state"),
        ("record_ended", "active", TEMPORARY, "wrong_state"),
        ("record_ended", "adding", TEMPORARY, "wrong_state"),
        ("record_unclear", "adding", TEMPORARY, "wrong_state"),
        ("record_unclear", "reserved", PERMANENT, "wrong_state"),
        ("defer", "ended", TEMPORARY, "wrong_state"),
        ("defer", "failed", PERMANENT, "wrong_state"),
        ("defer", "superseded", TEMPORARY, "wrong_state"),
        ("defer", "unclear", PERMANENT, "wrong_state"),
    ],
)
def test_a_call_from_the_wrong_state_changes_nothing(client, store, method, state, mode, reason):
    grant_id = _in_state(store, state, mode)
    _refused(client, _calls(store, grant_id)[method], reason, T, P)


@pytest.mark.parametrize(
    "method,state,mode",
    [
        ("record_active", "adding", TEMPORARY),
        ("record_active", "adding", PERMANENT),
        ("record_failed", "reserved", TEMPORARY),
        ("record_failed", "adding", PERMANENT),
        ("record_ended", "removing", TEMPORARY),
        ("record_unclear", "adding", PERMANENT),
    ],
)
@pytest.mark.parametrize("holder", ["g-other", None])
def test_a_grant_that_does_not_hold_the_lock_cannot_finish(client, store, method, state, mode, holder):
    grant_id = _in_state(store, state, mode)
    if holder:
        _edit(client, "CURRENT", "SET busy_grant_id = :g", g=holder)
    else:
        _edit(client, "CURRENT", "REMOVE busy_grant_id, busy_kind")
    _refused(client, _calls(store, grant_id, from_state=state)[method], "not_busy", grant_id)


@pytest.mark.parametrize("method", ["mark_adding", "record_active", "record_schedule", "record_unclear"])
def test_a_row_with_an_unknown_mode_is_not_advanced(client, store, method):
    state = {"mark_adding": "reserved", "record_schedule": "reserved"}.get(method, "adding")
    _in_state(store, state, TEMPORARY)
    _edit(client, f"GRANT#{T}", "SET grant_mode = :m", m="other")
    _refused(client, _calls(store, T)[method], "unknown_mode", T)


@pytest.mark.parametrize("state", ["reserved", "adding", "active", "removing"])
def test_defer_moves_the_due_time(store, state):
    _in_state(store, state, TEMPORARY)
    before = store.read_grant(KEY, T)
    after = store.defer(KEY, T, due_at=NOW + 9 * HOUR, now=NOW)
    assert after == dataclasses.replace(before, due_at=NOW + 9 * HOUR, attempts=before.attempts + 1)

    writes = []
    send = store._client.transact_write_items
    store._client.transact_write_items = lambda **kwargs: writes.append(kwargs) or send(**kwargs)
    given = store.defer(KEY, T, due_at=NOW + 10 * HOUR, now=NOW, reason="absent_once")
    assert given == dataclasses.replace(
        after, due_at=NOW + 10 * HOUR, attempts=after.attempts + 1, reason="absent_once"
    )
    assert [len(write["TransactItems"]) for write in writes] == [1]

    kept = store.defer(KEY, T, due_at=NOW + 11 * HOUR, now=NOW)
    assert kept == dataclasses.replace(given, due_at=NOW + 11 * HOUR, attempts=given.attempts + 1)


# -- reads --------------------------------------------------------------------


def test_reads_of_nothing(store):
    assert store.read_grant(KEY, T) is None
    assert store.read_current(KEY) == {}


def test_due_is_oldest_first_bounded_and_paginated(client, store):
    for number in range(1, 6):
        store.reserve(intent=_intent(f"n{number}", team_id=str(number)), hours=1, now=NOW - number * HOUR)
    expected = [f"g-n{number}" for number in (5, 4, 3, 2, 1)]
    query = client.real.query
    client.real.query = lambda **kwargs: query(**{**kwargs, "Limit": min(kwargs.get("Limit", 2), 2)})

    assert _due_ids(store, NOW) == expected
    assert _due_ids(store, NOW, limit=3) == expected[:3]
    assert _due_ids(store, NOW, limit=0) == []
    oldest_due = NOW - 5 * HOUR + timedelta(minutes=15)
    assert _due_ids(store, oldest_due) == expected[:1]
    assert _due_ids(store, oldest_due - timedelta(seconds=1)) == []
    assert len(store.read_open_temporary("42")[0]) == 5


def test_read_open_temporary(store):
    store.reserve(intent=_intent("a", team_id="1"), hours=1, now=NOW)
    store.reserve(intent=_intent("b", PERMANENT, team_id="2"), hours=None, now=NOW)
    store.reserve(intent=_intent("c", team_id="3"), hours=1, now=NOW)
    store.record_failed(_intent("c", team_id="3").entitlement_key(), "g-c", from_state="reserved", reason="x", now=NOW)

    assert [grant.grant_id for grant in store.read_open_temporary("42")[0]] == ["g-a"]
    assert store.read_open_temporary("43") == ([], 0)


@pytest.mark.parametrize(
    "damage",
    ["REMOVE #s", "REMOVE intent_id", "SET updated_at = :v", "SET observed_absent_at = :v"],
)
def test_an_unreadable_row_does_not_hide_the_users_other_grants(client, store, caplog, damage):
    store.reserve(intent=_intent("good", team_id="1"), hours=1, now=NOW)
    _reserve(store, "t1")
    extra = {"ExpressionAttributeValues": {":v": {"S": "secret-junk"}}} if ":v" in damage else {}
    if "#s" in damage:
        extra["ExpressionAttributeNames"] = {"#s": "state"}
    client.real.update_item(
        TableName=TABLE, Key={"pk": {"S": KEY}, "sk": {"S": f"GRANT#{T}"}}, UpdateExpression=damage, **extra
    )

    assert [grant.grant_id for grant in store.read_open_temporary("42")[0]] == ["g-good"]
    assert [(r.levelname, r.getMessage()) for r in caplog.records if r.name == STORE_LOGGER] == [
        ("ERROR", f"github_jit.team_store.row_unreadable grant_id={T}")
    ]
    assert not any(r.exc_info for r in caplog.records if r.name == STORE_LOGGER)


@pytest.mark.parametrize(
    ("damage", "state", "skipped"),
    [
        ("REMOVE intent_id", "reserved", 1),
        ("REMOVE intent_id", "ended", 1),
        *[("REMOVE grant_mode", state, 1) for state in ("reserved", "adding", "active", "removing", "unclear")],
        *[("SET grant_mode = :v", state, 1) for state in ("reserved", "active", "unclear", "anything")],
        *[("REMOVE grant_mode", state, 0) for state in ("ended", "failed", "superseded")],
        *[("SET grant_mode = :v", state, 0) for state in ("ended", "failed", "superseded")],
    ],
)
def test_read_open_temporary_counts_the_rows_it_had_to_skip(client, store, caplog, damage, state, skipped):
    store.reserve(intent=_intent("good", team_id="1"), hours=1, now=NOW)
    _reserve(store, "t1")
    _force_state(client, T, state)
    extra = {"ExpressionAttributeValues": {":v": {"S": "secret-junk"}}} if ":v" in damage else {}
    client.real.update_item(
        TableName=TABLE, Key={"pk": {"S": KEY}, "sk": {"S": f"GRANT#{T}"}}, UpdateExpression=damage, **extra
    )

    grants, count = store.read_open_temporary("42")

    assert ([grant.grant_id for grant in grants], count) == (["g-good"], skipped)
    assert [r.getMessage() for r in caplog.records if r.name == STORE_LOGGER] == (
        [f"github_jit.team_store.row_unreadable grant_id={T}"] * skipped
    )


@pytest.mark.parametrize(
    ("state", "skipped"),
    [("anything", 1), ("ACTIVE", 1), ("ended", 0), ("failed", 0), ("superseded", 0), ("unclear", 1)],
)
def test_a_temporary_row_in_an_unknown_state_is_counted(client, store, caplog, state, skipped):
    store.reserve(intent=_intent("good", team_id="1"), hours=1, now=NOW)
    _reserve(store, "t1")
    _force_state(client, T, state)

    grants, count = store.read_open_temporary("42")

    assert ([grant.grant_id for grant in grants], count) == (["g-good"], skipped)
    assert [r.getMessage() for r in caplog.records if r.name == STORE_LOGGER] == (
        [f"github_jit.team_store.row_unreadable grant_id={T}"] * skipped
    )


def test_read_open_temporary_skips_no_readable_row_it_merely_leaves_out(store):
    store.reserve(intent=_intent("a", team_id="1"), hours=1, now=NOW)
    store.reserve(intent=_intent("b", PERMANENT, team_id="2"), hours=None, now=NOW)

    grants, skipped = store.read_open_temporary("42")

    assert ([grant.grant_id for grant in grants], skipped) == (["g-a"], 0)


@pytest.mark.parametrize("read", ["read_open_temporary", "held_temporary_for_user"])
@pytest.mark.parametrize("operation", ["query", "get_item"])
def test_an_aws_error_is_raised(client, store, operation, read):
    _active(store)
    failure = ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, operation)

    def fail(**kwargs):
        raise failure

    setattr(client.real, operation, fail)
    with pytest.raises(ClientError) as raised:
        getattr(store, read)("42")
    assert raised.value is failure


# -- what a person holds --------------------------------------------------------


def _on_team(store, intent_id: str, team_id: str, mode=TEMPORARY, to="active") -> str:
    """Drive one grant of its own team as far as ``to`` and return its id."""
    intent, grant_id = _intent(intent_id, mode, team_id), team_grant_id(intent_id)
    key = intent.entitlement_key()
    if to == "refused":
        store.record_refused(intent=intent, reason="x", now=NOW)
        return grant_id
    store.reserve(intent=intent, hours=4 if mode == TEMPORARY else None, now=NOW)
    if to == "reserved":
        return grant_id
    if mode == TEMPORARY:
        store.record_schedule(key, grant_id, schedule_name="s", now=NOW)
    store.mark_adding(key, grant_id, observed_absent=True, now=NOW)
    if to == "adding":
        return grant_id
    if to == "failed":
        store.record_failed(key, grant_id, from_state="adding", reason="x", now=NOW)
    elif to == "unclear":
        store.record_unclear(key, grant_id, now=NOW)
    elif to == "overdue":
        store.begin_removal(key, grant_id, reason="x", early=False, now=NOW + HOUR)
    else:
        store.record_active(key, grant_id, now=NOW)
        if to in ("removing", "ended"):
            store.begin_removal(key, grant_id, reason="x", early=True, now=NOW)
        if to == "ended":
            store.record_ended(key, grant_id, reason="removed", now=NOW)
    return grant_id


def _held(store) -> set[str]:
    return {grant.grant_id for grant in store.held_temporary_for_user("42")}


def _counted(client) -> list[dict]:
    calls, get_item = [], client.real.get_item
    client.real.get_item = lambda **kwargs: calls.append(kwargs) or get_item(**kwargs)
    return calls


def test_the_reads_do_not_grow_with_the_history(client, store):
    _on_team(store, "held", "1")
    calls = _counted(client)
    for finished in (range(5), range(5, 50)):
        for number in finished:
            _on_team(store, f"old{number}", str(1 + number % 2), to="refused")
        calls.clear()

        assert _held(store) == {"g-held"}
        # CURRENT of each of the two teams, and the one grant that is named.
        assert len(calls) == 3


def test_the_active_grant_is_found_on_a_later_page(client, store):
    for number in range(1, 4):
        _on_team(store, f"a{number}", str(number), to="refused")
    _on_team(store, "zz", "9")
    asked, query = [], client.real.query

    def paged(**kwargs):
        asked.append(kwargs)
        return query(**{**kwargs, "Limit": 1})

    client.real.query = paged

    assert _held(store) == {"g-zz"}
    assert len(asked) > 3
    # A limit of the store's own could leave the named grant out: the ids are random.
    assert not any("Limit" in kwargs for kwargs in asked)


def test_nothing_active_is_lost(store):
    for team, to in enumerate(("refused", "reserved", "adding", "failed", "active", "removing", "ended"), 1):
        _on_team(store, f"t{team}", str(team), to=to)
    for team, to in enumerate(("active", "adding", "unclear"), 20):
        _on_team(store, f"p{team}", str(team), PERMANENT, to)
    _on_team(store, "was", "30")
    _on_team(store, "for_good", "30", PERMANENT)
    _on_team(store, "over", "31", to="overdue")
    for number in range(3):
        _on_team(store, f"old{number}", "5", to="refused")

    open_rows = store.read_open_temporary("42")[0]
    # ``removing`` counts only when CURRENT names it, which the overdue add never was.
    expected = {g.grant_id for g in open_rows if g.state in ("active", "removing")} - {"g-over"}

    assert expected == {"g-t5", "g-t6"}
    assert _held(store) == expected


@pytest.mark.parametrize(
    ("state", "mode"),
    [
        *[(state, TEMPORARY) for state in ("reserved", "adding", "active", "removing", "ended", "failed")],
        ("superseded", TEMPORARY),
        *[(state, PERMANENT) for state in ("reserved", "adding", "active", "failed", "unclear")],
    ],
)
def test_what_counts_as_held(store, caplog, state, mode):
    grant_id = _in_state(store, state, mode)

    held = mode == TEMPORARY and state in ("active", "removing")

    assert _held(store) == ({grant_id} if held else set())
    assert [r for r in caplog.records if r.name == STORE_LOGGER] == []


def test_an_overdue_add_under_removal_is_not_held(store):
    grant_id = _on_team(store, "over", "1", to="overdue")
    key = _intent("over", team_id="1").entitlement_key()

    assert store.read_current(key) == {"busy_grant_id": grant_id, "busy_kind": "remove"}
    assert _held(store) == set()
    # Offboarding must still find it.
    assert [(g.grant_id, g.state) for g in store.read_open_temporary("42")[0]] == [(grant_id, "removing")]


@pytest.mark.parametrize(
    "damage",
    ["delete", "REMOVE intent_id", "REMOVE grant_mode", "SET grant_mode = :v", "SET #s = :v", "REMOVE #s"],
)
def test_a_damaged_named_grant_does_not_hide_the_others(client, store, caplog, damage):
    _on_team(store, "good", "1")
    _active(store)
    row = {"TableName": TABLE, "Key": {"pk": {"S": KEY}, "sk": {"S": f"GRANT#{T}"}}}
    if damage == "delete":
        # The index is eventually consistent, so it can still list a deleted row.
        found = client.real.query(
            TableName=TABLE,
            IndexName=SUBJECT_INDEX_NAME,
            KeyConditionExpression="github_user_id = :u",
            ExpressionAttributeValues={":u": {"S": "42"}},
        )
        client.real.delete_item(**row)
        client.real.query = lambda **_: found
    else:
        extra = {"ExpressionAttributeValues": {":v": {"S": "secret-junk"}}} if ":v" in damage else {}
        if "#s" in damage:
            extra["ExpressionAttributeNames"] = {"#s": "state"}
        client.real.update_item(**row, UpdateExpression=damage, **extra)

    assert _held(store) == {"g-good"}
    assert [(r.levelname, r.getMessage()) for r in caplog.records if r.name == STORE_LOGGER] == [
        ("ERROR", f"github_jit.team_store.row_unreadable grant_id={T}")
    ]
    assert not any(r.exc_info for r in caplog.records if r.name == STORE_LOGGER)


@pytest.mark.parametrize("state", ["ended", "superseded"])
def test_a_grant_that_finished_between_the_two_reads_is_left_out_quietly(client, store, caplog, state):
    _active(store)
    _force_state(client, T, state)

    assert _held(store) == set()
    assert [r for r in caplog.records if r.name == STORE_LOGGER] == []


def _current_row() -> dict:
    return {"TableName": TABLE, "Key": {"pk": {"S": KEY}, "sk": {"S": "CURRENT"}}}


def test_a_current_row_that_names_no_grant_id_is_logged_and_does_not_hide_the_others(client, store, caplog):
    _on_team(store, "good", "1")
    _active(store)
    client.real.update_item(
        **_current_row(),
        UpdateExpression="SET temporary_grant_id = :v",
        ExpressionAttributeValues={":v": {"N": "987654"}},
    )

    assert _held(store) == {"g-good"}
    assert [(r.levelname, r.getMessage()) for r in caplog.records if r.name == STORE_LOGGER] == [
        ("ERROR", f"github_jit.team_store.row_unreadable grant_id=CURRENT entitlement_key={KEY}")
    ]
    assert not any(r.exc_info for r in caplog.records if r.name == STORE_LOGGER)


@pytest.mark.parametrize("damage", ["delete", "REMOVE temporary_grant_id"])
def test_a_current_row_that_names_no_temporary_grant_is_left_out_quietly(client, store, caplog, damage):
    _active(store)
    if damage == "delete":
        client.real.delete_item(**_current_row())
    else:
        client.real.update_item(**_current_row(), UpdateExpression=damage)

    assert _held(store) == set()
    assert [r for r in caplog.records if r.name == STORE_LOGGER] == []


# -- errors that are not refusals ----------------------------------------------


NON_CONDITIONAL_WRITES = {
    "begin_removal": lambda store: store.begin_removal(KEY, T, reason="x", early=True, now=NOW),
    "reserve": lambda store: _reserve(store, "t2"),
    "record_refused": lambda store: store.record_refused(intent=_intent("t2"), reason="x", now=NOW),
}


@pytest.mark.parametrize("write", list(NON_CONDITIONAL_WRITES))
@pytest.mark.parametrize("code", ["TransactionConflict", "ThrottlingError", "ValidationError"])
def test_a_non_conditional_cancellation_is_re_raised(client, store, code, write):
    _active(store)
    cancelled = ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "x"},
            "CancellationReasons": [{"Code": "ConditionalCheckFailed"}, {"Code": code}],
        },
        "TransactWriteItems",
    )

    def cancel():
        raise cancelled

    client.before_write = cancel
    with pytest.raises(ClientError) as raised:
        NON_CONDITIONAL_WRITES[write](store)
    assert raised.value is cancelled


def test_another_dynamodb_error_is_re_raised(client, store):
    missing = TeamEntitlementStore(table_name="nope", dynamodb_client=client)
    with pytest.raises(ClientError):
        _reserve(missing)
