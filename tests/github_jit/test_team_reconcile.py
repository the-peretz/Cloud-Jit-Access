"""The reconcile pass for team grants, against moto: the rows are driven into
their states through the real store, and the bodies sent are read back by the
workers' own parsers.
"""

import json
import logging
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from moto import mock_aws
from src import app_github_reconcile, app_github_team_grant, app_github_team_revoke
from src.github_jit import team_reconcile
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.reconcile import PendingSweepResult, SweepResult
from src.github_jit.team_entitlement_store import DUE_INDEX_NAME, TeamEntitlementStore
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id
from src.github_jit.team_reconcile import TeamSweepResult, sweep_team_grants
from src.github_jit.team_revoke import ACTIONS, execute_team_revoke

TABLE = "CloudAccess-GitHubTeamEntitlements"
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)
HOURS = 4
EXPIRES = NOW + timedelta(hours=HOURS)
GRANT_QUEUE = "grant-queue-url"
REVOKE_QUEUE = "revoke-queue-url"
SWEEP_LOGGER = "src.github_jit.team_reconcile"
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:t")


@pytest.fixture
def client():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": DUE_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        yield client


@pytest.fixture
def store(client):
    return TeamEntitlementStore(table_name=TABLE, dynamodb_client=client)


class _Queue:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []
        self.failures = 0

    def send_message(self, *, QueueUrl, MessageBody):
        if self.failures:
            self.failures -= 1
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "SendMessage")
        self.sent.append((QueueUrl, json.loads(MessageBody)))


def _sweep(store, now, queue=None, **kwargs):
    queue = queue or _Queue()
    result = sweep_team_grants(
        store=store,
        sqs_client=queue,
        grant_queue_url=GRANT_QUEUE,
        revoke_queue_url=REVOKE_QUEUE,
        now=now,
        **kwargs,
    )
    return result, queue


def _intent(intent_id: str, mode: str, team_id: str) -> TeamIntent:
    return TeamIntent(
        intent_id=intent_id,
        identity=IDENTITY,
        actor_id="U1",
        organization_id="10000001",
        team_id=team_id,
        grant_mode=mode,
        requested_duration_hours=HOURS if mode == TEMPORARY else None,
        justification="t",
        requested_at=NOW,
    )


class _Row:
    """One grant, in its own team so that no two share a lock."""

    def __init__(self, intent_id: str, mode: str, team_id: int) -> None:
        self.intent = _intent(intent_id, mode, str(team_id))
        self.intent_id = intent_id
        self.mode = mode
        self.key = self.intent.entitlement_key()
        self.grant_id = team_grant_id(intent_id)

    def removal(self) -> tuple[str, dict]:
        body = {"action": "remove_team_grant", "entitlement_key": self.key, "grant_id": self.grant_id}
        return REVOKE_QUEUE, body

    def verification(self) -> tuple[str, dict]:
        return GRANT_QUEUE, {"action": "verify_team_grant", "intent_id": self.intent_id}


def _make(
    store, state: str, mode: str = TEMPORARY, team_id: int = 100, intent_id: str | None = None, now: datetime = NOW
) -> _Row:
    """Drive one grant into ``state`` through the store, all at ``now``."""
    row = _Row(intent_id or f"i{team_id}", mode, team_id)
    store.reserve(intent=row.intent, hours=HOURS if mode == TEMPORARY else None, now=now)
    if state == "reserved":
        return row
    if mode == TEMPORARY:
        store.record_schedule(row.key, row.grant_id, schedule_name=f"s-{row.intent_id}", now=now)
    store.mark_adding(row.key, row.grant_id, observed_absent=True, now=now)
    if state == "adding":
        return row
    store.record_active(row.key, row.grant_id, now=now)
    if state == "removing":
        store.begin_removal(row.key, row.grant_id, reason="remove_team_grant", early=True, now=now)
    return row


def _edit(client, row: _Row, expression: str, names: dict, values: dict | None = None) -> None:
    """Write a row behind the store's back."""
    extra = {"ExpressionAttributeValues": values} if values else {}
    client.update_item(
        TableName=TABLE,
        Key={"pk": {"S": row.key}, "sk": {"S": f"GRANT#{row.grant_id}"}},
        UpdateExpression=expression,
        ExpressionAttributeNames=names,
        **extra,
    )


def _force(client, row: _Row, *, state: str, due_at: datetime) -> None:
    _edit(
        client,
        row,
        "SET #state = :state, #due_at = :due, #due_shard = :shard",
        {"#state": "state", "#due_at": "due_at", "#due_shard": "due_shard"},
        {":state": {"S": state}, ":due": {"N": str(int(due_at.timestamp()))}, ":shard": {"S": "0"}},
    )


def _messages(caplog, token: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if token in r.getMessage()]


def test_each_overdue_row(store):
    reserved = _make(store, "reserved", team_id=1)
    adding = _make(store, "adding", team_id=2)
    permanent = _make(store, "adding", PERMANENT, team_id=3)
    active = _make(store, "active", team_id=4)
    removing = _make(store, "removing", team_id=5)

    result, queue = _sweep(store, EXPIRES + MINUTE)

    assert sorted(queue.sent, key=repr) == sorted(
        [adding.removal(), permanent.verification(), active.removal(), removing.removal()], key=repr
    )
    grant = store.read_grant(reserved.key, reserved.grant_id)
    assert (grant.state, grant.reason, grant.due_at) == ("failed", "worker_lost", None)
    assert store.read_current(reserved.key) == {}
    assert (result.examined, result.failed, result.removals, result.verifications, result.errors) == (5, 1, 3, 1, 0)


def test_the_workers_accept_the_bodies(store):
    _make(store, "adding", team_id=1)
    _make(store, "adding", PERMANENT, team_id=2)

    _, queue = _sweep(store, NOW + 10 * MINUTE)

    bodies = dict(queue.sent)
    assert app_github_team_revoke._read(json.dumps(bodies[REVOKE_QUEUE]), ACTIONS) is not None
    assert app_github_team_grant._read(json.dumps(bodies[GRANT_QUEUE])) == ("verify_team_grant", "i2")


def _without_mode(client, row):
    _edit(client, row, "REMOVE #grant_mode", {"#grant_mode": "grant_mode"})


def _unknown_mode(client, row):
    _edit(client, row, "SET #grant_mode = :m", {"#grant_mode": "grant_mode"}, {":m": {"S": "forever"}})


@pytest.mark.parametrize("damage", [None, _without_mode, _unknown_mode], ids=["permanent", "missing", "unknown"])
@pytest.mark.parametrize(
    "state", ["reserved", "adding", "active", "removing", "ended", "failed", "superseded", "unclear", "bogus"]
)
def test_a_permanent_row_never_produces_a_removal(client, store, state, damage):
    row = _make(store, "reserved", PERMANENT)
    _force(client, row, state=state, due_at=NOW - 60 * MINUTE)
    if damage:
        damage(client, row)

    result, queue = _sweep(store, NOW)

    assert [url for url, _ in queue.sent if url == REVOKE_QUEUE] == []
    assert result.removals == 0


@pytest.mark.parametrize(
    ("state", "mode", "damage"),
    [
        ("active", PERMANENT, None),
        ("removing", PERMANENT, None),
        ("ended", TEMPORARY, None),
        ("unclear", PERMANENT, None),
        ("bogus", TEMPORARY, None),
        ("adding", TEMPORARY, _without_mode),
        ("active", TEMPORARY, _unknown_mode),
    ],
)
def test_any_other_state_or_mode_is_left_as_it_is(client, store, caplog, state, mode, damage):
    row = _make(store, "reserved", mode)
    _force(client, row, state=state, due_at=NOW - MINUTE)
    if damage:
        damage(client, row)

    result, queue = _sweep(store, NOW)

    assert queue.sent == []
    assert (result.examined, result.errors, result.failed) == (1, 1, 0)
    assert store.read_grant(row.key, row.grant_id).state == state
    assert _messages(caplog, "github_jit.reconcile.team_row_invalid") == [
        f"github_jit.reconcile.team_row_invalid grant_id={row.grant_id}"
    ]
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == 1


@pytest.mark.parametrize("damage", [_without_mode, _unknown_mode], ids=["missing", "unknown"])
def test_a_reserved_row_is_failed_whatever_its_mode(client, store, damage):
    """Nothing reached GitHub, so only the lock is released."""
    row = _make(store, "reserved")
    damage(client, row)

    result, queue = _sweep(store, NOW + 16 * MINUTE)

    assert queue.sent == []
    assert (result.failed, result.errors) == (1, 0)
    assert store.read_grant(row.key, row.grant_id).state == "failed"
    assert store.read_current(row.key) == {}


def test_rows_not_yet_due_are_left_alone(store):
    _make(store, "reserved", team_id=1)
    _make(store, "adding", team_id=2)
    _make(store, "adding", PERMANENT, team_id=3)
    _make(store, "active", team_id=4)
    _make(store, "removing", team_id=5)

    result, queue = _sweep(store, NOW + MINUTE)

    assert queue.sent == []
    assert result == TeamSweepResult()


def test_a_row_the_index_still_lists_is_read_again_before_acting(client, store, monkeypatch, caplog):
    """The index is eventually consistent: a listed row may have finished, moved
    its due time or gone."""
    finished = _make(store, "reserved", team_id=1)
    store.record_failed(finished.key, finished.grant_id, from_state="reserved", reason="x", now=NOW)
    later = _make(store, "active", team_id=2)
    gone = _Row("gone", TEMPORARY, 3)
    listed = [(row.key, row.grant_id) for row in (finished, later, gone)]
    monkeypatch.setattr(store, "due", lambda now, *, limit: listed)

    result, queue = _sweep(store, NOW + MINUTE)

    assert queue.sent == []
    assert result == TeamSweepResult(examined=3)
    assert _messages(caplog, "pass_degraded") == []


def _lease_taken_at(store, row, at: datetime) -> None:
    """A removal begun at ``at``: its due time is five minutes later."""
    store.begin_removal(row.key, row.grant_id, reason="remove_team_grant", early=True, now=at)


@pytest.mark.parametrize(("minutes", "alerts"), [(29, 0), (30, 0), (31, 1)])
@pytest.mark.parametrize("case", ["adding", "active", "removing"])
def test_access_past_its_end_raises_an_alert(store, caplog, case, minutes, alerts):
    """``due_at`` is fresh for the removing row, so only ``expires_at`` can
    count it."""
    row = _make(store, "active" if case == "removing" else case)
    now = EXPIRES + minutes * MINUTE
    if case == "removing":
        _lease_taken_at(store, row, now - 5 * MINUTE)
    if case == "adding":
        # A due time that has only just passed, long after the end.
        _force(store._client, row, state="adding", due_at=now)

    result, queue = _sweep(store, now)

    assert queue.sent == [row.removal()]
    assert result.alerts == alerts
    assert _messages(caplog, "github_jit.reconcile.team_overdue") == (
        [f"github_jit.reconcile.team_overdue grant_id={row.grant_id} state={case}"] * alerts
    )
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == alerts


@pytest.mark.parametrize(("minutes", "alerts"), [(29, 0), (31, 1)])
def test_an_overdue_grant_raises_an_alert(store, caplog, minutes, alerts):
    """A permanent add has no end; its ``due_at`` is what is overdue."""
    row = _make(store, "adding", PERMANENT)
    due_at = store.read_grant(row.key, row.grant_id).due_at

    result, queue = _sweep(store, due_at + minutes * MINUTE)

    assert queue.sent == [row.verification()]
    assert result.alerts == alerts
    assert len(_messages(caplog, "github_jit.reconcile.team_overdue")) == alerts
    degraded = [r for r in caplog.records if "github_jit.reconcile.pass_degraded" in r.getMessage()]
    assert len(degraded) == alerts
    assert all(r.levelno == logging.ERROR for r in degraded)


def test_an_overdue_reservation_alerts_and_is_failed_in_one_pass(store, caplog):
    row = _make(store, "reserved", team_id=1)

    result, queue = _sweep(store, NOW + 46 * MINUTE)

    assert _messages(caplog, "github_jit.reconcile.team_overdue") == [
        f"github_jit.reconcile.team_overdue grant_id={row.grant_id} state=reserved"
    ]
    grant = store.read_grant(row.key, row.grant_id)
    assert (grant.state, grant.reason, grant.due_at) == ("failed", "worker_lost", None)
    assert (result.alerts, result.failed, result.errors) == (1, 1, 0)
    assert queue.sent == []


def _clock(*seconds):
    """A ``seconds_left`` that answers each question in turn."""
    answers = iter(seconds)
    return lambda: next(answers)


@pytest.mark.parametrize(
    ("answers", "handled"),
    [((75, 75, 75), 2), ((None, None, None), 2), ((75, 75, 74), 1), ((75, 74), 0), ((74,), 0)],
    ids=["enough", "unknown", "short-at-second-row", "short-after-query", "short-before-query"],
)
def test_the_pass_stops_when_time_is_short(store, monkeypatch, caplog, answers, handled):
    _make(store, "adding", team_id=1)
    _make(store, "adding", team_id=2)
    queries = []
    due = store.due
    monkeypatch.setattr(store, "due", lambda now, *, limit: queries.append(limit) or due(now, limit=limit))

    result, queue = _sweep(store, NOW + 10 * MINUTE, seconds_left=_clock(*answers))

    assert (result.examined, len(queue.sent), result.errors) == (handled, handled, 0)
    assert len(queries) == (0 if answers == (74,) else 1)
    degraded = _messages(caplog, "github_jit.reconcile.pass_degraded")
    stopped = handled < 2
    assert len(degraded) == int(stopped)
    assert all(line.endswith("stopped=time_budget") for line in degraded)


def test_an_aws_timeout_is_not_a_damaged_row(store, monkeypatch, caplog):
    _make(store, "adding", team_id=1)

    def hung(key, grant_id):
        raise ReadTimeoutError(endpoint_url="https://dynamodb.invalid")

    monkeypatch.setattr(store, "read_grant", hung)

    result, queue = _sweep(store, NOW + 10 * MINUTE)

    assert (result.errors, queue.sent) == (1, [])
    assert _messages(caplog, "github_jit.reconcile.team_row_invalid") == []
    assert _messages(caplog, "github_jit.reconcile.team_row_failed")[0].endswith("exception_class=ReadTimeoutError")


class _NoAnswer:
    def invoke(self, **_kwargs):
        raise TimeoutError


def test_a_removal_that_keeps_being_deferred_is_reported_in_every_15_minutes(store, caplog):
    """The alarm sums over 15 minutes. The row is due only every other pass, so
    one of any three consecutive passes must report it. The real revoke worker
    defers it, a few seconds after each message."""
    row = _make(store, "active")
    reported = []

    for number in range(30):
        now = EXPIRES + number * 5 * MINUTE
        caplog.clear()
        _, queue = _sweep(store, now)
        if now - EXPIRES > 30 * MINUTE:
            reported.append(bool(_messages(caplog, "github_jit.reconcile.team_overdue")))
        for _, body in queue.sent:
            received = now + timedelta(seconds=3)
            outcome = execute_team_revoke(
                body["action"],
                body["entitlement_key"],
                body["grant_id"],
                store=store,
                lambda_client=_NoAnswer(),
                broker_function_name="broker",
                clock=lambda received=received: received,
                sleep=lambda _: None,
            )
            assert outcome.outcome == "deferred"

    assert store.read_grant(row.key, row.grant_id).state == "removing"
    assert all(any(reported[at : at + 3]) for at in range(len(reported) - 2))
    assert not all(reported), "not every pass finds it due, so one 5-minute period would flap"


def test_one_bad_row_does_not_stop_the_rest(client, store, caplog):
    bad = _make(store, "adding", team_id=1)
    good = _make(store, "adding", team_id=2)
    other = _make(store, "adding", PERMANENT, team_id=3)
    _edit(client, bad, "REMOVE #intent_id", {"#intent_id": "intent_id"})

    result, queue = _sweep(store, NOW + 10 * MINUTE)

    assert sorted(queue.sent, key=repr) == sorted([good.removal(), other.verification()], key=repr)
    assert (result.examined, result.errors) == (3, 1)
    assert _messages(caplog, "github_jit.reconcile.team_row_invalid")
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == 1


def test_a_failed_send_does_not_stop_the_rest(store, caplog):
    _make(store, "adding", team_id=1)
    _make(store, "adding", team_id=2)
    queue = _Queue()
    queue.failures = 1

    result, _ = _sweep(store, NOW + 10 * MINUTE, queue)

    assert len(queue.sent) == 1
    assert (result.examined, result.removals, result.errors) == (2, 1, 1)
    assert _messages(caplog, "github_jit.reconcile.team_row_failed")[0].endswith("exception_class=ClientError")
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == 1


def test_a_reserved_row_that_moved_on_is_left_alone(store, monkeypatch):
    row = _make(store, "reserved", PERMANENT)
    read = store.read_grant

    def read_then_move(key, grant_id):
        grant = read(key, grant_id)
        monkeypatch.setattr(store, "read_grant", read)
        store.mark_adding(key, grant_id, observed_absent=True, now=NOW)
        return grant

    monkeypatch.setattr(store, "read_grant", read_then_move)

    result, queue = _sweep(store, NOW + 16 * MINUTE)

    assert (result.failed, result.errors) == (0, 0)
    assert queue.sent == []
    assert read(row.key, row.grant_id).state == "adding"


def test_the_limit_bounds_one_pass(store):
    _make(store, "adding", team_id=1)
    _make(store, "adding", team_id=2)

    result, queue = _sweep(store, NOW + 10 * MINUTE, limit=1)

    assert result.examined == 1
    assert len(queue.sent) == 1


# -- the handler ------------------------------------------------------------


class _Ctx:
    aws_request_id = "req-1"


EXPECTED_RESULT = {
    "observed_live": 0,
    "handed_off": 0,
    "failed_unattempted": 0,
    "enqueued": 0,
    "errors": 0,
    "pending_processed": 0,
    "pending_dispatched": 0,
    "pending_nudged": 0,
    "pending_skipped": 0,
    "pending_errors": 0,
    "pending_unsupported": 0,
}


@pytest.fixture
def queues(client, monkeypatch):
    """The other two passes stubbed out; the team pass runs for real."""
    sqs = boto3.client("sqs", region_name="us-east-1")
    urls = {name: sqs.create_queue(QueueName=f"team-{name}")["QueueUrl"] for name in ("grant", "revoke")}
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("GITHUB_TEAM_ENTITLEMENTS_TABLE", TABLE)
    monkeypatch.setenv("GITHUB_TEAM_GRANT_QUEUE_URL", urls["grant"])
    monkeypatch.setenv("GITHUB_TEAM_REVOKE_QUEUE_URL", urls["revoke"])
    monkeypatch.setattr(app_github_reconcile, "_build_clients", lambda: {"entitlement_store": None})
    monkeypatch.setattr(app_github_reconcile, "_build_pending_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.reconcile.reconcile_due_work", lambda **_: SweepResult(enqueued=0))
    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", lambda **_: PendingSweepResult())
    return sqs, urls


def _received(queues, name: str) -> list[dict]:
    sqs, urls = queues
    found = sqs.receive_message(QueueUrl=urls[name], MaxNumberOfMessages=10).get("Messages", [])
    return [json.loads(message["Body"]) for message in found]


def _overdue_row(client, store) -> _Row:
    """A row the handler finds due. The handler reads the real clock, so the row
    is made from it too: ``NOW`` would put the grant's end in the past."""
    now = datetime.now(UTC)
    row = _make(store, "adding", now=now)
    _force(client, row, state="adding", due_at=now - MINUTE)
    return row


def test_the_handler_runs_the_team_pass_and_returns_what_it_did_before(client, store, queues):
    row = _overdue_row(client, store)

    assert app_github_reconcile.lambda_handler({}, _Ctx()) == EXPECTED_RESULT

    assert _received(queues, "revoke") == [row.removal()[1]]
    assert _received(queues, "grant") == []


def _missing_variable(monkeypatch):
    monkeypatch.delenv("GITHUB_TEAM_REVOKE_QUEUE_URL")


def _denied_query(monkeypatch):
    def denied(*_args, **_kwargs):
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "secret-ish"}}, "Query")

    monkeypatch.setattr(TeamEntitlementStore, "due", denied)


def _sqs_error(monkeypatch):
    monkeypatch.setenv("GITHUB_TEAM_REVOKE_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/123456789012/no-queue")


@pytest.mark.parametrize("break_it", [_missing_variable, _denied_query, _sqs_error])
def test_a_team_failure_never_fails_the_repository_pass(client, store, queues, monkeypatch, caplog, break_it):
    _overdue_row(client, store)
    break_it(monkeypatch)

    result = app_github_reconcile.lambda_handler({}, _Ctx())

    assert result == EXPECTED_RESULT
    assert list(result) == list(EXPECTED_RESULT)
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == 1
    assert _messages(caplog, "secret-ish") == []


def test_the_team_pass_runs_when_the_pending_pass_fails(client, store, queues, monkeypatch):
    row = _overdue_row(client, store)

    def failing(**_):
        raise RuntimeError("index backfilling")

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", failing)

    with pytest.raises(RuntimeError, match="index backfilling"):
        app_github_reconcile.lambda_handler({}, _Ctx())

    assert _received(queues, "revoke") == [row.removal()[1]]


def test_a_team_failure_does_not_replace_the_pending_error(queues, monkeypatch):
    def failing(**_):
        raise RuntimeError("index backfilling")

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", failing)
    _missing_variable(monkeypatch)

    with pytest.raises(RuntimeError, match="index backfilling"):
        app_github_reconcile.lambda_handler({}, _Ctx())


class _TimedCtx(_Ctx):
    def __init__(self, millis: int) -> None:
        self.millis = millis

    def get_remaining_time_in_millis(self) -> int:
        return self.millis


@pytest.mark.parametrize(("millis", "sent"), [(75_000, 1), (74_000, 0)])
def test_the_handler_gives_the_team_pass_the_lambda_clock(client, store, queues, caplog, millis, sent):
    _overdue_row(client, store)

    assert app_github_reconcile.lambda_handler({}, _TimedCtx(millis)) == EXPECTED_RESULT

    assert len(_received(queues, "revoke")) == sent
    assert len(_messages(caplog, "github_jit.reconcile.pass_degraded")) == 1 - sent


def test_a_pending_error_still_comes_out_when_time_is_short(queues, monkeypatch):
    def failing(**_):
        raise RuntimeError("index backfilling")

    monkeypatch.setattr("src.github_jit.reconcile.reconcile_pending_work", failing)

    with pytest.raises(RuntimeError, match="index backfilling"):
        app_github_reconcile.lambda_handler({}, _TimedCtx(1_000))


@pytest.mark.parametrize(
    ("client_name", "operation", "arguments"),
    [
        ("dynamodb", "get_item", {"TableName": TABLE, "Key": {"pk": {"S": "a"}, "sk": {"S": "b"}}}),
        ("sqs", "send_message", {"QueueUrl": "https://sqs.invalid/q", "MessageBody": "x"}),
    ],
)
def test_a_hung_call_is_tried_twice_whatever_the_image_sets(queues, monkeypatch, client_name, operation, arguments):
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    clients = app_github_reconcile._build_team_clients()
    made = clients["store"]._client if client_name == "dynamodb" else clients["sqs_client"]
    attempts = []

    def hang(**_):
        attempts.append(1)
        raise ReadTimeoutError(endpoint_url="https://aws.invalid")

    made.meta.events.register_first("before-send", hang)

    with pytest.raises(ReadTimeoutError):
        getattr(made, operation)(**arguments)

    assert len(attempts) == 2


def test_the_most_expensive_row_fits_in_the_time_a_row_needs(queues):
    """A reservation that lost a race makes four calls: the sweep's read, the
    transaction and the two re-reads that name the refusal. One backoff is at
    most 1 s."""
    clients = app_github_reconcile._build_team_clients()

    for made in (clients["sqs_client"], clients["store"]._client):
        config = made.meta.config
        assert (config.connect_timeout, config.read_timeout) == (3, 5)
        assert config.retries["mode"] == "standard"
        call = config.retries["total_max_attempts"] * (config.connect_timeout + config.read_timeout) + 1
        assert 4 * call <= team_reconcile.MIN_SECONDS_PER_ROW < 240
