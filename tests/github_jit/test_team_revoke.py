"""The team revoke worker: which grant may be removed, and what it records.

The real store runs against moto; the revoke broker is a fake behind
``lambda_client.invoke``.
"""

from __future__ import annotations

import ast
import json
import logging
from datetime import timedelta

import pytest
from botocore.exceptions import ReadTimeoutError
from moto import mock_aws
from src.github_jit import team_grant, team_revoke
from src.github_jit.team_entitlement_store import TeamStateConflict
from src.github_jit.team_models import PERMANENT, TEMPORARY, team_grant_id
from tests.github_jit.test_team_grant import (
    BROKER as GRANT_BROKER,
)
from tests.github_jit.test_team_grant import (
    GRANT,
    GRANTS,
    KEY,
    NOW,
    ROOT,
    Broker,
    Recorder,
    World,
    invoke_error,
    make_intent,
    nudges,  # noqa: F401
    raw_response,
)

BROKER = "cloud-access-bot-github-team-broker-revoke"
EXPIRE, REMOVE, DEPROVISION = "expire_team_grant", "remove_team_grant", "deprovision_team_grant"
ACTIONS = (EXPIRE, REMOVE, DEPROVISION)
ALERT = "github_jit.team_revoke.cleanup_alert"
LATER = NOW + timedelta(hours=5)
LEASE = timedelta(minutes=5)


class RevokeBroker:
    """``lambda_client`` for the revoke broker. ``answer`` is an ``(outcome,
    reason)`` pair, a raw response dict, an exception, or a callable giving one
    of those."""

    def __init__(self):
        self.calls: list[dict] = []
        self.answer = ("removed", None)

    def invoke(self, *, FunctionName, InvocationType, Payload):
        assert (FunctionName, InvocationType) == (BROKER, "RequestResponse")
        self.calls.append(json.loads(Payload))
        answer = self.answer
        if callable(answer):
            answer = answer()
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, tuple):
            answer = raw_response({"outcome": answer[0], "reason": answer[1]})
        return answer


class RevokeWorld(World):
    def __init__(self):
        super().__init__()
        self.broker = RevokeBroker()
        steps = ("begin_removal", "record_ended", "defer", "read_grant")
        self.store = Recorder(self.real_store, self.order, {name: name for name in steps})

    def revoke_wiring(self) -> dict:
        return {
            "store": self.store,
            "lambda_client": self.broker,
            "broker_function_name": BROKER,
            "clock": self.clock,
            "sleep": self.clock.sleep,
        }

    def revoke(self, action=EXPIRE, grant_id=GRANT, key=KEY):
        return team_revoke.execute_team_revoke(action, key, grant_id, **self.revoke_wiring())

    # -- seeded rows ---------------------------------------------------------

    def reserved(self, intent_id="gh_one", mode=TEMPORARY):
        intent = make_intent(intent_id, mode)
        self.real_store.reserve(intent=intent, hours=4 if mode == TEMPORARY else None, now=NOW)
        return intent

    def adding(self, intent_id="gh_one", mode=TEMPORARY):
        intent = self.reserved(intent_id, mode)
        key, grant_id = intent.entitlement_key(), team_grant_id(intent_id)
        if mode == TEMPORARY:
            self.real_store.record_schedule(key, grant_id, schedule_name="s", now=NOW)
        self.real_store.mark_adding(key, grant_id, observed_absent=True, now=NOW)
        return intent

    def active(self, intent_id="gh_one", mode=TEMPORARY):
        intent = self.adding(intent_id, mode)
        self.real_store.record_active(intent.entitlement_key(), team_grant_id(intent_id), now=NOW)
        return intent

    def force(self, sk: str, expression: str, **values):
        """Write a state no transition reaches."""
        arguments = {}
        if values:
            arguments["ExpressionAttributeValues"] = {f":{name}": {"S": value} for name, value in values.items()}
        self.dynamodb.update_item(
            TableName=GRANTS,
            Key={"pk": {"S": KEY}, "sk": {"S": sk}},
            UpdateExpression=expression,
            **arguments,
        )

    def force_grant(self, expression: str, **values):
        self.force("GRANT#" + GRANT, expression, **values)


@pytest.fixture
def world(nudges):  # noqa: F811
    with mock_aws():
        yield RevokeWorld()


def alerts(caplog) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.getMessage().startswith(ALERT + " ")]


# -- a permanent grant is never removed ---------------------------------------

PERMANENT_STATES = ("reserved", "adding", "active", "removing", "ended", "failed", "superseded", "unclear")


@pytest.mark.parametrize("state", PERMANENT_STATES)
@pytest.mark.parametrize("action", ACTIONS)
def test_a_permanent_grant_never_reaches_the_broker(world, nudges, caplog, action, state):  # noqa: F811
    world.reserved(mode=PERMANENT)
    # ``state`` is a reserved word.
    world.dynamodb.update_item(
        TableName=GRANTS,
        Key={"pk": {"S": KEY}, "sk": {"S": "GRANT#" + GRANT}},
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":s": {"S": state}},
    )
    before = world.rows()
    world.clock.value = LATER

    with caplog.at_level(logging.INFO):
        result = world.revoke(action)

    assert result == team_revoke.TeamRevokeResult("dropped", "permanent", "gh_one")
    assert world.broker.calls == []
    assert world.rows() == before
    assert alerts(caplog) == [f"{ALERT} intent_id=gh_one grant_id={GRANT} reason=permanent"]
    assert nudges == []


def test_the_scheduled_removal_after_a_permanent_grant_does_nothing(world, caplog):
    world.active("gh_one")
    world.active("gh_two", PERMANENT)
    assert world.grant().state == "superseded"
    before = world.rows()
    world.clock.value = LATER

    with caplog.at_level(logging.INFO):
        result = world.revoke(EXPIRE)

    assert result == team_revoke.TeamRevokeResult("dropped", "superseded", None)
    assert world.broker.calls == []
    assert world.rows() == before
    assert alerts(caplog) == []


# -- removing -----------------------------------------------------------------


def test_an_expired_grant_is_removed(world, nudges):  # noqa: F811
    world.active()
    world.clock.value = NOW + timedelta(hours=4)

    result = world.revoke(EXPIRE)

    assert result == team_revoke.TeamRevokeResult("ended", "removed", "gh_one")
    assert world.order == ["begin_removal", "record_ended"]
    assert world.broker.calls == [{"action": "remove", "entitlement_key": KEY, "grant_id": GRANT}]
    grant = world.grant()
    assert (grant.state, grant.reason, grant.due_at) == ("ended", "removed", None)
    assert world.current() == {}
    assert nudges == ["gh_one"]


@pytest.mark.parametrize("outcome", ["removed", "absent", "team_gone"])
def test_each_finished_answer_ends_the_grant(world, nudges, outcome):  # noqa: F811
    world.active()
    world.broker.answer = (outcome, None)
    world.clock.value = LATER

    assert world.revoke() == team_revoke.TeamRevokeResult("ended", outcome, "gh_one")
    assert (world.grant().state, world.grant().reason) == ("ended", outcome)
    assert nudges == ["gh_one"]


def test_the_intent_id_comes_from_the_stored_row(world, nudges):  # noqa: F811
    world.active()
    world.force_grant("SET intent_id = :i", i="gh_stored")
    world.clock.value = LATER

    assert world.revoke().intent_id == "gh_stored"
    assert nudges == ["gh_stored"]


def test_an_unknown_add_is_cleaned_up(world, nudges):  # noqa: F811
    world.adding()
    world.clock.value = NOW + timedelta(seconds=180)

    assert world.revoke(REMOVE).outcome == "ended"
    assert world.grant().state == "ended"
    assert world.broker.calls[0]["action"] == "remove"
    assert nudges == ["gh_one"]


def test_a_later_temporary_grant_is_removed_despite_an_old_permanent_one(world):
    world.active("gh_old", PERMANENT)
    world.active("gh_one")
    world.clock.value = LATER

    assert world.revoke().outcome == "ended"
    assert world.grant().state == "ended"
    assert world.current() == {"permanent_grant_id": "g-gh_old"}


@pytest.mark.parametrize("action", [EXPIRE, REMOVE])
def test_only_deprovision_is_early(world, action):
    world.active()
    world.clock.value = NOW + timedelta(hours=4, seconds=-1)

    assert world.revoke(action) == team_revoke.TeamRevokeResult("dropped", "not_due", None)
    assert world.broker.calls == []
    assert world.revoke(DEPROVISION).outcome == "ended"


def test_the_action_is_stored_as_the_reason_of_the_removal(world):
    world.active()
    world.broker.answer = ("unknown", None)

    world.revoke(DEPROVISION)

    assert world.grant().reason == DEPROVISION


# -- no answer ----------------------------------------------------------------


def test_unknown_removal_stays_open(world, nudges, caplog):  # noqa: F811
    world.active()
    world.broker.answer = ("unknown", "github_unavailable")
    world.clock.value = LATER

    for round_, expected in enumerate([0, 0, 1]):
        caplog.clear()
        with caplog.at_level(logging.INFO):
            result = world.revoke(EXPIRE)

        assert result == team_revoke.TeamRevokeResult("deferred", "github_unavailable", "gh_one")
        grant = world.grant()
        assert (grant.state, grant.due_at) == ("removing", world.clock.value + LEASE), round_
        assert world.current() == {"temporary_grant_id": GRANT, "busy_grant_id": GRANT, "busy_kind": "remove"}
        assert len(alerts(caplog)) == expected, round_
        world.clock.value += LEASE

    assert alerts(caplog) == [f"{ALERT} intent_id=gh_one grant_id={GRANT} reason=github_unavailable"]
    assert len(world.broker.calls) == 3
    assert nudges == []


def test_the_lease_runs_from_the_answer_and_is_never_short(world):
    world.active()
    world.clock.value = LATER

    def slow():
        world.clock.value = LATER + timedelta(seconds=46, microseconds=1)
        return ("unknown", None)

    world.broker.answer = slow

    world.revoke()

    assert world.grant().due_at == LATER + timedelta(seconds=47) + LEASE


def _answers():
    shaped = {"outcome": "removed", "reason": None}
    return {
        "unknown": ("unknown", None),
        "refused": ("refused", "wrong_state"),
        "another_outcome": ("added", None),
        "no_outcome": ("", None),
        "outcome_not_text": raw_response({"outcome": ["removed"], "reason": None}),
        "extra_key": raw_response({**shaped, "token": "SENTINEL"}),
        "missing_key": raw_response({"outcome": "removed"}),
        "reason_not_text": raw_response({"outcome": "removed", "reason": 5}),
        "not_a_dict": raw_response(["removed"]),
        "not_json": raw_response(b"SENTINEL"),
        "function_error": raw_response(shaped, FunctionError="Unhandled"),
        "bad_status": raw_response(shaped, status=500),
        "throttled": invoke_error("TooManyRequestsException"),
        "denied": invoke_error("AccessDeniedException"),
        "timeout": ReadTimeoutError(endpoint_url="SENTINEL"),
    }


@pytest.mark.parametrize("name", list(_answers()))
def test_anything_but_a_finished_answer_keeps_the_grant_open(world, nudges, caplog, name):  # noqa: F811
    world.active()
    world.broker.answer = _answers()[name]
    world.clock.value = LATER

    with caplog.at_level(logging.DEBUG, logger="src.github_jit"):
        result = world.revoke()

    assert result.outcome == "deferred"
    grant = world.grant()
    assert (grant.state, grant.due_at) == ("removing", LATER + LEASE)
    assert "SENTINEL" not in caplog.text
    assert len(world.broker.calls) == 1
    assert nudges == []


def test_a_reason_that_is_not_a_code_is_never_logged(world, caplog):
    world.active()
    world.broker.answer = ("unknown", "SENTINEL reason\ninjected")
    world.clock.value = LATER

    with caplog.at_level(logging.DEBUG, logger="src.github_jit"):
        result = world.revoke()

    assert result.reason == "unrecognised_reason"
    assert "SENTINEL" not in caplog.text


# -- the writes after the broker answered -------------------------------------


@pytest.mark.parametrize("failures", [3, 4])
def test_recording_the_end_is_tried_again(world, nudges, failures):  # noqa: F811
    world.active()
    world.clock.value = LATER
    world.store.fail["record_ended"] = [invoke_error("InternalServerError") for _ in range(failures)]

    result = world.revoke()

    assert world.clock.slept == [0.25, 0.5, 1.0]
    if failures == 3:
        assert (result.outcome, world.grant().state, nudges) == ("ended", "ended", ["gh_one"])
    else:
        assert (result.outcome, result.reason) == ("pending", "record_ended_failed")
        grant = world.grant()
        assert (grant.state, grant.due_at, nudges) == ("removing", LATER + LEASE, [])


def test_a_dropped_connection_is_tried_again(world):
    world.active()
    world.clock.value = LATER
    world.store.fail["record_ended"] = [ReadTimeoutError(endpoint_url="x")]

    assert world.revoke().outcome == "ended"


def _landing(world, monkeypatch, name: str, *, then=None) -> None:
    """The next ``name`` write is made, and then raises."""
    real = getattr(world.real_store, name)
    errors = [ReadTimeoutError(endpoint_url="x")]

    def write(*args, **kwargs):
        result = real(*args, **kwargs)
        if errors:
            if then is not None:
                then()
            raise errors.pop()
        return result

    monkeypatch.setattr(world.real_store, name, write)


def test_an_end_that_landed_without_an_answer_counts(world, monkeypatch, nudges):  # noqa: F811
    world.active()
    world.clock.value = LATER
    _landing(world, monkeypatch, "record_ended")

    result = world.revoke()

    assert (result.outcome, world.grant().state, nudges) == ("ended", "ended", ["gh_one"])


def test_a_refusal_after_an_unanswered_attempt_is_not_an_end(world, monkeypatch, nudges):  # noqa: F811
    world.active()
    world.clock.value = LATER
    _landing(world, monkeypatch, "record_ended")
    # The row cannot be read back, so nothing proves it is ``ended``.
    world.store.fail["read_grant"] = [invoke_error("InternalServerError")]

    result = world.revoke()

    assert (result.outcome, result.reason, nudges) == ("pending", "wrong_state", [])


def _rounds(world, caplog, count: int, fail) -> list[int]:
    """``count`` removals, one lease apart, with ``record_ended`` failing each
    time. The number of alerts each one logged."""
    world.active()
    world.clock.value = LATER
    logged = []
    for round_ in range(count):
        world.store.fail["record_ended"] = fail()
        caplog.clear()
        with caplog.at_level(logging.INFO):
            result = world.revoke(EXPIRE if round_ == 0 else REMOVE)
        assert result.outcome == "pending"
        assert world.grant().state == "removing"
        logged.append(len(alerts(caplog)))
        world.clock.value += LEASE
    return logged


UNRECORDED = f"{ALERT} intent_id=gh_one grant_id={GRANT} reason=record_ended_failed"


@pytest.mark.parametrize(
    "fail",
    [
        lambda: [invoke_error("InternalServerError") for _ in range(4)],
        lambda: [TeamStateConflict("contention")],
    ],
    ids=["retries_run_out", "conflict"],
)
def test_an_end_that_cannot_be_recorded_alerts_from_the_third_removal(world, nudges, caplog, fail):  # noqa: F811
    assert _rounds(world, caplog, 4, fail) == [0, 0, 1, 1]
    assert alerts(caplog) == [UNRECORDED]
    assert len(world.broker.calls) == 4
    assert nudges == []


def test_a_conflict_on_an_unreadable_row_still_alerts(world, caplog):
    def fail():
        world.store.fail["read_grant"] = [invoke_error("InternalServerError")]
        return [TeamStateConflict("contention")]

    assert _rounds(world, caplog, 3, fail) == [0, 0, 1]


def test_an_end_recorded_by_someone_else_raises_no_alert(world, caplog):
    world.active()
    world.dynamodb.update_item(
        TableName=GRANTS,
        Key={"pk": {"S": KEY}, "sk": {"S": "GRANT#" + GRANT}},
        UpdateExpression="SET attempts = :n",
        ExpressionAttributeValues={":n": {"N": "7"}},
    )
    world.clock.value = LATER

    def overtaken():
        world.real_store.record_ended(KEY, GRANT, reason="absent", now=LATER)
        return ("removed", None)

    world.broker.answer = overtaken

    with caplog.at_level(logging.INFO):
        assert world.revoke().reason == "wrong_state"

    assert alerts(caplog) == []


def test_an_end_recorded_by_someone_else_is_left_to_them(world, nudges):  # noqa: F811
    world.active()
    world.clock.value = LATER

    def overtaken():
        world.real_store.record_ended(KEY, GRANT, reason="absent", now=LATER)
        return ("removed", None)

    world.broker.answer = overtaken

    result = world.revoke()

    assert (result.outcome, result.reason) == ("pending", "wrong_state")
    assert (world.grant().reason, nudges) == ("absent", [])


def test_a_defer_that_is_overtaken_is_left_alone(world):
    world.active()
    world.clock.value = LATER

    def overtaken():
        world.real_store.record_ended(KEY, GRANT, reason="absent", now=LATER)
        return ("unknown", None)

    world.broker.answer = overtaken

    result = world.revoke()

    assert (result.outcome, result.reason) == ("pending", "wrong_state")
    assert world.grant().state == "ended"


@pytest.mark.parametrize("failures", [3, 4])
def test_deferring_is_tried_again(world, failures):
    world.active()
    world.broker.answer = ("unknown", None)
    world.clock.value = LATER
    world.store.fail["defer"] = [invoke_error("InternalServerError") for _ in range(failures)]

    result = world.revoke()

    grant = world.grant()
    # Failed or not, the lease that begin_removal set holds.
    assert (grant.state, grant.due_at) == ("removing", LATER + LEASE)
    assert grant.attempts == (2 if failures == 3 else 1)
    assert result.outcome == ("deferred" if failures == 3 else "pending")


def test_a_read_that_fails_before_a_refusal_alert_is_raised(world):
    world.reserved(mode=PERMANENT)
    world.store.fail["read_grant"] = [invoke_error("InternalServerError")]

    with pytest.raises(Exception, match="InternalServerError"):
        world.revoke()


def test_an_unlisted_refusal_is_raised_and_nothing_is_removed(world):
    world.active()
    world.store.fail["begin_removal"] = [TeamStateConflict("something_new")]

    with pytest.raises(TeamStateConflict):
        world.revoke(DEPROVISION)

    assert world.broker.calls == []


# -- the refusals the store can give ------------------------------------------


def store_refusals() -> set[str]:
    """Every reason ``begin_removal`` can give, from its source."""
    source = (ROOT / "src/github_jit/team_entitlement_store.py").read_text()
    functions = {node.name: node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.FunctionDef)}
    why = next(n for n in ast.walk(functions["begin_removal"]) if isinstance(n, ast.FunctionDef) and n.name == "why")
    reasons: set[str] = {"contention"}
    for node in ast.walk(why):
        if isinstance(node, ast.Return) and node.value is not None:
            reasons |= {
                leaf.value
                for leaf in ast.walk(node.value)
                if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str) and leaf.value.islower()
            }
    return reasons - {"busy_kind", "busy_grant_id"}


# -- the worker holds no GitHub client ----------------------------------------


@pytest.mark.parametrize("module", ["github_jit/team_revoke.py", "app_github_team_revoke.py"])
def test_the_worker_has_no_github_client_and_reads_no_flag(module):
    imported: set[str] = set()
    for node in ast.walk(ast.parse((ROOT / "src" / module).read_text())):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    assert any(name.startswith("src.github_jit") for name in imported), "the scan has gone blind"
    leaves = {name.rsplit(".", 1)[-1] for name in imported}
    assert not leaves & {"client", "broker", "team_client", "team_broker", "flags", "is_enabled", "team_grant"}


def test_the_expiry_action_is_the_one_the_grant_worker_schedules():
    assert team_grant.EXPIRY_ACTION in team_revoke.ACTIONS
    assert team_revoke.ACTIONS == frozenset(ACTIONS)


# -- a request accepted while a removal is running -----------------------------


def test_a_request_made_during_a_removal_is_added_after_it_and_keeps_the_membership(world):
    world.adding()
    world.clock.value = NOW + timedelta(minutes=4)  # past the due time of the add
    held = []
    grant_broker = Broker(world.order)
    wiring = {**world.add_wiring(), "lambda_client": grant_broker, "broker_function_name": GRANT_BROKER}
    second = world.authorize(make_intent("gh_two"))

    def deliver():
        return team_grant.execute_team_grant(world.token(second), **wiring)

    def during():
        held.append(deliver())
        return ("removed", None)

    world.broker.answer = during
    assert world.revoke(REMOVE).outcome == "ended"

    assert held == [team_grant.TeamGrantResult("pending", "removal_running", "gh_two")]
    assert grant_broker.calls == []
    assert world.grant(team_grant_id("gh_two")) is None

    assert deliver() == team_grant.TeamGrantResult("active", None, "gh_two")
    assert grant_broker.actions() == ["check", "add"]
    new = team_grant_id("gh_two")
    assert world.current() == {"temporary_grant_id": new}

    # Every late message about the old grant is dropped before the broker.
    removals = len(world.broker.calls)
    world.clock.value += timedelta(days=1)
    for action in ACTIONS:
        result = world.revoke(action)
        assert (result.outcome, result.reason) == ("dropped", "already_finished")
    assert len(world.broker.calls) == removals
    assert (world.grant(new).state, world.current()) == ("active", {"temporary_grant_id": new})
