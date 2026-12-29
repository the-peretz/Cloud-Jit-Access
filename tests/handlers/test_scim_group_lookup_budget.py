"""The keyed SCIM group lookup honours the interaction Deadline: every call and every backoff.

Under ``default_resource_override(GatedResource(deadline))`` (the permission options ack) a
``batch_get_item`` that does not fit, or a backoff that would run past the budget, stops the lookup and
fails closed (an exception, so the picker is empty and no group is ever treated as live). A plain resource
never sleeps.
"""

import pytest

from src.handlers.interaction_budget import GatedResource, InteractionBudgetExhausted
from src.security.deadline import Deadline
from src.services import dynamo


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class StuckResource:
    """batch_get_item costs ``cost`` seconds and never clears UnprocessedKeys."""

    def __init__(self, clock, cost=0.3):
        self.clock = clock
        self.cost = cost
        self.calls = 0

    def batch_get_item(self, RequestItems):
        self.calls += 1
        self.clock.now += self.cost
        return {"Responses": {}, "UnprocessedKeys": RequestItems}

    def Table(self, name):
        raise AssertionError("unused")


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append((c.now, seconds))
        c.now += seconds

    monkeypatch.setattr(dynamo.time, "sleep", fake_sleep)
    c.sleeps = sleeps
    return c


def test_backoff_that_would_overrun_the_budget_stops_in_time(clock):
    deadline = Deadline.start(clock=clock, budget_seconds=2.5)
    resource = StuckResource(clock)

    with dynamo.default_resource_override(GatedResource(deadline, resource=resource)):
        with pytest.raises(RuntimeError, match="scim group lookup incomplete"):
            dynamo.batch_get_scim_group_ids(["g-1"])

    assert clock.now <= 2.5, "the lookup must stop inside the ack budget"
    assert resource.calls < 6, "the retries must stop early rather than run all six attempts"
    assert all(start + seconds <= 2.5 for start, seconds in clock.sleeps)


def test_an_exhausted_budget_makes_no_call_at_all(clock):
    deadline = Deadline.start(clock=clock, budget_seconds=2.5)
    clock.now = 2.4
    resource = StuckResource(clock)

    with dynamo.default_resource_override(GatedResource(deadline, resource=resource)):
        with pytest.raises(InteractionBudgetExhausted):
            dynamo.batch_get_scim_group_ids(["g-1"])

    assert resource.calls == 0
    assert clock.sleeps == []


def test_a_plain_resource_never_sleeps(clock, monkeypatch):
    resource = StuckResource(clock, cost=0.0)
    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)

    with pytest.raises(RuntimeError, match="scim group lookup incomplete"):
        dynamo.batch_get_scim_group_ids(["g-1"])

    assert clock.sleeps == []
    assert resource.calls == 6
