"""Opt-in clock fixtures for tests that drive deadline-bound handlers.

The boundary builds a real ``time.monotonic`` Deadline (2.5 s budget) and refuses
with the designed "Busy" answer when less than POLICY_FLOOR_SECONDS remains. A
runner stall of about 1 s (GC on a 13k-test process) therefore flips an outcome
a test never meant to exercise. Tests that do not test the deadline use
``frozen_handler_clock``; tests that deliberately drain one must not.
"""

from __future__ import annotations

import time

import pytest

from src.security import deadline as deadline_module


@pytest.fixture
def frozen_handler_clock(monkeypatch):
    """Real-clock ``Deadline.start`` calls get a frozen clock and the SAME budget.

    An explicit ``clock=`` is left alone, so tests that build their own deadline
    (or a ``_Clock``) are unaffected.
    """
    real_start = deadline_module.Deadline.start.__func__

    def start(cls, received_at=None, *, clock=time.monotonic, budget_seconds=deadline_module.HANDLER_BUDGET_SECONDS):
        if clock is time.monotonic:
            frozen_at = 0.0 if received_at is None else received_at
            return real_start(cls, frozen_at, clock=lambda: frozen_at, budget_seconds=budget_seconds)
        return real_start(cls, received_at, clock=clock, budget_seconds=budget_seconds)

    monkeypatch.setattr(deadline_module.Deadline, "start", classmethod(start))


@pytest.fixture
def slow_runner(monkeypatch):
    """Simulate a stall of ``STALL_SECONDS`` right after a real-clock Deadline starts.

    Only real-clock deadlines lose the time, so it composes with
    ``frozen_handler_clock`` (request this fixture FIRST so the frozen wrapper is outermost): a frozen deadline never
    notices the stall, which is the property under test.
    """
    real_start = deadline_module.Deadline.start.__func__

    def start(cls, received_at=None, *, clock=time.monotonic, budget_seconds=deadline_module.HANDLER_BUDGET_SECONDS):
        if clock is time.monotonic:
            base = time.monotonic() if received_at is None else received_at
            return cls(_deadline_at=base + budget_seconds - STALL_SECONDS, _clock=time.monotonic)
        return real_start(cls, received_at, clock=clock, budget_seconds=budget_seconds)

    monkeypatch.setattr(deadline_module.Deadline, "start", classmethod(start))


STALL_SECONDS = 1.2
