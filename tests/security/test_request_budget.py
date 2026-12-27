"""The caller budget that bounds synchronous grant-worker invokes (F5).

The ContextVar must be visible to sync FastAPI endpoints (they run in anyio's
worker thread, which copies the context), must not leak across threads, and
must reset on every exit. The module itself is pinned stdlib-only because the
env-closure scans walk it from every worker and API closure that reaches the
grant seam.
"""

import ast
import pathlib
import threading

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.security import request_budget
from src.security.request_budget import (
    API_CALLER_CAP_SECONDS,
    caller_budget,
    caller_budget_from_context,
    current_budget,
)

MODULE_PATH = pathlib.Path(request_budget.__file__)


class _Context:
    def __init__(self, millis):
        self._millis = millis

    def get_remaining_time_in_millis(self):
        return self._millis


class _FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.mark.parametrize("millis, expected", [(25000, 25.0), (8000, 8.0), (1000, 1.0)])
def test_the_caller_budget_is_lambda_remaining_time_in_seconds(millis, expected):
    clock = _FakeClock()
    with caller_budget_from_context(_Context(millis), clock=clock):
        assert current_budget().remaining() == pytest.approx(expected)


def test_the_api_cap_bounds_a_context_that_reports_more_than_the_boundary_forwards():
    clock = _FakeClock()
    with caller_budget_from_context(_Context(29000), cap_seconds=API_CALLER_CAP_SECONDS, clock=clock):
        assert current_budget().remaining() == pytest.approx(25.0)


def test_remaining_time_counts_down_with_the_clock():
    clock = _FakeClock()
    with caller_budget(25.0, clock=clock):
        clock.advance(20.0)
        assert current_budget().remaining() == pytest.approx(5.0)
        clock.advance(10.0)
        assert current_budget().remaining() == 0.0


def test_the_budget_is_reset_on_normal_exit_and_on_exception():
    assert current_budget() is None
    with caller_budget(5.0):
        assert current_budget() is not None
    assert current_budget() is None
    with pytest.raises(RuntimeError):
        with caller_budget(5.0):
            raise RuntimeError("boom")
    assert current_budget() is None


def test_nested_budgets_restore_the_outer_one():
    clock = _FakeClock()
    with caller_budget(25.0, clock=clock):
        with caller_budget(3.0, clock=clock):
            assert current_budget().remaining() == pytest.approx(3.0)
        assert current_budget().remaining() == pytest.approx(25.0)


@pytest.mark.parametrize("context", [None, object(), _Context("nonsense"), _Context(True)])
def test_an_absent_or_untrusted_remaining_time_installs_no_budget(context):
    with caller_budget_from_context(context):
        assert current_budget() is None


class _RaisingContext:
    def get_remaining_time_in_millis(self):
        raise RuntimeError("runtime gone")


def test_a_raising_remaining_time_getter_installs_no_budget_and_does_not_crash():
    with caller_budget_from_context(_RaisingContext()):
        assert current_budget() is None


def test_the_budget_does_not_cross_threads():
    seen = {}
    with caller_budget(25.0):
        worker = threading.Thread(target=lambda: seen.update(value=current_budget()))
        worker.start()
        worker.join()
    assert seen["value"] is None


def test_the_budget_reaches_a_sync_fastapi_endpoint_running_in_the_threadpool():
    app = FastAPI()
    observed = {}

    @app.get("/sync")
    def sync_endpoint():
        # A plain def endpoint: Starlette runs it in anyio's worker thread.
        budget = current_budget()
        observed["remaining"] = budget.remaining() if budget is not None else None
        observed["thread"] = threading.current_thread().name
        return {"ok": True}

    clock = _FakeClock()
    with caller_budget(25.0, clock=clock):
        response = TestClient(app).get("/sync")
    assert response.status_code == 200
    assert observed["remaining"] == pytest.approx(25.0)
    assert observed["thread"] != threading.current_thread().name
    assert current_budget() is None


def test_the_module_imports_only_the_standard_library():
    tree = ast.parse(MODULE_PATH.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative imports are first-party"
            names = [node.module or ""]
        else:
            continue
        for name in names:
            assert not name.startswith("src"), f"first-party import {name!r} is forbidden here"


def test_the_module_reads_no_environment_variable():
    tree = ast.parse(MODULE_PATH.read_text())
    touched = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    touched |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not touched & {"environ", "getenv"}
