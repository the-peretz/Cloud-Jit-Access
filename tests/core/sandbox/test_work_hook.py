"""The work-queue hook (Plan 2 Task 5a, ruling R5-1).

Core (grants, approvals, grant_coverage, ownership, retire) may never import ``work.py``: its env reads are
what pin which Lambdas are enqueue sites, and ``slack_boundary`` imports ``core.grants`` without ever
executing a revoke. The entrypoints that DO enqueue register ``work.enqueue`` here at load; core reads it.
"""

import pytest

from src.core.errors import CoreError, Transient
from src.core.sandbox import work, work_hook
from tests.terraform._env_closure import SRC_DIR, import_closure

WORK = "core/sandbox/work.py"

ATTRIBUTION = {
    "actor": "U-ADMIN",
    "actor_type": "user",
    "source": "api",
    "reason": "incident over",
    "final_status": "revoked",
}

#: Core modules that sit in the slack_boundary / grant_worker / agent_vend closures.
CORE_MODULES = [
    "core/grants.py",
    "core/approvals.py",
    "core/grant_coverage.py",
    "core/sandbox/ownership.py",
    "core/sandbox/retire.py",
    "core/sandbox/work_hook.py",
    # Task 5b: the account convergence, the record handler and the dispatcher reach the queue only through
    # the hook (the entrypoint registers work.enqueue and work.forward_if_assigned).
    "core/sandbox/accounts.py",
    "core/sandbox/dispatch.py",
    "services/sandbox_sweep.py",
    # Task 6: the ISB event handler enqueues converge_lease through the hook, never through work.py.
    "core/sandbox/events.py",
]


@pytest.fixture
def restore_hook():
    previous = work_hook.registered()
    yield
    work_hook.register(*previous)


@pytest.mark.parametrize("module", CORE_MODULES)
def test_core_never_imports_the_work_module(module):
    closure, _ = import_closure(module, ())

    assert WORK not in closure, (
        f"{module} now reaches {WORK} (a function-local import counts). Core must go through work_hook: "
        "the entrypoints that enqueue register work.enqueue at load."
    )


@pytest.mark.parametrize("entrypoint", ["app.py", "api/handler.py", "app_revoke.py"])
def test_the_enqueueing_entrypoints_register_the_real_enqueue_at_load(entrypoint):
    closure, _ = import_closure(entrypoint, ())
    source = (SRC_DIR / entrypoint).read_text()

    assert WORK in closure
    assert "work_hook.register(work.enqueue, work.queue_enabled)" in source


def test_an_unregistered_hook_is_none_and_raises_instead_of_falling_back(restore_hook):
    work_hook.register(None)

    assert work_hook.enqueuer() is None
    with pytest.raises(RuntimeError, match="no sandbox work enqueuer registered"):
        work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION)


def test_register_replaces_the_previous_enqueuer(restore_hook):
    first, second = object(), object()
    work_hook.register(first)
    work_hook.register(second)

    assert work_hook.enqueuer() is second


def test_queue_disabled_is_one_class_whichever_module_you_import_it_from():
    assert work.QueueDisabled is work_hook.QueueDisabled
    assert issubclass(work_hook.QueueDisabled, CoreError)
    assert not issubclass(work_hook.QueueDisabled, Transient)


def test_the_account_group_prefix_cannot_drift_from_work(restore_hook):
    assert work_hook.ACCOUNT_GROUP_PREFIX == work.ACCOUNT_GROUP_PREFIX


def test_enqueue_retire_request_sends_the_retire_action_on_the_account_group(restore_hook):
    sent = []
    work_hook.register(lambda action, payload, *, group: sent.append((action, payload, group)))

    assert work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION) is True
    assert sent == [
        (
            "sandbox_retire_request",
            {"request_id": "req-1", **ATTRIBUTION},
            "account#111122223333",
        )
    ]


def test_enqueue_retire_request_reports_a_disabled_queue_as_false(restore_hook):
    def disabled(action, payload, *, group):
        raise work_hook.QueueDisabled("off")

    work_hook.register(disabled)

    assert work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION) is False


def test_enqueue_retire_request_lets_a_transient_failure_through(restore_hook):
    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    work_hook.register(broken)

    with pytest.raises(Transient):
        work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION)


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        ({"source": "carrier-pigeon"}, "source"),
        ({"source": None}, "source"),
        ({"source": ""}, "source"),
        ({"final_status": "denied"}, "final status"),
        ({"final_status": None}, "final status"),
        ({"actor": ""}, "actor"),
        ({"actor_type": ""}, "actor_type"),
        ({"reason": 5}, "reason"),
    ],
)
def test_the_payload_refuses_an_unknown_value_and_never_defaults_it(restore_hook, override, fragment):
    sent = []
    work_hook.register(lambda action, payload, *, group: sent.append(payload))

    with pytest.raises(ValueError, match=fragment):
        work_hook.enqueue_retire_request("req-1", "111122223333", **{**ATTRIBUTION, **override})

    assert sent == []


@pytest.mark.parametrize("source", ["slack", "web", "api", "mcp", "scim", "sandbox"])
@pytest.mark.parametrize("final_status", ["revoked", "expired"])
def test_every_known_source_and_both_final_statuses_are_accepted(source, final_status):
    payload = work_hook.retire_payload(
        "req-1", actor="a", actor_type="user", source=source, reason=None, final_status=final_status
    )

    assert payload["source"] == source and payload["final_status"] == final_status and payload["reason"] is None


def test_queue_enabled_follows_the_registered_switch(restore_hook):
    work_hook.register(lambda *a, **k: None, lambda: False)
    assert work_hook.queue_enabled() is False
    work_hook.register(lambda *a, **k: None, lambda: True)
    assert work_hook.queue_enabled() is True


def test_a_registered_enqueuer_without_a_switch_is_assumed_enabled(restore_hook):
    work_hook.register(lambda *a, **k: None)

    assert work_hook.queue_enabled() is True


def test_nothing_registered_counts_as_enabled_so_a_pool_row_is_refused_not_deleted_inline(restore_hook):
    work_hook.register(None)

    assert work_hook.queue_enabled() is True


# --- group_for_lease lives in the hook (Task 5b) ---------------------------------


def test_group_for_lease_is_one_function_for_core_and_the_producers():
    assert work.group_for_lease is work_hook.group_for_lease
    assert work.LEASE_GROUP_PREFIX == work_hook.LEASE_GROUP_PREFIX == "lease#"
    assert work.ACCOUNT_GROUP_PREFIX == work_hook.ACCOUNT_GROUP_PREFIX == "account#"


def test_core_routes_a_lease_through_the_hook_without_the_work_module():
    assert work_hook.group_for_lease({"lease_id": "L1"}) == "lease#L1"
    assert work_hook.group_for_lease({"lease_id": "L1", "account_id": "111122223333"}) == "account#111122223333"
    with pytest.raises(ValueError):
        work_hook.group_for_lease({})


def test_the_leases_module_routes_with_the_hook_and_no_longer_has_its_own_copy():
    from src.core.sandbox import leases

    assert not hasattr(leases, "_group_for")
    assert leases.work_hook.group_for_lease is work_hook.group_for_lease


# --- the schedule fence on a queued expiry (Task 5b, controller addition G) -----------


def test_a_retire_payload_may_carry_the_schedule_identity_it_fired_for(restore_hook):
    sent = []
    work_hook.register(lambda action, payload, *, group: sent.append(payload), lambda: True)

    work_hook.enqueue_retire_request(
        "req-1",
        "111122223333",
        **{k: v for k, v in ATTRIBUTION.items()},
        schedule_name="revoke-req-1",
        expires_at="2026-10-25T10:00:00+00:00",
    )
    work_hook.enqueue_retire_request("req-2", "111122223333", **ATTRIBUTION)

    assert sent[0]["schedule_name"] == "revoke-req-1" and sent[0]["expires_at"] == "2026-10-25T10:00:00+00:00"
    assert "schedule_name" not in sent[1] and "expires_at" not in sent[1]


def test_the_schedule_identity_is_both_or_neither(restore_hook):
    work_hook.register(lambda action, payload, *, group: None, lambda: True)

    with pytest.raises(ValueError):
        work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION, schedule_name="revoke-req-1")
    with pytest.raises(ValueError):
        work_hook.enqueue_retire_request("req-1", "111122223333", **ATTRIBUTION, expires_at="2026-10-25T10:00:00+00:00")


def test_schedule_fence_reads_the_identity_back_out_of_a_payload():
    assert work_hook.schedule_fence({"schedule_name": "s", "expires_at": "t"}) == ("s", "t")
    assert work_hook.schedule_fence({}) is None
    assert work_hook.schedule_fence({"schedule_name": "s"}) is None


def test_the_forwarder_is_its_own_slot_and_leaves_registered_a_two_tuple(restore_hook):
    previous = work_hook.forwarder()
    try:
        work_hook.register(None)
        work_hook.register_forwarder(lambda message, lease: True)
        assert work_hook.forwarder() is not None
        assert work_hook.registered() == (None, None)
        work_hook.register_forwarder(None)
        assert work_hook.forwarder() is None
    finally:
        work_hook.register_forwarder(previous)
