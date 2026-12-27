"""The work queue module's environment reads must be VISIBLE to the closure guards (Plan 2 Task 1b, review I-2/I-3).

`tests/terraform/_env_closure.direct_env_reads` matches only literal names. A read through a module constant
(`os.environ.get(ENABLED_ENV)`) is invisible to it, so a function whose closure reaches `work.py` without the
env would get no pin failure and, after the flip, would silently keep running sandbox work inline beside the
queue consumer (a second writer, breaking G1). Literal names make the manifest and GitHub-closure env pins
demand (or refuse) both variables wherever `work.py` is reachable.

TASK 5a / 5b: the `slack_boundary`, `grant_worker` and `agent_vend` closures must not reach `work.py` (the
boundary serves only GitHub JIT in-process and forwards everything else; its MANIFEST records that it never
performs grant/revoke execution). If wiring `core.grants` / `core.approvals` to `enqueue` makes one of these
tests fail, you have made that function an enqueue site: decide it deliberately, either by cutting the edge
(move the enqueue call into a lean module the function does not import; a function-local import does NOT help,
the closure walk includes them) or by giving the function its SendMessage policy as a NEW resource, the env and
MANIFEST entries, and then removing it from NOT_PRODUCERS here with the reasoning in the commit.
"""

import pytest

from tests.terraform._env_closure import direct_env_reads, import_closure

WORK = "core/sandbox/work.py"

#: handler path relative to src/ for the entrypoints that must NOT reach work.py.
NOT_PRODUCERS = {
    "slack_boundary": "app_identity_boundary.py",
    "grant_worker": "app_grant_worker.py",
    "agent_vend": "app_vend.py",
}


def test_direct_env_reads_sees_both_work_queue_variables():
    assert direct_env_reads({WORK}) == {"SANDBOX_WORK_QUEUE_URL", "SANDBOX_WORK_QUEUE_ENABLED"}


@pytest.mark.parametrize("name", sorted(NOT_PRODUCERS))
def test_a_non_producer_entrypoint_does_not_import_the_work_queue_module(name):
    closure, _ = import_closure(NOT_PRODUCERS[name], ())

    # A renamed handler yields an EMPTY closure (import_closure skips a missing file), which would pass the
    # check below vacuously (final review m15).
    assert NOT_PRODUCERS[name] in closure, f"{NOT_PRODUCERS[name]} is not a file under src/: the pin is vacuous"
    assert WORK not in closure, (
        f"{name} now reaches {WORK}: it has become an enqueue site. It holds no SendMessage grant and no "
        "SANDBOX_WORK_QUEUE_* env, so after the flip it would run sandbox work inline beside the consumer. "
        "Cut the edge, or grant it deliberately (see this module's docstring)."
    )


def test_a_missing_handler_gives_an_empty_closure_so_the_self_check_above_can_fail():
    closure, _ = import_closure("app_renamed_away.py", ())

    assert closure == set()
