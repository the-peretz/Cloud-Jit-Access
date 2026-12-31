"""Poll every deployed function's readiness action until each reports
platform.kill_switch_selftest as `--expect`, or the timeout elapses.

    python -m scripts.kill_switch kill --flag platform.kill_switch_selftest --reason "phase 5 live test"
    AWS_PROFILE=... AWS_DEFAULT_REGION=us-east-1 \
      .venv/bin/python scripts/observe_kill_switch.py --expect false

Spec 8's phase-5 acceptance: "a kill on a test flag observed by all
functions within 60 s". 90 is the TIMEOUT, 60 is the PASS MARK -- the
difference is one full REFRESH_SECONDS window of margin, so a function that
happened to refresh one second before the write is not a false failure. A run
that observes everything but exceeds the pass mark exits non-zero and says so:
propagation being slower than the spec claims is a finding, not a pass.

READ-ONLY, BY CONSTRUCTION. The only AWS call is lambda:Invoke of the
`readiness` action against each function's `live` alias. It writes nothing,
and it does not write the kill row either -- `scripts/kill_switch.py` does, under the
operator's own credentials, so the observation and the subtraction stay
separate things an operator runs deliberately.

WHY THE `live` ALIAS AND NOT A VERSION. This is the opposite of what the
CodeDeploy hook does. The hook probes a VERSION before traffic moves, to prove
the new code works; this probes the ALIAS, because what phase 5 measures is
whether the code that is SERVING TRAFFIC RIGHT NOW sees the kill.

NOT A SHELL LOOP IN THE MAKEFILE, deliberately: the org pre-commit hooks lint
shell with shellcheck, and a poll loop with JSON parsing and per-function
timing does not belong in a recipe body (Plan 4 global constraints: Makefile
recipe bodies longer than one command live in scripts/*.py).

IMPORTS NOTHING FROM `src`. Kept to boto3 and the standard library so it runs
against a deployed fleet from any checkout without the application's import
closure -- and so tests/terraform's import-hygiene checks have no seam here to
constrain.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Callable, Sequence

import boto3


#: The six shared-image functions Plan 4 projects KILL_SWITCHES_TABLE onto and
#: which answer the readiness action. The eight GitHub-JIT functions are
#: count-gated off while github_jit.workers_enabled is false and do not exist
#: to be invoked; pass --function explicitly once they do.
_ROLES = ("revoke", "api", "agent-vend", "grant-worker", "slack-boundary")
DEFAULT_FUNCTIONS = ("cloud-access-bot-main", *(f"cloud-access-bot-{role}" for role in _ROLES))


def project_name() -> str:
    return os.getenv("JIT_RELEASE_PROJECT", os.getenv("TF_VAR_project_name", "cloud-access-bot"))


def configured_functions() -> tuple[str, ...]:
    """Mirror Terraform's independent main name and project-prefixed shared functions."""
    main = os.getenv("JIT_RELEASE_MAIN", os.getenv("TF_VAR_main_lambda_function_name", DEFAULT_FUNCTIONS[0]))
    project = project_name()
    functions = (
        main,
        *(f"{project}-{role}" for role in _ROLES),
    )
    if len(set(functions)) != len(functions) or any(
        not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name) for name in functions
    ):
        raise ValueError("Check the configured project and main function names")
    return functions


#: The action src/core/readiness.py answers, and the field it reports. Literals
#: rather than an import of src.core.readiness -- see the module docstring;
#: tests/core/test_readiness_kill_switch.py pins that they still match.
READINESS_ACTION = "readiness"
SELFTEST_FIELD = "kill_switch_selftest"

#: Spec 8. See the module docstring for why these are two different numbers.
DEFAULT_TIMEOUT_SECONDS = 90.0
DEFAULT_PASS_MARK_SECONDS = 60.0

#: One kill-switch cache window (src/core/kill_switches.py REFRESH_SECONDS is
#: 30) is too coarse to time a 60s pass mark against; 5s costs six invokes.
POLL_INTERVAL_SECONDS = 5.0


def readiness_of(client: Any, function: str) -> dict:
    """The readiness payload from ``function``'s ``live`` alias.

    A FunctionError response is NOT a readiness answer -- the payload is the
    error, not the dict -- so it is reported as an empty result and the
    function stays pending rather than being read as an observation.
    """
    response = client.invoke(
        FunctionName=function,
        Qualifier="live",
        InvocationType="RequestResponse",
        Payload=json.dumps({"action": READINESS_ACTION}).encode("utf-8"),
    )
    if response.get("FunctionError"):
        raise RuntimeError(f"FunctionError={response['FunctionError']}")
    payload = json.loads(response["Payload"].read())
    if not isinstance(payload, dict):
        raise RuntimeError(f"readiness payload was {type(payload).__name__}, not an object")
    return payload


def _build_client(profile: str | None) -> Any:
    """Explicit over implicit, because BOTH halves bite here: an AWS_PROFILE
    with no region raises NoRegionError, which is the single most common local
    failure in this repo (CLAUDE.md). Fail fast with a sentence an operator can
    act on rather than a botocore traceback."""
    region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")
    if not region:
        raise SystemExit("set AWS_DEFAULT_REGION (a profile alone raises NoRegionError)")
    resolved = profile or os.environ.get("AWS_PROFILE")
    if not resolved:
        raise SystemExit("set AWS_PROFILE or pass --profile")
    return boto3.Session(profile_name=resolved, region_name=region).client("lambda")


def main(
    argv: Sequence[str] | None = None,
    *,
    client: Any = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--expect",
        choices=("true", "false"),
        required=True,
        help="the kill_switch_selftest value to wait for: false after a kill, true after an unkill",
    )
    parser.add_argument(
        "--function",
        action="append",
        dest="functions",
        metavar="NAME",
        help="repeatable; defaults to the six shared-image functions",
    )
    parser.add_argument("--profile", help="AWS profile; defaults to $AWS_PROFILE")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--pass-mark", type=float, default=DEFAULT_PASS_MARK_SECONDS)
    args = parser.parse_args(argv)

    expected = args.expect == "true"
    functions = tuple(args.functions) if args.functions else configured_functions()
    resolved_client = client if client is not None else _build_client(args.profile)

    start = clock()
    pending = set(functions)
    observed: dict[str, float] = {}

    while pending and clock() - start < args.timeout:
        for function in sorted(pending):
            try:
                result = readiness_of(resolved_client, function)
            except Exception as error:  # noqa: BLE001 -- one function being
                # unreachable must not end the run: the other five are still
                # evidence, and a transient invoke failure is retried on the
                # next pass. The class is printed so a persistent
                # AccessDeniedException is visible rather than looking like
                # slow propagation.
                print(f"{function}: {type(error).__name__}: {error}", file=sys.stderr)
                continue
            if result.get(SELFTEST_FIELD) is expected:
                elapsed = round(clock() - start, 1)
                observed[function] = elapsed
                print(f"{function}: {elapsed}s")
                pending.discard(function)
        if pending:
            sleep(POLL_INTERVAL_SECONDS)

    for function in sorted(pending):
        print(f"{function}: NEVER OBSERVED within {args.timeout}s", file=sys.stderr)

    print(json.dumps(observed, indent=2))

    if pending:
        return 1
    slowest = max(observed.values())
    print(f"slowest: {slowest}s (pass mark {args.pass_mark}s)")
    # Everything answered, but slower than spec 8 claims: a finding, not a
    # pass. The numbers are printed either way so they can be recorded.
    return 0 if slowest <= args.pass_mark else 1


if __name__ == "__main__":
    sys.exit(main())
