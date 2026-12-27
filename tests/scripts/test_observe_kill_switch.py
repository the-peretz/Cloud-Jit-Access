"""scripts/observe_kill_switch.py -- the read-only observation half of spec 8's
phase-5 live test.

A HAND-ROLLED FAKE LAMBDA CLIENT, not moto. moto's Lambda invoke needs Docker
to actually run a function, and what is under test here is the POLL LOOP -- the
timing, the retry, the pass/fail arithmetic -- not boto3's request shaping. The
fake records every invoke so the call SHAPE (alias qualifier, readiness action,
RequestResponse) is still asserted, which is the part a stub would otherwise
let drift.

THE CLOCK AND THE SLEEP ARE INJECTED. A test that waited out a real 90-second
timeout to prove the timeout works would be a test nobody runs. `clock` returns
scripted values and `sleep` records instead of sleeping, so the "never
observed" and "slower than the pass mark" cases cost nothing.

NO AWS CALL IS MADE BY ANY TEST HERE: main() is always given a client, so
_build_client -- the only thing that touches credentials -- is exercised
separately against os.environ alone.
"""

import io
import json

import pytest

from scripts import observe_kill_switch

FUNCTIONS = ("alpha", "beta")


class FakeLambda:
    """Answers invoke() from a per-function script of readiness payloads.

    Each entry is either a dict (the readiness payload), an Exception instance
    (raised, standing in for a throttle or an AccessDeniedException), or the
    string "FunctionError" (a 200 response carrying a Lambda error, which is
    NOT a readiness answer). The last entry repeats once the script runs out.
    """

    def __init__(self, scripts: dict[str, list]):
        self.scripts = {name: list(entries) for name, entries in scripts.items()}
        self.calls: list[dict] = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        entries = self.scripts[kwargs["FunctionName"]]
        entry = entries.pop(0) if len(entries) > 1 else entries[0]
        if isinstance(entry, Exception):
            raise entry
        if entry == "FunctionError":
            return {
                "StatusCode": 200,
                "FunctionError": "Unhandled",
                "Payload": io.BytesIO(b'{"errorMessage": "boom"}'),
            }
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(entry).encode())}


def _ready(selftest: bool) -> dict:
    return {"ok": True, "git_sha": "abc", "kill_switch_selftest": selftest}


class Clock:
    """Advances by a fixed step on every read, so elapsed time is a function of
    how many times the loop looked at it -- deterministic and fast."""

    def __init__(self, step: float = 1.0):
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        value = self.now
        self.now += self.step
        return value


def _run(client, *, expect="false", extra=(), clock=None, sleeps=None):
    argv = ["--expect", expect]
    for name in FUNCTIONS:
        argv += ["--function", name]
    argv += list(extra)
    recorded: list[float] = [] if sleeps is None else sleeps
    return (
        observe_kill_switch.main(
            argv,
            client=client,
            clock=clock or Clock(),
            sleep=recorded.append,
        ),
        recorded,
    )


def test_all_functions_reporting_the_expected_value_passes(capsys):
    client = FakeLambda({name: [_ready(False)] for name in FUNCTIONS})

    code, _ = _run(client)

    assert code == 0
    out = capsys.readouterr().out
    assert "alpha" in out and "beta" in out
    assert "slowest" in out


def test_the_invoke_targets_the_live_alias_with_the_readiness_action():
    """The one call-shape assertion. A version qualifier here would measure the
    wrong thing (the hook probes versions; phase 5 probes what serves traffic),
    and a missing action would return the function's normal handler output."""
    client = FakeLambda({name: [_ready(False)] for name in FUNCTIONS})

    _run(client)

    assert client.calls, "no invoke was made"
    for call in client.calls:
        assert call["Qualifier"] == "live"
        assert call["InvocationType"] == "RequestResponse"
        assert json.loads(call["Payload"]) == {"action": "readiness"}


def test_a_function_that_never_flips_fails_the_run(capsys):
    """beta never reports false. The run must not be green because the other
    five did -- that is exactly the case the drill exists to catch."""
    client = FakeLambda({"alpha": [_ready(False)], "beta": [_ready(True)]})

    code, _ = _run(client, extra=["--timeout", "10"])

    assert code == 1
    captured = capsys.readouterr()
    assert "beta: NEVER OBSERVED" in captured.err
    assert "alpha: NEVER OBSERVED" not in captured.err


def test_a_transient_invoke_failure_is_retried_not_fatal(capsys):
    """One function throttling must not end the run: the next poll retries it."""
    client = FakeLambda(
        {
            "alpha": [_ready(False)],
            "beta": [RuntimeError("ThrottlingException"), _ready(False)],
        }
    )

    code, _ = _run(client, extra=["--timeout", "60"])

    assert code == 0
    assert "beta: RuntimeError" in capsys.readouterr().err


def test_a_function_error_response_is_not_an_observation(capsys):
    """A 200 with FunctionError carries the ERROR as its payload, not the
    readiness dict. Reading `.get("kill_switch_selftest")` off it would silently
    answer None -- which is never `expected`, so the risk is the opposite: the
    operator must SEE that the function errored rather than read it as slow
    propagation."""
    client = FakeLambda({"alpha": [_ready(False)], "beta": ["FunctionError"]})

    code, _ = _run(client, extra=["--timeout", "10"])

    assert code == 1
    captured = capsys.readouterr()
    assert "FunctionError" in captured.err
    assert "beta: NEVER OBSERVED" in captured.err


def test_expect_true_waits_for_the_restored_value():
    """Step 7, the unkill half. --expect true must not be satisfied by the
    killed state it is waiting to leave."""
    client = FakeLambda({name: [_ready(True)] for name in FUNCTIONS})

    code, _ = _run(client, expect="true")

    assert code == 0


def test_expect_true_is_not_satisfied_by_a_false_report(capsys):
    client = FakeLambda({name: [_ready(False)] for name in FUNCTIONS})

    code, _ = _run(client, expect="true", extra=["--timeout", "10"])

    assert code == 1
    assert "NEVER OBSERVED" in capsys.readouterr().err


def test_observing_everything_slower_than_the_pass_mark_still_fails(capsys):
    """THE DISTINCTION THE TWO NUMBERS EXIST FOR. Everything answered inside the
    timeout, so nothing is NEVER OBSERVED -- but slower than spec 8's 60s claim,
    which is a finding and must not exit 0."""
    client = FakeLambda({name: [_ready(False)] for name in FUNCTIONS})

    code, _ = _run(client, extra=["--timeout", "100", "--pass-mark", "0.5"], clock=Clock(step=10.0))

    assert code == 1
    assert "NEVER OBSERVED" not in capsys.readouterr().err


def test_the_defaults_are_the_six_shared_image_functions():
    """The eight GitHub-JIT functions are count-gated off and do not exist to be
    invoked; including them would make every run fail on ResourceNotFound."""
    assert len(observe_kill_switch.DEFAULT_FUNCTIONS) == 6
    assert "cloud-access-bot-api" in observe_kill_switch.DEFAULT_FUNCTIONS
    assert not [name for name in observe_kill_switch.DEFAULT_FUNCTIONS if "github" in name]


def test_the_polled_field_matches_what_readiness_emits():
    """Cross-module pin. The script deliberately does not import
    src.core.readiness (it runs from any checkout against a deployed fleet), so
    a rename of the readiness key would otherwise leave the drill silently
    observing a field nobody emits."""
    from src.core.manifest import EntrypointManifest
    from src.core.readiness import readiness

    payload = readiness(EntrypointManifest(required_env=(), required_protected_docs=(), flags_read=()))

    assert observe_kill_switch.SELFTEST_FIELD in payload
    assert observe_kill_switch.READINESS_ACTION == "readiness"


def test_a_missing_region_fails_fast_rather_than_raising_noregionerror(monkeypatch):
    """CLAUDE.md's single most repeated local failure: a profile without a
    region. The message must name the variable."""
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.setenv("AWS_PROFILE", "whatever")

    with pytest.raises(SystemExit) as error:
        observe_kill_switch._build_client(None)

    assert "AWS_DEFAULT_REGION" in str(error.value)


def test_a_missing_profile_fails_fast(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.delenv("AWS_PROFILE", raising=False)

    with pytest.raises(SystemExit) as error:
        observe_kill_switch._build_client(None)

    assert "AWS_PROFILE" in str(error.value)


def test_the_script_writes_nothing(capsys):
    """READ-ONLY BY CONSTRUCTION. The only AWS verb reachable from this module
    is lambda:Invoke; the kill row is written by make kill under the operator's
    own credentials, never here."""
    client = FakeLambda({name: [_ready(False)] for name in FUNCTIONS})

    _run(client)

    assert client.calls
    source = (observe_kill_switch.__file__).replace(".pyc", ".py")
    with open(source) as handle:
        text = handle.read()
    for verb in ("put_item", "update_item", "delete_item", "update_function", "publish_version"):
        assert verb not in text, f"{verb} is a write; this script must stay read-only"
