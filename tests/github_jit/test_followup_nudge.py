"""Task 19a: ``src.github_jit.followup_nudge`` -- the id-only async nudge.

Every OTHER caller (the authority, the grant/revoke workers -- their calls
land in Tasks 19b/21/22a) invokes F's ``handle_github_jit_followup`` entry
point (``{"action": "github_jit_followup", "intent_id": "<id>"}``, ``Event``,
``Qualifier="live"``) the same way, through this module, so a caller under
test can ``monkeypatch.setattr(followup_nudge, "nudge", ...)`` (PF13) instead
of each carrying its own inline ``boto3`` invoke.

THE BOUNDARY ITSELF IS NOT A CALLER of this module and must never become
one: its self-invoke uses ``AWS_LAMBDA_FUNCTION_NAME`` (runtime-provided)
because it deliberately omits ``SLACK_GATEWAY_FUNCTION_NAME`` as a recursion
tripwire (CLAUDE.md/global.md). See ``src/github_jit/followup_nudge.py``'s
own module docstring for the full reasoning.

LEAN ON PURPOSE (M1/M12): this module sits inside the authority's own import
closure scan (``("github_jit/", "core/")``) and inside the grant/revoke
workers' whole-module ``github_jit/**`` scan. Any import here beyond
``json``/``logging``/``os``/``boto3`` becomes a transitive env-var read those
functions would be pinned to require -- see CLAUDE.md's "Terraform env pins
catch import closure" gotcha. The AST-only-imports test below is what keeps
that true across future edits, not just today's.
"""

from __future__ import annotations

import ast
import inspect
import json

import pytest

from src.github_jit import followup_nudge

_ALLOWED_MODULES = {"__future__", "json", "logging", "os", "boto3"}


def _imported_modules(source_text: str) -> set[str]:
    tree = ast.parse(source_text)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".")[0])
    return modules


def test_the_module_imports_nothing_outside_the_lean_allow_list():
    """M1/M12: a real, growing import here (e.g. ``src.services.ops_notify``
    or ``src.services.dynamo``) would make the authority's pinned-absent env
    assertions false. AST-derived from the module's own source, not a
    hand-maintained list, so a future edit that adds an import fails HERE."""
    source = inspect.getsource(followup_nudge)
    modules = _imported_modules(source)
    assert modules <= _ALLOWED_MODULES, f"forbidden imports: {sorted(modules - _ALLOWED_MODULES)}"


class _FakeLambdaClient:
    def __init__(self, *, raises: Exception | None = None):
        self.raises = raises
        self.calls: list[dict] = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        if self.raises is not None:
            raise self.raises
        return {"StatusCode": 202}


def test_nudge_invokes_the_gateway_with_the_exact_payload_qualifier_and_invocation_type(monkeypatch):
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    client = _FakeLambdaClient()

    result = followup_nudge.nudge("intent-123", lambda_client=client)

    assert result is True
    assert len(client.calls) == 1
    call = client.calls[0]
    assert call["FunctionName"] == "cloud-access-bot-slack-boundary"
    assert call["Qualifier"] == "live"
    assert call["InvocationType"] == "Event"
    assert json.loads(call["Payload"]) == {"action": "github_jit_followup", "intent_id": "intent-123"}


def test_nudge_never_raises_and_returns_false_when_the_client_raises(monkeypatch):
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    client = _FakeLambdaClient(raises=RuntimeError("boom"))

    result = followup_nudge.nudge("intent-456", lambda_client=client)

    assert result is False


def test_nudge_never_raises_when_the_env_var_is_missing(monkeypatch):
    monkeypatch.delenv("SLACK_GATEWAY_FUNCTION_NAME", raising=False)

    result = followup_nudge.nudge("intent-789")

    assert result is False


def test_nudge_logs_the_exception_class_not_the_exception_text(monkeypatch, caplog):
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    client = _FakeLambdaClient(raises=RuntimeError("a secret-shaped message"))

    with caplog.at_level("WARNING"):
        followup_nudge.nudge("intent-999", lambda_client=client)

    assert any("RuntimeError" in record.message for record in caplog.records)


def test_nudge_default_client_is_lazily_constructed_via_boto3(monkeypatch):
    """No client passed -> the module builds its own via ``boto3.client``,
    proving the lazy-import contract (no module-level ``boto3.client()``
    call, which would need real credentials at import time in every test
    that merely imports this module)."""
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    fake = _FakeLambdaClient()
    calls = []

    def _fake_boto3_client(service_name):
        calls.append(service_name)
        return fake

    monkeypatch.setattr(followup_nudge.boto3, "client", _fake_boto3_client)

    result = followup_nudge.nudge("intent-lazy")

    assert result is True
    assert calls == ["lambda"]
    assert len(fake.calls) == 1


@pytest.mark.parametrize("bad_id", ["", None, 123])
def test_nudge_still_sends_whatever_intent_id_it_is_given(monkeypatch, bad_id):
    """This module validates NOTHING about ``intent_id`` shape -- that is
    F's job (``_MAX_FOLLOWUP_INTENT_ID_LENGTH`` in
    ``app_identity_boundary.handle_github_jit_followup``). Pinning that this
    module stays a dumb pipe (json.dumps handles the value, whatever it is,
    or the whole call is caught by the never-raise contract)."""
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
    client = _FakeLambdaClient()

    result = followup_nudge.nudge(bad_id, lambda_client=client)

    assert result is True
    assert json.loads(client.calls[0]["Payload"])["intent_id"] == bad_id
