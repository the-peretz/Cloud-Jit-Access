"""The Slack client factory's import closure -- the edge that leaked
``POLICY_AUTHORITY_TABLE`` into the GitHub revoke/reconcile workers'
terraform env pins (2026-09-22 ops-alerts, fix round 1).

``get_slack_client`` is a function-local import inside
``src.github_jit.revoke``/``reconcile``'s ``_default_alert``. Before this
fix, ``src/services/slack_client.py`` also defined
``approval_message_presenter``, whose function-local
``from src.handlers.slack_presenter import approval_message_presenter``
edge pulled the WHOLE ``src/handlers/slack_presenter.py`` module into the
GitHub workers' terraform-derived import closure -- and that module's own
(unrelated) function-local import of ``src.handlers.github_jit`` reaches
``src/github_jit/inputs.py``, which reads ``os.environ["POLICY_AUTHORITY_TABLE"]``.
Neither GitHub worker calls ``approval_message_presenter``; the edge was
real to the AST walk (which cannot see that) and false to runtime.

This pin is the guard: ``slack_client.py``'s first-party import set must
never grow past ``{"src.config"}`` again, or a future addition can silently
re-open the same leak.
"""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import patch

SLACK_CLIENT_PATH = Path(__file__).parents[2] / "src" / "services" / "slack_client.py"


def _first_party_imports(tree) -> set[str]:
    """Every ``src.``-rooted module this tree imports, walking BOTH
    ``ast.Import`` and ``ast.ImportFrom`` over the WHOLE tree (not just
    module level, since the leak this guards against was itself a
    function-local import). ``tests/services/test_ops_notify.py``'s
    equivalent pin walks both node types the same way, since e4f9348 closed
    its earlier ``ImportFrom``-only gap, under which a plain ``import
    src.foo`` would have passed silently.
    """
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            found.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    found.add(alias.name)
    return found


def test_the_slack_client_factory_imports_nothing_first_party_but_config():
    """The GitHub revoke/reconcile workers import ``get_slack_client`` from
    this module; their terraform env pins are derived from their import
    closure, so ANY other first-party import here reaches whatever that
    module reaches -- exactly how ``approval_message_presenter``'s delegate
    to ``src.handlers.slack_presenter`` (and, transitively,
    ``src.handlers.github_jit`` / ``src.github_jit.inputs``) leaked
    ``POLICY_AUTHORITY_TABLE`` into a scan neither worker's own code
    triggers."""
    tree = ast.parse(SLACK_CLIENT_PATH.read_text(), filename=str(SLACK_CLIENT_PATH))
    imported = _first_party_imports(tree)
    assert imported == {"src.config"}, (
        f"src/services/slack_client.py's first-party imports are {sorted(imported)}, not just "
        "{'src.config'} -- a new edge here can reach the GitHub workers' terraform-scanned closure "
        "the same way approval_message_presenter's delegate to src.handlers.slack_presenter did"
    )


def test_the_gateway_invoke_client_is_bounded_below_the_default_60s_read_timeout():
    """``_invoke_via_lambda`` builds its own ``boto3.client("lambda", ...)``, and
    an unconfigured client inherits botocore's 60s connect/read timeout and up to
    5 legacy retries. ``github_reconcile`` has a 240s Lambda timeout and sweeps
    every due item in one pass; ``_deduplicated`` (src/github_jit/reconcile.py)
    claims an incident's ``notified_at`` BEFORE calling ``_default_alert``, and
    only an exception reaching its ``except Exception`` rolls that claim back
    via ``_undeliver``. If this boto3 client hangs long enough for the Lambda
    itself to be killed, no exception is ever raised, the claim is never rolled
    back, and every later sweep logs ``incident_still_open`` forever -- the
    exact permanent-silence failure the reconcile lane's raise exists to
    prevent, reachable under the precise condition it was designed for (a
    Slack/boundary outage). This client is shared with the main Slack handler
    and the cloud revoke lane, both on 30s Lambdas where a 60s read timeout was
    never reachable anyway, so bounding it here changes nothing there except
    dropping legacy retries on Lambda-service throttles.

    ``total_max_attempts``, not ``max_attempts``: botocore's ``max_attempts``
    counts RETRIES after the initial request (so ``max_attempts=1`` still
    allows a second attempt, doubling the worst-case hang), while
    ``total_max_attempts`` counts the initial request itself, so ``1`` means
    no retry at all. Retrying inside a call whose whole purpose is to not
    hang is also the wrong layer -- the reconcile lane already retries
    correctly one level up, by raising on a failed post so ``_undeliver``
    rolls the incident claim back and the next sweep retries it.
    """
    from src.services.slack_client import _invoke_via_lambda

    with patch("boto3.client") as client:
        _invoke_via_lambda("fn")

    config = client.call_args.kwargs["config"]
    assert config.connect_timeout == 5
    assert config.read_timeout == 35, (
        "35s is deliberately ABOVE the boundary Lambda's own 30s timeout, so any post the boundary "
        "can complete still completes -- this only bounds the hang, it does not race the boundary"
    )
    assert config.retries == {"total_max_attempts": 1}, (
        "total_max_attempts counts the initial request itself, so 1 means no retry at all -- "
        "max_attempts=1 would still permit a second attempt and double the worst-case hang"
    )


def test_explicit_timeouts_reach_the_botocore_config_the_invoke_client_actually_uses():
    """A bounded invoke must be built on a client whose Config carries the bound,
    not merely be accepted and dropped: botocore fixes Config at construction, so
    the real client is the only honest witness."""
    import boto3

    from src.services.slack_client import _invoke_via_lambda

    built = []
    real_client = boto3.client

    def build(*args, **kwargs):
        client = real_client(*args, **kwargs)
        built.append(client)
        return client

    with patch("boto3.client", side_effect=build):
        _invoke_via_lambda("fn", connect_timeout=1.2, read_timeout=1.2)

    (client,) = built
    assert client.meta.config.connect_timeout == 1.2
    assert client.meta.config.read_timeout == 1.2
    assert client.meta.config.retries["total_max_attempts"] == 1


def test_omitting_the_timeouts_builds_the_same_config_as_passing_the_defaults():
    from src.services.slack_client import _invoke_via_lambda

    with patch("boto3.client") as implicit:
        _invoke_via_lambda("fn")
    with patch("boto3.client") as explicit:
        _invoke_via_lambda("fn", connect_timeout=5, read_timeout=35)

    assert implicit.call_args.kwargs["config"].connect_timeout == 5
    assert implicit.call_args.kwargs["config"].read_timeout == 35
    assert explicit.call_args.kwargs["config"].connect_timeout == 5
    assert explicit.call_args.kwargs["config"].read_timeout == 35
    assert explicit.call_args.kwargs["config"].retries == implicit.call_args.kwargs["config"].retries


def test_a_bounded_invoke_sends_the_same_payload_as_the_default_one():
    import json
    from unittest.mock import MagicMock

    from src.services.slack_client import _invoke_via_lambda

    def run(**timeouts):
        client = MagicMock()
        client.invoke.return_value = {"Payload": MagicMock(read=lambda: b'{"ok": true}')}
        with patch("boto3.client", return_value=client):
            _invoke_via_lambda("fn", **timeouts)("views.open", {"trigger_id": "TR1", "view": {"type": "modal"}})
        return client.invoke.call_args.kwargs

    default = run()
    bounded = run(connect_timeout=1.2, read_timeout=1.2)

    assert bounded == default
    assert json.loads(bounded["Payload"]) == {
        "action": "slack_api",
        "method": "views.open",
        "args": {"trigger_id": "TR1", "view": {"type": "modal"}},
    }
    assert bounded["Qualifier"] == "live"
    assert bounded["InvocationType"] == "RequestResponse"


def _fake_lambda_client():
    from unittest.mock import MagicMock

    client = MagicMock()
    client.invoke.return_value = {"Payload": MagicMock(read=lambda: b'{"ok": true}')}
    return client


def _recording_builds(monkeypatch):
    import src.services.slack_client as slack_client

    builds = []

    def build(connect_timeout, read_timeout):
        builds.append((connect_timeout, read_timeout))
        return _fake_lambda_client()

    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.setattr(slack_client, "_build_lambda_client", build)
    return builds


def test_building_a_bounded_gateway_client_builds_no_boto3_client_until_the_first_call(monkeypatch):
    from src.services.slack_client import get_bounded_gateway_client

    builds = _recording_builds(monkeypatch)

    get_bounded_gateway_client(connect_timeout=1.2, read_timeout=1.2)

    assert builds == []


def test_requests_in_one_0_1_s_bucket_reuse_one_boto3_client(monkeypatch):
    from src.services.slack_client import get_bounded_gateway_client

    builds = _recording_builds(monkeypatch)

    get_bounded_gateway_client(connect_timeout=1.2, read_timeout=1.2).api_call("views.open", json={"a": 1})
    get_bounded_gateway_client(connect_timeout=1.27, read_timeout=1.23).api_call("views.open", json={"a": 2})

    assert builds == [(1.2, 1.2)]


def test_different_buckets_get_different_boto3_clients(monkeypatch):
    from src.services.slack_client import get_bounded_gateway_client

    builds = _recording_builds(monkeypatch)

    get_bounded_gateway_client(connect_timeout=1.2, read_timeout=1.2).api_call("views.open", json={"a": 1})
    get_bounded_gateway_client(connect_timeout=0.5, read_timeout=0.5).api_call("views.open", json={"a": 2})

    assert builds == [(1.2, 1.2), (0.5, 0.5)]


def test_the_shared_default_invoke_keeps_its_own_client_after_a_bounded_request(monkeypatch):
    from src.services.slack_client import _invoke_via_lambda, get_bounded_gateway_client

    builds = _recording_builds(monkeypatch)
    default_invoke = _invoke_via_lambda("fn")
    get_bounded_gateway_client(connect_timeout=1.2, read_timeout=1.2).api_call("views.open", json={"a": 1})
    default_invoke("views.open", {"a": 2})

    assert builds == [(5, 35), (1.2, 1.2)], "the default client is built once, eagerly, and never replaced"


def test_quantizing_down_never_exceeds_the_input_and_never_drops_below_half_a_second():
    from src.services.slack_client import quantize_timeout_down

    steps = [0.5 + 0.0137 * i for i in range(2400)]  # 0.5 .. ~33.4 s, uneven steps
    for value in steps + [0.5, 1.2, 35.0, 4.99, 1.27]:
        quantized = quantize_timeout_down(value)
        assert quantized <= value + 1e-9, value
        assert quantized >= 0.5, value

    assert quantize_timeout_down(1.2) == 1.2
    assert quantize_timeout_down(1.27) == 1.2
    assert quantize_timeout_down(4.99) == 4.9
    assert quantize_timeout_down(35.0) == 35.0
