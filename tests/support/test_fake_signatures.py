"""A fake that accepts anything proves nothing (lessons 5 and 6).

TWO DEFECTS, ONE MONTH, ONE CAUSE. A test double for the Slack SDK accepted
call shapes the real client rejects, so every test passed and production
raised TypeError on the first real call. The Bolt listener signature test
covers the framework's side; this covers the SDK client's.

THE ASSERTION IS inspect.signature AGAINST THE INSTALLED SDK, so an SDK
upgrade that changes a signature fails HERE rather than in production.

Two families of fake exist in tests/, and they need two different oracles:

- Slack fakes (`chat_postMessage`, `chat_update`, `chat_postEphemeral`,
  `users_info`, `views_open`) stand in for `slack_sdk.web.client.WebClient`
  methods. Those methods are real Python callables with real
  `inspect.signature`s, so PAIRS below compares against them directly, in
  BOTH directions (see R23 below).
- `_FakeLambdaClient`/`FakeLambdaClient`/`FakeSecretsClient` stand in for
  boto3 clients, which are generated at runtime from a service model -- there
  is no static Python signature to introspect. BOTO_PAIRS compares each
  fake's accepted/required keyword sets against
  `client.meta.service_model.operation_model(<Op>).input_shape` instead (see
  `_operation` below). Constructing a boto3 client this way makes no network
  call. In scope here: fakes that are SHARED, module-scope test doubles for
  a boto3 client (importable and reused across tests in their owning
  module) -- `_FakeSsmClient` in tests/core/test_vending.py and
  tests/api/oauth/test_oauth_broker_config.py is a throwaway class defined
  INSIDE a single test function, with no module-scope name to import; it is
  out of scope for the same reason PAIRS/BOTO_PAIRS only ever import
  module-level names, not per-test locals.

EVERY `WebClient` method ends in `**kwargs` -- this used to mean the
"rejects" direction (test_no_fake_accepts_a_parameter_the_real_client_
rejects) skipped for every single Slack pair, which is not a defect-free
absence: it meant NO Slack fake could ever be caught accepting a bogus
extra parameter, no matter how far it drifted (verified: adding
`bogus_param=None` to a fake produced "2 passed, 2 skipped", not a
failure). The fix (review R23): a real callable's `**kwargs` is not licence
to accept anything -- it exists for forward-compatibility with SDK fields
the type hints haven't caught up to. The enforced contract for a
`**kwargs`-ending real method is its EXPLICITLY NAMED parameters
(`_named_params` below); a fake parameter outside that set fails unless the
pair's label is in `REJECTS_ALLOWLIST` with a documented reason. The
rejects-direction test now skips ONLY when the real callable has zero
explicitly named parameters -- i.e. genuinely nothing to check against.

`_FakeSlackResponse` (tests/core/test_slack_identity.py,
tests/core/test_requests.py, tests/test_submission_delivery.py) is
deliberately EXCLUDED: it is not a callable stand-in for an SDK method, it is
a plain object mimicking `slack_sdk.web.slack_response.SlackResponse`'s
`.data`/`.get`/`__getitem__` duck type. There is no method signature to pair
it against.
"""

from __future__ import annotations

import inspect
import os

import boto3
import pytest
from slack_sdk.web.client import WebClient

from tests.api.test_agent_end_to_end_phase1 import _FakeSlackClient
from tests.github_jit.test_app_github_sync import _FakeLambdaClient as _FakeLambdaInvokeClient
from tests.github_jit.test_broker import FakeSecretsClient
from tests.handlers.test_agent_confirmation import _FakeClient as _FakeConfirmationClient
from tests.security.test_slack_boundary import _ViewsOpenClient
from tests.services.test_agent_confirmation_delivery import _FakeClient as _FakeDeliveryClient
from tests.services.test_agent_confirmation_delivery import _ResolvedChannelClient as _FakeResolvedChannelClient
from tests.services.test_submission_duplicate_guard import _Client as _FakeDuplicateGuardClient
from tests.services.test_submission_ladder import _Client as _FakeLadderClient
from tests.services.test_submission_ladder_rules import _Client as _FakeLadderRulesClient
from tests.services.test_submission_snapshot_approval_mode import _Client as _FakeSnapshotApprovalClient


def _make_boto_client(service: str):
    """A local boto3 client for signature introspection only.

    Fake credentials + no method call means this never touches the network --
    building a client only loads the service model from the bundled botocore
    data files.

    ``AWS_PROFILE`` is popped for the duration of construction: even with
    explicit ``aws_access_key_id``/``aws_secret_access_key``, botocore's
    config-variable chain still resolves ``~/.aws/config`` for the named
    profile (region/data-path lookups), which raises ``ProfileNotFound`` in
    any shell that exports ``AWS_PROFILE`` for the real AWS CLI (this repo's
    normal dev setup -- see CLAUDE.md). Restored immediately after, so this
    module never leaves the environment different from how it found it.
    """
    previous = os.environ.pop("AWS_PROFILE", None)
    try:
        return boto3.client(service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    finally:
        if previous is not None:
            os.environ["AWS_PROFILE"] = previous


#: One client per boto3 service, built once and reused by `_operation` below.
_BOTO_CLIENTS = {
    "lambda": _make_boto_client("lambda"),
    "secretsmanager": _make_boto_client("secretsmanager"),
}


def _operation(service: str, operation_name: str):
    return _BOTO_CLIENTS[service].meta.service_model.operation_model(operation_name)


#: (fake callable, real callable). Each pair is a Slack SDK method some test
#: double in tests/ stands in for. ADD A ROW when you add a fake for an SDK
#: client method -- an unlisted fake is an unchecked one.
#:
#: Found by grepping METHOD NAMES, not class names -- a fake's class is
#: often named `_Client`/`_FakeClient` (or defined inline inside a test
#: function), so `grep -rn "class Fake\|class _Fake\|class Stub"` misses
#: real fakes. Use:
#:   grep -rn "def chat_\|def views_\|def users_\|def conversations_" tests/
PAIRS: list[tuple[str, object, object]] = [
    ("_FakeSlackClient.chat_postMessage", _FakeSlackClient.chat_postMessage, WebClient.chat_postMessage),
    ("_FakeSlackClient.chat_update", _FakeSlackClient.chat_update, WebClient.chat_update),
    ("_FakeSlackClient.chat_postEphemeral", _FakeSlackClient.chat_postEphemeral, WebClient.chat_postEphemeral),
    (
        "test_agent_confirmation._FakeClient.chat_postMessage",
        _FakeConfirmationClient.chat_postMessage,
        WebClient.chat_postMessage,
    ),
    (
        "test_agent_confirmation._FakeClient.chat_update",
        _FakeConfirmationClient.chat_update,
        WebClient.chat_update,
    ),
    (
        "test_agent_confirmation._FakeClient.chat_postEphemeral",
        _FakeConfirmationClient.chat_postEphemeral,
        WebClient.chat_postEphemeral,
    ),
    (
        "test_agent_confirmation_delivery._FakeClient.chat_postMessage",
        _FakeDeliveryClient.chat_postMessage,
        WebClient.chat_postMessage,
    ),
    (
        "test_agent_confirmation_delivery._FakeClient.chat_update",
        _FakeDeliveryClient.chat_update,
        WebClient.chat_update,
    ),
    (
        "test_agent_confirmation_delivery._ResolvedChannelClient.chat_postMessage",
        _FakeResolvedChannelClient.chat_postMessage,
        WebClient.chat_postMessage,
    ),
    (
        "test_submission_snapshot_approval_mode._Client.users_info",
        _FakeSnapshotApprovalClient.users_info,
        WebClient.users_info,
    ),
    ("test_submission_ladder._Client.users_info", _FakeLadderClient.users_info, WebClient.users_info),
    (
        "test_submission_duplicate_guard._Client.users_info",
        _FakeDuplicateGuardClient.users_info,
        WebClient.users_info,
    ),
    (
        "test_submission_ladder_rules._Client.users_info",
        _FakeLadderRulesClient.users_info,
        WebClient.users_info,
    ),
    ("test_slack_boundary._ViewsOpenClient.views_open", _ViewsOpenClient.views_open, WebClient.views_open),
    ("test_slack_boundary._ViewsOpenClient.views_update", _ViewsOpenClient.views_update, WebClient.views_update),
]

#: Per-PAIRS-row allowlist for the rejects-direction (R23): {label: {param:
#: reason}}. A fake parameter absent from the real client's named params is
#: normally a failure (see test_no_fake_accepts_a_parameter_the_real_client_
#: rejects) -- list it here ONLY when the extra parameter is deliberate and
#: documented, never as a way to silence an undiagnosed drift.
REJECTS_ALLOWLIST: dict[str, dict[str, str]] = {}


def _comparable(signature: inspect.Signature) -> set[str]:
    """Parameter names, excluding self and **kwargs catch-alls.

    A fake that takes **kwargs and nothing else would otherwise 'match'
    every real signature -- which is exactly the shape lesson 6 is about.
    """
    return {
        name
        for name, parameter in signature.parameters.items()
        if name != "self" and parameter.kind is not inspect.Parameter.VAR_KEYWORD
    }


def _named_params(real_callable) -> set[str]:
    """The real callable's EXPLICITLY NAMED parameters -- excluding self,
    *args, and **kwargs.

    Review R23: `WebClient` methods all end in **kwargs, so treating
    "the real client rejects nothing outside **kwargs" (the old
    `_comparable`-vs-`_comparable` comparison) as the contract meant NO
    Slack pair could ever fail the rejects-direction test, no matter what
    extra parameter a fake declared -- proven live: adding
    `bogus_param=None` to a chat_postMessage fake produced "2 passed,
    2 skipped", not a failure. The real contract for a **kwargs SDK method
    is its documented, explicitly named parameters; **kwargs exists for
    forward-compatibility with new Slack fields the SDK hasn't added a
    parameter for yet, not as blanket licence for a fake to accept
    anything.
    """
    return {
        name
        for name, parameter in inspect.signature(real_callable).parameters.items()
        if name != "self" and parameter.kind not in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
    }


@pytest.mark.parametrize("label,fake,real", PAIRS, ids=lambda v: v if isinstance(v, str) else "")
def test_each_fake_accepts_what_the_real_client_requires(label, fake, real):
    real_required = {
        name
        for name, parameter in inspect.signature(real).parameters.items()
        if parameter.default is inspect.Parameter.empty
        and parameter.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        and name != "self"
    }
    fake_accepts = _comparable(inspect.signature(fake))

    missing = real_required - fake_accepts

    assert not missing, f"{label}: the real client requires {sorted(missing)}, which the fake does not accept"


@pytest.mark.parametrize("label,fake,real", PAIRS, ids=lambda v: v if isinstance(v, str) else "")
def test_no_fake_accepts_a_parameter_the_real_client_rejects(label, fake, real):
    """The other direction, and the one that actually bit: a fake that
    accepted an argument the SDK does not take let a call shape into
    production that the real client raised TypeError on.

    Review R23. For a real callable ending in **kwargs (every WebClient
    method), the contract is its EXPLICITLY NAMED parameters -- not
    "anything, because it has **kwargs somewhere" (see _named_params's
    docstring for why that reading was wrong and how it was proven wrong).
    A fake parameter outside that set fails UNLESS it is listed in
    REJECTS_ALLOWLIST[label] with a documented reason. Skip ONLY when the
    real callable has no explicitly named parameters at all -- i.e. there
    is nothing to check against, not merely "it also takes **kwargs".
    """
    allowed = _named_params(real)
    if not allowed:
        pytest.skip(f"{label}: the real client has no explicitly named parameters to check against")

    allowlisted = set(REJECTS_ALLOWLIST.get(label, {}))
    extra = _comparable(inspect.signature(fake)) - allowed - allowlisted

    assert not extra, f"{label}: the fake accepts {sorted(extra)}, which the real client's named parameters reject"


def test_the_pair_list_is_not_empty():
    """A parametrised test over an empty list passes without running.
    Populate PAIRS from the fakes in tests/ -- see the comment above it."""
    assert PAIRS, "populate PAIRS; an empty list makes both tests above vacuous"


def _bogus_extra_param_fake():
    """A scratch fake shaped exactly like the tightened Slack fakes, but
    with one made-up extra keyword parameter no real WebClient method
    has. Used to prove the rejects-direction check actually fires."""

    def chat_postMessage(self, *, channel, bogus_param_that_does_not_exist=None, **kwargs):
        return {"ok": True}

    return chat_postMessage


def test_rejects_direction_catches_a_bogus_extra_param_even_though_real_takes_kwargs():
    """Review R23. The pre-fix version of
    test_no_fake_accepts_a_parameter_the_real_client_rejects skipped this
    pair entirely because WebClient.chat_postMessage ends in **kwargs --
    which meant a fake could declare ANY extra parameter name and nothing
    would ever catch it (proven live in the review: drift-proof (c),
    `chat_postMessage(*, channel, bogus_param=None, **kwargs)` produced
    "2 passed, 2 skipped", not a failure).

    The fixed contract: for a real callable ending in **kwargs, treat its
    EXPLICITLY NAMED parameters as the real contract (not "anything goes"),
    unless the fake's extra parameter is in that pair's allowlist. This
    fake's `bogus_param_that_does_not_exist` is in no allowlist, so the
    rejects-direction check must reject it.
    """
    real = WebClient.chat_postMessage
    fake = _bogus_extra_param_fake()

    allowed = _named_params(real)
    extra = _comparable(inspect.signature(fake)) - allowed

    assert extra == {"bogus_param_that_does_not_exist"}, (
        "the bogus param must be detected as outside the real client's named parameters"
    )


# ---------------------------------------------------------------------------
# Extension: boto3 client fakes.
#
# boto3 clients are generated at runtime from a service model, so there is no
# static `inspect.signature` to compare against (the brief's PAIRS shape does
# not apply). Instead each row here is (label, fake_callable, required_kwargs,
# accepted_kwargs) where required/accepted come from
# `operation_model(...).input_shape.required_members` / `.members` --
# botocore's own description of what the real AWS API call takes.
# ---------------------------------------------------------------------------

_LAMBDA_INVOKE = _operation("lambda", "Invoke")
_SECRETSMANAGER_GET_SECRET_VALUE = _operation("secretsmanager", "GetSecretValue")


def _fake_kwargs(fake_method) -> set[str]:
    return {
        name
        for name, parameter in inspect.signature(fake_method).parameters.items()
        if name != "self" and parameter.kind is not inspect.Parameter.VAR_KEYWORD
    }


def _fake_accepts_kwargs(fake_method) -> bool:
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in inspect.signature(fake_method).parameters.values())


#: (label, fake_callable, botocore operation model)
BOTO_PAIRS: list[tuple[str, object, object]] = [
    ("_FakeLambdaClient(github_jit).invoke", _FakeLambdaInvokeClient.invoke, _LAMBDA_INVOKE),
    # Task 17 deleted scripts/deploy_repoint_alias.py and its fake, and with it
    # the six alias/Provisioned-Concurrency rows that lived here: nothing in
    # this repository fakes publish_version, get_alias, update_alias or the PC
    # calls any more, because nothing calls them -- terraform publishes
    # versions and CodeDeploy moves aliases.
    ("FakeSecretsClient.get_secret_value", FakeSecretsClient.get_secret_value, _SECRETSMANAGER_GET_SECRET_VALUE),
]


@pytest.mark.parametrize("label,fake,operation", BOTO_PAIRS, ids=lambda v: v if isinstance(v, str) else "")
def test_each_boto_fake_accepts_what_the_operation_requires(label, fake, operation):
    required = set(operation.input_shape.required_members) if operation.input_shape else set()
    fake_accepts = _fake_kwargs(fake)

    missing = required - fake_accepts

    assert not missing, f"{label}: {operation.name} requires {sorted(missing)}, which the fake does not accept"


@pytest.mark.parametrize("label,fake,operation", BOTO_PAIRS, ids=lambda v: v if isinstance(v, str) else "")
def test_no_boto_fake_accepts_a_parameter_the_operation_rejects(label, fake, operation):
    if _fake_accepts_kwargs(fake):
        pytest.skip(f"{label}: the fake takes **kwargs, so nothing is checked in this direction")

    accepted = set(operation.input_shape.members) if operation.input_shape else set()
    extra = _fake_kwargs(fake) - accepted

    assert not extra, f"{label}: the fake accepts {sorted(extra)}, which {operation.name} rejects"


def test_the_boto_pair_list_is_not_empty():
    assert BOTO_PAIRS, "populate BOTO_PAIRS; an empty list makes both boto tests above vacuous"
