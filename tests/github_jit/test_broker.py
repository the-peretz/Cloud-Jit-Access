"""Task 13: the private credential broker.

THE THING THIS FILE MOST HAS TO PROVE, and the shape of the proof:

The lane (grant / revoke / sync) is fixed by WHICH FUNCTION ENDPOINT WAS
INVOKED, never by anything in the event. So the load-bearing tests here send
a *lying* ``lane`` field into each of the three handlers and assert the
handler minted its OWN lane's token anyway. A test that passed
``lane="revoke"`` to the sync handler and received a revoke-scoped token
would be demonstrating the vulnerability, not the feature -- so each of those
assertions is written as "the permissions are the ENDPOINT's, and the lie was
ignored".

Testing discipline for this file (this feature has produced ~a dozen tests
that could not fail, via eight named mechanisms):

* **The response fixture DISAGREES with the request.** GitHub silently
  downgrades permissions an App lacks and can widen ``repositories``. The
  verification tests therefore script a token response whose permissions and
  repository list DIFFER from what was asked. An echoing fake would make
  those checks unfalsifiable -- Task 12's "forgiving fixture" disease, whose
  Critical existed because a fixture its own author wrote picked a status
  that made the wrong branch look right.
* **Nothing patches the function under test.** ``broker.mint_token`` is
  called for real; only the *transport* (urllib's opener), the *clock*, and
  the AWS stores are substituted.
* **Substitution is proven on the CAPTURED REQUEST**, not on the return
  value: the event supplies a hostile ``repository_id``/``installation_id``
  and the test reads the JSON body the client actually built.
* **The JWT is verified with a REAL public key.** The RSA keypair is
  generated in-test with ``cryptography`` and the App JWT is checked with
  ``jwt.decode(..., algorithms=["RS256"])``. That is a genuine crypto
  oracle, not a fake -- unlike moto's Secrets Manager, which proves parsing
  and plumbing only (see the task report §6).
* **The redaction test can actually fail.** The private key carries a
  sentinel substring, the minted token carries another, and the fake
  transport raises a real ``urllib.error.HTTPError`` whose URL EMBEDS the
  token sentinel -- so a careless ``str(exc)`` or ``exc_info=True`` would
  leak it into caplog and the assertion would catch it. It does not test a
  ``redact()`` helper in isolation: that is the "test injects what production
  omits" shape this feature has been bitten by three times.
* **Nothing here opens a socket** and no test needs live GitHub credentials.
"""

from __future__ import annotations

import dataclasses
import io
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import OperationLifecycleState, ProviderOutcome

# ---------------------------------------------------------------------------
# Sentinels. Both appear in the redaction test; neither may reach a log, a
# repr, or a returned refusal.
# ---------------------------------------------------------------------------

#: Embedded in the PEM's own bytes, so a log line that dumps the key material
#: (or an exception carrying it) is caught. A PEM body is base64, so the
#: sentinel is placed in a comment-ish header line the parser tolerates being
#: preceded by -- see ``_pem_with_sentinel``.
KEY_SENTINEL = "SENTINELappPRIVATEkeyMATERIAL"

#: The installation token the fake GitHub hands back.
TOKEN_SENTINEL = "ghs_SENTINELinstallationTOKEN0123"

ORG_ID = "org-77"
INSTALLATION_ID = "9911"
REPO_ID = "556677"
USER_ID = "gh-user-4242"
INTENT_ID = "intent-abc"
NONCE = "nonce-xyz"
ENTITLEMENT_KEY = f"{ORG_ID}/{REPO_ID}/{USER_ID}"

NOW = datetime(2026, 9, 5, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# A real RSA keypair, and the secret payload shape Terraform only points at
# ---------------------------------------------------------------------------


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return key, pem


def _pem_with_sentinel(pem: str) -> str:
    """The same key, with the sentinel in a leading comment line.

    PEM parsers skip preamble before ``-----BEGIN``, so this is still a
    loadable key -- but any code that logs the raw secret string leaks the
    sentinel. Putting the sentinel in the base64 body instead would corrupt
    the key, which would make the redaction test pass for the wrong reason
    (the mint would fail before any token existed to leak).
    """
    return f"# {KEY_SENTINEL}\n{pem}"


@pytest.fixture(scope="module")
def rsa_key():
    return _keypair()


class FakeSecretsClient:
    """Stand-in for the Secrets Manager client.

    Deliberately NOT moto: what needs proving is the *rotation window*
    semantics and the ARN plumbing, and a hand-written fake records the
    exact ``SecretId`` asked for, which is the assertion that matters. Moto's
    Secrets Manager authorizes everything anyway, so it is not an IAM oracle
    either way -- see the task report §6.
    """

    def __init__(self, payload, *, arn: str = "arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"):
        self.payload = payload
        self.arn = arn
        self.requests: list[str] = []
        self.calls = 0

    def get_secret_value(self, *, SecretId):  # botocore's own parameter name, capitalised
        self.requests.append(SecretId)
        self.calls += 1
        if SecretId != self.arn:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetSecretValue")
        body = self.payload
        return {"SecretString": body if isinstance(body, str) else json.dumps(body)}


def _secret_payload(pem: str, *, retiring_pem: str | None = None, retire_after: str | None = None) -> dict:
    payload: dict = {"current": {"pem": _pem_with_sentinel(pem)}}
    if retiring_pem is not None:
        entry: dict = {"pem": _pem_with_sentinel(retiring_pem)}
        if retire_after is not None:
            entry["retire_after"] = retire_after
        payload["retiring"] = entry
    return payload


# ---------------------------------------------------------------------------
# Fake transport. Same shape as tests/github_jit/test_client.py's, because it
# stands in for the same seam -- urllib's opener, signature (request, timeout)
# ---------------------------------------------------------------------------


class FakeResponse(io.BytesIO):
    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        super().__init__(body)
        self.status = status
        self.headers = _Headers(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


class _Headers(dict):
    def get(self, key, default=None):  # type: ignore[override]
        for existing, value in self.items():
            if existing.lower() == key.lower():
                return value
        return default


class FakeOpener:
    """Records the real ``urllib.request.Request`` objects and replays a
    script. Responses are stored as factories and re-made per call, so a
    replayed response is not an exhausted stream (test_client.py's note)."""

    def __init__(self, *script):
        self.script = [self._as_factory(item) for item in script]
        self.requests: list[urllib.request.Request] = []

    @staticmethod
    def _as_factory(item):
        if isinstance(item, BaseException):
            return lambda: (_ for _ in ()).throw(item)
        if isinstance(item, FakeResponse):
            status, body, headers = item.status, item.getvalue(), dict(item.headers)
            return lambda: FakeResponse(status, body, headers)
        return item

    def __call__(self, request, timeout):
        self.requests.append(request)
        factory = self.script[min(len(self.requests) - 1, len(self.script) - 1)]
        return factory()

    @property
    def only_request(self) -> urllib.request.Request:
        assert len(self.requests) == 1, f"expected exactly one request, got {len(self.requests)}"
        return self.requests[0]

    @property
    def bodies(self) -> list[dict]:
        return [json.loads(request.data.decode("utf-8")) for request in self.requests if request.data]


def _token_response(
    *,
    token: str = TOKEN_SENTINEL,
    permissions: dict | None = None,
    repositories: list | None = None,
    expires_at: str | None = None,
    status: int = 201,
) -> FakeResponse:
    """A ``POST /app/installations/{id}/access_tokens`` response.

    NOTE the defaults: this helper does NOT echo the request. Every caller
    that wants agreement must say so explicitly, which is what stops a
    forgiving fixture from making the verification tests vacuous.
    """
    body: dict = {"token": token, "expires_at": expires_at or (NOW + timedelta(hours=1)).isoformat()}
    if permissions is not None:
        body["permissions"] = permissions
    if repositories is not None:
        body["repositories"] = repositories
    return FakeResponse(status, json.dumps(body).encode("utf-8"), {"Content-Type": "application/json"})


def _repo_scoped_ok(permissions: dict) -> FakeResponse:
    return _token_response(permissions=permissions, repositories=[{"id": int(REPO_ID), "name": "svc"}])


# ---------------------------------------------------------------------------
# Fake durable state. These are NOT in-memory doubles standing in for the
# store's LOGIC: the broker only ever calls read methods on them, and what is
# under test is which state the broker DEMANDS -- so a recording fake with
# scripted return values is the right instrument, and the real stores' own
# behaviour is covered by tests/github_jit/test_stores.py.
# ---------------------------------------------------------------------------


class FakeAuthorityStore:
    def __init__(self, *, intent=None, evidence=None):
        self._intent = intent
        self._evidence = evidence or {}
        self.reads: list[tuple[str, str]] = []

    def read_intent_for_action(self, intent_id):
        self.reads.append(("intent", intent_id))
        return self._intent if (self._intent is not None and intent_id == INTENT_ID) else None

    def read_evidence(self, intent_id, evidence_id):
        self.reads.append(("evidence", evidence_id))
        return self._evidence.get(evidence_id)


class FakeEntitlementStore:
    """Returns ``operation`` for ``ENTITLEMENT_KEY`` only, unless ``key`` names
    a different entitlement.

    Keying on the entitlement is load-bearing rather than incidental: the
    revoke lane derives its token scope from the row's OWN
    ``entitlement_key``, so a fake that answered any key would hide the fact
    that a forged key finds no row (``no_operation``). ``key`` exists for the
    two-repository cache test, which necessarily uses a second entitlement.
    """

    def __init__(self, operation=None, *, key: str = ENTITLEMENT_KEY):
        self._operation = operation
        self._key = key
        self.reads: list[str] = []

    def read_operation_for_action(self, entitlement_key):
        self.reads.append(entitlement_key)
        return self._operation if entitlement_key == self._key else None


class FakePolicyStore:
    def __init__(self, *, installation_id: str | None = INSTALLATION_ID, organization_id: str = ORG_ID):
        self._value = (
            None
            if installation_id is None
            else {"installation_id": installation_id, "organization_id": organization_id}
        )

    def read(self, key):
        from src.security.policy_authority import BaselineMissing, ProtectedDocument

        if self._value is None:
            raise BaselineMissing(f"no document {key}")
        return ProtectedDocument(key=key, value=self._value, version=3, updated_at=NOW, updated_by="admin")


def _stored_intent():
    from src.github_jit.authority_store import StoredIntent
    from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

    identity = VerifiedGitHubIdentity(
        actor_id="U123",
        github_user_id=USER_ID,
        github_login="octo",
        evidence_ref="saml#1",
    )
    return StoredIntent(
        intent=GrantIntent(
            intent_id=INTENT_ID,
            identity=identity,
            actor_id="U123",
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="incident",
            requested_at=NOW - timedelta(minutes=5),
        ),
        cancelled_at=None,
        cancellation_reason=None,
        created_at=NOW - timedelta(minutes=5),
    )


def _operation(
    state=OperationLifecycleState.GRANT_PENDING,
    *,
    outcome=ProviderOutcome.NOT_ATTEMPTED,
    entitlement_key=ENTITLEMENT_KEY,
    generation=2,
    nonce=NONCE,
):
    from src.github_jit.entitlement_store import StoredOperation

    return StoredOperation(
        entitlement_key=entitlement_key,
        operation_id=f"op_{NONCE}",
        state=state,
        outcome=outcome,
        generation=generation,
        manual_review=False,
        lease_owner="worker-1",
        lease_expires_at=NOW + timedelta(seconds=30),
        updated_at=NOW,
        nonce=nonce,
    )


def _live_authorization(*, nonce=NONCE, generation=2, deadline=None):
    return {
        "generation": generation,
        "nonce": nonce,
        "grant_deadline": (deadline or (NOW + timedelta(hours=4))).isoformat(),
        "issued_at": NOW.isoformat(),
    }


def _orgs(*extra_ids):
    from src.github_jit.org_config import GitHubOrganization, OrganizationConfig

    return OrganizationConfig(
        (GitHubOrganization(ORG_ID, "acme"), *(GitHubOrganization(i, f"org-{i}") for i in extra_ids))
    )


def _apps(secret_arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12", *, app_id="654321", extra=None):
    from src.github_jit.org_config import GitHubApp

    apps = {ORG_ID: GitHubApp(ORG_ID, app_id, secret_arn)}
    apps.update(extra or {})
    return apps


def _apps_for(*org_ids):
    """The default App registered for each of ``org_ids`` as well (tests that
    only care about installation routing, not which App signs)."""
    from src.github_jit.org_config import GitHubApp

    arn = "arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
    return _apps(arn, extra={i: GitHubApp(i, "654321", arn) for i in org_ids})


def _config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)


def _broker(
    rsa_key,
    *,
    opener,
    secrets=None,
    authority=None,
    entitlements=None,
    policy=None,
    now=NOW,
    organizations=None,
    apps=None,
):
    """One broker, wired to fakes. Fresh per test: like the client, the
    broker anchors a worker budget, so reuse across invocations would inherit
    an exhausted one (Task 12's ONE CLIENT PER WORKER INVOCATION rule)."""
    from src.github_jit.broker import CredentialBroker

    _, pem = rsa_key
    secrets = secrets if secrets is not None else FakeSecretsClient(_secret_payload(pem))
    return CredentialBroker(
        config=_config(),
        organizations=organizations if organizations is not None else _orgs(),
        apps=apps if apps is not None else _apps(secrets.arn),
        secrets_client=secrets,
        authority_store=authority if authority is not None else FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=entitlements if entitlements is not None else FakeEntitlementStore(_operation()),
        policy_store=policy if policy is not None else FakePolicyStore(),
        opener=opener,
        now=lambda: now,
    )


@pytest.fixture(autouse=True)
def _clear_broker_cache(monkeypatch):
    """The token cache is module-level (three deployed functions, three
    processes, three caches). Cleared between tests so one test's cached
    token cannot silently satisfy another's assertion -- which would be a
    test passing on state it did not create.

    THE RATE-LIMIT OBSERVATION IS RESET SEPARATELY, and that separation
    matters: ``clear_token_cache()`` deliberately does NOT touch it (an
    operator clearing credentials after a rotation must not erase the
    knowledge that the revocation reserve is exhausted). So the two are reset
    by two different mechanisms here, which is also what keeps the reserve
    tests from passing on an erased observation.
    """
    from src.github_jit import broker as broker_module

    broker_module.clear_token_cache()
    monkeypatch.setattr(broker_module, "_LAST_RATE_LIMIT_REMAINING", {})
    yield
    broker_module.clear_token_cache()


# ===========================================================================
# 1. THE LANE IS FIXED BY THE ENDPOINT
# ===========================================================================


def test_there_are_exactly_three_handlers_one_per_lane():
    """The endpoint set IS the lane set. A fourth handler, or a shared
    ``lambda_handler``, would mean a lane reachable from more than one
    deployed function -- which is the property Terraform's per-function
    invoke grants are pinned against."""
    import src.app_github_broker as app
    from src.github_jit.broker import Lane

    handlers = {name for name in dir(app) if name.endswith("_lambda_handler")}

    assert handlers == {"grant_lambda_handler", "revoke_lambda_handler", "sync_lambda_handler"}
    assert {lane.value for lane in Lane} == {"grant", "revoke", "sync"}
    # And NO generic entry point: a `lambda_handler` would be a fourth
    # endpoint whose lane came from somewhere, and there is nowhere left.
    assert not hasattr(app, "lambda_handler")


def test_the_only_things_read_from_the_event_are_two_identifiers():
    """THE UNFORGEABLE-BY-ABSENCE PROPERTY, asserted on the source by SET
    EQUALITY -- a derived pin, not a denylist.

    A validated ``lane`` field still relies on somebody's comparison being
    right. An env var has a missing-value failure mode. Definition-time
    binding has neither -- and the way to prove the code has no such lookup
    is to enumerate every lookup it DOES have.

    So this collects every string key read off a name called ``event`` and
    asserts the set is exactly the two identifiers the lanes need. A denylist
    of forbidden names would have to anticipate what an attacker's field is
    called; set equality does not, and it also catches a scope-bearing field
    (``repository_id``, ``permissions``) being read from the event later.

    ``broker.py`` gets no event at all -- it takes typed keyword arguments --
    so its expected set is empty.
    """
    import ast
    from pathlib import Path

    def _event_keys(source: str) -> set[str]:
        keys: set[str] = set()
        for node in ast.walk(ast.parse(source)):
            target = key = None
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                target, key = node.value, node.slice.value
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                target, key = node.func.value, node.args[0].value
            if isinstance(target, ast.Name) and target.id == "event" and isinstance(key, str):
                keys.add(key)
        return keys

    root = Path(__file__).parents[2] / "src"

    assert _event_keys((root / "app_github_broker.py").read_text()) == {
        "intent_id",
        "entitlement_key",
        "organization_id",
    }, (
        "the handler reads something other than the two lane identifiers off the event; "
        "no scope-bearing value and no lane may come from a caller"
    )
    assert _event_keys((root / "github_jit" / "broker.py").read_text()) == set(), (
        "broker.py must take typed arguments, never an event"
    )


def test_the_handle_function_has_no_default_lane():
    """A default lane is a lane an attacker gets for free by causing a
    configuration error. There is no default, and ``lane`` is keyword-only
    so a positional argument cannot land in it by accident."""
    import inspect

    from src.app_github_broker import _handle

    parameter = inspect.signature(_handle).parameters["lane"]

    assert parameter.default is inspect.Parameter.empty
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY


def test_the_sync_endpoint_ignores_an_event_claiming_the_grant_lane(rsa_key, monkeypatch):
    """THE ATTACK. A caller who can reach the sync broker asks for a grant
    token by saying so in the payload. It must still get READ-ONLY.

    If this test ever returns ``administration: write`` it has demonstrated
    the vulnerability, not the feature.
    """
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    result = sync_lambda_handler(
        {
            "lane": "grant",
            "organization_id": ORG_ID,
            "caller_role": "arn:aws:iam::900000000007:role/cloud-access-bot-github-grant-worker",
            "intent_id": INTENT_ID,
            "permissions": {"administration": "write"},
        },
        _Context(),
    )

    assert result["outcome"] == "issued"
    body = opener.bodies[-1]
    assert body["permissions"] == _SYNC_PERMISSIONS
    assert body["permissions"]["administration"] == "read"
    # And no repository narrowing snuck in from the event either.
    assert "repository_ids" not in body


def test_the_revoke_endpoint_ignores_an_event_claiming_the_sync_lane(rsa_key, monkeypatch):
    """The mirror attack: a stolen revoke-broker invocation cannot be
    downgraded-then-widened by claiming to be sync, and cannot escape the
    ``REVOCATION_PENDING`` requirement by claiming a lane with no state
    requirement at all."""
    entitlements = FakeEntitlementStore(_operation(OperationLifecycleState.GRANT_PENDING))
    broker = _broker(rsa_key, opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)), entitlements=entitlements)
    _install(monkeypatch, broker)

    from src.app_github_broker import revoke_lambda_handler

    result = revoke_lambda_handler({"lane": "sync", "entitlement_key": ENTITLEMENT_KEY}, _Context())

    # GRANT_PENDING is not revocation authority, and "lane": "sync" did not
    # excuse it from needing any.
    assert result["outcome"] == "refused"
    assert result["reason"] == "operation_not_pending_cleanup"
    assert "token" not in result


def test_the_grant_endpoint_ignores_an_event_claiming_the_revoke_lane(rsa_key, monkeypatch):
    """A grant-broker caller cannot borrow the revoke lane's *weaker* state
    requirement. The grant lane demands GRANT_PENDING plus a live,
    unexpired authorization; claiming ``lane="revoke"`` waives none of it."""
    entitlements = FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING))
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        # A FULLY-FORMED authority state, so the ONE wrong thing is the
        # operation's lifecycle state. A starved fixture (no authorization
        # row) would have refused with ``no_authorization_issued`` and this
        # test would have "passed" without ever exercising the state check --
        # the "a test verifying a scenario production never produces" shape.
        authority=_grant_authority(),
        entitlements=entitlements,
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"lane": "revoke", "intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "operation_not_grant_pending"
    assert "token" not in result


# ===========================================================================
# 2. PUBLIC INVOCATION DENIAL -- what the broker itself can and cannot do
# ===========================================================================


def test_a_token_is_never_placed_in_a_refusal_response(rsa_key, monkeypatch):
    """Every refusal path returns a structured reason and NO credential.
    Asserted across every refusal this file can produce, so a new refusal
    branch that leaked one would have to also be added here to pass."""
    from src.app_github_broker import grant_lambda_handler, revoke_lambda_handler, sync_lambda_handler

    cases = [
        (grant_lambda_handler, {"intent_id": "nope"}, FakeAuthorityStore(intent=None), FakeEntitlementStore(None)),
        (
            grant_lambda_handler,
            {"intent_id": INTENT_ID},
            FakeAuthorityStore(intent=_stored_intent(), evidence={}),
            FakeEntitlementStore(_operation()),
        ),
        (revoke_lambda_handler, {"entitlement_key": "other/key/1"}, None, FakeEntitlementStore(None)),
        (sync_lambda_handler, {"organization_id": ORG_ID}, None, None),
    ]
    for handler, event, authority, entitlements in cases:
        broker = _broker(
            rsa_key,
            opener=FakeOpener(_token_response()),
            authority=authority,
            entitlements=entitlements,
            policy=FakePolicyStore(installation_id=None),
        )
        _install(monkeypatch, broker)
        result = handler(event, _Context())

        assert result["outcome"] == "refused", (handler.__name__, event, result)
        assert "token" not in result, (handler.__name__, result)
        assert TOKEN_SENTINEL not in json.dumps(result)


def test_the_broker_result_repr_omits_the_token(rsa_key, monkeypatch):
    """Following the client's explicit ``__repr__``: a dataclass repr that
    included the token would leak it into any exception traceback that
    happened to render the object."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.github_jit.broker import Lane

    issued = broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert issued.token == TOKEN_SENTINEL
    assert TOKEN_SENTINEL not in repr(issued)
    assert TOKEN_SENTINEL not in str(issued)


# ===========================================================================
# 3. ARBITRARY REPOSITORY / INSTALLATION SUBSTITUTION
# ===========================================================================


def test_a_caller_supplied_repository_and_installation_are_ignored(rsa_key, monkeypatch):
    """THE SUBSTITUTION TEST, asserted on the CAPTURED REQUEST.

    The event names a repository and installation the caller would like a
    token for. The URL and body must carry the values read from durable
    state instead. Reading the return value would prove nothing -- the fake
    returns whatever it was scripted with; only the request the client
    actually built shows which values the broker used.
    """
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler(
        {
            "intent_id": INTENT_ID,
            "repository_id": "999999",
            "installation_id": "1",
            "organization_id": "attacker-org",
        },
        _Context(),
    )

    assert result["outcome"] == "issued"
    request = opener.requests[-1]
    assert f"/app/installations/{INSTALLATION_ID}/access_tokens" in request.full_url
    assert "/app/installations/1/" not in request.full_url
    assert opener.bodies[-1]["repository_ids"] == [int(REPO_ID)]
    assert 999999 not in opener.bodies[-1]["repository_ids"]


def test_a_non_numeric_saved_repository_id_is_refused_before_the_wire(rsa_key, monkeypatch):
    """Pre-call refusal, in ``delete_repository_invitation``'s shape: a
    repository id that is not a plain integer never reaches a request body,
    and the offending value is not echoed in the reason."""
    import dataclasses

    stored = _stored_intent()
    hostile = dataclasses.replace(stored.intent, repository_id="556677, 1, 2")
    authority = _grant_authority(intent=dataclasses.replace(stored, intent=hostile))
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=authority)
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "invalid_repository_id"
    assert opener.requests == [], "no request may be issued for an unusable repository id"
    assert "556677, 1, 2" not in json.dumps(result)


def test_the_installation_comes_from_protected_policy_not_the_event(rsa_key, monkeypatch):
    """An unconfigured installation document REFUSES rather than falling back
    to anything the caller offered. ``resolve_installation``'s own rule:
    absence is a rollout gate that must block."""
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(),
        policy=FakePolicyStore(installation_id=None),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID, "installation_id": "4242"}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "installation_unconfigured"


def test_a_policy_document_for_a_different_organization_is_refused(rsa_key, monkeypatch):
    """Cross-tenant: an installation document naming another organization
    would aim one org's installation at another org's repository."""
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(),
        policy=FakePolicyStore(organization_id="some-other-org"),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "installation_organization_mismatch"


class FakeKeyedPolicyStore:
    """A document per exact key, so a per-org read and a legacy read are
    distinguishable (FakePolicyStore answers every key with one value)."""

    def __init__(self, documents):
        self._documents = documents
        self.reads: list[str] = []

    def read(self, key):
        from src.security.policy_authority import BaselineMissing, ProtectedDocument

        self.reads.append(key)
        if key not in self._documents:
            raise BaselineMissing(f"no document {key}")
        return ProtectedDocument(key=key, value=self._documents[key], version=3, updated_at=NOW, updated_by="admin")


def test_a_document_for_org_a_naming_org_bs_installation_is_refused(rsa_key, monkeypatch):
    """Cross-tenant: github_installation#10000001 whose own organization_id is
    100000002 must never mint -- and no token POST may be made."""
    import dataclasses

    stored = _stored_intent()
    intent = dataclasses.replace(stored, intent=dataclasses.replace(stored.intent, organization_id="10000001"))
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    new_key = "10000001/556677/gh-user-4242"
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=_grant_authority(intent=intent),
        entitlements=FakeEntitlementStore(_operation(entitlement_key=new_key), key=new_key),
        policy=FakeKeyedPolicyStore(
            {"github_installation#10000001": {"organization_id": "100000002", "installation_id": "5555"}}
        ),
        organizations=_orgs("10000001", "100000002"),
        apps=_apps_for("10000001", "100000002"),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "refused", "reason": "installation_organization_mismatch"}
    assert opener.requests == []


def test_an_org_missing_from_the_configured_list_refuses_without_a_mint(rsa_key, monkeypatch):
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(),
        policy=FakePolicyStore(),
        organizations=_orgs(),
    )
    # Drop ORG_ID from the allow-list entirely.
    from src.github_jit.org_config import GitHubOrganization, OrganizationConfig

    broker._organizations = OrganizationConfig((GitHubOrganization("999", "elsewhere"),))  # noqa: SLF001
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "refused", "reason": "organization_not_configured"}


def test_a_missing_playground_document_does_not_affect_an_acmesecurity_revoke_mint(rsa_key, monkeypatch):
    primary_key = "10000001/556677/gh-user-4242"
    opener = FakeOpener(_repo_scoped_ok(_REVOKE_PERMISSIONS))
    broker = _broker(
        rsa_key,
        opener=opener,
        entitlements=FakeEntitlementStore(
            _operation(OperationLifecycleState.REVOCATION_PENDING, entitlement_key=primary_key), key=primary_key
        ),
        policy=FakeKeyedPolicyStore(
            {"github_installation#10000001": {"organization_id": "10000001", "installation_id": INSTALLATION_ID}}
        ),
        organizations=_orgs("10000001", "100000002"),
        apps=_apps_for("10000001", "100000002"),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import revoke_lambda_handler

    result = revoke_lambda_handler({"entitlement_key": primary_key}, _Context())

    assert result["outcome"] == "issued", result


def test_the_sync_lane_resolves_the_primary_org_not_the_documents_own(rsa_key, monkeypatch):
    """A document naming another org no longer trivially passes: the sync lane
    asks for the PRIMARY org's document and checks it."""
    policy = FakeKeyedPolicyStore(
        {"github_installation#org-77": {"organization_id": "100000002", "installation_id": "5555"}}
    )
    broker = _broker(rsa_key, opener=FakeOpener(_token_response()), policy=policy)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    result = sync_lambda_handler({"organization_id": ORG_ID}, _Context())

    assert result == {"outcome": "refused", "reason": "installation_organization_mismatch"}
    assert policy.reads[0] == "github_installation#org-77"


# ===========================================================================
# 4. EXPIRED / SUPERSEDED OPERATION
# ===========================================================================


def test_a_passed_grant_deadline_yields_no_token(rsa_key, monkeypatch):
    """The DURABLE deadline, not an envelope TTL. A worker that sat in a
    queue past the deadline gets nothing -- otherwise queue delay buys extra
    access."""
    authority = _grant_authority(authorization=_live_authorization(deadline=NOW - timedelta(minutes=1)))
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=authority)
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result == {"outcome": "refused", "reason": "grant_deadline_passed"}
    assert opener.requests == []


def test_a_missing_grant_deadline_yields_no_token(rsa_key, monkeypatch):
    """``if deadline and ...`` would make a row without one skip the check --
    unbounded access. A missing deadline refuses, exactly as
    ``consume_authorization`` does."""
    authorization = _live_authorization()
    del authorization["grant_deadline"]
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(authorization=authorization),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context()) == {
        "outcome": "refused",
        "reason": "no_grant_deadline",
    }


def test_a_second_grant_on_the_same_entitlement_mints_despite_the_higher_operation_generation(rsa_key, monkeypatch):
    """    The operation row's generation is a per-ENTITLEMENT fencing counter that
    only climbs; the authorization generation is per INTENT and starts at 1.
    They are equal only on an entitlement's first operation, so comparing them
    refused every later grant on the same repo+user forever. What ties the
    operation to this intent is the nonce it was begun under.
    """
    authority = _grant_authority(authorization=_live_authorization(generation=1))
    entitlements = FakeEntitlementStore(_operation(generation=7))
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=authority, entitlements=entitlements)
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "issued"
    assert len(opener.requests) == 1


def test_an_operation_begun_under_a_superseded_authorization_is_refused(rsa_key, monkeypatch):
    """SUPERSESSION. A renewal minted a new authorization (new nonce); the
    operation row was begun under the OLD nonce, so this worker holds a
    superseded claim -- whatever the two generation counters happen to say."""
    authority = _grant_authority(authorization=_live_authorization(nonce="nonce-renewed", generation=2))
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=authority)
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "operation_superseded"
    assert opener.requests == []


def test_an_operation_with_no_nonce_is_refused_as_superseded(rsa_key, monkeypatch):
    """Fail closed: an operation row that cannot say which authorization it
    was begun under is not provably this intent's, so it never mints."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=_grant_authority(),
        entitlements=FakeEntitlementStore(_operation(nonce=None)),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "operation_superseded"
    assert opener.requests == []


def test_an_authorization_with_no_nonce_is_refused_as_superseded(rsa_key, monkeypatch):
    """Fail closed on the AUTHORIZATION side too: an authorization row that
    cannot say which nonce it was issued under cannot be matched to any
    operation, so it never mints."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=_grant_authority(authorization=_live_authorization(nonce=None)),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "operation_superseded"
    assert opener.requests == []


def test_a_cancelled_intent_yields_no_grant_token(rsa_key, monkeypatch):
    """Both cancellation channels, as ``consume_authorization`` checks them:
    the authority's own ``cancelled_at`` attribute AND the trusted
    boundary's append-only ``EVIDENCE#cancellation`` row. Either alone
    misses half the cancellations this system can record."""
    import dataclasses

    from src.app_github_broker import grant_lambda_handler
    from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

    # Channel 1: the attribute.
    attribute_cancelled = dataclasses.replace(_stored_intent(), cancelled_at=NOW, cancellation_reason="denied")
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(intent=attribute_cancelled),
    )
    _install(monkeypatch, broker)
    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "intent_cancelled"

    # Channel 2: the boundary's evidence row. The attribute is CLEAR here --
    # so a broker checking only the attribute would mint, and this half of
    # the test would fail.
    row_cancelled = _grant_authority()
    row_cancelled._evidence[CANCELLATION_EVIDENCE_SK] = {"reason": "reevaluation_denied"}
    broker = _broker(rsa_key, opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)), authority=row_cancelled)
    _install(monkeypatch, broker)
    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "intent_cancelled"


def test_an_operation_row_that_does_not_exist_yields_no_token(rsa_key, monkeypatch):
    """No durable operation means no operation to mint for. ABSENT is not
    "fine, proceed"."""
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        authority=_grant_authority(),
        entitlements=FakeEntitlementStore(None),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "no_operation"


# ===========================================================================
# 5. THE REVOKE LANE'S AUTHORITY IS DURABLE PENDING CLEANUP
# ===========================================================================


def test_the_revoke_lane_mints_for_a_cancelled_intent_whose_cleanup_is_pending(rsa_key, monkeypatch):
    """THE BRIEF'S REQUIREMENT, stated as a test: "the revoke lane derives
    cleanup authority from DURABLE PENDING CLEANUP, not from an expired
    grant-create envelope."

    A cancelled intent past its deadline is the NORMAL case for cleanup, and
    it must mint. The grant lane's checks -- cancellation, grant_deadline,
    live generation -- are all deliberately absent here: applying them would
    make cleanup impossible exactly when it is due, leaving managed access
    live forever.
    """
    import dataclasses

    from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

    cancelled = dataclasses.replace(_stored_intent(), cancelled_at=NOW, cancellation_reason="expired")
    authority = FakeAuthorityStore(
        intent=cancelled,
        evidence={
            CANCELLATION_EVIDENCE_SK: {"reason": "expired"},
            # An envelope row whose deadline is LONG past.
            "authorization": _live_authorization(deadline=NOW - timedelta(days=2), generation=9),
        },
    )
    opener = FakeOpener(_repo_scoped_ok(_REVOKE_PERMISSIONS))
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=authority,
        entitlements=FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING)),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import revoke_lambda_handler

    result = revoke_lambda_handler({"entitlement_key": ENTITLEMENT_KEY}, _Context())

    assert result["outcome"] == "issued", result
    assert opener.bodies[-1]["repository_ids"] == [int(REPO_ID)]
    assert opener.bodies[-1]["permissions"] == _REVOKE_PERMISSIONS
    # THE CODE-SIDE HALF of
    # test_the_revoke_broker_is_granted_NOTHING_on_the_authority_table.
    # Without it this test passes by ABSENCE and cannot distinguish "read the
    # cancellation and proceeded anyway" from "never read it" -- and if Task 18
    # re-adds an authority read to the revoke path, the only thing that would
    # notice is an AccessDenied in production, which is exactly the
    # moto-blindness this feature keeps being bitten by.
    assert authority.reads == [], "the revoke lane must not touch the authority table at all"


@pytest.mark.parametrize(
    "state",
    [
        OperationLifecycleState.REQUESTED,
        OperationLifecycleState.AUTHORIZED,
        OperationLifecycleState.GRANT_PENDING,
        OperationLifecycleState.ACTIVE,
        OperationLifecycleState.EXPIRED,
        OperationLifecycleState.REVOKED,
        OperationLifecycleState.DENIED,
    ],
)
def test_only_revocation_pending_authorizes_a_revoke_token(rsa_key, monkeypatch, state):
    """Every OTHER lifecycle state is refused. Enumerated rather than
    spot-checked: a state added later with no entry here still reaches the
    ``!= REVOCATION_PENDING`` refusal, and the exhaustiveness assertion
    below makes the omission visible."""
    outcome = (
        ProviderOutcome.OBSERVED_SUCCESS
        if state in {OperationLifecycleState.ACTIVE, OperationLifecycleState.EXPIRED, OperationLifecycleState.REVOKED}
        else ProviderOutcome.NOT_ATTEMPTED
    )
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    authority = _grant_authority()
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=authority,
        entitlements=FakeEntitlementStore(_operation(state, outcome=outcome)),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import revoke_lambda_handler

    result = revoke_lambda_handler({"entitlement_key": ENTITLEMENT_KEY}, _Context())

    assert result["outcome"] == "refused", state
    assert result["reason"] == "operation_not_pending_cleanup"
    assert opener.requests == []
    # The refusal came from the OPERATION row and nowhere else. The authority
    # fixture here is FULLY FORMED and would have permitted a grant, so this
    # also rules out the refusal being an artefact of starved authority state.
    assert authority.reads == [], "the revoke lane must not touch the authority table at all"


def test_the_revoke_state_parametrization_covers_every_lifecycle_state_but_one():
    """THE GUARD ON THE GUARD. The parametrized list above is hand-written;
    this derives the complement from the enum, so a new lifecycle member
    fails here rather than silently going untested."""
    covered = {
        OperationLifecycleState.REQUESTED,
        OperationLifecycleState.AUTHORIZED,
        OperationLifecycleState.GRANT_PENDING,
        OperationLifecycleState.ACTIVE,
        OperationLifecycleState.EXPIRED,
        OperationLifecycleState.REVOKED,
        OperationLifecycleState.DENIED,
    }
    uncovered = set(OperationLifecycleState) - covered - {OperationLifecycleState.REVOCATION_PENDING}

    assert uncovered == {
        # Both are legitimately uninteresting to the revoke lane and are
        # refused by the same `!= REVOCATION_PENDING` branch as the seven
        # above; listed so the set stays exhaustive rather than open-ended.
        OperationLifecycleState.PENDING_APPROVAL,
        OperationLifecycleState.FAILED,
    }, f"a new lifecycle state is untested by the revoke-lane parametrization: {sorted(s.value for s in uncovered)}"


# ===========================================================================
# 6. READ-ONLY SYNC TOKEN SCOPE
# ===========================================================================


def test_the_sync_lane_requests_only_read_permissions(rsa_key, monkeypatch):
    """Spec section 5: "Sync receives read-only tokens." Asserted on the
    request body, and asserted as an ABSENCE of any write value -- so a
    permission added later with value ``write`` fails even if this list is
    not updated."""
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    result = sync_lambda_handler({"organization_id": ORG_ID}, _Context())

    assert result["outcome"] == "issued"
    permissions = opener.bodies[-1]["permissions"]
    assert permissions == _SYNC_PERMISSIONS
    assert set(permissions.values()) == {"read"}, "a sync token must carry no write permission at all"


def test_the_sync_lane_is_not_narrowed_to_one_repository(rsa_key, monkeypatch):
    """The catalog needs every repository, so the sync token deliberately
    omits ``repository_ids`` -- the one place where "no narrowing" is
    correct, and the reason it is stated rather than left to be inferred
    from a missing key."""
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    sync_lambda_handler({"organization_id": ORG_ID, "repository_id": REPO_ID}, _Context())

    assert "repository_ids" not in opener.bodies[-1]


def test_the_two_mutation_lanes_request_administration_write_and_nothing_more(rsa_key, monkeypatch):
    """Spec section 5's honest limit, in test form: grant AND revoke both
    need Administration write, because GitHub has no delete-only
    collaborator permission. What is asserted here is that neither asks for
    anything BEYOND that -- no Contents, no Members WRITE.

    THE LANES ARE NO LONGER BYTE-IDENTICAL. The grant lane additionally holds
    ``members: read``, because it resolves the requester's SAML identity
    before it writes and that read is organization-level. So the durable
    claim is expressed as a rule over the WRITE-VALUED keys rather than as a
    literal dict -- the same shape as the sync lane's "every value is read"
    pin, and for the same reason: a permission added later with value
    ``write`` fails even if nobody updates a list here.
    """
    from src.app_github_broker import grant_lambda_handler, revoke_lambda_handler
    from src.github_jit import broker as broker_module

    for handler, event, entitlements, expected in (
        (grant_lambda_handler, {"intent_id": INTENT_ID}, FakeEntitlementStore(_operation()), _GRANT_PERMISSIONS),
        (
            revoke_lambda_handler,
            {"entitlement_key": ENTITLEMENT_KEY},
            FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING)),
            _REVOKE_PERMISSIONS,
        ),
    ):
        # The two lanes no longer share a cache entry (the key includes the
        # permission set), but clearing keeps each iteration independent and
        # reproduces the process separation production actually has: three
        # deployed functions, three processes, three module-level dicts.
        broker_module.clear_token_cache()
        opener = FakeOpener(_repo_scoped_ok(expected))
        broker = _broker(rsa_key, opener=opener, authority=_grant_authority(), entitlements=entitlements)
        _install(monkeypatch, broker)

        assert handler(event, _Context())["outcome"] == "issued", handler.__name__
        requested = opener.bodies[-1]["permissions"]
        assert requested == expected, handler.__name__

        # THE DURABLE CLAIM: administration is the ONLY thing either mutation
        # lane may write. Everything else it holds must be a read.
        written = {key for key, value in requested.items() if value != "read"}
        assert written == {"administration"}, (
            f"{handler.__name__} requests write on {sorted(written)} -- the mutation lanes may "
            "write administration and nothing else"
        )

        if handler is revoke_lambda_handler:
            assert requested.get("members") == "read"
            assert requested.get("organization_administration") == "read"


def test_grant_and_revoke_request_the_identical_baseline_read_set_on_the_wire(rsa_key, monkeypatch):
    """THE SCOPE DIFFERENCE BETWEEN THE TWO MUTATION LANES, ASSERTED ON THE
    REQUEST BODY rather than on the constant.

    ``LANE_PERMISSIONS`` is a dict a test could read back without proving the
    value ever reaches GitHub. This drives both handlers for real and reads
    what the client actually PUT ON THE WIRE -- so a refactor that computed
    the permission set somewhere else, or dropped it between the table and
    the request, fails here.

    The lanes were asymmetric until 2026-10-08: revoke omitted ``members`` and
    ``organization_administration`` because it never resolves a SAML identity.
    The live finding: the direct-collaborator walk it DOES run returns
    ``permissionSources: []`` without them, failing every revoke closed. Both
    lanes now hold ``BASELINE_READ_PERMISSIONS``; the revoke path still never
    resolves an identity (pinned on the source in tests/terraform).
    """
    from src.app_github_broker import grant_lambda_handler, revoke_lambda_handler
    from src.github_jit import broker as broker_module

    bodies = {}
    for name, handler, event, entitlements, expected in (
        (
            "grant",
            grant_lambda_handler,
            {"intent_id": INTENT_ID},
            FakeEntitlementStore(_operation()),
            _GRANT_PERMISSIONS,
        ),
        (
            "revoke",
            revoke_lambda_handler,
            {"entitlement_key": ENTITLEMENT_KEY},
            FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING)),
            _REVOKE_PERMISSIONS,
        ),
    ):
        broker_module.clear_token_cache()
        opener = FakeOpener(_repo_scoped_ok(expected))
        broker = _broker(rsa_key, opener=opener, authority=_grant_authority(), entitlements=entitlements)
        _install(monkeypatch, broker)
        assert handler(event, _Context())["outcome"] == "issued", name
        bodies[name] = opener.bodies[-1]["permissions"]

    assert bodies["grant"].get("members") == "read", (
        "the grant lane did not ask GitHub for members:read, so its SAML identity "
        "resolution would be denied -- and denied ambiguously (identity.py:88)"
    )
    assert (
        bodies["revoke"]
        == bodies["grant"]
        == {
            "administration": "write",
            "metadata": "read",
            "members": "read",
            "organization_administration": "read",
        }
    )


def test_only_the_grant_and_sync_lanes_carry_organization_administration_read(rsa_key, monkeypatch):
    """THE LIVE-PROVEN DISCRIMINATOR FOR THE SAML QUERY, ASSERTED ON THE WIRE.

        {metadata:read, administration:read, members:read}   -> FORBIDDEN
        + organization_administration:read                   -> OK
        members:read + organization_administration:read      -> OK
        organization_administration:read ALONE                -> OK

    ``members: read`` does NOT grant access to
    ``organization.samlIdentityProvider.externalIdentities``.
    ``organization_administration: read`` does. Both lanes that reach the
    SAML query (grant, via ``resolve_identity_fresh``; sync, via
    ``enumerate_identities``) must therefore hold it. Revoke holds it too since
    2026-10-08 (baseline walk), though it never reaches the query.
    """
    from src.app_github_broker import grant_lambda_handler, sync_lambda_handler
    from src.github_jit import broker as broker_module

    broker_module.clear_token_cache()
    sync_opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    sync_broker = _broker(rsa_key, opener=sync_opener)
    _install(monkeypatch, sync_broker)

    sync_result = sync_lambda_handler({"organization_id": ORG_ID}, _Context())
    assert sync_result["outcome"] == "issued", sync_result

    broker_module.clear_token_cache()
    grant_opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    grant_broker = _broker(
        rsa_key,
        opener=grant_opener,
        authority=_grant_authority(),
        entitlements=FakeEntitlementStore(_operation()),
    )
    _install(monkeypatch, grant_broker)
    grant_result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())
    assert grant_result["outcome"] == "issued", grant_result

    sync_requested = sync_opener.bodies[-1]["permissions"]
    grant_requested = grant_opener.bodies[-1]["permissions"]

    assert sync_requested.get("organization_administration") == "read", (
        "the sync lane did not ask for organization_administration:read -- its SAML "
        "identity enumeration would be FORBIDDEN on live GitHub (proven 2026-09-18)"
    )
    assert grant_requested.get("organization_administration") == "read", (
        "the grant lane did not ask for organization_administration:read -- grant.py "
        "calls resolve_identity_fresh, the SAME SAML query sync runs, so every grant "
        "would fail identically (proven 2026-09-18)"
    )


# ===========================================================================
# 7. THE RESPONSE IS VERIFIED, NOT TRUSTED
#
# GitHub silently DOWNGRADES permissions the App does not hold, and can
# return a wider `repositories` array. Every fixture below therefore
# DISAGREES with the request -- an echoing fake would make these vacuous.
# ===========================================================================


def test_a_silently_downgraded_permission_set_is_refused(rsa_key, monkeypatch):
    """The App lacks Administration write, so GitHub returns a token with
    ``administration: read``. Handing that back as a grant credential would
    produce a 403 mid-mutation and an ambiguous write."""
    downgraded = {"administration": "read", "metadata": "read"}
    opener = FakeOpener(_token_response(permissions=downgraded, repositories=[{"id": int(REPO_ID)}]))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "permissions_not_as_requested"
    assert "token" not in result


def test_a_token_scoped_to_more_repositories_than_requested_is_refused(rsa_key, monkeypatch):
    """A token good for a second repository is a token that can grant access
    to a repository nobody approved."""
    opener = FakeOpener(
        _token_response(
            permissions=_GRANT_PERMISSIONS,
            repositories=[{"id": int(REPO_ID)}, {"id": 424242, "name": "somebody-elses"}],
        )
    )
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "repository_scope_not_as_requested"


def test_a_token_response_with_no_expiry_is_refused(rsa_key, monkeypatch):
    """No ``expires_at`` means the cache cannot know when to stop serving
    it, and a credential of unknown lifetime is not short-lived."""
    body = {"token": TOKEN_SENTINEL, "permissions": _GRANT_PERMISSIONS, "repositories": [{"id": int(REPO_ID)}]}
    opener = FakeOpener(FakeResponse(201, json.dumps(body).encode("utf-8")))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "token_response_malformed"


def test_a_response_body_with_no_token_is_refused(rsa_key, monkeypatch):
    opener = FakeOpener(_token_response(token="", permissions=_GRANT_PERMISSIONS, repositories=[{"id": int(REPO_ID)}]))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "token_response_malformed"


def test_the_verification_fixtures_would_notice_an_echo(rsa_key, monkeypatch):
    """THE GUARD ON SECTION 7. Every test above scripts a response that
    disagrees with the request; this proves the AGREEING case is the one
    that succeeds, so the checks are discriminating rather than
    unconditionally refusing."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "issued"


# ===========================================================================
# 8. THE APP JWT -- verified with a REAL public key
# ===========================================================================


def test_the_app_jwt_is_rs256_signed_by_the_current_key_and_short_lived(rsa_key, monkeypatch):
    """A GENUINE CRYPTO ORACLE. The keypair is real, generated in-test, and
    the Authorization header's JWT is decoded with the PUBLIC half. A fake
    that merely recorded "some string was set" would not notice an unsigned
    token, the wrong algorithm, or the wrong issuer."""
    import jwt

    key, _ = rsa_key
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    header = opener.requests[-1].get_header("Authorization")
    assert header.startswith("Bearer ")
    token = header.removeprefix("Bearer ")

    assert jwt.get_unverified_header(token)["alg"] == "RS256"
    claims = _decode_with(token, key)
    assert claims["iss"] == "654321"
    # iat backdated for clock skew (GitHub rejects a future iat); exp within
    # GitHub's 10-minute hard ceiling and comfortably under it.
    assert claims["iat"] < int(NOW.timestamp())
    assert 0 < claims["exp"] - int(NOW.timestamp()) <= 600


def test_the_jwt_is_not_signed_by_the_retiring_key_when_current_works(rsa_key, monkeypatch):
    """Falsifiable pairing for the rotation test below: with both keys
    present and ``current`` working, the retiring key must NOT be the
    signer."""
    import jwt

    key, pem = rsa_key
    other_key, other_pem = _keypair()
    secrets = FakeSecretsClient(
        _secret_payload(pem, retiring_pem=other_pem, retire_after=(NOW + timedelta(days=3)).isoformat())
    )
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, secrets=secrets, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    grant_lambda_handler({"intent_id": INTENT_ID}, _Context())
    token = opener.requests[-1].get_header("Authorization").removeprefix("Bearer ")

    _decode_with(token, key)  # current: verifies
    with pytest.raises(jwt.InvalidSignatureError):
        _decode_with(token, other_key)  # retiring: must not be the signer


# ===========================================================================
# 9. ROTATION -- current plus retiring, for a BOUNDED transition only
# ===========================================================================


def test_the_retiring_key_is_used_when_the_current_one_is_rejected_inside_the_window(rsa_key, monkeypatch):
    """Rotation's whole purpose: the new key is uploaded to GitHub slightly
    after (or before) the secret is updated, so one of the two is briefly
    wrong. Inside the window, a 401 on ``current`` retries with
    ``retiring``."""
    import jwt

    _, pem = rsa_key
    retiring_key, retiring_pem = _keypair()
    secrets = FakeSecretsClient(
        _secret_payload(pem, retiring_pem=retiring_pem, retire_after=(NOW + timedelta(hours=6)).isoformat())
    )
    opener = FakeOpener(
        urllib.error.HTTPError("https://api.github.com/app/installations/9911/access_tokens", 401, "bad", {}, None),
        _repo_scoped_ok(_GRANT_PERMISSIONS),
    )
    broker = _broker(rsa_key, opener=opener, secrets=secrets, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "issued", result
    assert len(opener.requests) == 2, "exactly one retry, with the retiring key"
    second = opener.requests[1].get_header("Authorization").removeprefix("Bearer ")
    _decode_with(second, retiring_key)
    with pytest.raises(jwt.InvalidSignatureError):
        _decode_with(second, rsa_key[0])


def test_the_retiring_key_is_dead_after_its_window_even_when_current_fails(rsa_key, monkeypatch):
    """A BOUNDED transition is bounded by a durable timestamp, not by
    whoever remembers to clean up. Past ``retire_after`` the retiring key is
    not consulted AT ALL -- so the failure is a plain refusal and exactly
    ONE request went out."""
    _, pem = rsa_key
    _, retiring_pem = _keypair()
    secrets = FakeSecretsClient(
        _secret_payload(pem, retiring_pem=retiring_pem, retire_after=(NOW - timedelta(seconds=1)).isoformat())
    )
    opener = FakeOpener(
        urllib.error.HTTPError("https://api.github.com/app/installations/9911/access_tokens", 401, "bad", {}, None)
    )
    broker = _broker(rsa_key, opener=opener, secrets=secrets, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "app_authentication_rejected"
    assert len(opener.requests) == 1, "a retired key must not be tried"


def test_a_retiring_entry_with_no_retire_after_is_treated_as_already_retired(rsa_key, monkeypatch):
    """Fail closed: an entry with no bound is not an unbounded transition."""
    _, pem = rsa_key
    _, retiring_pem = _keypair()
    secrets = FakeSecretsClient(_secret_payload(pem, retiring_pem=retiring_pem, retire_after=None))
    opener = FakeOpener(
        urllib.error.HTTPError("https://api.github.com/app/installations/9911/access_tokens", 401, "bad", {}, None)
    )
    broker = _broker(rsa_key, opener=opener, secrets=secrets, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "app_authentication_rejected"
    assert len(opener.requests) == 1


def test_a_secret_with_no_current_key_refuses(rsa_key, monkeypatch):
    _, pem = rsa_key
    secrets = FakeSecretsClient({"retiring": {"pem": pem}})
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        secrets=secrets,
        authority=_grant_authority(),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["reason"] == "app_key_unavailable"


def test_a_non_401_failure_is_not_retried_with_the_retiring_key(rsa_key, monkeypatch):
    """A 500 is not an authentication problem; retrying with the other key
    would burn the reserve budget on a condition the other key cannot fix.
    And a token POST is a mutation-shaped request the client never retries."""
    _, pem = rsa_key
    _, retiring_pem = _keypair()
    secrets = FakeSecretsClient(
        _secret_payload(pem, retiring_pem=retiring_pem, retire_after=(NOW + timedelta(days=1)).isoformat())
    )
    opener = FakeOpener(
        urllib.error.HTTPError("https://api.github.com/app/installations/9911/access_tokens", 500, "boom", {}, None)
    )
    broker = _broker(rsa_key, opener=opener, secrets=secrets, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] == "token_mint_failed"
    assert len(opener.requests) == 1


def test_the_secret_is_read_by_the_configured_arn_only(rsa_key):
    """The ARN comes from configuration (an env var set by Terraform), never
    from an event. Asserted on what the client was ASKED for."""
    _, pem = rsa_key
    secrets = FakeSecretsClient(_secret_payload(pem))
    broker = _broker(
        rsa_key,
        opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
        secrets=secrets,
        authority=_grant_authority(),
    )

    from src.github_jit.broker import Lane

    broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert secrets.requests == [secrets.arn]


# ===========================================================================
# 10. THE CACHE EXPIRES EARLY, BY A DERIVED MARGIN
# ===========================================================================


def test_a_cached_token_is_reused_within_its_safe_window(rsa_key, monkeypatch):
    """Two mints, one HTTP request. Caching exists so a burst of workers does
    not exhaust the App's token-issuance budget."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    first = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())
    second = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert first["outcome"] == second["outcome"] == "issued"
    assert len(opener.requests) == 1, "the second mint must come from cache"


def test_the_cache_stops_serving_a_token_before_it_actually_expires(rsa_key):
    """EARLY EXPIRY, and the margin is DERIVED from config, not a literal.

    A token with 12 seconds left, handed to a worker whose own budget is 30,
    expires mid-operation -- and a mutation that fails on an expired
    credential AFTER the PUT went out is the ambiguous write this whole
    feature exists to avoid. So the margin is
    ``worker_timeout + github_http_timeout + clock_allowance``, computed from
    the same config object, which is why raising the worker timeout cannot
    silently reintroduce the hazard.

    The test asserts BOTH SIDES of the boundary with one shared margin
    expression, so a code change that dropped the margin to zero fails the
    second half and one that inflated it fails the first.
    """
    from src.github_jit.broker import Lane, early_expiry_margin_seconds

    config = _config()
    margin = early_expiry_margin_seconds(config)
    assert margin == config.worker_timeout_seconds + config.github_http_timeout_seconds + config.clock_allowance_seconds

    # A token expiring just OUTSIDE the margin: still safe to serve.
    safe_expiry = NOW + timedelta(seconds=margin + 5)
    opener = FakeOpener(
        _token_response(
            permissions=_GRANT_PERMISSIONS,
            repositories=[{"id": int(REPO_ID)}],
            expires_at=safe_expiry.isoformat(),
        )
    )
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    assert len(opener.requests) == 1

    # A SECOND broker (new worker invocation) whose clock has advanced past
    # the safe point -- the cached entry must be discarded, not served.
    later = NOW + timedelta(seconds=10)
    opener2 = FakeOpener(
        _token_response(
            permissions=_GRANT_PERMISSIONS,
            repositories=[{"id": int(REPO_ID)}],
            expires_at=safe_expiry.isoformat(),
        )
    )
    broker2 = _broker(rsa_key, opener=opener2, authority=_grant_authority(), now=later)
    broker2.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert len(opener2.requests) == 1, (
        "the cached token was within the early-expiry margin and must have been re-minted"
    )


def test_the_cache_key_separates_permission_sets(rsa_key):
    """A read-only sync token must never satisfy a grant lane's cache lookup.

    THIS TEST COVERS THE PERMISSIONS COMPONENT ONLY. The sync and grant
    scopes differ in BOTH permissions and repository scope, so the
    permissions component alone is enough to satisfy it -- which means this
    test says nothing about the repository component. The repository half is
    covered by
    ``test_the_cache_key_separates_two_repositories_in_the_SAME_lane``,
    which is the only test that can see it.

    (An earlier docstring here claimed the key "includes the permissions and
    the repository scope". That was an OVERCLAIM on a test that varied only
    permissions, and it is exactly how a later reader concludes the
    repository component is covered when nothing pins it. This feature has
    now caught stale or false justification comments four times.)
    """
    from src.github_jit.broker import Lane

    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    sync_broker = _broker(rsa_key, opener=opener)
    sync_broker.mint(lane=Lane.SYNC, organization_id=ORG_ID)

    opener2 = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    grant_broker = _broker(rsa_key, opener=opener2, authority=_grant_authority())
    grant_broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert len(opener2.requests) == 1, "the sync token must not have satisfied the grant lookup"


def test_the_cache_key_separates_two_repositories_in_the_SAME_lane(rsa_key):
    """THE CROSS-REPOSITORY LEAK, pinned. This is the one mutation that
    survived the entire original battery.

    Removing ``repository_ids`` from the cache key leaves every other test in
    this file passing, because nothing else varies the repository while
    holding the installation and the permissions fixed. What it costs is a
    credential leak WITHIN the grant lane: repository B's mint is served
    repository A's token, and that token is scoped to A -- so the worker
    would either fail confusingly against B, or, if A is a repository the
    requester was never approved for, hold a credential for it.

    Two grant mints, SAME installation, SAME permissions, DIFFERENT durable
    ``repository_id``. The second must issue its own HTTP request and receive
    its own repository's token.

    Note what makes this discriminating: both mints go through the same
    module-level cache (no ``clear_token_cache()`` between them), so a shared
    key really would serve the first token to the second caller.
    """
    import dataclasses

    from src.github_jit.broker import Lane

    repo_b = "778899"
    token_a, token_b = "ghs_TOKEN_FOR_REPO_A_00000000", "ghs_TOKEN_FOR_REPO_B_00000000"

    # Repository A.
    opener_a = FakeOpener(
        _token_response(
            token=token_a,
            permissions=_GRANT_PERMISSIONS,
            repositories=[{"id": int(REPO_ID)}],
        )
    )
    broker_a = _broker(rsa_key, opener=opener_a, authority=_grant_authority())
    issued_a = broker_a.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert issued_a.repository_ids == (int(REPO_ID),)
    assert issued_a.token == token_a
    assert len(opener_a.requests) == 1

    # Repository B: a DIFFERENT durable repository_id on the intent, and
    # deliberately NO cache clear -- same process, same installation, same
    # permissions. Only the repository differs.
    stored = _stored_intent()
    intent_b = dataclasses.replace(stored.intent, repository_id=repo_b)
    authority_b = _grant_authority(intent=dataclasses.replace(stored, intent=intent_b))
    opener_b = FakeOpener(
        _token_response(
            token=token_b,
            permissions=_GRANT_PERMISSIONS,
            repositories=[{"id": int(repo_b)}],
        )
    )
    # Repository B's own durable operation row, under ITS entitlement key.
    # Required because the store keys on the entitlement -- without it the
    # mint would refuse with ``no_operation`` and this test would "fail"
    # without ever reaching the cache, which is a failure for the wrong
    # reason and would prove nothing about the key.
    entitlement_key_b = f"{ORG_ID}/{repo_b}/{USER_ID}"
    entitlements_b = FakeEntitlementStore(_operation(entitlement_key=entitlement_key_b), key=entitlement_key_b)
    broker_b = _broker(rsa_key, opener=opener_b, authority=authority_b, entitlements=entitlements_b)
    issued_b = broker_b.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert len(opener_b.requests) == 1, (
        "repository B was served a CACHED token -- the cache key does not include "
        "the repository scope, which is a cross-repository credential leak inside "
        "the grant lane"
    )
    assert issued_b.repository_ids == (int(repo_b),), issued_b.repository_ids
    assert issued_b.token == token_b, "repository B received repository A's token"
    assert opener_b.bodies[-1]["repository_ids"] == [int(repo_b)]
    # And A's entry is still A's -- the two coexist rather than overwriting.
    assert issued_a.token != issued_b.token


def test_the_token_cache_is_process_local_and_never_durable():
    """No secret or token in durable intent, a queue body, or a table. The
    cache is a module-level dict; ``broker.py`` performs no write of any
    kind. Derived from the source: no store *write* method is called
    anywhere in the module."""
    import ast
    from pathlib import Path

    root = Path(__file__).parents[2] / "src"
    writes = {
        "put_item",
        "update_item",
        "transact_write_items",
        "batch_write_item",
        "delete_item",
        "save_evidence",
        "record_authorization",
        "append_audit_event",
        "begin_operation",
        "send_message",
        "send_message_batch",
        "put_secret_value",
        "create_secret",
    }
    for module in ("github_jit/broker.py", "app_github_broker.py"):
        tree = ast.parse((root / module).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in writes:
                pytest.fail(f"{module} calls {node.func.attr} -- the broker must never persist anything")


# ===========================================================================
# 11. INDEPENDENT GRANT / REVOKE BUDGETS
# ===========================================================================


def test_the_grant_lane_refuses_to_mint_when_the_api_reserve_is_exhausted(rsa_key, monkeypatch):
    """Spec section 3: "Reconciliation and credential issuance must remain
    available during grant overload... reserve a revocation budget in shared
    GitHub API/token issuance capacity."

    The reserve is expressed where it can actually be enforced: the grant
    lane declines when GitHub's own ``x-ratelimit-remaining`` has fallen to
    the floor, leaving that headroom for cleanup.
    """
    from src.github_jit.broker import REVOKE_RESERVE_REQUESTS

    exhausted = _repo_scoped_ok(_GRANT_PERMISSIONS)
    exhausted.headers = _Headers({"X-RateLimit-Remaining": str(REVOKE_RESERVE_REQUESTS - 1)})
    opener = FakeOpener(exhausted)
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    # The first mint succeeds (the reserve is observed FROM its response) and
    # the second is declined, because by then the broker has seen the floor.
    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "issued"
    from src.github_jit import broker as broker_module

    broker_module.clear_token_cache()
    second = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert second["outcome"] == "refused"
    assert second["reason"] == "api_reserve_exhausted"


def test_the_revoke_lane_mints_even_when_the_reserve_is_exhausted(rsa_key, monkeypatch):
    """THE OTHER HALF, and the one that matters: the reserve exists FOR
    cleanup, so cleanup is never the thing it turns away. A test that only
    checked the grant refusal would pass against a broker that refused
    both."""
    from src.github_jit.broker import REVOKE_RESERVE_REQUESTS

    exhausted = _repo_scoped_ok(_REVOKE_PERMISSIONS)
    exhausted.headers = _Headers({"X-RateLimit-Remaining": "0"})
    opener = FakeOpener(exhausted)
    broker = _broker(
        rsa_key,
        opener=opener,
        authority=_grant_authority(),
        entitlements=FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING)),
    )
    _install(monkeypatch, broker)

    from src.app_github_broker import revoke_lambda_handler
    from src.github_jit import broker as broker_module

    assert revoke_lambda_handler({"entitlement_key": ENTITLEMENT_KEY}, _Context())["outcome"] == "issued"
    broker_module.clear_token_cache()
    second = revoke_lambda_handler({"entitlement_key": ENTITLEMENT_KEY}, _Context())

    assert second["outcome"] == "issued", "the revocation reserve must never be spent on refusing revocations"
    assert REVOKE_RESERVE_REQUESTS > 0, "a zero reserve would make the grant-lane floor meaningless"


# ===========================================================================
# 11b. ONE APP PER ORGANIZATION
# ===========================================================================

PG_ORG_ID = "100000002"
PG_APP_ID = "777001"
PG_ARN = "arn:aws:secretsmanager:us-east-1:1:secret:gh-pg-key-Zz9"
PG_INSTALLATION_ID = "4444"
PG_ENTITLEMENT_KEY = f"{PG_ORG_ID}/{REPO_ID}/{USER_ID}"


class _MultiSecretsClient:
    """Several secrets by ARN, recording every SecretId asked for."""

    def __init__(self, payloads):
        self.payloads = payloads
        self.requests: list[str] = []

    def get_secret_value(self, *, SecretId):
        from botocore.exceptions import ClientError

        self.requests.append(SecretId)
        if SecretId not in self.payloads:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetSecretValue")
        return {"SecretString": json.dumps(self.payloads[SecretId])}


def _two_org_policy():
    return FakeKeyedPolicyStore(
        {
            f"github_installation#{ORG_ID}": {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
            f"github_installation#{PG_ORG_ID}": {"organization_id": PG_ORG_ID, "installation_id": PG_INSTALLATION_ID},
        }
    )


def _pg_grant_authority():
    import dataclasses

    stored = _stored_intent()
    intent = dataclasses.replace(stored, intent=dataclasses.replace(stored.intent, organization_id=PG_ORG_ID))
    return _grant_authority(intent=intent)


def test_each_org_mints_with_its_own_app_and_secret(rsa_key):
    from src.github_jit.broker import Lane
    from src.github_jit.org_config import GitHubApp

    key_a, pem_a = rsa_key
    key_b, pem_b = _keypair()
    secret_a = "arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
    secrets = _MultiSecretsClient({secret_a: _secret_payload(pem_a), PG_ARN: _secret_payload(pem_b)})
    apps = _apps(secret_a, extra={PG_ORG_ID: GitHubApp(PG_ORG_ID, PG_APP_ID, PG_ARN)})
    entitlements = FakeEntitlementStore(_operation(entitlement_key=PG_ENTITLEMENT_KEY), key=PG_ENTITLEMENT_KEY)

    def broker_for(authority, entitlements):
        opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
        return (
            _broker(
                rsa_key,
                opener=opener,
                secrets=secrets,
                apps=apps,
                authority=authority,
                entitlements=entitlements,
                policy=_two_org_policy(),
                organizations=_orgs(PG_ORG_ID),
            ),
            opener,
        )

    broker_b, opener_b = broker_for(_pg_grant_authority(), entitlements)
    broker_b.mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    token_b = opener_b.requests[-1].get_header("Authorization").removeprefix("Bearer ")
    assert _decode_with(token_b, key_b)["iss"] == PG_APP_ID
    assert opener_b.requests[-1].full_url.endswith(f"/app/installations/{PG_INSTALLATION_ID}/access_tokens")
    assert secrets.requests == [PG_ARN]

    secrets.requests.clear()
    broker_a, opener_a = broker_for(_grant_authority(), FakeEntitlementStore(_operation()))
    broker_a.mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    token_a = opener_a.requests[-1].get_header("Authorization").removeprefix("Bearer ")
    assert _decode_with(token_a, key_a)["iss"] == "654321"
    assert opener_a.requests[-1].full_url.endswith(f"/app/installations/{INSTALLATION_ID}/access_tokens")
    assert secrets.requests == [secret_a]


@pytest.mark.parametrize("lane", ["grant", "revoke", "sync"])
def test_an_org_without_an_app_refuses_organization_not_configured(rsa_key, lane):
    """PG is in the organization list and has an installation document, but no
    App: the broker must refuse, never fall back to another org's App."""
    from src.github_jit.broker import BrokerRefused, Lane

    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    secrets = _MultiSecretsClient({})
    kwargs: dict = {}
    state = OperationLifecycleState.GRANT_PENDING if lane == "grant" else OperationLifecycleState.REVOCATION_PENDING
    entitlements = FakeEntitlementStore(_operation(state, entitlement_key=PG_ENTITLEMENT_KEY), key=PG_ENTITLEMENT_KEY)
    if lane == "grant":
        kwargs = {"intent_id": INTENT_ID}
    elif lane == "revoke":
        kwargs = {"entitlement_key": PG_ENTITLEMENT_KEY}
    else:
        kwargs = {"organization_id": PG_ORG_ID}
    broker = _broker(
        rsa_key,
        opener=opener,
        secrets=secrets,
        apps=_apps(),
        authority=_pg_grant_authority(),
        entitlements=entitlements,
        policy=_two_org_policy(),
        organizations=_orgs(PG_ORG_ID),
    )

    with pytest.raises(BrokerRefused) as refused:
        broker.mint(lane=Lane(lane), **kwargs)

    assert refused.value.reason == "organization_not_configured"
    assert opener.requests == []
    assert secrets.requests == []


def test_one_installations_exhausted_reserve_does_not_refuse_another_orgs_grant(rsa_key, monkeypatch):
    from src.github_jit import broker as broker_module
    from src.github_jit.broker import BrokerRefused, Lane
    from src.github_jit.org_config import GitHubApp

    _, pem = rsa_key
    secret_a = "arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
    secrets = _MultiSecretsClient({secret_a: _secret_payload(pem), PG_ARN: _secret_payload(pem)})
    apps = _apps(secret_a, extra={PG_ORG_ID: GitHubApp(PG_ORG_ID, PG_APP_ID, PG_ARN)})
    monkeypatch.setattr(broker_module, "_LAST_RATE_LIMIT_REMAINING", {INSTALLATION_ID: 5})

    def broker_for(authority, entitlements):
        return _broker(
            rsa_key,
            opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)),
            secrets=secrets,
            apps=apps,
            authority=authority,
            entitlements=entitlements,
            policy=_two_org_policy(),
            organizations=_orgs(PG_ORG_ID),
        )

    entitlements_b = FakeEntitlementStore(_operation(entitlement_key=PG_ENTITLEMENT_KEY), key=PG_ENTITLEMENT_KEY)
    issued = broker_for(_pg_grant_authority(), entitlements_b).mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    assert issued.installation_id == PG_INSTALLATION_ID

    with pytest.raises(BrokerRefused) as refused:
        broker_for(_grant_authority(), FakeEntitlementStore(_operation())).mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    assert refused.value.reason == "api_reserve_exhausted"


@pytest.mark.parametrize(
    "event",
    [{}, {"organization_id": 10000001}, {"organization_id": None}, {"organization_id": "999"}, "not-a-dict"],
)
def test_the_sync_lane_mints_only_for_an_allow_listed_org_in_its_payload(rsa_key, monkeypatch, event):
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, policy=_two_org_policy())
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    result = sync_lambda_handler(event, _Context())

    assert result == {"outcome": "refused", "reason": "organization_not_configured"}
    assert opener.requests == []


def test_the_sync_lane_ignores_an_installation_id_in_its_payload(rsa_key, monkeypatch):
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, policy=_two_org_policy())
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    result = sync_lambda_handler({"organization_id": ORG_ID, "installation_id": "31337"}, _Context())

    assert result["outcome"] == "issued"
    assert result["installation_id"] == INSTALLATION_ID
    assert opener.requests[0].full_url.endswith(f"/app/installations/{INSTALLATION_ID}/access_tokens")


def test_the_reserve_observation_is_kept_per_installation(rsa_key, monkeypatch):
    from src.github_jit import broker as broker_module
    from src.github_jit.broker import Lane

    response = _repo_scoped_ok(_GRANT_PERMISSIONS)
    response.headers = _Headers({"X-RateLimit-Remaining": "4321"})
    broker = _broker(rsa_key, opener=FakeOpener(response), authority=_grant_authority())

    broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert broker_module._LAST_RATE_LIMIT_REMAINING == {INSTALLATION_ID: 4321}  # noqa: SLF001
    broker_module.clear_token_cache()
    assert broker_module._LAST_RATE_LIMIT_REMAINING == {INSTALLATION_ID: 4321}  # noqa: SLF001


# ===========================================================================
# 12. REDACTION -- the sentinel tests, written so they can FAIL
# ===========================================================================


def test_no_key_or_token_sentinel_reaches_any_log_record(rsa_key, monkeypatch, caplog):
    """THE REDACTION TEST, at Task 12's standard.

    The fake transport raises a REAL ``urllib.error.HTTPError`` whose URL
    EMBEDS the token sentinel. ``HTTPError.__str__`` includes that URL, so a
    careless ``str(exc)`` or ``exc_info=True`` anywhere on this path leaks
    the sentinel into caplog and this assertion catches it. Nothing here is
    pre-redacted, and there is no ``redact()`` helper under test.
    """
    caplog.set_level(logging.DEBUG)

    leaky_url = f"https://api.github.com/app/installations/9911/access_tokens?probe={TOKEN_SENTINEL}"
    opener = FakeOpener(urllib.error.HTTPError(leaky_url, 500, f"boom {KEY_SENTINEL}", {}, None))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    result = grant_lambda_handler({"intent_id": INTENT_ID}, _Context())

    assert result["outcome"] == "refused"
    for record in caplog.records:
        rendered = record.getMessage() + (record.exc_text or "")
        assert TOKEN_SENTINEL not in rendered, f"token leaked: {rendered}"
        assert KEY_SENTINEL not in rendered, f"key material leaked: {rendered}"
    assert TOKEN_SENTINEL not in json.dumps(result)
    assert KEY_SENTINEL not in json.dumps(result)


def test_the_leaky_url_sentinel_really_is_reachable_by_a_careless_log(rsa_key):
    """THE GUARD ON THE GUARD. Proves the test above is not passing because
    the sentinel was never anywhere near the code -- ``str(HTTPError)``
    really does contain it, so a single ``str(exc)`` would have leaked."""
    leaky_url = f"https://api.github.com/app/installations/9911/access_tokens?probe={TOKEN_SENTINEL}"
    error = urllib.error.HTTPError(leaky_url, 500, f"boom {KEY_SENTINEL}", {}, None)

    assert TOKEN_SENTINEL in error.url
    assert KEY_SENTINEL in str(error)


def test_a_successful_mint_does_not_log_the_token(rsa_key, monkeypatch, caplog):
    """The happy path is the one most likely to log "issued token X"."""
    caplog.set_level(logging.DEBUG)
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler

    assert grant_lambda_handler({"intent_id": INTENT_ID}, _Context())["outcome"] == "issued"
    for record in caplog.records:
        assert TOKEN_SENTINEL not in record.getMessage()
        assert KEY_SENTINEL not in record.getMessage()


def test_the_broker_repr_omits_the_secret_arn_and_the_key(rsa_key):
    """The client's explicit-``__repr__`` discipline, kept in the wrapper."""
    broker = _broker(rsa_key, opener=FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS)), authority=_grant_authority())

    assert KEY_SENTINEL not in repr(broker)
    assert ORG_ID in repr(broker)
    assert "654321" not in repr(broker)
    assert "secretsmanager" not in repr(broker)


# ===========================================================================
# 13. THE CLIENT SEAM -- one client per worker invocation
# ===========================================================================


def test_the_mint_goes_through_the_task_12_client_and_its_pinned_host(rsa_key, monkeypatch):
    """client.py is the ONLY code in this feature that talks to github.com.
    The broker adds no second network seam, so the mint inherits the pinned
    host, the byte caps, and redirect suppression."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.app_github_broker import grant_lambda_handler
    from src.github_jit.client import GITHUB_API_VERSION, GITHUB_REST_BASE

    grant_lambda_handler({"intent_id": INTENT_ID}, _Context())
    request = opener.requests[-1]

    assert request.full_url == f"{GITHUB_REST_BASE}/app/installations/{INSTALLATION_ID}/access_tokens"
    assert request.get_method() == "POST"
    assert request.get_header("X-github-api-version") == GITHUB_API_VERSION


def test_each_mint_builds_a_fresh_client_so_the_budget_is_not_inherited(rsa_key, monkeypatch):
    """Task 12's handoff rule: the transport anchors its deadline budget AT
    CONSTRUCTION, so a reused client silently inherits an expired budget. A
    broker that held one client would refuse every mint after the first
    worker_timeout elapsed -- with ``deadline_exhausted``, which reads like a
    GitHub problem."""
    opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
    broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
    _install(monkeypatch, broker)

    from src.github_jit.broker import Lane

    first = broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)
    from src.github_jit import broker as broker_module

    broker_module.clear_token_cache()
    # A LONG time later -- well past worker_timeout_seconds. A client
    # constructed once at broker construction would be past its deadline.
    broker._now = lambda: NOW + timedelta(seconds=600)
    second = broker.mint(lane=Lane.GRANT, intent_id=INTENT_ID)

    assert first.token == second.token == TOKEN_SENTINEL
    assert len(opener.requests) == 2


def test_the_broker_holds_no_kms_client_and_verifies_no_envelope():
    """The broker re-reads durable state; it does not verify signed
    envelopes, so it needs neither kms:Sign nor kms:Verify. Asserted on the
    source, because the IAM half of this claim is pinned in
    tests/terraform/test_github_jit.py and moto could not see it.

    DOCSTRINGS ARE STRIPPED before the check. Both modules *discuss* KMS at
    length -- explaining precisely why they do not use it -- and a naive
    substring scan would be satisfiable only by deleting that explanation,
    which is the trap ``test_no_github_table_configures_a_ttl_at_all`` names
    for the same reason. Comments are already gone after ``ast.parse``.
    """
    import ast
    from pathlib import Path

    for module in ("github_jit/broker.py", "app_github_broker.py"):
        tree = ast.parse((Path(__file__).parents[2] / "src" / module).read_text())
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if (
                isinstance(node, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
                and body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                node.body = body[1:] or [ast.Pass()]
        code = ast.unparse(tree)

        assert "kms" not in code.lower(), f"{module} must not reach KMS"
        assert "AuthorizationVerifier" not in code
        assert "consume_authorization" not in code
        # The guard on the guard: prove the stripped source is still the real
        # module and not an empty shell that would pass vacuously.
        assert "create_installation_access_token" in code or "_handle" in code


# ---------------------------------------------------------------------------
# Shared helpers used above
# ---------------------------------------------------------------------------

_GRANT_PERMISSIONS = {
    "administration": "write",
    "metadata": "read",
    "members": "read",
    "organization_administration": "read",
}
_REVOKE_PERMISSIONS = dict(_GRANT_PERMISSIONS)
_SYNC_PERMISSIONS = {
    "metadata": "read",
    "administration": "read",
    "members": "read",
    "organization_administration": "read",
}


class _Context:
    aws_request_id = "req-1"
    function_name = "cloud-access-bot-github-broker-grant"


def _grant_authority(*, intent=None, authorization=None):
    return FakeAuthorityStore(
        intent=intent if intent is not None else _stored_intent(),
        evidence={"authorization": authorization if authorization is not None else _live_authorization()},
    )


def _install(monkeypatch, broker):
    """Point the three handlers at this test's broker.

    This substitutes the FACTORY (``_build_broker``), not the function under
    test: ``_handle`` and every ``*_lambda_handler`` run for real, including
    the lane binding that is the point of this file. Patching ``_handle``
    itself would be the "patching the function under test" disease.
    """
    import src.app_github_broker as app

    monkeypatch.setattr(app, "_build_broker", lambda: broker)


def _decode_with(token: str, key):
    import jwt

    return jwt.decode(
        token,
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        algorithms=["RS256"],
        options={"verify_aud": False, "verify_exp": False},
    )


# ===========================================================================
# THE SCOPE/CALL-PATH RELATIONSHIP, PINNED ON THE IMPORT CLOSURE
#
# BLOCKER 2. ``Lane.GRANT`` shipped without ``members: read`` while
# ``grant.py`` calls ``resolve_identity_fresh`` -- an ORGANIZATION-level
# GraphQL read over ``samlIdentityProvider.externalIdentities`` that GitHub
# gates behind the organization Members permission. Every grant would have
# failed at the identity step, and (identity.py:88) a permission-denied
# ``samlIdentityProvider: null`` is INDISTINGUISHABLE from "SSO is not
# configured" -- so the first live failure would have read as an SSO
# misconfiguration rather than as the token-scope defect it is.
#
# WHAT IS PINNED HERE IS THE RELATIONSHIP, NOT THE VALUE. Asserting
# ``LANE_PERMISSIONS[Lane.GRANT] == {...members: read...}`` would pass again
# the moment a FOURTH caller of the SAML query appears on a lane that does
# not hold the scope -- which is precisely how this defect arrived. So the
# rule is derived from the source: reach the query => hold the scope.
# ===========================================================================


#: The query document's own definition site. Reaching THIS name, at THIS
#: module, is the terminal condition -- deliberately, rather than a
#: hand-maintained list of "functions that run the query", which would have to
#: be updated by the same future task the pin exists to catch.
_SAML_QUERY_MODULE = "src.github_jit.saml_query"
_SAML_QUERY_NAME = "SAML_IDENTITIES_QUERY"


def _reaches_saml_query(entry_module: str) -> bool:
    """Whether ``entry_module``'s transitive call surface EXECUTES the SAML
    external-identity document.

    Walks imports on the SOURCE rather than importing anything, so the result
    reflects what the deployed image would load and an AWS-dependent module
    still participates.

    TRANSITIVE ACROSS MODULES, unlike the single-module scan in the Task 18
    revoke pin: the grant handler does not name the query itself -- it imports
    ``grant.py``, which imports ``resolve_identity_fresh`` from
    ``identity.py``, which holds the document. A one-hop scan sees nothing and
    passes vacuously.

    TRANSITIVE *WITHIN* A MODULE TOO, which is the subtler half. Following an
    imported name only into that name's own definition body is not enough:
    ``app_github_sync`` imports ``sync_identities``, whose body calls
    ``enumerate_identities`` -- a SIBLING top-level function in the same
    module -- and only THAT reads the query. A one-level resolver reports
    sync as not reaching, which is wrong. So the names tracked in a module are
    closed transitively over its own top-level definitions before its imports
    are filtered. This is exactly the "fourth caller behind a wrapper" case
    the pin exists to catch.

    SYMBOL-GRANULAR, unlike a plain module closure: a module is followed only
    through the names imported from it, so a module reached solely for a
    dataclass does not propagate. ``revoke.py`` -> ``baseline.py`` imports the
    ``FreshIdentityResolution`` dataclass from ``identity.py``; importing a
    return type is not performing a read.
    """
    import ast
    from pathlib import Path

    root = Path(__file__).parents[2]

    def parse(module: str):
        path = root / (module.replace(".", "/") + ".py")
        return ast.parse(path.read_text()) if path.is_file() else None

    seen: set[tuple[str, str]] = set()
    pending: list[tuple[str, str]] = [(entry_module, "*")]

    while pending:
        module, wanted = pending.pop()
        if (module, wanted) in seen:
            continue
        seen.add((module, wanted))

        if module == _SAML_QUERY_MODULE and wanted in ("*", _SAML_QUERY_NAME):
            return True

        tree = parse(module)
        if tree is None:
            continue

        # "*" (an entry point, or a bare `import x`) means every name is live.
        # Otherwise track ``wanted`` plus everything it transitively references
        # among this module's OWN top-level definitions.
        live = None if wanted == "*" else _intra_module_closure(tree, wanted)
        if live is not None and not live:
            # The importer wanted a name this module does not define at top
            # level -- a submodule spelling; the dotted form was queued too.
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("src."):
                        pending.append((alias.name, "*"))
            elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src"):
                for alias in node.names:
                    if live is not None and (alias.asname or alias.name) not in live:
                        continue
                    # `from src.pkg import mod` -- alias names a submodule.
                    pending.append((f"{node.module}.{alias.name}", "*"))
                    # `from src.pkg.mod import name` -- alias names a symbol.
                    pending.append((node.module, alias.name))

    return False


def _intra_module_closure(tree, wanted: str) -> set[str]:
    """``wanted`` plus every name reachable from it through this module's own
    top-level definitions.

    Empty when the module defines no top-level ``wanted``, which tells the
    caller the name was a submodule spelling rather than a symbol.
    """
    import ast

    definitions: dict[str, set[str]] = {}
    for node in tree.body:
        names = None
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = node.name
        elif isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            names = targets[0] if len(targets) == 1 else None
        if names is None:
            continue
        definitions[names] = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {
            n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
        }

    if wanted not in definitions:
        return set()

    closure = {wanted}
    pending = [wanted]
    while pending:
        for referenced in definitions.get(pending.pop(), ()):
            if referenced not in closure:
                closure.add(referenced)
                if referenced in definitions:
                    pending.append(referenced)
    return closure


def _reaches_module(entry_module: str, target: str) -> bool:
    """Plain MODULE-granularity reachability, used only to prove that the
    symbol-granular walker's negative answers are discriminations rather
    than failures to arrive."""
    import ast
    from pathlib import Path

    root = Path(__file__).parents[2]
    seen: set[str] = set()
    pending = [entry_module]
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        path = root / (module.replace(".", "/") + ".py")
        if not path.is_file():
            continue
        seen.add(module)
        if module == target:
            return True
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                pending.extend(a.name for a in node.names if a.name.startswith("src."))
            elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src"):
                pending.append(node.module)
                pending.extend(f"{node.module}.{a.name}" for a in node.names)
    return False


def _names_in_definition(tree, wanted: str) -> set[str] | None:
    """Every identifier referenced inside ``wanted``'s top-level definition.

    Returns ``None`` when the module defines no such top-level name, which
    tells the walker this was a submodule spelling rather than a symbol.
    """
    import ast

    for node in tree.body:
        is_def = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) and node.name == wanted
        is_assign = isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == wanted for t in node.targets
        )
        if is_def or is_assign:
            return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {
                n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
            }
    return None


#: The deployed entry point behind each lane -- the root of the code that
#: each lane's TOKEN is actually used by. Named explicitly (rather than
#: derived) so a lane whose entry module is renamed fails loudly here.
_LANE_ENTRY_MODULES = {
    "grant": "src.app_github_grant",
    "revoke": "src.app_github_revoke",
    "sync": "src.app_github_sync",
}


def test_the_saml_reachability_walker_is_transitive_and_symbol_granular():
    """THE GUARD ON THE GUARD, and the reason it is a separate test.

    The relationship pin below is only as good as this walker. A walker that
    answered False for everything -- a typo in an entry module, a path that
    stops resolving -- would make the pin unfalsifiable, which is this
    build's single most recurrent vacuity shape. So the walker is proved
    against BOTH answers on real modules before it is trusted:

    * **Transitive.** ``app_github_grant`` reaches the query only through
      ``grant.py`` -> ``identity.resolve_identity_fresh``. A one-hop scan
      would answer False.
    * **Transitive WITHIN a module too.** ``app_github_sync`` imports
      ``sync_identities``, whose body calls the SIBLING top-level function
      ``enumerate_identities``, and only that one reads the query. A resolver
      that followed an imported name only into its own body -- as this
      walker's first version did -- reported sync as NOT reaching, which is
      wrong. That is the "fourth caller behind a wrapper" shape the pin
      exists to catch, so it is exercised here on a real path.
    * **Symbol-granular.** ``app_github_revoke`` DOES import ``identity`` at
      module level (``revoke.py`` -> ``baseline.py`` -> the
      ``FreshIdentityResolution`` dataclass), so a module-granularity closure
      answers True and would demand ``members:read`` on a lane that never
      runs the query. Importing a return type is not performing a read.

    THE MECHANISM THAT ACTUALLY EXCLUDES REVOKE, stated precisely because a
    mutation test proved the obvious answer wrong: it is the TERMINAL
    CONDITION -- ``(identity, <name>)`` only counts when ``<name>`` is one of
    ``_SAML_EXECUTING_SYMBOLS`` -- and NOT the ``names_used`` pruning, which
    is a traversal narrowing that happens to be redundant for revoke.
    Disabling the pruning alone still yields False. So the assertion below
    that carries the weight is the one on the terminal condition: revoke
    imports ``identity`` (proved) yet does not reach it (proved), and the
    only thing separating those two facts is WHICH NAME it imported.
    """
    assert _reaches_saml_query("src.app_github_grant"), (
        "the walker cannot see grant -> identity.resolve_identity_fresh, so the pin below is vacuous"
    )
    assert _reaches_saml_query("src.app_github_sync"), (
        "the walker cannot see sync -> sync_identities -> enumerate_identities -> the query: "
        "it is not following names through a module's own top-level definitions, so any future "
        "caller that reaches the query behind a wrapper would go unnoticed"
    )
    assert not _reaches_saml_query("src.app_github_revoke"), (
        "the walker counted revoke's dataclass import of FreshIdentityResolution as executing the "
        "query -- module granularity, not symbol granularity"
    )
    # The dataclass import that makes the negative case meaningful is really
    # there; if it disappears, "revoke does not reach the query" stops being
    # a discrimination and becomes a triviality.
    from pathlib import Path

    baseline = (Path(__file__).parents[2] / "src" / "github_jit" / "baseline.py").read_text()
    assert "from src.github_jit.identity import FreshIdentityResolution" in baseline

    # AND THE MODULE IS GENUINELY IN REVOKE'S MODULE CLOSURE -- so the False
    # above is the terminal condition discriminating on the NAME, not the
    # walker simply failing to get there. Without this, a walker that never
    # reached identity.py at all would satisfy the negative case for the
    # wrong reason (this build's "red for the wrong reason" shape).
    assert _reaches_module("src.app_github_revoke", "src.github_jit.identity"), (
        "revoke's module closure no longer contains identity.py, so the symbol-granularity "
        "claim is no longer being exercised by this test"
    )
    # The discrimination itself: the SAME module, reached for an executing
    # name instead of a dataclass, does count.
    assert _reaches_saml_query("src.github_jit.grant")
    assert not _reaches_saml_query("src.github_jit.baseline")


def test_any_lane_reaching_the_saml_query_must_hold_members_read():
    """REACH THE QUERY => HOLD ``members: read``. The durable form of Blocker 2.

    This test still holds a true, separate fact worth keeping pinned: every
    lane that reaches the SAML query also holds ``members: read`` in
    practice (sync has always needed it for organization membership
    enumeration; grant picked it up alongside org-admin read). Losing that
    scope entirely is still worth catching even though it is not, by itself,
    what makes the query succeed.

    Asserted as an implication over ALL THREE lanes rather than as a literal
    dict, so a future task that routes the SAML query onto another lane fails
    HERE -- at the scope -- instead of in production behind identity.py:88's
    "SSO is not configured" ambiguity. A test asserting only the dict
    contents would pass again the moment a fourth caller appeared, which is
    exactly how this defect arrived.

    BOTH GRANT AND SYNC REACH IT. Sync enumerates the organization's SAML
    identities as its whole purpose (``sync_identities``), which is why it
    has always held the scope; grant resolves ONE identity before it writes,
    which is what was missing. Two different reasons, one rule.

    NOTE THE DIRECTION. Only ``reaches => holds`` is asserted, never the
    converse -- a lane may legitimately hold ``members: read`` for a reason
    unrelated to this document. Revoke's *absence* of the scope is a
    separate, deliberate decision pinned by Task 18's
    ``test_the_revoke_path_never_reaches_the_saml_identity_enumeration``.

    NO MOCKED TEST CAN PROVE THE SCOPE ACTUALLY WORKS -- eleven defects in
    this build came from moto authorizing everything. This proves the request
    we build is self-consistent with the code path we run. That the real App
    installation honours it IS NOW A LIVE-PROVEN FACT for
    ``organization_administration: read`` (2026-09-18, four-scope probe,
    installation 820000001); ``docs/github-jit-release-evidence.md`` gate 12
    should be read alongside this update.
    """
    from pathlib import Path

    from src.github_jit.broker import LANE_PERMISSIONS, Lane

    # A renamed or moved entry module would make the walker answer False in
    # silence, and this pin would then hold vacuously for that lane. The
    # comment on _LANE_ENTRY_MODULES promises this fails loudly; assert it.
    root = Path(__file__).parents[2]
    for lane_value, entry in _LANE_ENTRY_MODULES.items():
        assert (root / (entry.replace(".", "/") + ".py")).is_file(), (
            f"the {lane_value} lane's entry module {entry} does not exist -- the reachability "
            "walk for that lane would silently answer False"
        )
    assert set(_LANE_ENTRY_MODULES) == {lane.value for lane in Lane}, (
        "a lane exists with no entry module mapped here, so its code path is never checked"
    )

    reaching = {lane for lane, entry in _LANE_ENTRY_MODULES.items() if _reaches_saml_query(entry)}

    # The implication would hold for free if NO lane reached the query.
    assert "grant" in reaching, (
        "no lane reaches the SAML identity query, so the rule below is vacuous -- "
        "either the walker broke or the grant path stopped resolving identities"
    )

    for lane_value in sorted(reaching):
        lane = Lane(lane_value)
        assert LANE_PERMISSIONS[lane].get("members") == "read", (
            f"the {lane_value} lane's code path executes the SAML identity query, an "
            "organization-level read GitHub gates behind Members -- but its token "
            f"requests {sorted(LANE_PERMISSIONS[lane].items())}. Every call would fail, "
            "and identity.py:88 documents that the failure is indistinguishable from "
            "'SSO is not configured'."
        )


def test_any_lane_reaching_the_saml_query_must_hold_organization_administration_read():
    """REACH THE QUERY => HOLD ``organization_administration: read``. THE
    LIVE-PROVEN DISCRIMINATOR, in the same relationship-pin shape as its
    ``members: read`` sibling above -- and now the one that actually
    predicts whether the call succeeds.

    2026-09-17/18: the identity lane failed 111+ consecutive live runs with

        errors=[type=FORBIDDEN path=organization.samlIdentityProvider] count=1
        GraphQL paginated walk stopped page_index=0 nodes_so_far=0 reason=graphql_errors

        {metadata:read, administration:read, members:read}   -> FORBIDDEN
        + organization_administration:read                   -> OK
        members:read + organization_administration:read      -> OK
        organization_administration:read ALONE                -> OK

    So the rule mirrors the one above, over the real discriminator: any lane
    whose import closure reaches the SAML query must hold
    ``organization_administration: read``, derived from source rather than
    a literal dict, for the same reason -- a future fourth caller must fail
    HERE, at the scope, not in production behind an ambiguous FORBIDDEN.
    """
    from src.github_jit.broker import LANE_PERMISSIONS, Lane

    reaching = {lane for lane, entry in _LANE_ENTRY_MODULES.items() if _reaches_saml_query(entry)}

    assert "grant" in reaching, (
        "no lane reaches the SAML identity query, so the rule below is vacuous -- "
        "either the walker broke or the grant path stopped resolving identities"
    )

    for lane_value in sorted(reaching):
        lane = Lane(lane_value)
        assert LANE_PERMISSIONS[lane].get("organization_administration") == "read", (
            f"the {lane_value} lane's code path executes the SAML identity query -- "
            f"but its token requests {sorted(LANE_PERMISSIONS[lane].items())}, missing "
            "organization_administration:read. Live evidence (2026-09-18) proved this is "
            "the scope GitHub actually gates organization.samlIdentityProvider behind; "
            "members:read alone yields FORBIDDEN on the first page, zero nodes."
        )


def test_the_revoke_lane_holds_exactly_the_baseline_read_set_plus_administration_write():
    """LIVE FINDING 2026-10-08: with ``{administration: write, metadata: read}``
    the GraphQL direct-collaborator walk returned the user's edge with
    ``permissionSources: []`` (HTTP 200, no errors), so every real revoke
    failed closed as ``pre_write_state_unknown``. The grant lane's four-scope
    set reads the same edge correctly. Which single scope suffices is
    UNVERIFIED -- narrowing needs a human-minted single-scope probe."""
    from src.github_jit.broker import BASELINE_READ_PERMISSIONS, LANE_PERMISSIONS, Lane

    assert LANE_PERMISSIONS[Lane.REVOKE] == {
        "administration": "write",
        "metadata": "read",
        "members": "read",
        "organization_administration": "read",
    }
    assert LANE_PERMISSIONS[Lane.REVOKE] == LANE_PERMISSIONS[Lane.GRANT]
    assert set(BASELINE_READ_PERMISSIONS.items()) <= set(LANE_PERMISSIONS[Lane.REVOKE].items())


def test_every_lane_that_reads_the_direct_baseline_holds_the_shared_baseline_read_set():
    """LIVE FINDING 2026-10-08: the direct-collaborator GraphQL walk
    (``observe_direct_baseline``) answers ``permissionSources: []`` -- which
    the baseline maps to UNKNOWN and every revoke fails closed on -- unless the
    token also holds ``members: read`` and ``organization_administration:
    read``. So any lane whose code CALLS ``observe_direct_baseline`` (directly
    or via ``capture_first_baseline``) must be built from the ONE shared
    ``BASELINE_READ_PERMISSIONS`` constant, so grant and revoke cannot drift
    apart again. Derived from the SOURCE, so a third caller fails HERE."""
    import ast
    from pathlib import Path

    from src.github_jit.broker import BASELINE_READ_PERMISSIONS, LANE_PERMISSIONS, Lane

    root = Path(__file__).parents[2]
    callees = {"observe_direct_baseline", "capture_first_baseline"}
    module_lane = {"src/github_jit/grant.py": Lane.GRANT, "src/github_jit/revoke.py": Lane.REVOKE}

    callers = set()
    for path in (root / "src").rglob("*.py"):
        rel = path.relative_to(root).as_posix()
        if rel == "src/github_jit/baseline.py":
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
                if name in callees:
                    callers.add(rel)
    assert callers == set(module_lane), (
        f"modules calling the direct-baseline walk are {sorted(callers)}; each must map to a lane "
        "built from BASELINE_READ_PERMISSIONS (update this pin only together with that)"
    )

    broker_tree = ast.parse((root / "src/github_jit/broker.py").read_text())
    lane_dict = next(
        node.value
        for node in ast.walk(broker_tree)
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "LANE_PERMISSIONS"
    )
    spread = {}
    for key, value in zip(lane_dict.keys, lane_dict.values):
        spread[key.attr] = any(
            k is None and isinstance(v, ast.Name) and v.id == "BASELINE_READ_PERMISSIONS"
            for k, v in zip(value.keys, value.values)
        )
    for lane in module_lane.values():
        assert spread[lane.name], f"LANE_PERMISSIONS[{lane}] is not built from **BASELINE_READ_PERMISSIONS"
        assert set(BASELINE_READ_PERMISSIONS.items()) <= set(LANE_PERMISSIONS[lane].items())


# ===========================================================================
# 12. THE INSTALLATION CAPABILITY LOOKUP (Task 2) -- sync-only, bounded,
#     never able to prevent a mint.
# ===========================================================================

#: The GET path the sync lane's fixtures resolve to: FakePolicyStore's
#: default installation id, NOT the design doc's live-probe installation
#: (820000001) -- that number belongs to the narrative in the docstrings
#: above, not to any fixture in this file.
_CAPABILITY_PATH = f"/app/installations/{INSTALLATION_ID}"


class _FakeMonotonic:
    """A controllable stand-in for ``time.monotonic``.

    Starts at an arbitrary nonzero epoch (1_000.0) deliberately -- a clock
    that started at 0 would make a bug that used a WALL-CLOCK-relative offset
    instead of this clock's own reading look identical to a correct one.
    ``advance()`` is called explicitly by test code (or by
    ``_AdvancingOpener`` below) to simulate time elapsing.
    """

    def __init__(self, *, start: float = 1_000.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class _AdvancingOpener:
    """Wraps a ``FakeOpener`` so that serving ONE SPECIFIC (method, exact
    path) request advances a ``_FakeMonotonic`` by a fixed amount -- used to
    simulate "the mint itself consumed wall-clock time" without needing a
    real sleep. Every other request passes through unaffected.

    Records ``(method, exact_path, timeout)`` for every request it forwards,
    so a test can assert on the ``timeout`` the opener actually received
    (F1's timeout-equals-computed-bound requirement) without also having to
    reach into the wrapped ``FakeOpener``.
    """

    def __init__(self, opener: FakeOpener, clock: _FakeMonotonic, *, advance_on: tuple[str, str], by: float):
        self._opener = opener
        self._clock = clock
        self._advance_on = advance_on
        self._by = by
        self.timeouts: list[tuple[str, str, float]] = []

    def __call__(self, request, timeout):
        method = request.get_method()
        path = urllib.parse.urlparse(request.full_url).path
        self.timeouts.append((method, path, timeout))
        if (method, path) == self._advance_on:
            self._clock.advance(self._by)
        return self._opener(request, timeout)

    @property
    def requests(self):
        return self._opener.requests


def _installation_response(permissions: dict | None, *, status: int = 200) -> FakeResponse:
    """A ``GET /app/installations/{id}`` response. No echo of anything the
    mint requested -- a distinct, independently-scripted fixture, per the
    file's own testing discipline at the top of this file."""
    body = {"id": int(INSTALLATION_ID)}
    if permissions is not None:
        body["permissions"] = permissions
    return FakeResponse(status, json.dumps(body).encode("utf-8"), {"Content-Type": "application/json"})


def _calls(opener: FakeOpener) -> list[tuple[str, str]]:
    """``(method, exact path)`` for every request the opener actually saw --
    matched exactly, never by substring, since the mint's own POST path
    (``/app/installations/{id}/access_tokens``) contains the GET lookup's
    path as a prefix."""
    out = []
    for request in opener.requests:
        path = urllib.parse.urlparse(request.full_url).path
        out.append((request.get_method(), path))
    return out


def _mint_sync(
    rsa_key,
    *,
    lookup_script,
    monotonic=None,
    mint_script=None,
    opener=None,
    remaining_invocation_seconds=None,
):
    """One sync-lane mint against a two-item script: the mint POST first,
    then the capability GET. Returns ``(issued, opener)``.

    ``opener`` lets a caller substitute an ``_AdvancingOpener`` wrapping the
    plain ``FakeOpener`` this helper would otherwise build, so a test can
    observe/control the clock as the mint's own HTTP call is served."""
    from src.github_jit.broker import CredentialBroker, Lane

    _, pem = rsa_key
    built_opener = (
        opener
        if opener is not None
        else FakeOpener(mint_script or _token_response(permissions=_SYNC_PERMISSIONS), lookup_script)
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=built_opener,
        now=lambda: NOW,
        monotonic=monotonic,
    )
    issued = broker.mint(
        lane=Lane.SYNC, organization_id=ORG_ID, remaining_invocation_seconds=remaining_invocation_seconds
    )
    return issued, built_opener


def test_the_sync_lane_envelope_reports_the_installations_own_grant(rsa_key):
    """The lane's minted scope and the installation's grant are DIFFERENT
    facts. Sync is minted ``administration: read`` by design; the
    installation holds ``write``. Reporting only the former is what emptied
    the picker.

    Drives the REAL ``get_installation`` through the fake opener's scripted
    GET response -- not a mocked ``get_installation`` -- so a broken
    parsing/plumbing path (wrong URL, wrong body key, wrong outcome
    handling) cannot pass this test. It does NOT by itself prove the broker
    and the lookup client share one clock, or that the bound formula is
    real rather than a much larger ceiling -- see
    ``test_the_lookup_timeout_equals_the_computed_bound`` for that (removing
    ``monotonic=self._monotonic`` from ``_new_capability_client`` makes that
    test's case 1 fail: with the fake clock unshared, the lookup client reads
    its absolute ``deadline`` against the REAL clock instead, which reads as
    already exhausted, so the lookup is skipped entirely -- no GET, no
    timeout recorded -- rather than observing either pinned value)."""
    granted = {"administration": "write", "metadata": "read"}
    issued, opener = _mint_sync(rsa_key, lookup_script=_installation_response(granted))

    assert issued.permissions["administration"] == "read", "the lane's own minted scope is unchanged"
    assert issued.installation_permissions == granted

    calls = _calls(opener)
    lookups = [c for c in calls if c == ("GET", _CAPABILITY_PATH)]
    assert lookups == [c for c in calls if c[0] == "GET"], calls
    assert len(lookups) == 1, calls


def test_the_invocation_deadline_is_anchored_at_mint_entry_not_at_lookup_time(rsa_key, caplog):
    """R8/F1: the invocation deadline must be computed ONCE, at ``mint()``
    entry, from ``remaining_invocation_seconds`` -- so time the MINT ITSELF
    spends (the access_tokens POST) counts against the lookup's budget too.

    Fails if the anchor were (wrongly) taken later, e.g. immediately before
    the lookup: ``remaining_invocation_seconds=10`` is ample at entry, but a
    fake clock that advances by 8s while the mint POST is being served
    leaves only 2s remaining by lookup time -- ``min(6, 2 - 3) = -1 <= 0``,
    so the lookup must be SKIPPED. An anchor taken at lookup time would see
    the full, un-advanced clock and would wrongly attempt the GET."""
    clock = _FakeMonotonic()
    mint_path = "/app/installations/9911/access_tokens"
    opener = _AdvancingOpener(
        FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})),
        clock,
        advance_on=("POST", mint_path),
        by=8.0,
    )
    with caplog.at_level(logging.WARNING):
        issued, opener = _mint_sync(
            rsa_key,
            lookup_script=_installation_response({"administration": "write"}),
            monotonic=clock,
            opener=opener,
            remaining_invocation_seconds=10.0,
        )

    assert issued.token, "the mint itself is unaffected by the lookup budget"
    assert issued.installation_permissions is None
    assert [c for c in _calls(opener) if c == ("GET", _CAPABILITY_PATH)] == [], (
        "the lookup ran despite the invocation deadline being exhausted by the mint itself"
    )
    assert "installation_capability_unavailable" in caplog.text
    assert "reason=insufficient_time" in caplog.text


def test_the_lookup_timeout_equals_the_computed_bound(rsa_key):
    """R7/F1: the ``timeout`` the opener receives on the lookup GET is
    ``min(github_http_timeout_seconds, deadline - client._monotonic())``
    (``GitHubApiClient.get_installation``'s own clamp), where ``deadline =
    broker._monotonic() + bound`` and
    ``bound = min(CAPABILITY_LOOKUP_SECONDS, remaining_now -
    CAPABILITY_RESPONSE_RESERVE_SECONDS)`` (the broker's own formula). This
    test pins the WHOLE chain end to end against a shared fake clock -- not
    a hardcoded constant -- with two cases on each side of the broker's own
    ``min``:

    Case 1 (generous remaining, 25s): ``bound = min(6, 25-3) = 6``, then
    the client's own ``min(github_http_timeout_seconds=5, 6) = 5`` -- so the
    CLIENT's config ceiling is what's actually observed on the wire, and a
    broker computing, say, ``bound=600`` (dropping ``CAPABILITY_LOOKUP_
    SECONDS`` entirely) would be indistinguishable from a correct one here --
    which is why Case 2 exists.

    Case 2 (tight remaining, 7s): ``bound = min(6, 7-3) = 4``, which is
    BELOW the client's 5s config ceiling, so the observed timeout (4.0) is
    the broker's own ``remaining_now - CAPABILITY_RESPONSE_RESERVE_SECONDS``
    term with nothing else able to produce that exact value -- this is the
    case that actually falsifies a wrong/dropped bound formula.

    THIS IS ALSO THE PIN for ``monotonic=self._monotonic`` in
    ``_new_capability_client`` being load-bearing, not decorative. Removing
    that keyword argument was re-proved (2026-09-23) to fail THIS test's
    case 1: with the fake clock unshared, the capability client's own
    ``_monotonic`` falls back to the real, unpatched ``time.monotonic()``.
    The broker still computes its absolute ``deadline`` on the FAKE clock
    (a small, near-epoch-zero value), so the client reads that deadline
    against the REAL clock (a large positive value on most processes) as
    already exhausted -- ``get_installation`` returns NOT_ATTEMPTED /
    ``deadline_exhausted`` without ever calling the opener, so no GET is
    recorded at all and ``lookup_timeouts == [5.0]`` fails against an
    empty list, not against a wrong value."""

    def _timeout_recording_opener(clock: _FakeMonotonic) -> _AdvancingOpener:
        # ``advance_on`` names a path nothing in this test ever requests, so
        # the clock never advances -- this wrapper is used purely for its
        # ``.timeouts`` recording, not to simulate elapsed mint time.
        return _AdvancingOpener(
            FakeOpener(
                _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
            ),
            clock,
            advance_on=("GET", "/no/such/path"),
            by=0.0,
        )

    clock1 = _FakeMonotonic()
    _, opener = _mint_sync(
        rsa_key,
        lookup_script=_installation_response({"administration": "write"}),
        monotonic=clock1,
        opener=_timeout_recording_opener(clock1),
        remaining_invocation_seconds=25.0,
    )
    lookup_timeouts = [t for m, p, t in opener.timeouts if (m, p) == ("GET", _CAPABILITY_PATH)]
    assert lookup_timeouts == [5.0], (
        f"expected the client's own 5s config ceiling with 25s remaining, got {lookup_timeouts}"
    )

    # THE TOKEN CACHE, cleared here deliberately: both cases mint the SAME
    # cache key (installation, no repository scope, identical sync
    # permissions), so without this the second `mint()` would silently
    # return case 1's cached token -- no new HTTP calls at all, and
    # `lookup_timeouts2` would be `[]` rather than falsifying anything.
    from src.github_jit import broker as broker_module

    broker_module.clear_token_cache()

    clock2 = _FakeMonotonic()
    _, opener2 = _mint_sync(
        rsa_key,
        lookup_script=_installation_response({"administration": "write"}),
        monotonic=clock2,
        opener=_timeout_recording_opener(clock2),
        remaining_invocation_seconds=7.0,
    )
    lookup_timeouts2 = [t for m, p, t in opener2.timeouts if (m, p) == ("GET", _CAPABILITY_PATH)]
    assert lookup_timeouts2 == [4.0], (
        f"expected the broker's own bound (min(6, 7-3)=4, below the 5s client ceiling) to be observed "
        f"unclamped, got {lookup_timeouts2} -- this is the value that only the broker's formula can produce"
    )


@pytest.mark.parametrize("lane", ["grant", "revoke"])
def test_a_mutation_lane_mint_never_performs_the_lookup(rsa_key, lane):
    """Grant and revoke read their OWN minted permissions, so a lookup there
    spends budget and adds a failure surface on the lanes that actually
    execute writes, for a field nothing reads.

    MATCHED ON METHOD AND EXACT PATH, never a substring: the mint itself
    POSTs to ``/app/installations/{id}/access_tokens``, so
    ``"app/installations" in url`` is true for the mint too and would make
    this assertion pass or fail for the wrong reason."""
    from src.github_jit.broker import CredentialBroker, Lane

    _, pem = rsa_key
    lane_enum = Lane(lane)
    if lane_enum is Lane.GRANT:
        opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
        authority = _grant_authority()
        entitlements = FakeEntitlementStore(_operation())
        kwargs = {"intent_id": INTENT_ID}
    else:
        opener = FakeOpener(_repo_scoped_ok(_REVOKE_PERMISSIONS))
        authority = FakeAuthorityStore(intent=_stored_intent())
        entitlements = FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING))
        kwargs = {"entitlement_key": ENTITLEMENT_KEY}

    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=authority,
        entitlement_store=entitlements,
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
    )
    issued = broker.mint(lane=lane_enum, **kwargs)

    assert issued.installation_permissions is None
    calls = _calls(opener)
    lookups = [c for c in calls if c[0] == "GET" and c[1] == _CAPABILITY_PATH]
    assert lookups == [], f"the lookup ran on {lane}: {calls}"
    mints = [c for c in calls if c[0] == "POST" and c[1].endswith("/access_tokens")]
    assert len(mints) == 1, "the mint itself still happened exactly once"


def test_a_failed_lookup_still_issues_the_token(rsa_key):
    """The mint is what the sync lane needs; the capability is a convenience
    for the picker. A capability failure must never cost a token -- a broker
    refusal returns before catalog AND identity publish."""
    issued, _ = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=500))

    assert issued.token, "a token was still issued"
    assert issued.installation_permissions is None


def test_the_lookup_is_not_retried_in_process(rsa_key):
    """Retrying inside a call that must not delay the response is the wrong
    layer. The next sync retries -- five minutes, not five seconds."""
    _, opener = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=500))

    calls = _calls(opener)
    lookups = [c for c in calls if c == ("GET", _CAPABILITY_PATH)]
    assert len(lookups) == 1, f"retried: {calls}"


def test_a_structured_lookup_failure_logs_outcome_reason_and_status(rsa_key, caplog):
    """Most failures arrive as an ApiResult with NO exception, so
    exception-class-only logging would leave the common case with no
    diagnostic at all. A plain 403 with no rate-limit signal classifies as
    CallOutcome.REJECTED/"forbidden" (client.py's _DEFINITE_REJECTION_REASONS),
    which is why this test scripts 403, not 500."""
    with caplog.at_level(logging.WARNING):
        issued, _ = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=403))

    assert issued.installation_permissions is None
    assert "github_jit.broker.installation_capability_unavailable" in caplog.text
    assert "status=403" in caplog.text
    assert "reason=forbidden" in caplog.text


def test_a_raised_lookup_failure_logs_the_exception_class_only(rsa_key, monkeypatch, caplog):
    """``GitHubApiClient._attempt`` catches every transport exception itself
    and turns it into a structured UNKNOWN result -- so a raised exception
    reaching the broker's own try/except can only come from a defect in the
    lookup call itself, not from the opener. Patched at that seam
    (``get_installation``), not the opener, for that reason; every other
    test in this section drives the real method."""
    from src.github_jit.client import GitHubApiClient

    def _raise(self, *, installation_id, deadline):
        raise RuntimeError("secret-bearing text")

    monkeypatch.setattr(GitHubApiClient, "get_installation", _raise)

    with caplog.at_level(logging.WARNING):
        issued, _ = _mint_sync(rsa_key, lookup_script=_installation_response({"administration": "write"}))

    assert issued.token, "the mint still succeeded"
    assert issued.installation_permissions is None
    assert "RuntimeError" in caplog.text
    assert "secret-bearing text" not in caplog.text


def test_neither_credential_appears_in_a_log_or_a_repr(rsa_key, caplog):
    """The minted token BELONGS in the envelope's token field -- that is the
    envelope's purpose. It does NOT belong in a log or a repr, and the App
    JWT must never leave the broker at all."""
    with caplog.at_level(logging.DEBUG):
        issued, _ = _mint_sync(rsa_key, lookup_script=_installation_response({"administration": "write"}))

    assert issued.token, "the token IS delivered in the envelope"
    assert issued.token not in caplog.text
    assert issued.token not in repr(issued)
    assert "-----BEGIN" not in caplog.text and "eyJ" not in caplog.text, "no App JWT or PEM anywhere"

    # M4: the explicit __repr__ was updated DELIBERATELY to surface
    # installation_permissions (not a credential -- see IssuedToken's own
    # field docstring) while the token stays out.
    assert "installation_permissions={'administration': 'write'}" in repr(issued)


# ===========================================================================
# 11. CACHE A KNOWN CAPABILITY, NEVER AN UNKNOWN ONE (Task 3)
# ===========================================================================


def test_a_cache_hit_returns_the_same_capability_the_mint_resolved(rsa_key):
    """The cache returns EARLY, before minting (broker.py's ``_issue``). A
    capability resolved only on the mint path would appear on a cold start
    and vanish on every warm one -- a picker that fills and empties with
    Lambda warmth.

    Deliberately NO ``clear_token_cache()`` between the two mints: the
    second call's opener is scripted to fail the lookup (and would fail the
    whole mint if its POST script were exhausted past one entry), so a
    second HTTP round-trip of any kind would blow up this test rather than
    quietly recompute the same answer."""
    granted = {"administration": "write"}
    first, _ = _mint_sync(rsa_key, lookup_script=_installation_response(granted))

    second, opener2 = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=503))
    assert _calls(opener2) == [], "a cache hit must return before any HTTP call, including the lookup"
    assert second.installation_permissions == first.installation_permissions == granted


def test_a_sync_token_whose_capability_is_unknown_is_not_cached(rsa_key):
    """Review Focus 2. GitHub tokens live ONE HOUR; sync runs every five
    minutes. Caching None would strand the picker empty for ~12 consecutive
    sweeps after one transient failure -- and the symptom, no_writable_rows,
    is indistinguishable from the bug this project fixed."""
    issued, _ = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=503))
    assert issued.installation_permissions is None

    granted = {"administration": "write"}
    second, opener2 = _mint_sync(rsa_key, lookup_script=_installation_response(granted))
    assert second.installation_permissions == granted, "the next mint retried and recovered"
    mints = [c for c in _calls(opener2) if c[0] == "POST" and c[1].endswith("/access_tokens")]
    assert mints, "a fresh mint happened, so the unknown-capability token was not served from cache"


@pytest.mark.parametrize("lane", ["grant", "revoke"])
def test_a_mutation_lane_token_is_still_cached_despite_a_None_capability(rsa_key, lane):
    """THE TRAP IN THIS TASK. ``installation_permissions`` is None on grant
    and revoke BY DESIGN -- neither lane performs the lookup. A bare
    ``is not None`` cache condition would stop caching both lanes that
    execute writes -- an extra mint on every grant and every revoke, on the
    hot path, for a field they never read."""
    from src.github_jit.broker import Lane

    lane_enum = Lane(lane)
    if lane_enum is Lane.GRANT:
        opener = FakeOpener(_repo_scoped_ok(_GRANT_PERMISSIONS))
        broker = _broker(rsa_key, opener=opener, authority=_grant_authority())
        kwargs = {"intent_id": INTENT_ID}
    else:
        opener = FakeOpener(_repo_scoped_ok(_REVOKE_PERMISSIONS))
        broker = _broker(
            rsa_key,
            opener=opener,
            authority=FakeAuthorityStore(intent=_stored_intent()),
            entitlements=FakeEntitlementStore(_operation(OperationLifecycleState.REVOCATION_PENDING)),
        )
        kwargs = {"entitlement_key": ENTITLEMENT_KEY}

    first = broker.mint(lane=lane_enum, **kwargs)
    assert first.installation_permissions is None

    # Deliberately NO clear_token_cache(): the opener's script has only one
    # entry, so a second mint attempt would replay it (harmless here) --
    # what actually falsifies an unconditional-`is not None` regression is
    # the request COUNT below, not a second distinct response.
    broker.mint(lane=lane_enum, **kwargs)

    mints = [c for c in _calls(opener) if c[0] == "POST" and c[1].endswith("/access_tokens")]
    assert len(mints) == 1, f"{lane} re-minted instead of serving its cached token: {_calls(opener)}"


@pytest.mark.parametrize("capability", [{}, {"administration": "read"}])
def test_a_KNOWN_but_insufficient_capability_is_still_cached(rsa_key, capability):
    """Known-and-insufficient is a determined answer, not an unknown one. It
    caches like any other known value; the fail-closed decision belongs
    downstream in the predicate, not in the cache policy."""
    first, _ = _mint_sync(rsa_key, lookup_script=_installation_response(capability))
    assert first.installation_permissions == capability

    second, opener2 = _mint_sync(rsa_key, lookup_script=_installation_response(None, status=503))
    assert _calls(opener2) == [], "a known (even insufficient) capability should have been served from cache"
    assert second.installation_permissions == capability


def test_the_handler_returns_the_token_after_the_lookup_exhausts_its_bound(rsa_key, monkeypatch):
    """Asserted at the HANDLER, not the mint. The mint has ALREADY succeeded
    when the lookup runs, so 'the mint still ran' proves nothing about what
    the caller receives. What matters is that the broker still RETURNS the
    envelope after the invocation's bound is genuinely exhausted BY THE TIME
    THE LOOKUP WOULD RUN.

    F2 fix: an earlier version of this test scripted a ``TimeoutError`` from
    the opener, which ``GitHubApiClient._attempt`` catches itself and turns
    into ``CallOutcome.UNKNOWN/transport_failure`` (a normal, ATTEMPTED
    failure) -- that is a TRANSPORT failure test
    (``test_a_raised_lookup_failure_logs_the_exception_class_only`` already
    covers the analogous raised-exception shape at the client-method seam),
    not an exhausted-bound test. Genuine exhaustion is
    ``get_installation`` returning ``NOT_ATTEMPTED``/``deadline_exhausted``
    WITHOUT EVER TOUCHING THE OPENER -- achieved here via the SAME
    controllable-clock mechanism as
    ``test_the_invocation_deadline_is_anchored_at_mint_entry_not_at_lookup_time``:
    a context reporting a GENEROUS remaining time (30s, more than
    ``CAPABILITY_LOOKUP_SECONDS`` alone would need), but a fake clock that
    advances by 27s while the mint POST is served -- leaving only 3s by
    lookup time, below ``CAPABILITY_RESPONSE_RESERVE_SECONDS`` (3s), so
    ``bound <= 0`` and the lookup is skipped entirely, never reaching the
    opener at all."""
    from src.github_jit.broker import CredentialBroker

    _, pem = rsa_key
    clock = _FakeMonotonic()
    mint_path = "/app/installations/9911/access_tokens"
    opener = _AdvancingOpener(
        FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})),
        clock,
        advance_on=("POST", mint_path),
        by=27.0,
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
        monotonic=clock,
    )
    _install(monkeypatch, broker)

    class _GenerousContext(_Context):
        @staticmethod
        def get_remaining_time_in_millis():
            return 30_000

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _GenerousContext())

    assert envelope["outcome"] == "issued"
    assert envelope["token"], "the credential still reached the caller"
    assert envelope["installation_permissions"] is None
    assert [c for c in _calls(opener) if c == ("GET", _CAPABILITY_PATH)] == [], (
        "the bound was genuinely exhausted by the time the lookup would run -- it must never touch the "
        "opener at all, matching GitHubApiClient.get_installation's NOT_ATTEMPTED/deadline_exhausted path"
    )


def test_the_lookup_is_SKIPPED_when_minting_already_consumed_the_invocation(rsa_key, monkeypatch):
    """A fresh client resets its own budget; it does NOT extend the 30s
    Lambda. If minting burned most of the invocation, enrichment must not be
    attempted at all -- an unenriched token beats a timed-out invocation
    that returns nothing."""
    from src.github_jit.broker import CredentialBroker, Lane

    _, pem = rsa_key
    # A script long enough that, if the lookup were (wrongly) attempted, it
    # would find a second entry rather than replaying the mint response.
    opener = FakeOpener(
        _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
    )
    issued = broker.mint(lane=Lane.SYNC, organization_id=ORG_ID, remaining_invocation_seconds=2)

    assert issued.token
    assert issued.installation_permissions is None
    calls = _calls(opener)
    assert [c for c in calls if c == ("GET", _CAPABILITY_PATH)] == [], calls


def test_the_lookup_is_skipped_at_the_handler_seam_too(rsa_key, monkeypatch):
    """Pins R8's handler-level wiring: a context reporting little remaining
    time causes the handler to pass a small ``remaining_invocation_seconds``
    into ``mint``, which alone is what causes the skip."""
    from src.github_jit.broker import CredentialBroker

    _, pem = rsa_key
    opener = FakeOpener(
        _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
    )
    _install(monkeypatch, broker)

    class _ShortContext(_Context):
        @staticmethod
        def get_remaining_time_in_millis():
            return 2000

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _ShortContext())

    assert envelope["outcome"] == "issued" and envelope["token"]
    assert envelope["installation_permissions"] is None
    calls = _calls(opener)
    assert [c for c in calls if c == ("GET", _CAPABILITY_PATH)] == [], calls


def test_the_remaining_time_getter_is_read_after_build_broker_not_before(rsa_key, monkeypatch):
    """M1: ``_build_broker()`` does the cold-start work (function-local boto3
    import, Secrets Manager client, DynamoDB stores) -- 0.5-2s that is part
    of THIS invocation's remaining time. Reading
    ``context.get_remaining_time_in_millis()`` before that call would anchor
    ``remaining_invocation_seconds`` too early, overstating what is actually
    left once the factory has run.

    Pins the ORDERING directly: records "build" when the (patched)
    ``_build_broker`` runs and "getter" when the context's getter is called,
    and asserts build happened first. A regression that moved the getter
    read back above ``_build_broker()`` would flip this order and fail here,
    even though every other seam test in this file (which use non-time-
    consuming fakes) would stay green."""
    from src.github_jit.broker import CredentialBroker

    _, pem = rsa_key
    opener = FakeOpener(
        _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
    )

    events: list[str] = []

    import src.app_github_broker as app

    def _recording_build_broker():
        events.append("build")
        return broker

    monkeypatch.setattr(app, "_build_broker", _recording_build_broker)

    class _RecordingContext(_Context):
        @staticmethod
        def get_remaining_time_in_millis():
            events.append("getter")
            return 30_000

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _RecordingContext())

    assert envelope["outcome"] == "issued"
    assert events == ["build", "getter"], (
        "the remaining-time getter must be read AFTER _build_broker(), so its cold-start cost is "
        "counted against the invocation deadline mint() anchors"
    )


def _raising_getter():
    raise RuntimeError("get_remaining_time_in_millis blew up")


@pytest.mark.parametrize(
    "get_remaining_time_in_millis",
    [
        staticmethod(_raising_getter),
        staticmethod(lambda: "abc"),
        staticmethod(lambda: None),
        staticmethod(lambda: float("nan")),
    ],
    ids=["raises", "non_numeric_string", "returns_none", "nan"],
)
def test_an_untrustworthy_remaining_time_getter_falls_back_like_absence(
    rsa_key, monkeypatch, get_remaining_time_in_millis
):
    """F3 (independent security review): ``context.get_remaining_time_in_
    millis()`` is UNTRUSTED input at TWO layers -- the handler
    (``app_github_broker.py``) that calls it, and ``mint()``'s own
    ``_validated_remaining_seconds`` one layer down. Neither may crash, and
    neither may read a raising/non-numeric/NaN/None return as "no time
    left" (which would wrongly SKIP the lookup) -- both must fall back
    EXACTLY like absence, i.e. ``config.worker_timeout_seconds`` (30s, ample
    for the lookup to actually run and succeed here).

    Four cases: a getter that raises, one returning a non-numeric string,
    one returning ``None`` outright, and one returning ``NaN`` (a `float`
    that fails every ordinary comparison). Each must still produce an
    ISSUED envelope with a token AND -- the stronger, more specific
    assertion -- a POPULATED ``installation_permissions``, proving the
    fallback path actually ran the lookup rather than silently skipping it
    (skipping would ALSO leave ``installation_permissions`` at ``None``,
    which is why asserting mere issuance would not distinguish "fell back
    correctly" from "silently treated garbage as zero time left")."""
    from src.github_jit.broker import CredentialBroker

    _, pem = rsa_key
    opener = FakeOpener(
        _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
    )
    broker = CredentialBroker(
        config=_config(),
        organizations=_orgs(),
        apps=_apps(),
        secrets_client=FakeSecretsClient(
            _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
        ),
        authority_store=FakeAuthorityStore(intent=_stored_intent()),
        entitlement_store=FakeEntitlementStore(_operation()),
        policy_store=FakePolicyStore(),
        opener=opener,
        now=lambda: NOW,
    )
    _install(monkeypatch, broker)

    class _UntrustworthyContext(_Context):
        pass

    _UntrustworthyContext.get_remaining_time_in_millis = get_remaining_time_in_millis

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _UntrustworthyContext())

    assert envelope["outcome"] == "issued", envelope
    assert envelope["token"], "a raising/garbage getter must never crash the handler or refuse the mint"
    assert envelope["installation_permissions"] == {"administration": "write"}, (
        "expected the fallback (worker_timeout_seconds) to give the lookup ample time to actually run and "
        f"succeed -- got {envelope['installation_permissions']!r}, which means the untrustworthy value was "
        "read as 'no time left' (wrongly skipping) rather than as absence (correctly falling back)"
    )


def test_mint_itself_rejects_an_untrustworthy_remaining_invocation_seconds(rsa_key):
    """F3, one layer down from the handler: ``mint()`` is a public method a
    caller could invoke directly (not only through ``_handle``), so its own
    ``remaining_invocation_seconds`` parameter must independently reject a
    non-numeric/NaN/negative/boolean value rather than trusting the handler
    to have already sanitised it. ``bool`` is explicitly covered because
    ``bool`` is an ``int`` subclass in Python -- ``isinstance(True, int)``
    is ``True`` -- so a naive numeric check would silently accept it."""
    from src.github_jit.broker import CredentialBroker, Lane

    _, pem = rsa_key
    for garbage in ("abc", None, float("nan"), -5.0, 0.0, True, False):
        opener = FakeOpener(
            _token_response(permissions=_SYNC_PERMISSIONS), _installation_response({"administration": "write"})
        )
        broker = CredentialBroker(
            config=_config(),
            organizations=_orgs(),
            apps=_apps(),
            secrets_client=FakeSecretsClient(
                _secret_payload(pem), arn="arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"
            ),
            authority_store=FakeAuthorityStore(intent=_stored_intent()),
            entitlement_store=FakeEntitlementStore(_operation()),
            policy_store=FakePolicyStore(),
            opener=opener,
            now=lambda: NOW,
        )
        issued = broker.mint(lane=Lane.SYNC, organization_id=ORG_ID, remaining_invocation_seconds=garbage)
        assert issued.token, garbage
        assert issued.installation_permissions == {"administration": "write"}, (
            f"garbage value {garbage!r} was not treated exactly like absence (expected the "
            f"worker_timeout_seconds fallback to give the lookup ample time to succeed)"
        )


# ===========================================================================
# 12. THE REAL BROKER HANDLER SERIALISES THE CAPABILITY (Task 4)
# ===========================================================================
#
# Every test above that reads ``issued.installation_permissions`` calls
# ``broker.mint()`` directly. Task 2 asserts on that ``IssuedToken``; the
# sync-projection tests in ``test_sync_projection.py`` hand-build an
# envelope dict. Between the two sits ``app_github_broker.py``'s handler
# serialisation (the ``"installation_permissions": (...)"`` line after
# ``"permissions"``), and nothing until now has proven THAT seam carries the
# field end to end -- through the real ``sync_lambda_handler``, invoked the
# way the sync lane's real Lambda invocation would call it (an empty event).


def test_the_REAL_broker_handler_serialises_capability_and_still_delivers_the_token(rsa_key, monkeypatch):
    """THE SEAM NEITHER OTHER TEST COVERS. Drives the REAL
    ``sync_lambda_handler`` -- not a hand-built envelope, not ``broker.mint()``
    called directly -- with the empty payload the sync lane actually sends,
    and asserts on the handler's actual JSON-serialisable response dict."""
    granted = {"administration": "write", "metadata": "read"}
    opener = FakeOpener(_token_response(permissions=_SYNC_PERMISSIONS), _installation_response(granted))
    broker = _broker(rsa_key, opener=opener)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _Context())

    assert envelope["outcome"] == "issued"
    assert envelope["installation_permissions"] == {"administration": "write", "metadata": "read"}
    assert envelope["permissions"]["administration"] == "read", "the lane's own scope is untouched"
    assert envelope["token"], "THE CREDENTIAL IS STILL DELIVERED -- the envelope's whole purpose"


def test_the_real_broker_response_never_contains_the_app_jwt(rsa_key, monkeypatch):
    """The minted token BELONGS here; the App JWT must never leave the
    broker. Asserted against the ACTUAL response, not a constructed one, and
    against the ACTUAL JWT the test's key produced -- captured off the
    lookup GET's Authorization header, the same real request the broker
    itself sent, not a re-derived or assumed value."""
    opener = FakeOpener(
        _token_response(permissions=_SYNC_PERMISSIONS),
        _installation_response({"administration": "write"}),
    )
    broker = _broker(rsa_key, opener=opener)
    _install(monkeypatch, broker)

    from src.app_github_broker import sync_lambda_handler

    envelope = sync_lambda_handler({"organization_id": ORG_ID}, _Context())

    assert envelope["outcome"] == "issued"
    assert envelope["token"], "the minted token IS present"

    # The lookup GET carries the same App JWT as the mint POST (one JWT per
    # invocation) -- captured from the actual request the fake opener
    # recorded, never re-derived, so a broker that started sending a
    # DIFFERENT credential on the lookup path could not slip past this.
    lookup_requests = [r for r in opener.requests if urllib.parse.urlparse(r.full_url).path == _CAPABILITY_PATH]
    assert len(lookup_requests) == 1
    app_jwt = lookup_requests[0].get_header("Authorization").removeprefix("Bearer ")
    assert app_jwt, "the test must capture a real, non-empty JWT to make this assertion meaningful"

    serialised = json.dumps(envelope)
    assert app_jwt not in serialised
    assert "-----BEGIN" not in serialised, "no PEM material anywhere in the response"


# ===========================================================================
# A LANE THE BROKER DOES NOT HANDLE
# ===========================================================================


@dataclasses.dataclass(frozen=True)
class _StrayLane:
    value: str = "stray"


class _Untouchable:
    """A collaborator that records, and fails on, any use. Recording as well as
    raising means code that swallows the error still cannot hide the read.
    ``arn`` is plain wiring: ``_broker`` reads it to build the App registry."""

    arn = "arn:aws:secretsmanager:us-east-1:1:secret:gh-key-AbC12"

    def __init__(self, name: str, touched: list[str]):
        self._name = name
        self._touched = touched

    def __getattr__(self, attribute):
        self._touched.append(f"{self._name}.{attribute}")
        raise AssertionError(f"{self._name}.{attribute} was used")


@pytest.mark.parametrize("scoped", [False, True])
def test_an_unhandled_lane_is_refused_before_any_read_or_mint(rsa_key, monkeypatch, scoped):
    from src.github_jit import broker as broker_module

    stray = _StrayLane()
    monkeypatch.setitem(broker_module.LANE_PERMISSIONS, stray, {"members": "write"})
    if scoped:  # raising=False: the constant may be gone once this is fixed
        monkeypatch.setattr(
            broker_module,
            "REPOSITORY_SCOPED_LANES",
            frozenset({broker_module.Lane.GRANT, broker_module.Lane.REVOKE, stray}),
            raising=False,
        )
    opener = FakeOpener(_token_response(permissions={"members": "write"}))
    touched: list[str] = []
    broker = _broker(
        rsa_key,
        opener=opener,
        secrets=_Untouchable("secrets", touched),
        authority=_Untouchable("authority", touched),
        entitlements=_Untouchable("entitlements", touched),
        policy=_Untouchable("policy", touched),
    )

    with pytest.raises(broker_module.BrokerRefused) as refused:
        broker.mint(lane=stray, organization_id=ORG_ID)

    assert refused.value.reason == "lane_not_handled"
    assert touched == []
    assert opener.requests == []


def test_a_lane_without_permissions_is_refused(rsa_key):
    from src.github_jit import broker as broker_module

    stray = _StrayLane()
    assert stray not in broker_module.LANE_PERMISSIONS
    opener = FakeOpener(_token_response(permissions={}))

    with pytest.raises(broker_module.BrokerRefused):
        _broker(rsa_key, opener=opener).mint(lane=stray, organization_id=ORG_ID)

    assert opener.requests == []
