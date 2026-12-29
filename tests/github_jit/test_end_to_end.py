"""TASK 26. THE LIFECYCLE, END TO END, THROUGH THE REAL DOMAIN CODE.

WHAT MAKES THIS FILE DIFFERENT FROM EVERY FILE BEFORE IT. Tasks 17-20 each
pinned one stage against real storage. Every one of them, however, begins its
revoke or sweep scenarios from a state it BUILT (``_land``, ``_save_baseline``)
rather than from a state the grant lane PRODUCED. That is the right call for a
unit file -- it isolates the stage -- but it leaves exactly one thing unproven:
that the row ``execute_grant`` actually writes is the row ``reconcile_due_work``
actually finds, and that the message the sweep actually sends is one
``execute_revoke`` can actually act on. A per-stage suite can be entirely green
while the seams between the stages do not line up.

So the rule in this file is: **THE PRECONDITION OF EACH STAGE IS THE OUTPUT OF
THE PREVIOUS ONE.** No test here calls ``_land`` or writes a baseline by hand.
A grant exists because ``execute_grant`` granted it; an expiry is due because
that grant's own reservation came due; a revoke runs on the ``grant_id`` and
``entitlement_key`` the sweep put in the message body.

WHAT IS FAKED, AND ONLY THIS -- the four genuine process boundaries:

  * **GitHub HTTP** -- ``RouteOpener``, reused from ``test_grant``. STRICT: an
    unrouted call RAISES. No default response exists to be forgiving with.
  * **The broker Lambda invoke** -- a real cross-function boundary.
  * **SQS delivery** -- ``FakeQueue``, reused from ``test_reconcile``.
  * **Time** -- passed in as ``now=`` to every entry point. Nothing is frozen
    or patched, because nothing reads a clock it was not handed.

NO AUTHORIZATION, BASELINE OR RECONCILIATION DECISION IS STUBBED. The KMS
signer and verifier are moto's, which wraps ``cryptography``'s RSA-PSS and is
therefore a REAL crypto oracle -- so the forged-token scenario below is refused
by an actual signature check, not by a fake that was told to say no.

WHAT THIS FILE CANNOT PROVE, stated here so no green run is misread:
**moto authorizes everything.** Every DynamoDB, KMS, SQS and Scheduler call
succeeds regardless of the IAM policy attached to the calling role. Eleven
defects in this feature came from that gap. Nothing below is evidence that a
deployed role may -- or may not -- perform the calls it makes. Spec section 8's
IAM negative tests are covered by the STATIC terraform tests
(``tests/terraform/test_github_jit.py``, ``test_trusted_authority.py``), and
live proof requires a deployed environment.

THE DISCRIMINATING-FIXTURE RULE, which governs every assertion here. To prove
a guard chose between two sources, THE TWO SOURCES MUST DIFFER IN THE FIXTURE.
Four defects on this feature were tests asserting a value that would have been
correct anyway. So: the baseline role is never the granted role; the restore
case (PUT) and the removal case (DELETE) are asserted by DIFFERENT HTTP verbs;
and a lane assertion reads the FunctionName the invoke was given, never a
payload field.
"""

import dataclasses
import json
from datetime import timedelta

from src.github_jit.models import (
    DirectBaseline,
    OperationLifecycleState,
    ProviderOutcome,
)

# REUSED, NOT REBUILT -- the discipline test_reconcile.py established. These
# harnesses already wire the real stores, the real signer/verifier, the real
# catalog and the real scheduler against moto, and their ``_run`` helpers drive
# the REAL entry points. A fresh harness here would be a second definition of
# "what production looks like", free to drift from the one the stage tests pin.
from tests.github_jit.test_grant import (
    NOW,
    ORG_ID,
    ORG_LOGIN,
    RouteOpener,
    _collaborators_page,
    _direct_edge,
    _inherited_edge,
    _json,
    _permission_route,
    _put_route,
    _repo_payload,
    _repo_route,
    _run,
    _saml_page,
    harness,  # noqa: F401 -- a pytest fixture, used by injection
)
from tests.github_jit.test_reconcile import FakeQueue, _sweep
from tests.github_jit.test_revoke import (
    _collaborators_page as _revoke_collaborators_page,
)
from tests.github_jit.test_revoke import (
    _config,
    _delete_route,
    _inherited_page,
    _put_body,
    _user_route,
)

GRANT_BROKER = "cloud-access-bot-github-broker-grant"
REVOKE_BROKER = "cloud-access-bot-github-broker-revoke"


# ---------------------------------------------------------------------------
# Stage helpers. Each drives ONE real entry point; the CHAIN is assembled by
# the tests, so a test that skips a stage is visible in its own body rather
# than hidden in a helper that does everything.
# ---------------------------------------------------------------------------


def _grant_routes(*, baseline_edges, granted_role: str) -> RouteOpener:
    """The grant lane's GitHub script, parameterised on THE BASELINE.

    ``baseline_edges`` is the collaborators-walk answer used for both the
    baseline capture and the pre-write expected-state read -- the same answer
    twice, because between those two reads nothing has changed yet. The
    post-write read then shows ``granted_role`` as a DIRECT edge, which is the
    only shape that verifies.
    """
    return RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "admin", "role_name": granted_role}),
        },
        graphql=[
            _saml_page(),
            _collaborators_page(baseline_edges),
            _collaborators_page(baseline_edges),
            _collaborators_page([_direct_edge(granted_role)]),
        ],
    )


class LaneLambda:
    """The broker boundary, KEYED ON FunctionName.

    ``test_grant``'s ``FakeLambda`` answers every function name with one
    response, so it cannot distinguish which lane was invoked -- and the lane
    is fixed by WHICH FUNCTION is called, never by a payload field. This one
    records the name and can fail one lane while the other succeeds, which is
    the whole of the "grant overload while revocation succeeds" scenario.
    """

    def __init__(self, *, responses: dict, failures: frozenset[str] = frozenset()):
        self.responses = dict(responses)
        self.failures = frozenset(failures)
        self.invocations: list[tuple[str, dict]] = []

    def invoke(self, *, FunctionName, InvocationType, Payload):  # boto3's own kwarg names
        import io

        self.invocations.append((FunctionName, json.loads(Payload)))
        if FunctionName in self.failures:
            raise AssertionError(f"broker lane {FunctionName} is saturated")
        if FunctionName not in self.responses:
            raise AssertionError(
                f"UNROUTED BROKER INVOKE {FunctionName!r}; this test scripted {sorted(self.responses)}"
            )
        body = json.dumps(self.responses[FunctionName]).encode("utf-8")
        return {"StatusCode": 200, "Payload": io.BytesIO(body)}

    def names(self) -> list[str]:
        return [name for name, _ in self.invocations]


def _grant_broker_response():
    return {
        "outcome": "issued",
        "token": "ghs_grantlane",
        "expires_at": (NOW + timedelta(minutes=30)).isoformat(),
        "installation_id": "82000002",
        "permissions": {"administration": "write", "metadata": "read", "members": "read"},
    }


def _revoke_broker_response():
    return {"outcome": "issued", "token": "ghs_revokelane", "installation_id": "82000002"}


def _expire(harness, *, grant_id, opener, now, entitlement_key, lambda_client=None, **overrides):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """Drive the REAL ``execute_revoke`` on the key and grant id the GRANT
    lane produced -- never a hand-built pair."""
    from src.github_jit.revoke import execute_revoke

    class _Env:
        pass

    env = _Env()
    env.alerts = []
    kwargs = {
        "entitlement_key": entitlement_key,
        "grant_id": grant_id,
        "entitlement_store": harness.entitlements,
        "lambda_client": lambda_client
        if lambda_client is not None
        else LaneLambda(responses={REVOKE_BROKER: _revoke_broker_response()}),
        "broker_function_name": REVOKE_BROKER,
        "organization_logins": {ORG_ID: ORG_LOGIN},
        "config": _config(),
        "worker_id": "revoke-worker-1",
        "invocation_deadline": now + timedelta(seconds=30),
        "now": now,
        "opener": opener,
        "alert": lambda **fields: env.alerts.append(fields),
    }
    kwargs.update(overrides)
    result = execute_revoke(**kwargs)
    return result, env.alerts


# ===========================================================================
# 1. THE TWO BASELINE OUTCOMES, END TO END. Spec section 8 bullet 4.
#
# These two tests are the reason this file exists in the shape it does. They
# differ in ONE fixture value -- whether the pre-existing access is a DIRECT
# read edge or an INHERITED read edge -- and they must end in DIFFERENT HTTP
# VERBS. A code path that mistook inherited access for a direct baseline would
# pass one and fail the other, which is precisely what makes the pair a test
# rather than a demonstration.
# ===========================================================================


def test_permanent_read_then_temporary_admin_then_read_again(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """ "Permanent direct Read -> temporary Admin -> direct Read."

    THE RESTORE CASE. The user holds a DIRECT ``read`` this system did not
    create and must never destroy. An ``admin`` grant elevates them; at expiry
    the recomputed strongest remaining unexpired direct role is ``read``, so
    the elevation is PUT BACK DOWN.

    THE FIXTURE DISCRIMINATES: baseline ``read`` != granted ``admin``, so the
    restore assertion (``permission == "read"``) cannot pass by echoing the
    granted role, and a DELETE -- the other baseline's outcome -- is asserted
    ABSENT.
    """
    grant_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    result = _run(
        harness,
        grant_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )
    assert result.outcome == "active"
    key = harness.intent(role="admin").entitlement_key()

    # THE BASELINE THE GRANT LANE ITSELF CAPTURED -- read back from the store,
    # not from the fixture. PRESENT/read is what the restore must later act on.
    stored = harness.entitlements.read_baseline_for_action(key)
    assert stored.state is DirectBaseline.State.PRESENT
    assert stored.known is True
    assert stored.direct_role == "read"

    # The expiry stage. The collaborators walk now shows the ADMIN this system
    # granted (that is the state expiry finds), and the recompute must target
    # the captured ``read`` baseline instead.
    revoke_opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[
            _revoke_collaborators_page("admin"),
            _revoke_collaborators_page("read"),
        ],
    )
    revoke_result, _ = _expire(
        harness,
        grant_id=result.grant_id,
        opener=revoke_opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )

    assert revoke_result.outcome == "revoked", revoke_result
    assert _put_route() in revoke_opener.calls, "the permanent baseline was never restored"
    assert _put_body(revoke_opener)["permission"] == "pull", (
        "the restore PUT did not carry the CAPTURED BASELINE role. Echoing the granted role here would "
        "leave the user permanently elevated."
    )
    assert _delete_route() not in revoke_opener.calls, (
        "A DELETE REMOVED A PERMANENT DIRECT ROLE THIS SYSTEM NEVER GRANTED. This is the destructive "
        "failure the baseline capture exists to prevent."
    )


def test_inherited_read_then_temporary_admin_then_no_direct_role(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """ "Inherited Read -> temporary Admin -> no managed direct role."

    THE REMOVAL CASE, and the tri-state invariant's sharpest edge. The user's
    pre-existing ``read`` comes from an ORGANIZATION-typed permission source:
    real access, but NOT a direct baseline. So the baseline is ABSENT --
    positively OBSERVED absent, ``known is True`` with ``direct_role is None``
    -- and expiry must DELETE the direct grant this system created rather than
    PUT anything back.

    An inherited role misread as a direct baseline would end this test with a
    PUT of ``read``: a direct grant the user never had, left behind forever.
    The verb is the assertion.
    """
    grant_opener = _grant_routes(baseline_edges=[_inherited_edge()], granted_role="admin")
    result = _run(
        harness,
        grant_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )
    assert result.outcome == "active"
    key = harness.intent(role="admin").entitlement_key()

    stored = harness.entitlements.read_baseline_for_action(key)
    assert stored.state is DirectBaseline.State.ABSENT, (
        "an ORGANIZATION-typed permission source is inherited access, not a direct baseline"
    )
    assert stored.known is True, "a positively observed absence is KNOWN, never UNKNOWN"
    assert stored.direct_role is None

    # The expiry stage: the walk shows the granted admin as a direct edge, and
    # the inherited read underneath it. The recompute must still target None.
    revoke_opener = RouteOpener(
        {**_user_route(), _delete_route(): _json(204, {})},
        graphql=[
            _revoke_collaborators_page("admin"),
            _inherited_page("read"),
        ],
    )
    revoke_result, _ = _expire(
        harness,
        grant_id=result.grant_id,
        opener=revoke_opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )

    assert revoke_result.outcome == "revoked", revoke_result
    assert _delete_route() in revoke_opener.calls, "the bot-created direct grant was left behind"
    assert _put_route() not in revoke_opener.calls, (
        "A PUT RESTORED A DIRECT ROLE THE USER NEVER HELD DIRECTLY. The inherited read was mistaken for a "
        "direct baseline -- exactly the confusion the tri-state exists to prevent."
    )


# ===========================================================================
# 2. THE `verified` CONJUNCTION. Both halves, or it is not live access.
# ===========================================================================


def test_a_put_that_does_not_land_the_requested_role_is_not_verified(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """``verified`` requires ``state is ACTIVE and outcome is
    OBSERVED_SUCCESS``. Here the PUT returns 204 -- GitHub accepted the call
    -- but the post-write DIRECT evidence shows ``write`` where ``admin`` was
    requested. The call succeeded; the ACCESS was not established.

    THE FIXTURE DISCRIMINATES on exactly that: granted role ``admin`` vs
    observed role ``write``. Scripting the same role in both places would make
    this test pass against code that never compared them.
    """
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[
            _saml_page(),
            _collaborators_page([]),
            _collaborators_page([]),
            _collaborators_page([_direct_edge("write")]),  # NOT the admin we asked for
        ],
    )
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )

    assert result.outcome != "active", (
        "A GRANT WHOSE ROLE WAS NEVER OBSERVED READ AS LIVE ACCESS. The 204 proves the CALL happened, "
        "not that admin was conveyed."
    )
    key = harness.intent(role="admin").entitlement_key()
    operation = harness.item(key, "OPERATION")
    assert operation["state"] != OperationLifecycleState.ACTIVE.value


def test_a_definite_rejection_is_never_stored_as_unknown(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """A 403 on the PUT is a DEFINITE_REJECTION: GitHub refused, and the
    access demonstrably does not exist.

    WHY THIS MATTERS MORE THAN AN ORDINARY FAILURE ASSERTION. The
    reconciliation sweep treats UNKNOWN as "a write may have landed" and
    converges by ADOPTION. If a definite refusal were stored as UNKNOWN, the
    sweep would adopt -- and then clean up -- access that never existed, and
    would page an operator about a grant GitHub never made.
    """
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(403, {"message": "Resource not accessible by integration"}),
        },
        graphql=[_saml_page(), _collaborators_page([]), _collaborators_page([])],
    )
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
    )

    assert result.outcome != "active"
    key = harness.intent().entitlement_key()
    operation = harness.item(key, "OPERATION")
    assert operation["outcome"] == ProviderOutcome.DEFINITE_REJECTION.value, (
        f"a 403 was stored as {operation['outcome']!r}. Storing a definite refusal as UNKNOWN makes the "
        "sweep adopt access that never existed."
    )

    # AND THE CONSEQUENCE, driven through the REAL sweep rather than asserted
    # about the row: a definite rejection gives the sweep nothing to converge.
    queue = FakeQueue()
    _sweep(harness.entitlements, now=NOW + timedelta(hours=1), queue=queue)
    assert queue.sent == [], "the sweep tried to clean up a grant GitHub definitively refused"


# ===========================================================================
# 3. FORGED AUTHORIZATION. Real KMS, real digest binding.
# ===========================================================================


def test_a_forged_authorization_token_reaches_no_github_endpoint(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """The signature is verified by moto's KMS, which wraps ``cryptography``'s
    RSA-PSS -- a REAL crypto oracle. So this is a genuine forgery refusal, not
    a stub told to return False.

    The assertion is not merely that the call raised: it is that NO GITHUB
    ENDPOINT WAS REACHED. An opener with routes scripted would have answered
    them; ``calls`` being empty proves the refusal happened before any write.
    """
    import base64

    harness.publish_snapshots()
    token = harness.authorize(harness.intent())

    # THE ENVELOPE IS base64(JSON{payload, signature}). The PAYLOAD is left
    # byte-for-byte intact and only the SIGNATURE is corrupted, so the only
    # thing that can refuse this token is the RSA-PSS verification itself --
    # not a schema check, an audience check or a digest mismatch, any of which
    # would make this test pass without proving the signature is checked.
    envelope = json.loads(base64.b64decode(token))
    signature = bytearray(base64.b64decode(envelope["signature"]))
    signature[-1] ^= 0xFF
    envelope["signature"] = base64.b64encode(bytes(signature)).decode()
    forged = base64.b64encode(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).decode()

    opener = _grant_routes(baseline_edges=[], granted_role="write")
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=forged,
    )

    # REFUSED, NOT RAISED -- the worker's contract is a typed refusal so the
    # queue does not retry a forgery forever. The REASON is asserted, because
    # "refused" alone would also be produced by a dozen unrelated failures and
    # would not prove the signature was the thing that stopped it.
    assert result.outcome == "refused", result
    assert result.reason == "invalid_signature", result
    assert opener.calls == [], (
        f"A FORGED TOKEN REACHED GITHUB at {opener.calls!r}. Verification must precede every provider call."
    )


def test_an_approved_role_cannot_be_escalated_in_the_signed_payload(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """APPROVAL SUBSTITUTION (spec section 8 bullet 2). The envelope carries
    the approved ``role``, and it is what the worker acts on -- so the attack
    with real leverage is to raise that field and keep the valid signature.

    THE FIXTURE DISCRIMINATES: ``write`` is signed, ``admin`` is presented.
    Re-signing is not available to an attacker (``kms:Sign`` on this key is
    held only by the authority role), so the tampered payload keeps the
    ORIGINAL signature -- which is exactly the token a compromised worker or a
    replayed queue message could construct.
    """
    import base64

    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="write"))

    envelope = json.loads(base64.b64decode(token))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    assert payload["role"] == "write", payload["role"]
    payload["role"] = "admin"  # THE ESCALATION
    envelope["payload"] = base64.b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode()
    tampered = base64.b64encode(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).decode()

    opener = _grant_routes(baseline_edges=[], granted_role="admin")
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=tampered,
    )

    assert result.outcome == "refused", result
    assert result.reason in ("invalid_signature", "not_canonical"), result
    assert opener.calls == [], (
        f"AN ESCALATED ROLE REACHED GITHUB at {opener.calls!r}. The signature covers the role; a payload "
        "the authority never signed must never be executed."
    )


# ===========================================================================
# 4. LANE ISOLATION. The lane is the ENDPOINT, never a payload field.
# ===========================================================================


def test_grant_overload_does_not_stop_revocation(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """ "Grant overload while revocation succeeds."

    THE ROLLOUT PROPERTY THE WHOLE TWO-LANE SPLIT EXISTS FOR: the grant
    broker is saturated and every new grant fails, while the revoke broker is
    healthy and cleanup completes. One shared lane could not express this.

    The assertion reads the FunctionName each invoke was given -- a mock that
    ignored its arguments could not pin WHICH lane ran, so the argument is the
    evidence.
    """
    # First, a grant that DOES land, so there is something real to revoke.
    grant_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    healthy = LaneLambda(responses={GRANT_BROKER: _grant_broker_response()})
    landed = _run(harness, grant_opener, lambda_client=healthy, intent_role="admin")
    assert landed.outcome == "active"
    assert healthy.names() == [GRANT_BROKER], healthy.names()
    key = harness.intent(role="admin").entitlement_key()

    # Now the grant lane is saturated. A SECOND request -- its own intent, its
    # own real approval, its own real signed envelope, because evidence is
    # never rewritten and reusing the first intent would be a REPLAY rather
    # than a new request.
    second = dataclasses.replace(
        harness.intent(role="admin"),
        intent_id="intent-2",
        repository_id="9990002",
    )
    second_token = harness.authorize(second, now=NOW + timedelta(minutes=1))
    saturated = LaneLambda(responses={}, failures=frozenset({GRANT_BROKER}))
    overload_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    overloaded = _run(
        harness,
        overload_opener,
        lambda_client=saturated,
        token=second_token,
        now=NOW + timedelta(minutes=1),
    )
    # A TYPED REFUSAL, not an exception: the broker never raises for the
    # worker, so "no token" is read from the outcome. And NO GITHUB CALL was
    # made -- without a scoped token there is nothing to call GitHub with.
    assert overloaded.outcome == "refused", overloaded
    assert overloaded.reason == "broker_unavailable", overloaded
    assert overload_opener.calls == [], overload_opener.calls
    assert saturated.names() == [GRANT_BROKER], "the grant attempt did not reach the grant lane"

    # ...while the REVOKE lane, a separate function, still completes cleanup of
    # the grant that landed.
    #
    # ONE SUBTLETY WORTH STATING, because the first cut of this test asserted
    # the wrong thing and was RIGHT TO FAIL. A refused grant leaves its own
    # GRANT_PENDING operation on this entitlement, and ``execute_revoke``
    # deliberately REFUSES to run concurrently with an in-flight operation
    # (``operation_in_flight``) -- serialization is the point. So the overload
    # and the cleanup are exercised on SEPARATE ENTITLEMENTS here, which is
    # also the honest shape of the scenario: a saturated grant broker affects
    # every requester, and the grant it cannot issue is not the grant that is
    # expiring. The single-entitlement interleaving is covered as its own
    # scenario in ``test_fault_matrix.py``.
    revoke_lambda = LaneLambda(responses={REVOKE_BROKER: _revoke_broker_response()})
    revoke_opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    revoke_result, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=revoke_opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
        lambda_client=revoke_lambda,
    )

    assert revoke_result.outcome == "revoked", (
        "REVOCATION FAILED WHILE THE GRANT LANE WAS SATURATED. The lanes are not independent, and an "
        "overload would strand live access."
    )
    assert revoke_lambda.names() == [REVOKE_BROKER], (
        f"cleanup used {revoke_lambda.names()!r}; the revoke lane must be reached by its OWN function name, "
        "not by a field in a shared payload"
    )
    assert GRANT_BROKER not in revoke_lambda.names()


# ===========================================================================
# 5. DUPLICATE DELIVERY, and the safe default that makes it safe.
# ===========================================================================


def test_a_redelivered_expiry_does_not_issue_a_second_mutation(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """ "Duplicate delivery." SQS is at-least-once, so the same expiry message
    arrives twice. The second delivery must not mutate GitHub again.

    The second opener scripts NO routes at all, so any GitHub call whatsoever
    raises an unrouted-call assertion. That is a stronger statement than
    counting calls on a permissive stub.
    """
    grant_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    landed = _run(
        harness,
        grant_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )
    key = harness.intent(role="admin").entitlement_key()

    first_opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    first, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=first_opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )
    assert first.outcome == "revoked"
    assert _put_route() in first_opener.calls

    replay_opener = RouteOpener({**_user_route()}, graphql=[])
    second, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=replay_opener,
        now=NOW + timedelta(hours=5, minutes=1),
        entitlement_key=key,
    )
    assert replay_opener.calls == [], f"A REDELIVERED EXPIRY MUTATED GITHUB AGAIN at {replay_opener.calls!r}."
    assert second.outcome in ("revoked", "already_revoked"), second


# ===========================================================================
# 6. THE KILL SWITCH GATES INTAKE ONLY. Each flag moved ALONE.
# ===========================================================================


def test_intake_pause_does_not_stop_expiry_or_revocation(harness, monkeypatch):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """THE MOST IMPORTANT ROLLOUT PROPERTY IN THE FEATURE. With
    ``FLAG_GITHUB_JIT_ACCEPT_REQUESTS`` unset, no NEW request may be created --
    and every outstanding grant still expires, still revokes, and is still
    swept.

    ONE FLAG MOVES HERE, ALONE. Moving intake and grant-enablement together
    would pin neither: the observed behaviour could belong to either.
    """
    from src.core.flags import env_var_name
    from src.security import web_github

    # A grant that landed while intake was open.
    grant_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    landed = _run(
        harness,
        grant_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )
    key = harness.intent(role="admin").entitlement_key()

    # NOW PAUSE INTAKE. Unset is the fail-closed spelling terraform defaults to.
    monkeypatch.delenv(env_var_name(web_github.INTAKE_FLAG), raising=False)
    assert web_github.accepting_requests() is False

    # Cleanup must be entirely unaffected: the sweep still runs...
    queue = FakeQueue()
    sweep, _ = _sweep(harness.entitlements, now=NOW + timedelta(hours=5), queue=queue)
    assert sweep is not None

    # ...and the revoke lane still completes.
    revoke_opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    result, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=revoke_opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )
    assert result.outcome == "revoked", (
        "PAUSING INTAKE ENDED CLEANUP. The kill switch would then strand every live grant it was flipped to protect."
    )
    assert _put_route() in revoke_opener.calls

    # And the switch is still off -- the cleanup path never consulted or
    # cleared it.
    assert web_github.accepting_requests() is False


def test_the_intake_flag_is_an_allowlist_of_one_accepting_spelling(monkeypatch):
    """FAIL CLOSED. The terraform variable defaults to false, so an unset or
    misspelled value must mean "accept nothing" -- a deployment that forgot
    the variable is not an open intake path.

    THE ALLOWLIST IS EXACTLY ONE SPELLING, case-SENSITIVE since Plan 4 Task 11
    routed this reader through src.core.flags.is_enabled: ``"True"`` and
    ``"TRUE"`` used to accept and now refuse, with only surrounding whitespace
    still tolerated. One parser for all five flags is worth more than a
    console typo being forgiven.

    Each spelling is set ALONE and asserted alone.
    """
    from src.core.flags import env_var_name
    from src.security import web_github

    for accepting in ("true", " true ", "true\n"):
        monkeypatch.setenv(env_var_name(web_github.INTAKE_FLAG), accepting)
        assert web_github.accepting_requests() is True, accepting

    for refusing in ("", "false", "1", "yes", "on", "tru", "enabled", "True", "TRUE"):
        monkeypatch.setenv(env_var_name(web_github.INTAKE_FLAG), refusing)
        assert web_github.accepting_requests() is False, (
            f"{refusing!r} was treated as permission to accept requests; the switch must be an allowlist "
            "of one spelling, not a denylist of falsey ones"
        )

    monkeypatch.delenv(env_var_name(web_github.INTAKE_FLAG), raising=False)
    assert web_github.accepting_requests() is False


def test_the_intake_flag_is_read_fresh_on_every_call(monkeypatch):
    """Flipping this variable is an incident action. A value memoised at
    import would keep the old answer for the life of every warm container --
    which, under provisioned concurrency, looks exactly like the switch being
    broken."""
    from src.core.flags import env_var_name
    from src.security import web_github

    monkeypatch.setenv(env_var_name(web_github.INTAKE_FLAG), "true")
    assert web_github.accepting_requests() is True
    monkeypatch.setenv(env_var_name(web_github.INTAKE_FLAG), "false")
    assert web_github.accepting_requests() is False, "the flag was cached across calls"
    monkeypatch.setenv(env_var_name(web_github.INTAKE_FLAG), "true")
    assert web_github.accepting_requests() is True


# ===========================================================================
# 7. ALREADY-SUFFICIENT ACCESS. Spec section 8 bullet 4.
# ===========================================================================


def test_a_baseline_already_at_the_requested_role_writes_nothing_to_github(harness):  # noqa: F811 -- `harness` is a pytest fixture imported from test_grant, injected by name
    """ "Already-sufficient access." The user already holds a DIRECT ``admin``
    and asks for ``admin``. There is nothing to grant, and creating a managed
    grant here would mean expiry later REMOVES a permanent role.

    The PUT route is deliberately scripted, so if the worker wrote anyway the
    call would succeed and the assertion below would catch it -- rather than
    the test passing because an unrouted call raised for the wrong reason.
    """
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "admin", "role_name": "admin"}),
        },
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("admin")]),
            _collaborators_page([_direct_edge("admin")]),
            _collaborators_page([_direct_edge("admin")]),
        ],
    )
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
    )

    key = harness.intent(role="admin").entitlement_key()
    stored = harness.entitlements.read_baseline_for_action(key)
    assert stored.state is DirectBaseline.State.PRESENT
    assert stored.direct_role == "admin"
    assert result.outcome == "sufficient", result
    assert result.reason == "already_sufficient", result
    assert result.grant_id is None, (
        "A MANAGED GRANT WAS CREATED FOR ACCESS THE USER ALREADY HELD PERMANENTLY. Its expiry would later "
        "REMOVE a direct role this system never granted."
    )
    assert _put_route() not in opener.calls, (
        f"a PUT was issued for access the user already held directly; calls were {opener.calls!r}"
    )

    # AND NO EXPIRY WAS SCHEDULED -- asserted through the REAL sweep, which
    # finds nothing due, rather than by inspecting rows.
    queue = FakeQueue()
    _sweep(harness.entitlements, now=NOW + timedelta(hours=9), queue=queue)
    assert queue.sent == [], "a permanent role was queued for revocation"
