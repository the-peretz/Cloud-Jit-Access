"""TASK 26. THE FAULT MATRIX -- what the system does when the world misbehaves.

``test_end_to_end.py`` proves the lifecycle works and that its guards refuse
forgeries. THIS file is about the scenarios spec section 8 bullet 5 names, in
which something outside our control breaks: the App is removed, the repository
is transferred, someone grants access out of band, a message goes to the dead
letter queue, a member leaves the company.

THE RULE THAT SHAPES EVERY TEST HERE: each scenario must drive the REAL
``reconcile_due_work`` sweep or the REAL ``execute_revoke`` freeze path. It is
very easy to write a "drift is detected" test that builds the drifted row by
hand and then asserts the row is drifted -- proving only that the test can
write a dictionary. So the drift below is introduced where drift actually
enters the system: IN THE GITHUB RESPONSE the code reads.

THE HONEST-INVARIANT RULE, which cost this feature real time to learn. For the
late-provider-write scenario the invariant is DURABLE CONTINUED CONVERGENCE AND
ALERTING, and NOT instantaneous exactly-once GitHub writes. GitHub offers no
compare-and-set, and no finite quarantine can prove a remote mutation will
never later apply. No test in this file claims that stronger property, because
it would be FALSE -- and a false test is worse than a missing one.

AND THE LIMIT, restated because this is the file most likely to be mistaken
for deployment evidence: **moto authorizes everything.** Every scenario below
succeeds against moto regardless of the IAM policy on the calling role. This
file is not, and cannot be, proof that a deployed role may perform these
calls. See ``tests/terraform/`` for the static policy assertions.
"""

import dataclasses
from datetime import timedelta

from src.github_jit.models import (
    DirectBaseline,
    OperationLifecycleState,
    ProviderOutcome,
)

from tests.github_jit.test_end_to_end import (
    GRANT_BROKER,
    REVOKE_BROKER,
    LaneLambda,
    _expire,
    _grant_broker_response,
    _grant_routes,
    _revoke_broker_response,
)
from tests.github_jit.test_grant import (
    NOW,
    ORG_ID,
    ORG_LOGIN,
    RouteOpener,
    _collaborators_page,
    _direct_edge,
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
    _delete_route,
    _user_route,
)


def _landed_admin_over_read(harness, *, now=NOW):  # noqa: F811 -- pytest fixture from test_grant
    """A REAL landed ``admin`` grant over a permanent direct ``read``.

    The starting point for most scenarios below, produced by running
    ``execute_grant`` -- never by writing rows. Returns the result and the
    entitlement key it actually wrote under.
    """
    opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        intent_role="admin",
        now=now,
    )
    assert result.outcome == "active", result
    return result, harness.intent(role="admin").entitlement_key()


# ===========================================================================
# 1. APP REMOVAL. The installation is gone; no lane can mint a token.
# ===========================================================================


def test_app_removal_refuses_new_grants_without_inventing_access(harness):  # noqa: F811
    """ "Installation removal." The App has been uninstalled, so the broker
    cannot mint a scoped token for any lane.

    THE PROPERTY THAT MATTERS is not merely that the grant fails -- it is that
    it fails BEFORE any GitHub mutation and records NO managed grant. A run
    that recorded a grant row on a failed mint would leave the sweep chasing
    access that was never created, and would block the entitlement's next
    grant with an overdue lease that does not exist.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    # The broker lane reports a refusal, which is what an uninstalled App
    # produces: no token, a fixed reason code, and never an exception.
    removed = LaneLambda(responses={GRANT_BROKER: {"outcome": "refused", "reason": "installation_missing"}})
    opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")

    result = _run(harness, opener, lambda_client=removed, token=token)

    assert result.outcome == "refused", result
    assert result.reason == "broker_installation_missing", result
    assert opener.calls == [], (
        f"GITHUB WAS CALLED WITHOUT A TOKEN at {opener.calls!r}; an uninstalled App has no credential to call with."
    )
    key = harness.intent(role="admin").entitlement_key()
    rows = harness.items(key)
    assert not [sk for sk in rows if sk.startswith("GRANT#")], (
        f"a managed grant row was written for a grant that never happened: {sorted(rows)}"
    )


def test_app_removal_does_not_strand_an_already_live_grant(harness):  # noqa: F811
    """THE ROLLBACK RULE FROM SPEC SECTION 8: "Do not uninstall the new App as
    the first rollback step."

    This test says WHY, by exercising what removal costs. A grant is live; the
    App is then removed, so the revoke lane cannot mint either. The cleanup
    must stay PENDING -- recorded, alerting, and re-driven -- and must NEVER
    record the grant as revoked on the strength of a failure to reach GitHub.

    A revocation marked complete here would be the worst outcome in the
    feature: live admin access that the system believes it has cleaned up, and
    will therefore never look at again.
    """
    landed, key = _landed_admin_over_read(harness)

    removed = LaneLambda(responses={REVOKE_BROKER: {"outcome": "refused", "reason": "installation_missing"}})
    opener = RouteOpener({**_user_route()}, graphql=[])
    result, alerts = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
        lambda_client=removed,
    )

    assert result.outcome == "pending", result
    grant = harness.item(key, f"GRANT#{landed.grant_id}")
    assert grant["revoked"] is False, (
        "A GRANT WAS MARKED REVOKED BECAUSE THE APP WAS UNREACHABLE. Failure to call GitHub is not evidence "
        "that access was removed."
    )

    # AND IT IS STILL DUE, AND SOMEONE IS TOLD. The sweep keeps finding it --
    # that is the "operational until all managed access is verified cleaned
    # up" half of the rollback rule, proven by running the real sweep.
    queue = FakeQueue()
    alerts: list = []
    _sweep(harness.entitlements, now=NOW + timedelta(hours=6), queue=queue, alerts=alerts)
    assert alerts, (
        "live access that cannot be cleaned up did not page anyone. Silence here is how an uninstall turns "
        "a temporary grant into a permanent one nobody is looking at."
    )
    assert queue.sent, "the unrevoked grant fell out of the cleanup stream once the App was removed"
    assert any(message.get("grant_id") == landed.grant_id for message in queue.sent), queue.sent


# ===========================================================================
# 2. REPOSITORY TRANSFER / RENAME. The ids are the identity, not the names.
# ===========================================================================


def test_a_repository_transferred_out_of_the_org_is_refused_before_any_write(harness):  # noqa: F811
    """ "Rename/transfer handling." The repository the intent names has been
    transferred to a DIFFERENT organization since the request was approved.

    THE FIXTURE DISCRIMINATES ON THE ONLY FIELD THAT COULD CATCH THIS: the
    repository id is unchanged (it survives a transfer) while ``owner.id`` is
    now a different org. Code that bound the fresh read back to the repository
    id alone would proceed and grant access inside an organization this system
    has no authority over.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    foreign_owner = _repo_payload(owner={"id": 999_777, "login": "someone-else"})
    opener = RouteOpener(
        {
            _repo_route(): [foreign_owner, foreign_owner],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "admin", "role_name": "admin"}),
        },
        graphql=[_saml_page(), _collaborators_page([]), _collaborators_page([])],
    )

    result = _run(
        harness, opener, lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}), token=token
    )

    assert result.outcome != "active", result
    assert _put_route() not in opener.calls, (
        "ACCESS WAS GRANTED ON A REPOSITORY THAT NOW BELONGS TO ANOTHER ORGANIZATION. The fresh read must "
        "be bound back to the organization the authorization named, not only to the repository id."
    )


def test_an_archived_repository_is_refused_rather_than_written_to(harness):  # noqa: F811
    """Spec section 8: "archived or otherwise unwritable repositories show a
    reason they cannot currently receive a grant."

    Asserted through the real grant path: an archived repository must produce
    a refusal with a reason, and no PUT -- rather than a GitHub error the
    worker retries until its deadline.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    archived = _repo_payload(archived=True)
    opener = RouteOpener(
        {
            _repo_route(): [archived, archived],
            _put_route(): _json(204, {}),
        },
        graphql=[_saml_page(), _collaborators_page([]), _collaborators_page([])],
    )

    result = _run(
        harness, opener, lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}), token=token
    )

    assert result.outcome != "active", result
    assert result.reason, "a refusal must carry a reason the console can show"
    assert _put_route() not in opener.calls


# ===========================================================================
# 3. OUT-OF-BAND PERMISSION CHANGES. The real freeze path.
# ===========================================================================


def test_an_unexpected_out_of_band_role_freezes_rather_than_overwrites(harness):  # noqa: F811
    """ "Out-of-band permission changes" / "unexpected invite". Between the
    baseline capture and the write, someone granted this user a DIFFERENT
    direct role by hand.

    THE SYSTEM MUST NOT PROCEED. Writing anyway would silently destroy an
    administrator's out-of-band change, and -- worse -- expiry would later
    "restore" the baseline this system captured BEFORE that change, quietly
    reverting a deliberate human action. So the entitlement is FROZEN for
    manual reconciliation.

    THE FIXTURE DISCRIMINATES: captured baseline ``read``, drifted-to
    ``maintain``, requested ``admin`` -- three distinct roles, so no assertion
    below can pass by coincidence.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
        },
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("read")]),  # baseline capture: read
            _collaborators_page([_direct_edge("maintain")]),  # pre-write: SOMEONE ELSE CHANGED IT
        ],
    )

    result = _run(
        harness, opener, lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}), token=token
    )

    assert result.outcome != "active", result
    assert _put_route() not in opener.calls, (
        "THE WRITE PROCEEDED OVER AN OUT-OF-BAND CHANGE, destroying it and arming expiry to revert a "
        "deliberate human action."
    )

    key = harness.intent(role="admin").entitlement_key()
    operation = harness.item(key, "OPERATION")
    assert operation.get("frozen") is True, f"the entitlement was not frozen; operation row was {dict(operation)!r}"

    # AND THE FREEZE BITES: the next grant on this entitlement is refused BY
    # NAME, driven through the real admission check rather than asserted about
    # the flag.
    #
    # THE DRIFTED OPERATION IS RESOLVED FIRST, exactly as production resolves
    # it. Serialization is checked BEFORE admission, so leaving the refused
    # operation in flight would make the next grant fail with
    # ``operation_in_flight`` -- a true refusal, but not the one under test,
    # and it would leave the freeze itself unexercised.
    resolved = harness.entitlements.advance_generation(
        key,
        operation_id=operation["operation_id"],
        expected_generation=int(operation["generation"]),
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW + timedelta(minutes=2),
    )
    assert resolved.frozen is True, "resolving the operation must not clear the entitlement freeze"

    second = dataclasses.replace(harness.intent(role="admin"), intent_id="intent-2")
    second_token = harness.authorize(second, now=NOW + timedelta(minutes=5))
    next_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="admin")
    blocked = _run(
        harness,
        next_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=second_token,
        now=NOW + timedelta(minutes=5),
    )
    assert blocked.outcome == "refused", blocked
    assert blocked.reason == "entitlement_frozen", blocked
    assert next_opener.calls == [], next_opener.calls


def test_a_frozen_entitlement_still_gets_its_cleanup(harness):  # noqa: F811
    """THE OTHER HALF OF THE FREEZE, and the one that makes it safe. A freeze
    suspends NEW GRANTS. It must never suspend cleanup of access that is
    already outstanding -- a frozen entitlement whose revocation can never
    start is a permanent grant.

    Driven by freezing a REAL landed grant's entitlement and then running the
    real revoke path against it.
    """
    landed, key = _landed_admin_over_read(harness)

    operation = harness.entitlements.read_operation_for_action(key)
    harness.entitlements.freeze_entitlement(
        key,
        expected_generation=operation.generation,
        now=NOW + timedelta(hours=1),
        reason="observed_drift",
    )

    opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    result, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )

    assert result.outcome == "revoked", (
        "A FROZEN ENTITLEMENT COULD NOT CLEAN UP. The freeze would then convert a temporary grant into a permanent one."
    )
    assert _put_route() in opener.calls


# ===========================================================================
# 4. MEMBER DEPARTURE, and the documented gap it exposes.
# ===========================================================================


def test_a_departed_members_saml_identity_still_resolves_which_is_the_known_gap(harness):  # noqa: F811
    """ "Member departure." THIS TEST DOCUMENTS REAL BEHAVIOUR, NOT DESIRED
    BEHAVIOUR, and says so plainly.

    A JumpCloud de-provision does NOT remove the GitHub SAML external
    identity. That linkage persists until the user is removed FROM THE
    ORGANIZATION, so ``resolve_identity_fresh`` keeps succeeding for a
    departed member and a pending request can still be authorized and
    executed after their last day.

    THE OPEN GAP, cited rather than hidden: there is no ``user_id -> intent``
    GSI, so a de-provisioning event cannot find and invalidate that member's
    pending creates. Departure cleanup is therefore driven by the
    ``cancel_first`` deprovision action against grants that ALREADY EXIST
    (covered in ``test_revoke.py``), and closing the pending-create window
    requires either the missing index or org removal.

    A test asserting that a departed member's grant is refused would be
    asserting a property THIS SYSTEM DOES NOT HAVE, and would go green only
    because a fixture said so.
    """
    landed, key = _landed_admin_over_read(harness)

    # THE GAP, PROVEN AT THE LAYER THAT OWNS IT. The member has been
    # de-provisioned in JumpCloud, but GitHub's SAML external-identity
    # enumeration STILL returns the linkage -- that is the documented provider
    # behaviour, and the SAME response ``_saml_page()`` scripts throughout this
    # suite. So the create-time resolver still resolves them.
    from src.github_jit.client import GitHubApiClient
    from src.github_jit.identity import resolve_identity_fresh

    departed_opener = RouteOpener({}, graphql=[_saml_page()])
    resolved = resolve_identity_fresh(
        client=GitHubApiClient(config=harness.config, token="ghs_x", opener=departed_opener),
        organization_login=ORG_LOGIN,
        organization_id=ORG_ID,
        corporate_identity="alice@acme.example",
    )

    assert resolved.blocked_reason is None, (
        "This assertion encodes the KNOWN GAP rather than a wish: a JumpCloud de-provision does NOT remove "
        "the GitHub SAML external identity (it persists until ORG REMOVAL), so create-time resolution still "
        "succeeds for a departed member. There is no user_id -> intent GSI with which a de-provision could "
        "find and invalidate that member's PENDING creates. If this ever starts failing, the gap has been "
        "closed -- update the docstring rather than loosening the assertion."
    )
    assert resolved.github_user_id == landed.entitlement_key.split("/")[-1]

    # WHAT DOES WORK TODAY: the deprovision action cancels an EXISTING grant
    # irrevocably before cleanup, so a departure does not wait for the
    # original deadline. Driven through the real cancelling revoke.
    opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    result, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=1),  # WELL BEFORE the 4h deadline
        entitlement_key=key,
        cancel_first=True,
        cancellation_reason="deprovisioned",
    )
    assert result.outcome == "revoked", result
    assert _put_route() in opener.calls, "a departure did not clean up an existing grant early"


# ===========================================================================
# 5. DEAD-LETTER RECOVERY, and the convergence invariant. Honestly stated.
# ===========================================================================


def test_a_grant_whose_worker_died_is_re_driven_until_cleanup_finishes(harness):  # noqa: F811
    """ "Dead-letter recovery" / "process death after provider mutation".

    The worker issued its PUT and then died: the call outcome is UNKNOWN and
    its lease goes stale. No local record can prove whether that mutation
    landed, and GITHUB HAS NO COMPARE-AND-SET, so the system cannot make the
    write exactly-once retroactively.

    THE INVARIANT THIS TEST CLAIMS -- and the only one that is true -- is
    DURABLE CONTINUED CONVERGENCE: the sweep adopts the uncertain grant as
    overdue managed access, keeps re-enqueueing its cleanup until a terminal
    state is reached, and pages while it is unresolved. IT DOES NOT CLAIM that
    a late remote write cannot later apply. No finite quarantine could prove
    that, and a test asserting it would be false.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    # A PUT that never answers: the transport raises, so the outcome of the
    # call is genuinely unknown -- the real ambiguity, not a simulated flag.
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): TimeoutError("connection reset mid-PUT"),
        },
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("read")]),
            _collaborators_page([_direct_edge("read")]),
        ],
    )
    result = _run(
        harness,
        opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=token,
    )
    assert result.outcome != "active", result
    assert _put_route() in opener.calls, "the scenario requires the PUT to have been ISSUED"

    # PASS 1, while the quarantine lease is still live: OBSERVE ONLY. A write
    # here is the hazard, because a predecessor may still be executing.
    queue = FakeQueue()
    _sweep(harness.entitlements, now=NOW + timedelta(seconds=30), queue=queue)

    # PASS 2, once the quarantine window has closed: the cleanup is enqueued.
    later = NOW + timedelta(hours=1)
    queue2 = FakeQueue()
    alerts: list = []
    _sweep(harness.entitlements, now=later, queue=queue2, alerts=alerts)
    assert queue2.sent, "the uncertain grant was never handed to the cleanup lane"
    assert alerts, "an unresolved ambiguous write did not page anyone"

    # PASS 3: STILL enqueued, because cleanup has not actually finished. This
    # repetition IS the convergence property -- not a retry budget that runs
    # out and leaves the access behind.
    queue3 = FakeQueue()
    _sweep(harness.entitlements, now=later + timedelta(hours=1), queue=queue3)
    assert queue3.sent, (
        "THE SWEEP GAVE UP. Convergence must continue until the operation reaches a terminal state; a "
        "finite retry budget would strand exactly the access whose fate is unknown."
    )


def test_the_adopted_uncertain_grant_blocks_new_access_until_it_drains(harness):  # noqa: F811
    """The consequence of adoption, and the reason it is safe to adopt. Access
    whose existence is UNKNOWN is treated as EXISTING, so the entitlement
    cannot take on more managed access until the uncertainty is resolved.

    The alternative -- treating unknown as absent -- would let a second grant
    stack on top of access nobody can account for.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): TimeoutError("connection reset mid-PUT"),
        },
        graphql=[_saml_page(), _collaborators_page([]), _collaborators_page([])],
    )
    _run(harness, opener, lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}), token=token)

    key = harness.intent(role="admin").entitlement_key()
    _sweep(harness.entitlements, now=NOW + timedelta(hours=1), queue=FakeQueue())

    # THE OPERATION IS DELIBERATELY LEFT AS THE SWEEP LEFT IT, and this is a
    # DOMAIN PROPERTY rather than a shortcut. ``_ALLOWED_OUTCOMES`` permits an
    # UNKNOWN outcome ONLY in GRANT_PENDING and REVOCATION_PENDING: an
    # uncertain call can never be parked in a terminal state, because
    # "terminal means resolved" and an unresolved call is exactly what this
    # is. So an adopted uncertain grant necessarily keeps an operation in
    # flight until cleanup actually confirms something.
    in_flight = harness.entitlements.read_operation_for_action(key)
    assert in_flight.state is OperationLifecycleState.REVOCATION_PENDING, in_flight.state

    second = dataclasses.replace(harness.intent(role="admin"), intent_id="intent-2")
    second_token = harness.authorize(second, now=NOW + timedelta(hours=1, minutes=1))
    next_opener = _grant_routes(baseline_edges=[], granted_role="admin")
    blocked = _run(
        harness,
        next_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=second_token,
        now=NOW + timedelta(hours=1, minutes=1),
    )

    assert blocked.outcome == "refused", blocked
    # ``operation_in_flight`` is the HONEST reason here, and asserting the
    # ``expired_work_undrained`` code instead would be asserting a path this
    # state cannot reach: serialization is checked first, and an unresolved
    # call always leaves an operation in flight (see the comment above). The
    # SECURITY property -- no new managed access while unaccounted-for access
    # is outstanding -- is what the test pins, and both codes deliver it.
    assert blocked.reason == "operation_in_flight", blocked
    assert next_opener.calls == [], (
        f"a new grant reached GitHub while unaccounted-for access was outstanding: {next_opener.calls!r}"
    )

    # AND THE ADOPTED GRANT IS STILL THERE, unrevoked -- the reason the
    # refusal is correct rather than merely incidental.
    adopted = [sk for sk in harness.items(key) if sk.startswith("GRANT#")]
    assert adopted, "the uncertain write was not adopted as managed access"
    assert all(harness.item(key, sk)["revoked"] is False for sk in adopted)


# ===========================================================================
# 6. OVERLAPPING EXPIRY, driven from two REAL grants.
# ===========================================================================


def test_the_stronger_grant_expiring_first_leaves_the_weaker_one_intact(harness):  # noqa: F811
    """ "Overlapping roles/durations." Two managed grants coexist on one
    entitlement. When one expires, the target is the STRONGEST REMAINING
    UNEXPIRED role -- not the baseline, and not nothing.

    Both grants here are landed by the real grant path in sequence, so the
    overlap is one production code path produced rather than two rows written.

    THE FIXTURE DISCRIMINATES ACROSS THREE LEVELS: baseline ``read``, weaker
    grant ``write``, stronger grant ``admin``. A recompute that returned the
    baseline, or None, or the expiring role, each produces a different verb or
    permission -- so the single assertion below distinguishes all of them.
    """
    # Grant 1: write, 8 hours.
    first_opener = _grant_routes(baseline_edges=[_direct_edge("read")], granted_role="write")
    first_intent = dataclasses.replace(harness.intent(role="write"), requested_duration_hours=8)
    harness.publish_snapshots()
    first_token = harness.authorize(first_intent)
    first = _run(
        harness,
        first_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=first_token,
    )
    assert first.outcome == "active", first
    key = first_intent.entitlement_key()

    # Grant 2: admin, 2 hours -- the STRONGER but SHORTER one, so it is the
    # one that expires while the weaker grant is still live.
    second_intent = dataclasses.replace(harness.intent(role="admin"), intent_id="intent-2", requested_duration_hours=2)
    second_token = harness.authorize(second_intent, now=NOW + timedelta(minutes=1))
    second_opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "admin", "role_name": "admin"}),
        },
        # ONLY THREE GRAPHQL CALLS, and the reason is worth recording: the
        # FIRST baseline for this entitlement was already captured by grant 1,
        # so ``capture_first_baseline`` returns the STORED baseline and does
        # not walk again. The pages are therefore identity, pre-write state,
        # post-write evidence -- and scripting a fourth would have fed the
        # pre-write page to the verification read.
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("write")]),  # pre-write: grant 1's write
            _collaborators_page([_direct_edge("admin")]),  # post-write: admin landed
        ],
    )
    second = _run(
        harness,
        second_opener,
        lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}),
        token=second_token,
        now=NOW + timedelta(minutes=1),
    )
    assert second.outcome == "active", second
    assert second.grant_id != first.grant_id

    # The admin grant expires at +2h; the write grant runs to +8h.
    opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("write")],
    )
    result, _ = _expire(
        harness,
        grant_id=second.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=3),
        entitlement_key=key,
    )

    assert result.outcome == "revoked", result
    from tests.github_jit.test_revoke import _put_body

    assert _put_body(opener)["permission"] == "push", (
        "the downgrade did not land on the SURVIVING grant's role. Restoring the baseline here would have "
        "ended a still-valid grant early; deleting would have removed all access."
    )
    assert _delete_route() not in opener.calls, "a live overlapping grant was deleted"

    # The surviving grant is untouched and still live.
    surviving = harness.item(key, f"GRANT#{first.grant_id}")
    assert surviving["revoked"] is False


# ===========================================================================
# 7. EXTERNAL DRIFT AT CLEANUP TIME.
# ===========================================================================


def test_drift_discovered_at_cleanup_time_freezes_and_keeps_alerting(harness):  # noqa: F811
    """ "External drift." At expiry the observed direct role is neither what we
    granted nor what we captured: somebody changed it out of band while the
    grant was live.

    Cleanup must not guess. The entitlement is frozen for manual
    reconciliation, and the grant is NOT recorded as cleanly revoked on
    evidence the system cannot explain.

    THE FIXTURE DISCRIMINATES: granted ``admin``, captured baseline ``read``,
    observed ``maintain`` -- a third value belonging to neither source.
    """
    landed, key = _landed_admin_over_read(harness)

    opener = RouteOpener(
        {**_user_route()},
        graphql=[_revoke_collaborators_page("maintain")],  # NEITHER admin NOR read
    )
    result, alerts = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
    )

    assert result.outcome != "revoked", f"unexplained drift was reported as a clean revocation: {result!r}"
    assert _delete_route() not in opener.calls, "cleanup deleted a role it could not account for"

    operation = harness.item(key, "OPERATION")
    assert operation.get("frozen") is True or operation.get("manual_review") is True, (
        f"drift at cleanup time neither froze the entitlement nor flagged review: {dict(operation)!r}"
    )
    assert alerts, "unexplained drift did not page anyone"


def test_a_baseline_that_could_not_be_read_is_unknown_and_never_absent(harness):  # noqa: F811
    """THE TRI-STATE'S LOAD-BEARING CASE, end to end. The baseline walk FAILS
    (a 500, not an empty result). An incomplete read is UNKNOWN.

    ``known=False`` must never become ``direct_role=None``: an UNKNOWN
    baseline misfiled as ABSENT would tell expiry to DELETE, destroying
    whatever permanent direct role the user may have had. That is the most
    destructive single mistake available in this feature, which is why the
    model raises rather than returning a default.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="admin"))

    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
        },
        graphql=[_saml_page(), _json(500, {"message": "server error"})],
    )
    result = _run(
        harness, opener, lambda_client=LaneLambda(responses={GRANT_BROKER: _grant_broker_response()}), token=token
    )

    assert result.outcome != "active", result
    assert _put_route() not in opener.calls, (
        "A GRANT WAS WRITTEN WITHOUT A RESOLVED BASELINE. Expiry would then have no correct target."
    )

    key = harness.intent(role="admin").entitlement_key()
    stored = harness.entitlements.read_baseline_for_action(key)
    if stored is not None:
        assert stored.state is DirectBaseline.State.UNKNOWN, (
            f"a FAILED read was stored as {stored.state}. No non-success read may ever yield ABSENT."
        )
        assert stored.known is False
        try:
            role = stored.direct_role
        except ValueError as error:
            assert str(error) == "baseline_unresolved", error
        else:
            raise AssertionError(
                f"an UNKNOWN baseline returned direct_role={role!r} instead of raising; this is the exact "
                "confusion that makes expiry delete a permanent role"
            )


# ===========================================================================
# 8. LANE ISOLATION, stated as an endpoint property.
# ===========================================================================


def test_no_payload_field_can_move_work_between_lanes(harness):  # noqa: F811
    """LANE ISOLATION. The lane is fixed by WHICH ENDPOINT was invoked; there
    is no payload field that redirects work from one lane to another.

    Asserted on the recorded FunctionName -- the argument the invoke was
    actually given -- because a fake that ignored its arguments could not
    distinguish the lanes at all, and would pass this test while proving
    nothing.
    """
    landed, key = _landed_admin_over_read(harness)

    revoke_lambda = LaneLambda(responses={REVOKE_BROKER: _revoke_broker_response()})
    opener = RouteOpener(
        {**_user_route(), _put_route(): _json(204, {})},
        graphql=[_revoke_collaborators_page("admin"), _revoke_collaborators_page("read")],
    )
    result, _ = _expire(
        harness,
        grant_id=landed.grant_id,
        opener=opener,
        now=NOW + timedelta(hours=5),
        entitlement_key=key,
        lambda_client=revoke_lambda,
    )
    assert result.outcome == "revoked", result

    # EXACTLY ONE lane was invoked, and it was the revoke lane. The grant
    # broker's name never appears -- a shared endpoint with a lane field in
    # the body could not make this assertion.
    assert revoke_lambda.names() == [REVOKE_BROKER], revoke_lambda.names()
    assert GRANT_BROKER not in revoke_lambda.names()

    # And the payload the revoke lane received names no lane of its own to
    # override: authority comes from the endpoint.
    _, payload = revoke_lambda.invocations[0]
    assert payload.get("lane") in (None, "revoke"), (
        f"the revoke payload carries a lane selector {payload.get('lane')!r}; a caller-supplied lane is a "
        "confused-deputy hole"
    )
