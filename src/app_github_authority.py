"""The private GitHub authorization Lambda's entry point.

``github_authority_exec`` is an IAM role in
``infrastructure/terraform/github_jit.tf`` with ``aws_lambda_function.github_authority``
attached to it (Task 24), running this module's ``lambda_handler`` as its
``image_config.command``. The trusted boundary (``src/app_identity_boundary.py``,
its ``handle_github_jit_followup``/F path) invokes it with an ASYNC
(``Event``) ``lambda:InvokeFunction`` -- UNQUALIFIED, on the function
itself, never a ``live`` alias (spec 6.1: this function is count-gated with
no alias concept at all; both boundary call sites,
``_invoke_authority_if_budget_allows`` and ``_followup_deps._invoke_
authority``, pass ``qualifier=None``) -- which is why Lambda's own
async-invoke retry policy matters for the errors this module raises (see
``lambda_handler``'s own docstring on that). This
module's ``finally`` then nudges the boundary BACK, also asynchronously,
through ``src/github_jit/followup_nudge.py`` (Task 19a/19b), so F can
re-derive and re-render.

WHY THE AUTHORITY IS SPLIT ACROSS TWO PROCESSES, which is the non-obvious part
of this design and the reason this file is thin:

* The APPROVAL half runs on the trusted boundary
  (``src/app_identity_boundary.py``), not here. It has to: the decision commit
  is ONE DynamoDB transaction spanning the replay-claim table and the
  authority table, and a transaction cannot span two principals. Task 8 made
  that call and granted the boundary Put+Get on the authority table for
  exactly this reason. So request creation, the approval re-check
  (``GitHubRequestPolicy``) and cancellation all execute in the boundary
  process, through ``src/security/decision_dispatch.py``.

* The EXECUTION half runs HERE, because it needs ``UpdateItem`` on the
  authority table to claim an intent for execution -- an action the boundary
  deliberately does not have. ``reevaluate_before_execution`` followed by
  ``AuthorityStore.claim_intent_for_execution`` is this function's job, and
  Task 10 adds the KMS-signed authorization that the claim produces.

TASK 19b: THE DISPATCH LEASE AND GATE ORDER (spec I2/I3, PF3). Every
invocation now begins by taking the ``PENDING`` row's 45-second dispatch
lease (``src.github_jit.pending.PendingStore.take_lease``) BEFORE any other
gate runs -- including ``unknown_intent`` and ``not_approved``, both of which
used to be the first thing checked. Losing the lease race, or finding no row
at all, is not an error: it means either another invocation is already
handling this intent, or nothing has reached SUBMIT yet, and neither nudges
F (ruling P11 -- the lease HOLDER is the one that nudges, in ``finally``).
Once the lease is held, gates run in a fixed order (see the module's own
inline comments in ``lambda_handler``), and every exit either CLOSES the
``PENDING`` row or MOVES its due time, with a reason recorded -- a dispatch
row must never be left both open and unmoved, or nothing would ever look at
it again. "Moves" rather than "pushes forward": Task 20's successful-send
exit TIGHTENS the due time to just past the envelope's own (120s) expiry
rather than leaving the longer dispatch-phase due it inherited from
approval, because the earliest useful moment to re-check a sent row is
"has the envelope itself expired unconsumed", which arrives sooner than the
generic dispatch due ever did.

FIX ROUND 1 (Opus review, livelock). The invariant above -- "every exit
closes or pushes" -- covered every RETURN from the gate body, but not an
exception raised INSIDE it. An unhandled exception in steps 1-7 (a
transient DynamoDB fault, `is_enabled` itself raising) used to propagate
straight past every row-moving exit, leaving the row unmoved and
`last_reason`-less -- which F's `should_invoke_authority` (PF3) reads as
"never ran, invoke immediately". Every nudge from `finally` then re-invoked
this handler, which failed again, in a loop bounded only by Lambda's own
async-invoke retry policy (which retries and so multiplies the effect
rather than damping it) -- reproduced at 9+ invocations for one failure.
`_dispatch` now catches any `Exception` from the gate body, best-effort
pushes the row out with `last_reason="authority_error"`
(`pending.AUTHORITY_ERROR_BACKOFF`), and RE-RAISES -- the error stays
visible, but the row is never left both unmoved and unmarked.

TEAM REQUESTS take the same lease, the same approval and self-approval checks
and the same order of gates; the STORED request's type picks the path (see
``_dispatch_team``). Their envelope goes to the team grant queue.

Everything of substance lives in ``src/github_jit/authority.py``,
``src/github_jit/team_authority.py`` and ``src/github_jit/policy.py``. This
module only assembles the policy inputs from storage and hands them over -- the same shape every other handler in this
codebase has, and the reason the authority takes an explicit input bundle
rather than reading storage itself (see that module's docstring).
"""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime, timedelta

logger = logging.getLogger()
logger.setLevel(logging.INFO)

#: ``grant_failed`` closes get the dedicated log token (spec P5) only when the
#: resolution reason is one of these two entitlement-store admission
#: refusals -- an ordinary provider rejection or an ordinary post-claim
#: NOT_ATTEMPTED failure is NOT one of these two, and must not double-page an
#: operator who already gets the ordinary ``grant_failed`` cancellation.
#: ``dispatch_exhausted``/``dispatch_expired`` always get the token (they have
#: no resolution_reason to gate on) and are logged inline at their own exits.
_ALERTED_GRANT_FAILED_RESOLUTIONS = frozenset({"baseline_unresolved", "entitlement_frozen"})

#: How long an approved request waits when cleanup is behind.
CLEANUP_BEHIND_RETRY = timedelta(minutes=5)


def _authority_store():
    from src.config import get_table_name
    from src.github_jit.authority_store import AuthorityStore

    return AuthorityStore(
        table_name=get_table_name("github_authority"),
        audit_table_name=get_table_name("github_authority_audit"),
        region_name=os.environ.get("AWS_REGION"),
        accept_teams=True,
    )


def _team_store():
    """Read only here (``read_grant``): the team workers write these rows."""
    from src.config import get_table_name
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    return TeamEntitlementStore(
        table_name=get_table_name("github_team_entitlements"), region_name=os.environ.get("AWS_REGION")
    )


def _catalog_store():
    """The published team list's store (read only here)."""
    from src.config import get_table_name
    from src.github_jit.catalog import CatalogStore

    return CatalogStore(table_name=get_table_name("github_catalog"), region_name=os.environ.get("AWS_REGION"))


def _policy_store():
    from src.security.policy_authority import PolicyAuthorityStore

    return PolicyAuthorityStore(
        table_name=os.environ["POLICY_AUTHORITY_TABLE"],
        region_name=os.environ.get("AWS_REGION"),
    )


def _entitlement_store():
    """TASK 19b, gate 2 (dispatch-already-done). The SAME table the grant/
    revoke/reconcile workers use (``get_table_name("github_entitlements")``,
    already read by ``src.services.scim_deprovision`` and every GitHub JIT
    worker) -- Task 19a pre-added ``GITHUB_ENTITLEMENTS_TABLE`` to this
    function's terraform environment for exactly this read.
    """
    from src.config import get_table_name
    from src.github_jit.entitlement_store import EntitlementStore

    return EntitlementStore(table_name=get_table_name("github_entitlements"), region_name=os.environ.get("AWS_REGION"))


def _signer():
    """The KMS signer, wired to the PINNED key this role alone may use.

    ``GITHUB_AUTHORIZATION_KEY_ID`` is a subscript, not ``.get()``: a missing
    key id must fail loudly at the first authorization rather than resolve to
    ``None`` and produce a KMS error three frames away. Terraform sets it on
    this function's environment -- Task 24 attaches the function, and this
    task's report enumerates the variable and the ``kms:Sign`` grant it needs.
    """
    import boto3

    from src.github_jit.signing import AuthorizationSigner

    return AuthorizationSigner(
        kms_client=boto3.client("kms", region_name=os.environ.get("AWS_REGION")),
        key_id=os.environ["GITHUB_AUTHORIZATION_KEY_ID"],
    )


def _sqs_client():
    """The grant queue's client, built fresh per call (the same reason every
    other builder in this module is a function, not module state) -- the
    Lambda's DEFAULT config, not the ack path's tight-timeout one (global.md):
    this send happens on the worker-facing dispatch path, which is not
    racing the 2.5s ack deadline.
    """
    import boto3

    return boto3.client("sqs", region_name=os.environ.get("AWS_REGION"))


def _config():
    """The validated control set, including the 120-second execution TTL.

    Built from ``GitHubJitConfig``'s own plan-given defaults rather than from
    environment literals, so the TTL cannot drift from the value the plan
    fixed and the config object validates.
    """
    from src.github_jit.config import GitHubJitConfig

    return GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)


def _pending_store(store):
    """The lease/close/push-due API over the SAME table ``store`` (an
    ``AuthorityStore``) already holds a resource and a low-level client for --
    see ``src.github_jit.pending``'s module docstring for why the authority
    side of this table is ``UpdateItem``-based rather than the transact-only
    ``*_put`` functions the boundary and F use.
    """
    from src.github_jit.pending import PendingStore

    return PendingStore(store._table, store._client)  # noqa: SLF001 -- same-package internal wiring


def _log_dispatch_failed(intent_id: str, reason: str) -> None:
    """The FIXED token Task 24's metric filter matches (spec P5). Never
    reformatted or wrapped -- the filter pattern is this exact string."""
    logger.error("github_jit.authority.dispatch_failed reason=%s intent_id=%s", reason, intent_id)


def lambda_handler(event, context):
    """Execution-time re-evaluation, claim, and SIGNED AUTHORIZATION.

    The approval half does NOT arrive here -- see the module docstring. This
    entry point exists for the worker-facing half that needs ``UpdateItem``.

    TASK 19b GATE ORDER (binding, see progress.md rulings I2/I3/PF3 and the
    task brief); see ``_dispatch_body`` for the implementation:

      0. take_lease. False -> read the row; missing/closed -> nothing_to_dispatch,
         else dispatch_in_progress. Returns BEFORE the try: no nudge either way
         (P11 -- the lease LOSER never nudges; the HOLDER does, in `finally`).
      1. unknown intent -> close(unknown_intent).
      2. not_submitted (no EVIDENCE#submission) -> close(not_submitted) + ERROR log.
      3. not_approved -> close(not_approved).
      4. dispatch already done (an entitlement operation belonging to THIS
         intent's current authorization already exists) -> close
         (handed_to_reconcile / grant_failed).
      5. already sent this generation, not yet expired -> push_due(+60s).
      6. dispatch window elapsed since approval -> cancel dispatch_expired + close.
      7. grant_enabled is off at runtime -> cancel granting_paused + close (Q7:
         expire, never burst on resume).
      7c. a repository grant only: the cleanup sweep reports several stalled
         removals, has not reported for ten minutes or never has -> keep the request and
         push_due(+5m, cleanup_behind). No attempt is counted; step 6 ends it.
         Team grants have their own sweep, which publishes no such status.
      8. attempts exhausted -> cancel dispatch_exhausted + close. Incremented
         HERE, before minting, so the counter bounds MINTS, not merely
         refusals -- a configuration wait that pushes the row out via
         `last_reason` (step 9's installation branch) is never re-invoked by F
         before its own due time (`should_invoke_authority`, PF3), so it no
         longer burns an attempt every pass.
      9. re-evaluate, claim, resolve installation, sign, and (TASK 20) SEND
         the signed envelope to the grant queue -- `push_due(sent_expires_at
         + 60s, last_reason="sent")`, which TIGHTENS the due time rather than
         extending it (see the module docstring).

    EVERY RETURN either closes the row or moves its due time, with a reason
    recorded (R12);
    every UNHANDLED EXCEPTION from the gate body pushes it out with
    `last_reason="authority_error"` before re-raising (fix round 1) -- the
    property `tests/github_jit/test_app_authority.py`'s `GATE_SCENARIOS`
    parametrization checks every named RETURN exit, and
    `test_an_unexpected_exception_pushes_the_row_before_reraising` checks the
    exception path.
    """
    store = _authority_store()
    pending_store = _pending_store(store)
    intent_id = event["intent_id"]
    owner = context.aws_request_id
    now = datetime.now(UTC)

    # -- STEP 0: THE DISPATCH LEASE, BEFORE ANY OTHER GATE. -------------------
    if not pending_store.take_lease(intent_id, owner, now):
        from src.github_jit import pending as pending_mod

        row = pending_store.read(intent_id)
        if row is None or row.get("phase") == pending_mod.PHASE_CLOSED:
            return {"outcome": "skip", "reason": "nothing_to_dispatch"}
        return {"outcome": "skip", "reason": "dispatch_in_progress"}

    try:
        return _dispatch(intent_id, store=store, pending_store=pending_store, owner=owner, now=now)
    finally:
        # FIX ROUND 1 (item 5): a failing release must not skip the nudge --
        # F still needs to be re-driven even if the lease release itself hit
        # a transient fault (the lease will simply expire on its own after
        # DISPATCH_LEASE seconds either way).
        try:
            pending_store.release_lease(intent_id, owner)
        except Exception:  # noqa: BLE001 -- best-effort; the nudge below must still run
            logger.exception("github_jit.authority.release_lease_failed intent_id=%s", intent_id)

        from src.github_jit import followup_nudge

        followup_nudge.nudge(intent_id)


def _dispatch(intent_id, *, store, pending_store, owner, now):
    """Run the gate body while the lease is held, with the FIX ROUND 1
    exception safety net.

    Any `Exception` raised anywhere in `_dispatch_body` -- steps 1 through
    the mint -- is caught here: the row is best-effort pushed out with
    `last_reason="authority_error"` (backoff `pending.AUTHORITY_ERROR_BACKOFF`)
    so the very next `should_invoke_authority` check (PF3) sees a pushed-out
    due time and waits instead of firing again immediately, and then the
    ORIGINAL exception is RE-RAISED so it stays visible to Lambda (which
    still records and retries the invocation as failed, per its own async
    policy). If the push itself fails, that failure is logged and swallowed
    -- the original error must not be masked by a secondary one.
    """
    from src.github_jit import pending as pending_mod

    try:
        return _dispatch_body(intent_id, store=store, pending_store=pending_store, owner=owner, now=now)
    except Exception:
        try:
            pending_store.push_due(intent_id, now + pending_mod.AUTHORITY_ERROR_BACKOFF, last_reason="authority_error")
        except Exception:  # noqa: BLE001 -- best-effort; the original error must still propagate
            logger.exception("github_jit.authority.error_backoff_push_failed intent_id=%s", intent_id)
        raise


def _refuse_unapproved(intent_id, *, stored, store, pending_store, evaluation, decision, now) -> dict | None:
    """The approval and self-approval gates, for both kinds of request.

    Closes the row and returns the answer, or ``None`` when a decision row
    approves this request and its approver is not the requester.
    """
    from src.github_jit.authority import AUTHORITY_APPROVER
    from src.github_jit.requester_ids import is_email_actor
    from src.github_jit.self_approval import norm_email, requester_emails

    if decision.get("decision") != "approve":
        logger.warning(
            "github_jit.authority.not_approved intent_id=%s decision=%s",
            intent_id,
            decision.get("decision"),
        )
        pending_store.close(intent_id, reason="not_approved", now=now)
        return {"outcome": "deny", "reason": "not_approved"}

    # -- STEP 3 (continued): THE AUTHORITY RE-CHECK -- approver != requester.
    #
    # DEFENCE IN DEPTH for the self-approval guard, independent of the
    # boundary (`src.security.decision_dispatch.ApproverPolicy`). It exists
    # for two failure modes the boundary alone cannot rule out: a future
    # decision-writing path that forgets the boundary's check, and a
    # regression IN the boundary's own check. Both would still write a
    # decision row here with `decision == "approve"`, and this is the last
    # gate before that row is trusted.
    #
    # ZERO NEW READS: `decision` and `evaluation` are both already read above
    # (steps 2b/3). `AUTHORITY_APPROVER` is already imported from
    # `src.github_jit.authority`, which this module already imports.
    #
    # `approver_id == AUTHORITY_APPROVER` ("authority:auto") is NOT a human
    # decision -- automatic approval -- and is exempt from every check below:
    # no email is ever recorded for it, and requiring one would refuse every
    # auto-approved request.
    #
    # EVERY CLOSE BELOW IS A `pending_store.close(...)` ONLY, matching
    # `not_approved` immediately above -- deliberately NOT `record_cancellation`.
    # A cancellation intent's reason must be a member of the pinned, EXACT
    # `CANCELLATION_REASONS` set (`src/github_jit/cancellation_reasons.py`,
    # "a new reason is a spec change, not a typo"), and `self_approval`/
    # `approver_unverified` are execution-gate refusals, the same category
    # as `not_approved` -- which also closes the PENDING row without ever
    # writing a cancellation evidence row.
    #
    # EVERY CLOSE BELOW ALSO CALLS `_log_dispatch_failed` (Opus review I3):
    # a silent close here is exactly the version-skew/rollback/regression
    # signal an operator needs paged on, through the SAME
    # `github_dispatch_failed` metric filter `dispatch_expired`/
    # `dispatch_exhausted`/alerted `grant_refused:*` already use (P5) -- no
    # new filter, no terraform change, no new `CANCELLATION_REASONS` member.
    approver_id = decision.get("approver_id")
    if approver_id != AUTHORITY_APPROVER:
        if not approver_id:
            # M1 (Opus review): a decision row with NO approver identity at
            # all is a DIFFERENT failure from a proven self-match below --
            # there is nothing here to compare against the requester, so
            # calling it "self_approval" would overclaim what was actually
            # observed. Split from the equals-actor_id branch so a mutant
            # collapsing the two (`if approver_id and ...`) cannot silently
            # let a blank/missing approver_id proceed.
            logger.warning("github_jit.authority.approver_email_unverified intent_id=%s", intent_id)
            _log_dispatch_failed(intent_id, "approver_unverified")
            pending_store.close(intent_id, reason="approver_unverified", now=now)
            return {"outcome": "deny", "reason": "approver_unverified"}
        if approver_id == stored.intent.actor_id:
            # A Slack-origin requester approved their own click -- the
            # boundary's R1 should have refused this before any decision row
            # was ever written. Reaching here means that check was skipped or
            # regressed; refuse anyway rather than trust the row.
            logger.warning("github_jit.authority.self_approval_at_execution intent_id=%s", intent_id)
            _log_dispatch_failed(intent_id, "self_approval")
            pending_store.close(intent_id, reason="self_approval", now=now)
            return {"outcome": "deny", "reason": "self_approval"}
        if is_email_actor(stored.intent.actor_id):
            # Opus review I2: an UNVERIFIABLE requester. `requester_emails`
            # can legitimately return an EMPTY frozenset (a `web:` actor
            # whose email is blank after stripping, paired with a
            # non-`saml:` evidence_ref) -- `approver_email in frozenset()`
            # is `False`, so skipping this check would silently PROCEED.
            # Checked BEFORE reading `approver_email` from the decision row,
            # since it is a property of the STORED INTENT, not of that row.
            known_requester_emails = requester_emails(stored.intent, evaluation)
            if not known_requester_emails:
                logger.warning("github_jit.authority.requester_unverified intent_id=%s", intent_id)
                _log_dispatch_failed(intent_id, "approver_unverified")
                pending_store.close(intent_id, reason="approver_unverified", now=now)
                return {"outcome": "deny", "reason": "approver_unverified"}
            approver_email = norm_email(decision.get("approver_email") or "")
            if not approver_email:
                # FAIL CLOSED: a web-origin intent's decision row with no
                # recorded approver_email cannot be proven non-self here.
                # This is the safe direction for an expand/contract rollback
                # too (design section 4): an authority version with this
                # check, rolled forward past a boundary version that did not
                # yet write `approver_email`, refuses rather than trusting an
                # unproven row.
                logger.warning("github_jit.authority.approver_email_unverified intent_id=%s", intent_id)
                _log_dispatch_failed(intent_id, "approver_unverified")
                pending_store.close(intent_id, reason="approver_unverified", now=now)
                return {"outcome": "deny", "reason": "approver_unverified"}
            if approver_email in known_requester_emails:
                logger.warning("github_jit.authority.self_approval_at_execution intent_id=%s", intent_id)
                _log_dispatch_failed(intent_id, "self_approval")
                pending_store.close(intent_id, reason="self_approval", now=now)
                return {"outcome": "deny", "reason": "self_approval"}

    return None


def _refuse_undue(intent_id, *, authorization, pending_store, store, now) -> dict | None:
    """Steps 5 and 6, for both kinds of request."""
    from src.github_jit import pending as pending_mod
    from src.github_jit.authority import record_cancellation

    # -- STEP 5: already sent this generation and not yet expired. ---------
    row = pending_store.read(intent_id)
    sent_generation = row.get("sent_generation") if row else None
    sent_expires_at = row.get("sent_expires_at") if row else None
    if (
        sent_generation is not None
        and authorization is not None
        and int(sent_generation) == int(authorization.get("generation", -1))
        and sent_expires_at is not None
        and str(sent_expires_at) > pending_mod.iso(now)
    ):
        pending_store.push_due(
            intent_id,
            datetime.fromisoformat(str(sent_expires_at)) + timedelta(seconds=60),
            last_reason="already_sent",
        )
        return {"outcome": "skip", "reason": "already_sent"}

    # -- STEP 6: dispatch window elapsed since approval. --------------------
    approved_at_raw = row.get("approved_at") if row else None
    if approved_at_raw is not None:
        approved_at = datetime.fromisoformat(str(approved_at_raw))
        if now - approved_at > pending_mod.DISPATCH_WINDOW:
            record_cancellation(
                store=store, intent_id=intent_id, reason="dispatch_expired", actor_id="authority", now=now
            )
            pending_store.close(intent_id, reason="dispatch_expired", now=now)
            _log_dispatch_failed(intent_id, "dispatch_expired")
            return {"outcome": "deny", "reason": "dispatch_expired"}

    return None


def _refuse_exhausted(intent_id, *, pending_store, store, now) -> dict | None:
    """Step 8, for both kinds of request."""
    from src.github_jit import pending as pending_mod
    from src.github_jit.authority import record_cancellation

    # -- STEP 8: attempts, incremented BEFORE minting. ----------------------
    attempts = pending_store.increment_attempts(intent_id)
    if attempts > pending_mod.MAX_DISPATCH_ATTEMPTS:
        record_cancellation(
            store=store, intent_id=intent_id, reason="dispatch_exhausted", actor_id="authority", now=now
        )
        pending_store.close(intent_id, reason="dispatch_exhausted", now=now)
        _log_dispatch_failed(intent_id, "dispatch_exhausted")
        return {"outcome": "deny", "reason": "dispatch_exhausted"}

    return None


def _installation_refused(intent_id, reason, *, pending_store, now) -> dict:
    """Keep the request: the installation document is configuration."""
    # .reason, never str(exc): an authorization refusal's message may
    # quote caller-influenced identifiers, and this module's logs are
    # the audit surface.
    logger.warning(
        "github_jit.authority.installation_refused intent_id=%s reason=%s",
        intent_id,
        reason,
    )
    # A CONFIGURATION STATE, not a terminal one: an administrator may
    # seed the installation document at any time, so the row is
    # pushed out rather than closed. `should_invoke_authority` (F's
    # own PF3 guard) will not re-invoke this handler before the due
    # time arrives, so this no longer burns an attempt every pass.
    pending_store.push_due(intent_id, now + timedelta(minutes=10), last_reason=reason)
    return {"outcome": "deny", "reason": reason}


def _keep_for_later(intent_id, reason, *, pending_store, now) -> dict:
    """Leave the request open and look again in ten minutes."""
    pending_store.push_due(intent_id, now + timedelta(minutes=10), last_reason=reason)
    return {"outcome": "deny", "reason": reason}


def _send_authorization(intent_id, issued, *, queue_url, message, ttl_seconds, pending_store, now) -> None:
    """Send one signed envelope to its worker queue and record that it went."""
    # TASK 20: HAND THE SIGNED ENVELOPE TO THE WORKER, and record ONLY AFTER
    # the send succeeds.
    #
    # THE ORDER IS THE SAFETY PROPERTY. A send that raises must leave
    # `sent_generation` UNSET -- never set alongside or before the send --
    # because `_dispatch`'s exception wrapper (module docstring, fix round
    # 1) catches whatever propagates from here, pushes the row out with
    # `last_reason="authority_error"`, and RE-RAISES so Lambda's async retry
    # re-enters this handler. That retry must see no `sent_generation`, so
    # it mints a FRESH generation (superseding this one) rather than
    # believing generation `issued.generation` already went out when it
    # never left this process. Deliberately NOT wrapped in try/except here:
    # a caught-and-swallowed send failure would be indistinguishable from a
    # send that actually happened.
    #
    # THE EXPIRY GUARDING THE SEND is THE SAME `ttl_seconds` THE ENVELOPE
    # WAS SIGNED FOR (hoisted above) -- a `sent_expires_at` that outlived the
    # envelope would make step 5's already-sent gate shield a token that can
    # no longer verify.
    sent_expires_at = now + timedelta(seconds=ttl_seconds)
    _sqs_client().send_message(QueueUrl=queue_url, MessageBody=json.dumps(message))
    logger.info(
        "github_jit.authority.authorization_sent intent_id=%s generation=%s",
        intent_id,
        issued.generation,
    )
    pending_store.record_sent_generation(intent_id, issued.generation, expires_at=sent_expires_at)
    pending_store.push_due(intent_id, sent_expires_at + timedelta(seconds=60), last_reason="sent")


def _dispatch_team(intent_id, *, stored, store, pending_store, evaluation, decision, owner, now) -> dict:
    """``_dispatch_body`` from step 3 on, for a team request.

    What differs from a repository request: a permanent one has no hours and
    never proceeds on an automatic decision; "already done" is read from the
    team grant row; the team switch also stops it; and a team list that cannot
    be read or does not offer the team keeps the request for later.
    """
    from src.core.flags import is_enabled
    from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
    from src.github_jit.authority import (
        AUTHORITY_APPROVER,
        AUTHORIZATION_EVIDENCE_ID,
        AuthorityRefused,
        record_cancellation,
        resolve_installation,
    )
    from src.github_jit.authority_store import IntentCancelled
    from src.github_jit.inputs import load_policy_inputs
    from src.github_jit.org_config import parse_organizations
    from src.github_jit.policy import TEAM_ROLE
    from src.github_jit.team_authority import authorize_team_execution, reevaluate_team
    from src.github_jit.team_catalog import read_team_snapshot
    from src.github_jit.team_models import PERMANENT, team_grant_id
    from src.github_jit.team_signing import ADD_TEAM_MEMBER_ACTION

    intent = stored.intent
    approved_hours = decision.get("approved_duration_hours")
    permanent = intent.grant_mode == PERMANENT
    if permanent and decision.get("approver_id") == AUTHORITY_APPROVER:
        # Creation and re-evaluation both require a human for this. A row that
        # says otherwise is not an approval.
        logger.warning("github_jit.authority.permanent_without_human intent_id=%s", intent_id)
        _log_dispatch_failed(intent_id, "not_approved")
        pending_store.close(intent_id, reason="not_approved", now=now)
        return {"outcome": "deny", "reason": "not_approved"}
    # Hours must be absent for a permanent request and present for any other.
    if (approved_hours is None) != permanent:
        logger.warning("github_jit.authority.no_approved_duration intent_id=%s", intent_id)
        # A malformed decision leaves the person on "applying": page.
        _log_dispatch_failed(intent_id, "no_approved_duration")
        pending_store.close(intent_id, reason="no_approved_duration", now=now)
        return {"outcome": "deny", "reason": "no_approved_duration"}

    # -- the grant row is this request's own: its id comes from the intent.
    authorization = store.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
    if authorization is not None:
        grant = _team_store().read_grant(intent.entitlement_key(), team_grant_id(intent_id))
        if grant is not None and grant.state == "failed":
            record_cancellation(store=store, intent_id=intent_id, reason="grant_failed", actor_id="authority", now=now)
            pending_store.close(intent_id, reason="grant_failed", now=now)
            return {"outcome": "deny", "reason": "grant_failed"}
        # ``reserved`` is a delivery that stopped before anything reached GitHub.
        if grant is not None and grant.state != "reserved":
            pending_store.close(intent_id, reason="handed_to_reconcile", now=now)
            return {"outcome": "skip", "reason": "handed_to_reconcile"}

    refused = _refuse_undue(intent_id, authorization=authorization, pending_store=pending_store, store=store, now=now)
    if refused is not None:
        return refused

    if not is_enabled("github_jit.grant_enabled") or not is_enabled("github_jit.team_requests"):
        record_cancellation(store=store, intent_id=intent_id, reason="granting_paused", actor_id="authority", now=now)
        pending_store.close(intent_id, reason="granting_paused", now=now)
        return {"outcome": "deny", "reason": "granting_paused"}

    refused = _refuse_exhausted(intent_id, pending_store=pending_store, store=store, now=now)
    if refused is not None:
        return refused

    inputs = load_policy_inputs(
        role=TEAM_ROLE,
        requester_email=evaluation.get("requester_email") or "",
        provider=GITHUB_TEAM_RULE_PROVIDER,
    )
    try:
        snapshot = read_team_snapshot(_catalog_store())
    except LookupError as error:
        logger.warning(
            "github_jit.authority.team_list_unreadable intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
        )
        return _keep_for_later(intent_id, "team_unavailable", pending_store=pending_store, now=now)
    verdict = reevaluate_team(
        store=store,
        intent=intent,
        # A stored number is a ``Decimal``, which signing refuses.
        approved_duration_hours=None if permanent else int(approved_hours),
        stored_evaluation=evaluation,
        inputs=inputs,
        snapshot=snapshot,
        config=_config(),
        now=now,
    )
    if verdict.outcome != "proceed":
        logger.warning(
            "github_jit.authority.execution_refused intent_id=%s outcome=%s reason=%s",
            intent_id,
            verdict.outcome,
            verdict.reason,
        )
        # The list is at fault, not the request: not cancelled, so not closed.
        if verdict.reason == "team_unavailable":
            return _keep_for_later(intent_id, verdict.reason, pending_store=pending_store, now=now)
        pending_store.close(intent_id, reason=verdict.reason, now=now)
        return {"outcome": verdict.outcome, "reason": verdict.reason}

    try:
        store.claim_intent_for_execution(intent_id, worker_id=owner, now=now)
    except IntentCancelled:
        logger.warning("github_jit.authority.claim_cancelled intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="cancelled", now=now)
        return {"outcome": "deny", "reason": "cancelled"}

    try:
        installation_id = resolve_installation(
            _policy_store(),
            organization_id=intent.organization_id,
            configured_organizations=parse_organizations(os.environ["GITHUB_ORGANIZATIONS"]).ids,
        )
    except AuthorityRefused as refused:
        return _installation_refused(intent_id, refused.reason, pending_store=pending_store, now=now)

    # The version the approver decided under, with no fallback, as for repositories.
    policy_version = decision.get("policy_version")
    if not policy_version:
        logger.warning("github_jit.authority.no_policy_version intent_id=%s", intent_id)
        _log_dispatch_failed(intent_id, "no_policy_version")
        pending_store.close(intent_id, reason="no_policy_version", now=now)
        return {"outcome": "deny", "reason": "no_policy_version"}

    ttl_seconds = _config().execution_authorization_ttl_seconds
    try:
        issued = authorize_team_execution(
            store=store,
            signer=_signer(),
            intent=intent,
            # The verdict's hours, never the decision's: signing has no limit of its own.
            approved_duration_hours=verdict.approved_duration_hours,
            policy_version=str(policy_version),
            installation_id=installation_id,
            ttl_seconds=ttl_seconds,
            now=now,
        )
    except IntentCancelled:
        logger.warning("github_jit.authority.authorization_cancelled intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="cancelled", now=now)
        return {"outcome": "deny", "reason": "cancelled"}

    logger.info(
        "github_jit.authority.execution_authorized intent_id=%s hours=%s generation=%s",
        intent_id,
        verdict.approved_duration_hours,
        issued.generation,
    )
    _send_authorization(
        intent_id,
        issued,
        queue_url=os.environ["GITHUB_TEAM_GRANT_QUEUE_URL"],
        message={"action": ADD_TEAM_MEMBER_ACTION, "authorization": issued.token},
        ttl_seconds=ttl_seconds,
        pending_store=pending_store,
        now=now,
    )
    # No token in the answer, for the reason ``_dispatch_body`` gives.
    return {
        "outcome": "proceed",
        "approved_duration_hours": verdict.approved_duration_hours,
        "operation_generation": issued.generation,
        "grant_deadline": issued.grant_deadline.isoformat(),
    }


def _dispatch_body(intent_id, *, store, pending_store, owner, now):
    """Steps 1-9 of the gate order -- see `lambda_handler`'s docstring."""
    from src.core.flags import is_enabled
    from src.github_jit.authority import (
        AUTHORIZATION_EVIDENCE_ID,
        AuthorityRefused,
        authorize_execution,
        record_cancellation,
        reevaluate_before_execution,
        resolve_installation,
    )
    from src.github_jit.authority_store import IntentCancelled
    from src.github_jit.decision_status import classify_operation, operation_belongs_to_intent
    from src.github_jit.inputs import load_policy_inputs
    from src.github_jit.org_config import parse_organizations
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.cleanup_gate import assert_cleanup_healthy
    from src.github_jit.signing import GRANT_ACTION, GRANT_AUDIENCE
    from src.github_jit.target_kinds import TEAM
    from src.github_jit.team_models import kind_of_intent

    # -- STEP 1: unknown intent. ------------------------------------------
    stored = store.read_intent_for_action(intent_id)
    if stored is None:
        logger.warning("github_jit.authority.unknown_intent intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="unknown_intent", now=now)
        return {"outcome": "deny", "reason": "unknown_intent"}

    # -- STEP 2: not_submitted. --------------------------------------------
    submission = store.read_evidence(intent_id, "submission")
    if submission is None:
        logger.error("github_jit.authority.not_submitted intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="not_submitted", now=now)
        return {"outcome": "deny", "reason": "not_submitted"}

    evaluation = store.read_evidence(intent_id, "evaluation") or {}

    # -- STEP 3: not_approved. ----------------------------------------------
    #
    # AN APPROVAL IS A DECISION ROW, AND NOTHING ELSE COUNTS.
    #
    # ``_evaluate`` computes ``approved_duration_hours`` for EVERY request,
    # including one routed to manual approval -- it is "what would be
    # granted if this were approved", not "what was approved". Falling
    # back to it would let a pending, never-approved manual request
    # re-evaluate clean, claim, and execute: an authorization hole, and a
    # silent one, because the log line would read execution_authorized.
    #
    # So the ONE representation of "approved" is a decision evidence row
    # whose decision is "approve". Automatic approval writes that row at
    # creation for exactly this reason, rather than being inferred from
    # the mode.
    decision = store.read_evidence(intent_id, "decision") or {}
    refused = _refuse_unapproved(
        intent_id,
        stored=stored,
        store=store,
        pending_store=pending_store,
        evaluation=evaluation,
        decision=decision,
        now=now,
    )
    if refused is not None:
        return refused

    # THE STORED REQUEST'S TYPE PICKS THE PATH, never anything in the event,
    # and before anything that claims or signs: those writes do not check it.
    if kind_of_intent(stored.intent) == TEAM:
        return _dispatch_team(
            intent_id,
            stored=stored,
            store=store,
            pending_store=pending_store,
            evaluation=evaluation,
            decision=decision,
            owner=owner,
            now=now,
        )

    approved_hours = decision.get("approved_duration_hours")
    if approved_hours is None:
        logger.warning("github_jit.authority.no_approved_duration intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="no_approved_duration", now=now)
        return {"outcome": "deny", "reason": "no_approved_duration"}

    # -- STEP 4: dispatch already done for THIS intent's authorization. ----
    #
    # The entitlement operation row is keyed per ENTITLEMENT, not per
    # intent, so it only counts as "this dispatch already ran" when its
    # nonce equals the intent's CURRENT authorization's nonce
    # (operation_belongs_to_intent, Ruling P2 / Task 9).
    authorization = store.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
    if authorization is not None:
        operation = _entitlement_store().read_operation_for_action(stored.intent.entitlement_key())
        if operation is not None and operation_belongs_to_intent(operation.nonce, authorization.get("nonce")):
            classification = classify_operation(operation.state, operation.outcome, operation.resolution_reason)
            if classification in ("success", "no_change", "unknown"):
                pending_store.close(intent_id, reason="handed_to_reconcile", now=now)
                return {"outcome": "skip", "reason": "handed_to_reconcile"}
            if classification == "definitive_failure":
                record_cancellation(
                    store=store, intent_id=intent_id, reason="grant_failed", actor_id="authority", now=now
                )
                pending_store.close(intent_id, reason="grant_failed", now=now)
                resolution_reason = operation.resolution_reason
                if resolution_reason in _ALERTED_GRANT_FAILED_RESOLUTIONS:
                    _log_dispatch_failed(intent_id, f"grant_refused:{resolution_reason}")
                return {"outcome": "deny", "reason": "grant_failed"}
            # classification == "not_this_grant": falls through -- no
            # operation for THIS dispatch, proceed as if none existed.

    # -- STEPS 5 and 6: already sent, and the dispatch window. ---------------
    refused = _refuse_undue(intent_id, authorization=authorization, pending_store=pending_store, store=store, now=now)
    if refused is not None:
        return refused

    # -- STEP 7: grant_enabled read at RUNTIME (I5/Q7). ----------------------
    if not is_enabled("github_jit.grant_enabled"):
        record_cancellation(store=store, intent_id=intent_id, reason="granting_paused", actor_id="authority", now=now)
        pending_store.close(intent_id, reason="granting_paused", now=now)
        return {"outcome": "deny", "reason": "granting_paused"}

    # -- STEP 7b: a NON-PRIMARY org is refused while multi_org_picker is off. --
    # granting_paused is reused: CANCELLATION_REASONS is an exact pinned set.
    # The primary org is the first GITHUB_ORGANIZATIONS entry. An org that is
    # not configured at all is left to resolve_installation, which refuses it
    # as organization_not_configured whatever the flag says.
    configured = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    intent_org = stored.intent.organization_id
    if (
        intent_org in configured
        and intent_org != configured.primary.organization_id
        and not is_enabled("github_jit.multi_org_picker")
    ):
        logger.warning("github_jit.authority.organization_paused organization=%s", stored.intent.organization_id)
        record_cancellation(store=store, intent_id=intent_id, reason="granting_paused", actor_id="authority", now=now)
        pending_store.close(intent_id, reason="granting_paused", now=now)
        return {"outcome": "deny", "reason": "granting_paused"}

    # -- STEP 7c: no new access while removals are behind. ------------------
    # Before anything that claims or signs, and only here: removal never
    # passes this gate.
    try:
        assert_cleanup_healthy(_entitlement_store(), now=now)
    except PolicyBlocked as blocked:
        logger.error("github_jit.authority.cleanup_unhealthy intent_id=%s reason=%s", intent_id, blocked.reason)
        pending_store.push_due(intent_id, now + CLEANUP_BEHIND_RETRY, last_reason="cleanup_behind")
        return {"outcome": "deny", "reason": "cleanup_behind"}

    # -- STEP 8: attempts. ----------------------------------------------------
    refused = _refuse_exhausted(intent_id, pending_store=pending_store, store=store, now=now)
    if refused is not None:
        return refused

    # -- STEP 9: the pre-existing flow: re-evaluate, claim, resolve, sign. --
    inputs = load_policy_inputs(
        role=stored.intent.role,
        requester_email=evaluation.get("requester_email") or "",
    )
    verdict = reevaluate_before_execution(
        store=store,
        intent=stored.intent,
        approved_duration_hours=int(approved_hours),
        stored_evaluation=evaluation,
        inputs=inputs,
        now=now,
    )
    if verdict.outcome != "proceed":
        logger.warning(
            "github_jit.authority.execution_refused intent_id=%s outcome=%s reason=%s",
            intent_id,
            verdict.outcome,
            verdict.reason,
        )
        # _deny (eligibility_revoked / duration_catalog_unconfigured / ...)
        # and requires_reapproval (routing_tightened) both already
        # recorded their own cancellation inside reevaluate_before_execution
        # -- this handler only needs to close the dispatch row to match.
        pending_store.close(intent_id, reason=verdict.reason, now=now)
        return {"outcome": verdict.outcome, "reason": verdict.reason}

    try:
        store.claim_intent_for_execution(intent_id, worker_id=owner, now=now)
    except IntentCancelled:
        logger.warning("github_jit.authority.claim_cancelled intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="cancelled", now=now)
        return {"outcome": "deny", "reason": "cancelled"}

    # TASK 10: THE LAST GATE. Everything above DECIDED; this turns the
    # decision into something a DIFFERENT principal can act on.
    #
    # The installation is resolved BEFORE anything is signed, so an
    # unconfigured or mismatched installation refuses rather than minting
    # an envelope naming an installation that does not exist. Read from
    # protected storage on every authorization rather than cached: an
    # administrator who moves the installation must see the next grant
    # use the new one.
    try:
        installation_id = resolve_installation(
            _policy_store(),
            organization_id=stored.intent.organization_id,
            configured_organizations=parse_organizations(os.environ["GITHUB_ORGANIZATIONS"]).ids,
        )
    except AuthorityRefused as refused:
        return _installation_refused(intent_id, refused.reason, pending_store=pending_store, now=now)

    # POLICY VERSION FROM THE DECISION ROW, not from the fresh
    # re-evaluation. The envelope must say which policy AUTHORIZED this,
    # and that is the one the approver decided under. Signing the current
    # version would make the envelope claim authority from a policy
    # nobody approved against -- and re-evaluation has already refused
    # anything the current policy denies, so the current version adds no
    # safety and loses the provenance. NO FALLBACK, deliberately. Every
    # decision row this system writes carries it: dispatch_decision
    # co-commits `"policy_version": str(policy_version)` for a human
    # click and _commit_automatic_approval writes the same field for an
    # automatic one. A row without it did not come from either path, and
    # a fallback would sign SOMETHING for a row nobody can explain --
    # silent degradation on the one field whose job is to say what
    # authorized this.
    policy_version = decision.get("policy_version")
    if not policy_version:
        logger.warning("github_jit.authority.no_policy_version intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="no_policy_version", now=now)
        return {"outcome": "deny", "reason": "no_policy_version"}
    policy_version = str(policy_version)

    # HOISTED SO THE SEND (below) AND THE SIGNING TTL ARE PROVABLY THE SAME
    # NUMBER, not two separate `_config()` calls that a later edit could
    # silently let drift apart.
    ttl_seconds = _config().execution_authorization_ttl_seconds

    try:
        issued = authorize_execution(
            store=store,
            signer=_signer(),
            intent=stored.intent,
            # THE APPROVED HOURS, floored by re-evaluation -- never the
            # REQUESTED hours on the intent. The envelope is what the
            # worker obeys; if it carried the request, the approval
            # would be decorative.
            approved_duration_hours=verdict.approved_duration_hours,
            policy_version=policy_version,
            installation_id=installation_id,
            action=GRANT_ACTION,
            audience=GRANT_AUDIENCE,
            ttl_seconds=ttl_seconds,
            now=now,
        )
    except IntentCancelled:
        # A cancellation that landed between the claim and the
        # generation bump. The conditional write is what makes it lose,
        # rather than the earlier read -- so this is a normal race, not
        # an error.
        logger.warning("github_jit.authority.authorization_cancelled intent_id=%s", intent_id)
        pending_store.close(intent_id, reason="cancelled", now=now)
        return {"outcome": "deny", "reason": "cancelled"}

    logger.info(
        "github_jit.authority.execution_authorized intent_id=%s hours=%s generation=%s",
        intent_id,
        verdict.approved_duration_hours,
        issued.generation,
    )

    _send_authorization(
        intent_id,
        issued,
        queue_url=os.environ["GITHUB_GRANT_QUEUE_URL"],
        message={"authorization": issued.token, "intent_id": intent_id, "generation": issued.generation},
        ttl_seconds=ttl_seconds,
        pending_store=pending_store,
        now=now,
    )

    return {
        "outcome": "proceed",
        "approved_duration_hours": verdict.approved_duration_hours,
        # OPUS REVIEW, FIX ROUND 1 (minor 4): the SIGNED TOKEN is deliberately
        # NOT in this return value. This function is reached only by an
        # ASYNC (Event) invoke (module docstring), so this dict is never read
        # by a caller today -- but Lambda CAN attach an OnSuccess destination
        # to an async invocation's RESULT, and a destination configured later
        # (an event bus, a second queue, a log sink) would then durably
        # persist a live, unexpired authorization outside the one channel
        # (the grant queue, sent above) this design deliberately scopes it
        # to. The queue already carries the token; this return value no
        # longer needs to repeat it, and MUST NOT, so that adding an
        # OnSuccess destination later can never leak one.
        "operation_generation": issued.generation,
        # THE DURABLE DEADLINE, which the envelope deliberately does NOT
        # carry: it is authority state a worker READS, not a value a
        # caller is handed and could recompute. Returned here so a
        # caller can see that a renewal did not move it.
        "grant_deadline": issued.grant_deadline.isoformat(),
    }
