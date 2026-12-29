"""F (a): state, idempotent re-render, marker-guarded notifications, and
``should_invoke_authority`` (plan Task 15; design sections 4-6).

This file also hosts the shared follow-up fixture (``_FollowupHarness`` /
the ``f``/``f_web``/``f_auto`` fixtures and the pinned ``_ScriptedSlack``)
that Tasks 16, 17 and 26 import -- its API is FIXED by the brief and must
not drift.
"""

from __future__ import annotations

import dataclasses
import inspect
from datetime import UTC, datetime, timedelta

import pytest
from slack_sdk.web.base_client import BaseClient
from src.github_jit import pending as pending_mod
from src.github_jit.entitlement_store import StoredOperation
from src.github_jit.models import OperationLifecycleState, ProviderOutcome
from src.security.github_followup import (
    FollowupDeps,
    read_snapshot,
    rerender_all,
    resolve_approval_post,
    run_followup,
    should_invoke_authority,
)
from src.security.slack_rendering import DM_TEXT, STATUS_TEXT

from tests.security.test_decision_dispatch import DecisionRefused, _evidence, _Harness

INTENT_ID = "intent-1"
REQUESTER = "U_REQUESTER"
APPROVER = "U_APPROVER"
CHANNEL = "C_APPROVALS"
MESSAGE_TS = "222.333"
APPROVAL_CHANNEL = "C0APPROVALS1"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)

iso = pending_mod.iso


# ---------------------------------------------------------------------------
# The pinned recording Slack -- a subclass of test_slack_gateway's
# _RecordingSlack with an INCREMENTING ts (a fixed ts would put the audit
# notice, the approval post and the thread reply on one protected key and
# make the thread_ts assertion vacuous) and the scripting hooks Task 16
# needs.
# ---------------------------------------------------------------------------


class _ScriptedSlack:
    """Stands in for the real WebClient. Every construction site (the
    gateway's ``self._slack`` AND its shallow-copied ``self._approval_slack``,
    per ``SlackGateway.__init__``) must share ONE instance of the mutable
    state below -- a shallow copy shares ``.calls`` (a list) but NOT a
    ``next_ts`` int or a scripted-failure flag, so every piece of shared
    state here lives in mutable CONTAINERS (a list cursor, a dict), never a
    plain attribute a ``copy.copy`` would fork.
    """

    def __init__(self):
        self.calls = []
        self._ts_counter = [1]
        self._script = {
            "fail_next_post": None,
            "history_pages": None,
            "history_error": None,
            # T15-R1 (fix round 1, defect 2): kept in its OWN slot, separate
            # from "fail_next_post" -- api_call sets "fail_next_post" back to
            # None the moment the scripted failure actually fires (so a
            # SECOND post is not also scripted to fail), and landed_message()
            # is always called AFTER that post, so reading landed_ts off
            # "fail_next_post" read None every time. This slot is set at
            # fail_next_post() call time and never cleared by api_call.
            "last_landed_ts": None,
            # users.lookupByEmail: {"user": {...}} answers it, {"error": code} fails it.
            "lookup": {"error": "users_not_found"},
        }

    def _record(self, api_method: str, kwargs: dict, response: dict | None = None) -> None:
        """Append the call, tagging its kwargs dict with the RESPONSE ts
        under a private key (``_ts``) that no real Slack argument uses --
        the request body itself never carries the server-assigned ts, and
        test helpers (``last_post_ts``) need to read it back per call."""
        tagged = dict(kwargs)
        if response is not None and "ts" in response:
            tagged["_ts"] = response["ts"]
        self.calls.append((api_method, tagged))

    def _next_ts(self) -> str:
        n = self._ts_counter[0]
        self._ts_counter[0] += 1
        return f"100.{n:06d}"

    def fail_next_post(self, definite: bool, landed_ts: str | None = None) -> None:
        self._script["fail_next_post"] = {"definite": definite, "landed_ts": landed_ts}
        if landed_ts is not None:
            self._script["last_landed_ts"] = landed_ts

    def history_pages(self, pages: list[list[dict]]) -> None:
        self._script["history_pages"] = list(pages)

    def lookup_returns(self, user_id: str) -> None:
        self._script["lookup"] = {"user": {"id": user_id}}

    def lookup_fails(self, code: str) -> None:
        self._script["lookup"] = {"error": code}

    def history_error(self, code: str) -> None:
        self._script["history_error"] = code

    def landed_message(self, ts: str | None = None) -> dict:
        landed = ts or self._script.get("last_landed_ts")
        return {"ts": landed, "bot_id": "B_OURS", "app_id": "A_OURS", "metadata": _OUR_APPROVAL_METADATA(INTENT_ID)}

    def api_call(self, api_method, **kwargs):
        allowed = set(inspect.signature(BaseClient.api_call).parameters) - {"self", "api_method"}
        unexpected = set(kwargs) - allowed
        if unexpected:
            raise TypeError(f"api_call() got an unexpected keyword argument {sorted(unexpected)[0]!r}")

        if api_method == "conversations.history":
            if self._script["history_error"] is not None:
                from slack_sdk.errors import SlackApiError

                code = self._script["history_error"]
                self._record(api_method, kwargs)
                raise SlackApiError(message=code, response={"ok": False, "error": code})
            pages = self._script["history_pages"] or [[]]
            page = pages.pop(0) if pages else []
            self._record(api_method, kwargs)
            # A DISTINCT cursor per remaining page -- gateway.find_approval_post
            # follows next_cursor until it is empty AND raises on a REPEATED
            # cursor (its own M4 guard), so a constant non-empty value would
            # trip that guard and an always-empty one (as an earlier draft of
            # this fixture had) would silently stop pagination at page one,
            # making `history_pages([[...], [...], [...]])` -- a THREE-page
            # scripted history -- indistinguishable from a one-page fixture to
            # every caller. Cursor is empty once every scripted page is spent.
            next_cursor = f"cursor-{len(pages)}" if pages else ""
            return {"ok": True, "messages": page, "response_metadata": {"next_cursor": next_cursor}}

        if api_method == "users.lookupByEmail":
            self._record(api_method, kwargs)
            script = self._script["lookup"]
            if "error" in script:
                from slack_sdk.errors import SlackApiError

                raise SlackApiError(message=script["error"], response={"ok": False, "error": script["error"]})
            return {"ok": True, **script}

        if api_method == "auth.test":
            self._record(api_method, kwargs)
            return {"ok": True, "bot_id": "B_OURS", "app_id": "A_OURS"}

        if api_method == "chat.postMessage":
            script = self._script["fail_next_post"]
            if script is not None:
                self._script["fail_next_post"] = None
                self._record(api_method, kwargs)
                from slack_sdk.errors import SlackApiError

                if script["definite"]:
                    raise SlackApiError(
                        message="channel_not_found", response={"ok": False, "error": "channel_not_found"}
                    )
                raise SlackApiError(message="timeout", response={})
            channel = kwargs["json"].get("channel")
            ts = self._next_ts()
            response = {"ok": True, "ts": ts, "channel": channel}
            self._record(api_method, kwargs, response)
            return response

        response = {"ok": True, "ts": self._next_ts(), "channel": kwargs.get("json", {}).get("channel")}
        self._record(api_method, kwargs, response)
        return response


def _OUR_APPROVAL_METADATA(intent_id: str) -> dict:
    from src.security.slack_gateway import APPROVAL_POST_EVENT_TYPE

    return {"event_type": APPROVAL_POST_EVENT_TYPE, "event_payload": {"intent_id": intent_id}}


class _FollowupHarness:
    """Wraps ``_Harness`` (from test_decision_dispatch) with a recording
    Slack and the follow-up fixture surface pinned by the Task 15 brief.
    """

    def __init__(self, *, actor_id: str = REQUESTER, approver_id: str = APPROVER, config: dict | None = None):
        self.now = NOW
        self.intent_id = INTENT_ID
        self.harness = _Harness()
        self.authority = self.harness.authority
        self.replay = self.harness.replay
        self.protected = self.harness.protected

        self.slack = _ScriptedSlack()
        # Rebuild the gateway over the recording Slack, but keep it as the
        # harness's OWN gateway too -- Task 16's `f.harness.dispatch(...)`
        # must see the same protected store AND the same recording Slack.
        from src.security.slack_gateway import SlackGateway

        self.gateway = SlackGateway(slack_client=self.slack, protected_store=self.protected)
        self.harness.gateway = self.gateway

        self.config = dict(config or {"approval_channel": APPROVAL_CHANNEL})
        self.authority_invokes: list[str] = []
        self.operation: StoredOperation | None = None
        self.nonce = "nonce-1"

        # The approval deadline the harness's seeded PENDING row carries:
        # `approval_put(submitted_at=NOW - 1h)` -> `approval_deadline =
        # submitted_at + 48h = NOW + 47h`.
        self.deadline = NOW - timedelta(hours=1) + timedelta(hours=48)

        self._actor_id = actor_id
        self._approver_id = approver_id
        self.confirm_ts = "1.000001"  # outside _ScriptedSlack's incrementing range
        self.approval_ts: str | None = None

        if actor_id != REQUESTER:
            self._reseed_intent_for_actor(actor_id)

        if not actor_id.startswith("web:"):
            # Record the confirm coordinate DIRECTLY -- never through
            # gateway.post_github_confirmation, which would post a real
            # chat.postMessage to the requester and break every
            # `len(dms) == 1` assertion in this file. A web-originated
            # request has NO Slack confirmation at all (a browser has no
            # channel to post back to -- src/handlers/github_jit.py's web
            # variant binds `post_confirmation=None`), so recording one here
            # for a `web:` actor would assert something production never
            # does.
            self.protected.record(actor_id, self.confirm_ts, self.intent_id, kind="confirmation")
            self.authority.save_evidence(
                self.intent_id,
                evidence_id="slack_confirmation",
                payload={"channel": actor_id, "ts": self.confirm_ts},
                now=NOW,
            )

    # -- intent construction for the web actor variant ----------------------

    def _reseed_intent_for_actor(self, actor_id: str) -> None:
        """Overwrite the harness-seeded INTENT row's actor_id via a raw
        put_item (``save_intent`` would raise ``IntentConflict`` on a
        different snapshot under the same id, by design)."""
        from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

        intent = GrantIntent(
            intent_id=self.intent_id,
            identity=VerifiedGitHubIdentity(
                actor_id=actor_id,
                github_user_id="gh-1",
                github_login="alice",
                evidence_ref="saml-evidence-1",
            ),
            actor_id=actor_id,
            organization_id="org-1",
            repository_id="repo-1",
            role="write",
            requested_duration_hours=4,
            justification="ship the fix",
            requested_at=NOW,
        )
        item = self.authority._intent_item(intent, now=NOW)
        self.authority._table.put_item(Item=item)

    # -- Task 17: a second, independent intent under the SAME harness -------

    def reset_with_fresh_intent(self) -> None:
        """Task 17's ``test_never_a_decision_alongside_an_approval_expired_
        cancellation`` runs its two orders IN THE SAME TEST, so each needs its
        own never-before-decided intent rather than reusing ``INTENT_ID``
        (whose PENDING row the first order already closed). Mints a new
        intent id, seeds its INTENT row plus an approval-phase PENDING row
        (mirroring ``_Harness.__init__``'s own seeding of ``INTENT_ID``), and
        records a fresh approval coordinate for it -- everything
        ``submitted_and_prompted()`` normally sets up, but for THIS intent id,
        since the shared ``_Harness`` only ever seeds ``INTENT_ID`` once at
        construction.

        Updates ``self.intent_id``/``self.approval_ts`` so every fixture
        helper (which now reads ``self.intent_id`` rather than the module
        constant) and every assertion helper transparently operate on the new
        intent from here on.
        """
        import uuid

        from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

        self.intent_id = f"intent-{uuid.uuid4().hex[:8]}"
        intent = GrantIntent(
            intent_id=self.intent_id,
            identity=VerifiedGitHubIdentity(
                actor_id=self._actor_id,
                github_user_id="gh-1",
                github_login="alice",
                evidence_ref="saml-evidence-1",
            ),
            actor_id=self._actor_id,
            organization_id="org-1",
            repository_id="repo-1",
            role="write",
            requested_duration_hours=4,
            justification="ship the fix",
            requested_at=NOW,
        )
        item = self.authority._intent_item(intent, now=NOW)
        self.authority._table.put_item(Item=item)
        self.authority.transact_write(
            [pending_mod.approval_put(self.authority.table_name, self.intent_id, submitted_at=NOW - timedelta(hours=1))]
        )

        self.approval_ts = f"3.{uuid.uuid4().hex[:6]}"
        self.protected.record(APPROVAL_CHANNEL, self.approval_ts, self.intent_id, kind="approval")
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="slack_approval",
            payload={"channel": APPROVAL_CHANNEL, "ts": self.approval_ts},
            now=NOW,
        )
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="submission",
            payload={"route": "approval", "actor_id": self._actor_id},
            now=NOW,
        )

    def ev(self, now: datetime, *, intent_id: str | None = None, **kwargs):
        """Task 17: ``_evidence()`` from ``test_decision_dispatch.py`` binds
        its default ``digest`` to the module-level ``INTENT_ID`` fixed
        intent snapshot (``_intent()``) -- wrong once ``reset_with_fresh_
        intent`` has minted a DIFFERENT intent id with its own snapshot,
        since the digest is recomputed from the STORED snapshot at dispatch
        time (``bind_action``) and a mismatched digest is refused before the
        click is ever bound, for the wrong reason. Recomputes the digest from
        THIS harness's own current intent (``self.intent_id``) instead, and
        defaults ``channel_id``/``message_ts`` to the fixture's OWN recorded
        approval coordinate -- the module-level ``CHANNEL``/``MESSAGE_TS``
        constants were never recorded for a freshly minted intent, so a click
        claiming them would fail the coordinate check, again for the wrong
        reason.
        """
        from src.security.evidence import intent_digest

        target_intent_id = intent_id if intent_id is not None else self.intent_id
        stored = self.authority.read_intent_for_action(target_intent_id)
        kwargs.setdefault("digest", intent_digest(stored.intent))
        kwargs.setdefault("channel_id", APPROVAL_CHANNEL)
        kwargs.setdefault("message_ts", self.approval_ts)
        return _evidence(intent_id=target_intent_id, signed_at=now, **kwargs)

    # -- pinned fixture API --------------------------------------------------

    def deps(self, now: datetime | None = None) -> FollowupDeps:
        return FollowupDeps(
            authority_store=self.authority,
            replay_store=self.replay,
            gateway=self.gateway,
            read_operation=lambda entitlement_key: self.operation,
            read_config=lambda key: self.config.get(key),
            repository_name=lambda repository_id, *, organization_id: None,
            invoke_authority=self._invoke_authority,
            now=now if now is not None else self.now,
        )

    def _invoke_authority(self, intent_id: str) -> bool:
        self.authority_invokes.append(intent_id)
        return True

    def advance(self, *, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)

    def submitted(self, *, route: str = "approval") -> None:
        """Submission evidence + a PENDING approval row, no prompt.

        ``route="execute"`` models the auto-approve/execute SUBMIT route
        (``submission_dispatch.py``'s other branch): the harness's PENDING
        row was seeded in the approval phase, so this DELETES it and Puts a
        fresh dispatch-phase row via ``dispatch_put_from_submit`` -- the same
        function production's execute route calls, and the only one whose
        condition (``attribute_not_exists(pk)``) a brand-new row satisfies.
        """
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="submission",
            payload={"route": route, "actor_id": self._actor_id},
            now=NOW,
        )
        if route == "execute":
            self.authority._table.delete_item(Key={"pk": f"INTENT#{self.intent_id}", "sk": "PENDING"})
            self.authority.transact_write(
                [
                    pending_mod.dispatch_put_from_submit(
                        self.authority.table_name, self.intent_id, now=NOW, approved_at=NOW
                    )
                ]
            )

    def submitted_and_prompted(self) -> None:
        """Plus a recorded approval coordinate and ``slack_approval``
        evidence."""
        self.submitted()
        self.approval_ts = "2.000001"
        self.protected.record(APPROVAL_CHANNEL, self.approval_ts, self.intent_id, kind="approval")
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="slack_approval",
            payload={"channel": APPROVAL_CHANNEL, "ts": self.approval_ts},
            now=NOW,
        )

    def make_approved(self) -> None:
        """Decision row (approve) + a dispatch-phase PENDING row.

        Two distinct production shapes, chosen by ``self._approver_id``
        (set from the fixture's ``approver_id=`` constructor arg -- ``f_auto``
        passes ``AUTO_APPROVER_ID``):

        * A HUMAN approval: ``submitted_and_prompted`` (approval-phase PENDING
          row + a recorded approval coordinate), then the §6.4a co-commit
          (``dispatch_put_on_approve``, condition ``phase=approval AND
          deadline > now`` -- exactly what the harness's seeded approval-phase
          row satisfies).
        * The AUTO route: ``submitted(route="execute")`` -- no approval
          prompt is ever posted for an auto-approved request, so recording
          one would hand ``rerender_all`` a surface production never has --
          which already writes the dispatch-phase row itself
          (``dispatch_put_from_submit``, the real auto-approve SUBMIT path's
          own write), so the decision evidence is co-committed ALONE.

        Also mints ``EVIDENCE#authorization {nonce, generation}`` in both
        cases -- the real authority mints the execution envelope at approve
        time (``authority.py``'s auto-approve path AND its human-decision
        path both call ``issue_authorization_generation``/
        ``record_authorization`` before any grant call happens), so any
        operation a caller correlates against THIS intent via
        ``operation_for(nonce=f.nonce, ...)`` must be able to do so straight
        after ``make_approved`` alone, without requiring the
        (grant-call-implying) ``make_granted``.
        """
        is_auto = self._approver_id == "authority:auto"
        decision_payload = {"decision": "approve", "approver_id": self._approver_id}
        if is_auto:
            self.submitted(route="execute")
            self.authority.save_evidence(self.intent_id, evidence_id="decision", payload=decision_payload, now=NOW)
        else:
            self.submitted_and_prompted()
            row = self.authority.read_pending(self.intent_id)
            self.authority.transact_write(
                [
                    self.authority.evidence_transact_item(
                        self.intent_id, evidence_id="decision", payload=decision_payload, now=NOW
                    ),
                    pending_mod.dispatch_put_on_approve(
                        self.authority.table_name, self.intent_id, now=NOW, approval_deadline=row["approval_deadline"]
                    ),
                ]
            )
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="authorization",
            payload={"nonce": self.nonce, "generation": 1},
            now=NOW,
        )

    def make_granted(self) -> None:
        """Plus a correlated ACTIVE operation."""
        self.make_approved()
        self.operation = self.operation_for(nonce=self.nonce, state="active")

    def operation_for(
        self, *, nonce: str, state: str, outcome: str | None = None, reason: str | None = None
    ) -> StoredOperation:
        resolved_outcome = outcome or ("observed_success" if state == "active" else "not_attempted")
        return StoredOperation(
            entitlement_key="org-1/repo-1/gh-1",
            operation_id="op-1",
            state=OperationLifecycleState(state),
            outcome=ProviderOutcome(resolved_outcome),
            generation=1,
            manual_review=False,
            lease_owner=None,
            lease_expires_at=None,
            updated_at=self.now,
            nonce=nonce,
            resolution_reason=reason,
        )

    # -- assertion helpers ----------------------------------------------------

    @property
    def audit_ts(self) -> str | None:
        notice = self.authority.read_evidence(self.intent_id, "slack_audit_notice")
        return notice.get("ts") if notice else None

    def last_post_ts(self) -> str | None:
        posts = [c for c in self.slack.calls if c[0] == "chat.postMessage" and "_ts" in c[1]]
        return posts[-1][1]["_ts"] if posts else None

    def approval_posts(self) -> int:
        return len(
            [
                c
                for c in self.slack.calls
                if c[0] == "chat.postMessage"
                and c[1]["json"].get("channel") == APPROVAL_CHANNEL
                and c[1]["json"].get("metadata") is not None
            ]
        )

    def last_update_text(self, ts: str) -> str:
        updates = [c for c in self.slack.calls if c[0] == "chat.update" and c[1]["json"].get("ts") == ts]
        assert updates, f"no chat.update recorded for ts={ts!r}"
        return updates[-1][1]["json"]["text"]

    def claim_is_released(self, key: str) -> bool:
        """T15-R1: NO ``lease_expires_at``/``now`` comparison. A released
        claim's ``released_reason`` is set exactly once, atomically with the
        SAME write that sets ``lease_expires_at`` (``release_claim`` writes
        both together) -- its presence alone is sufficient and needs no
        clock coordination. A ``lease_expires_at <= now`` clause here would
        be flat wrong for a caller whose own ``now`` is far in the past
        relative to the release time (Task 17's races dispatch clicks at
        ``now=f.deadline +/- 1s``, tens of hours after the fixture's
        unadvanced ``NOW``, and then check release WITHOUT advancing
        ``f.now`` to match -- exactly the scenario this fixture must not
        silently mis-answer for).
        """
        claim = self.replay.read_claim(key)
        if claim is None:
            return False
        return claim.get("state") == "pending" and "released_reason" in claim


@pytest.fixture
def f():
    from moto import mock_aws

    with mock_aws():
        harness = _FollowupHarness()
        yield harness


@pytest.fixture
def f_web():
    from moto import mock_aws

    with mock_aws():
        harness = _FollowupHarness(actor_id="web:alice@example.com")
        yield harness


@pytest.fixture
def f_auto():
    from moto import mock_aws

    with mock_aws():
        harness = _FollowupHarness(approver_id="authority:auto")
        yield harness


# ---------------------------------------------------------------------------
# The brief's key tests
# ---------------------------------------------------------------------------


def test_two_concurrent_followups_send_the_granted_dm_at_most_once(f):
    """R9. The conditional marker, not the caller, is what makes it once."""
    f.make_granted()
    run_followup(INTENT_ID, f.deps())
    run_followup(INTENT_ID, f.deps())
    dms = [c for c in f.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == REQUESTER]
    assert len(dms) == 1


def test_a_crash_after_the_marker_loses_the_dm_but_the_confirm_dm_still_shows_the_status(f, monkeypatch):
    """At most once by design (spec 5.4): the re-rendered confirm DM is the
    durable surface."""
    f.make_granted()
    monkeypatch.setattr(f.gateway, "post_requester_dm", lambda **_: (_ for _ in ()).throw(RuntimeError("crash")))
    with pytest.raises(RuntimeError):
        run_followup(INTENT_ID, f.deps())
    monkeypatch.undo()
    run_followup(INTENT_ID, f.deps())
    assert not [c for c in f.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == REQUESTER]
    updates = [c for c in f.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f.confirm_ts]
    assert updates and STATUS_TEXT["granted"] in updates[-1][1]["json"]["text"]


def _dms(f):
    return [c for c in f.slack.calls if c[0] == "chat.postMessage"]


def _lookups(f):
    return [c for c in f.slack.calls if c[0] == "users.lookupByEmail"]


def test_a_web_requester_gets_the_granted_dm_at_their_looked_up_slack_id(f_web):
    f_web.slack.lookup_returns("U9")
    f_web.make_granted()
    run_followup(INTENT_ID, f_web.deps())
    dms = _dms(f_web)
    assert [c[1]["json"]["channel"] for c in dms] == ["U9"]
    assert _lookups(f_web)[0][1]["params"] == {"email": "alice@example.com"}
    assert f_web.authority.read_evidence(INTENT_ID, "requester_slack_user") == {"user_id": "U9"}
    assert f_web.authority.read_evidence(INTENT_ID, "notified#dm#granted") is not None


def test_the_saved_slack_id_is_reused_without_a_lookup(f_web):
    f_web.authority.save_evidence(INTENT_ID, evidence_id="requester_slack_user", payload={"user_id": "U7"}, now=NOW)
    f_web.slack.lookup_fails("ratelimited")
    f_web.make_granted()
    run_followup(INTENT_ID, f_web.deps())
    assert _lookups(f_web) == []
    assert [c[1]["json"]["channel"] for c in _dms(f_web)] == ["U7"]


def test_a_transient_lookup_failure_skips_without_burning_the_marker(f_web):
    f_web.slack.lookup_fails("ratelimited")
    f_web.make_granted()
    run_followup(INTENT_ID, f_web.deps())
    assert _dms(f_web) == []
    assert f_web.authority.read_evidence(INTENT_ID, "notified#dm#granted") is None
    f_web.slack.lookup_returns("U9")
    run_followup(INTENT_ID, f_web.deps())
    assert [c[1]["json"]["channel"] for c in _dms(f_web)] == ["U9"]


def test_an_unknown_slack_user_skips_and_logs(f_web, caplog):
    f_web.make_granted()
    with caplog.at_level("INFO"):
        run_followup(INTENT_ID, f_web.deps())
    assert _dms(f_web) == []
    assert "github_jit.followup.requester_dm_unresolvable" in caplog.text
    assert "alice@example.com" not in caplog.text


def test_a_slack_requester_is_unchanged(f):
    f.make_granted()
    run_followup(INTENT_ID, f.deps())
    assert _lookups(f) == []
    assert [c[1]["json"]["channel"] for c in _dms(f)] == [REQUESTER]


def test_an_email_requester_never_gets_a_receipt_or_awaiting_dm(f_web):
    f_web.slack.lookup_returns("U9")
    f_web.submitted_and_prompted()
    report = run_followup(INTENT_ID, f_web.deps())
    assert report["status"] == "awaiting_approval"
    assert [c for c in _dms(f_web) if c[1]["json"]["channel"] == "U9"] == []


def test_an_operation_for_another_intent_is_ignored(f):
    f.make_approved()
    f.operation = f.operation_for(nonce="someone-elses-nonce", state="active")
    report = run_followup(INTENT_ID, f.deps())
    assert report["status"] == "approved_dispatching"


def test_an_unknown_grant_outcome_renders_confirmation_delayed_never_not_granted(f):
    """R5 at the F layer."""
    f.make_approved()
    f.operation = f.operation_for(nonce=f.nonce, state="grant_pending", outcome="unknown")
    run_followup(INTENT_ID, f.deps())
    texts = " ".join(c[1]["json"].get("text", "") for c in f.slack.calls)
    assert STATUS_TEXT["not_granted"] not in texts
    # POSITIVE: the confirm DM really was re-rendered to the unknown state, so
    # the absence above is not the absence of any render at all.
    assert STATUS_TEXT["unconfirmed"] in f.last_update_text(f.confirm_ts)
    dms = [c for c in f.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == REQUESTER]
    assert [d[1]["json"]["text"] for d in dms] == [DM_TEXT["unconfirmed"]]


def test_the_auto_route_posts_one_buttonless_audit_notice_then_one_thread_reply(f_auto):
    f_auto.make_granted()
    run_followup(INTENT_ID, f_auto.deps())
    run_followup(INTENT_ID, f_auto.deps())
    posts = [c for c in f_auto.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == "C0APPROVALS1"]
    assert len(posts) == 2
    assert "actions" not in str(posts[0][1]["json"]["blocks"])
    assert posts[1][1]["json"]["thread_ts"] == f_auto.audit_ts


@pytest.mark.parametrize(
    ("row_extra", "due_offset", "expected"),
    [
        ({}, timedelta(minutes=10), True),  # A never ran
        ({"last_reason": "installation_unconfigured"}, timedelta(minutes=10), False),  # A pushed it: wait
        ({"last_reason": "installation_unconfigured"}, -timedelta(seconds=1), True),  # due again
        ({"sent_generation": 1, "last_reason": "sent"}, -timedelta(seconds=1), False),
    ],
)
def test_f_invokes_the_authority_only_for_a_row_it_has_not_touched_or_that_is_due(f, row_extra, due_offset, expected):
    """PF3 unit half; Task 19b holds the integration test (one refusal + F =>
    exactly one authority invocation)."""
    row = {"phase": "dispatch", "pending_due_at": iso(f.now + due_offset), **row_extra}
    assert should_invoke_authority(row, f.now) is expected


def test_a_dispatch_row_with_nothing_sent_invokes_the_authority(f):
    f.make_approved()
    run_followup(INTENT_ID, f.deps())
    assert f.authority_invokes == [INTENT_ID]


# ---------------------------------------------------------------------------
# Beyond the brief (PF13: strengthen Task 15's tests)
# ---------------------------------------------------------------------------


def test_should_invoke_authority_of_a_missing_row_is_false():
    assert should_invoke_authority(None, NOW) is False


def test_should_invoke_authority_treats_a_missing_due_time_as_due():
    """Minor (fix round 1): a dispatch-phase row should never lack
    ``pending_due_at`` in practice (every writer sets it unconditionally),
    but the defensive ``.get`` fallback must resolve "missing" to DUE, not
    to "wait forever" -- an empty string sorts before any ISO timestamp."""
    row = {"phase": "dispatch", "last_reason": "installation_unconfigured"}
    assert should_invoke_authority(row, NOW) is True


def test_the_auto_route_sends_no_approved_dispatching_dm(f_auto):
    """P10: no "approved" DM on the auto route."""
    f_auto.make_approved()
    run_followup(INTENT_ID, f_auto.deps())
    dms = [c for c in f_auto.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == REQUESTER]
    assert not dms


def test_a_terminal_status_with_no_recorded_audit_notice_posts_nothing_to_the_channel(f_auto, monkeypatch):
    """A crash between the audit-notice marker and recording its coordinate
    must never let a later pass post a bare top-level status into the
    channel: without a recorded coordinate there is no thread to reply
    under, and posting a new top-level message would look like a second,
    unrelated auto-approval notice."""
    f_auto.make_granted()

    # Simulate the marker having been written but the coordinate never
    # recorded (a crash between the two): mark the audit-notice marker
    # directly and never call the gateway.
    f_auto.authority.save_evidence(
        INTENT_ID, evidence_id="notified#channel#audit_notice", payload={"sent_at": NOW.isoformat()}, now=NOW
    )

    run_followup(INTENT_ID, f_auto.deps())

    posts = [c for c in f_auto.slack.calls if c[0] == "chat.postMessage" and c[1]["json"]["channel"] == "C0APPROVALS1"]
    assert not posts


def test_run_followup_reads_resolves_expires_invokes_reads_rerenders_notifies_in_order(f, monkeypatch):
    """Hook-ordering spy: read -> resolve_approval_post -> expire_if_due ->
    (invoke) -> read -> rerender -> notify. This is the structural half of
    the Task 9 CARRY: expiry (Task 17's real hook) must run before the
    snapshot that feeds rendering is taken."""
    f.make_approved()
    calls: list[str] = []

    import src.security.github_followup as followup_mod

    real_read_snapshot = followup_mod.read_snapshot
    real_resolve = followup_mod.resolve_approval_post
    real_expire = followup_mod.expire_if_due
    real_rerender = followup_mod.rerender_all
    real_notify = followup_mod.notify

    def _read(*a, **k):
        calls.append("read_snapshot")
        return real_read_snapshot(*a, **k)

    def _resolve(*a, **k):
        calls.append("resolve_approval_post")
        return real_resolve(*a, **k)

    def _expire(*a, **k):
        calls.append("expire_if_due")
        return real_expire(*a, **k)

    def _rerender(*a, **k):
        calls.append("rerender_all")
        return real_rerender(*a, **k)

    def _notify(*a, **k):
        calls.append("notify")
        return real_notify(*a, **k)

    monkeypatch.setattr(followup_mod, "read_snapshot", _read)
    monkeypatch.setattr(followup_mod, "resolve_approval_post", _resolve)
    monkeypatch.setattr(followup_mod, "expire_if_due", _expire)
    monkeypatch.setattr(followup_mod, "rerender_all", _rerender)
    monkeypatch.setattr(followup_mod, "notify", _notify)

    followup_mod.run_followup(INTENT_ID, f.deps())

    assert calls == [
        "read_snapshot",
        "resolve_approval_post",
        "expire_if_due",
        "read_snapshot",
        "rerender_all",
        "notify",
    ]


def test_read_snapshot_raises_on_an_unknown_intent(f):
    from src.github_jit.authority_store import IntentNotFound

    with pytest.raises(IntentNotFound):
        read_snapshot("no-such-intent", f.deps())


def test_rerender_all_is_idempotent_same_status_same_blocks(f):
    """Re-reads the snapshot between calls -- the claim under test is that
    the SAME STATUS renders identically, not merely that reusing one
    already-read ``FollowupState`` object twice reproduces its own output
    (which would be true of a renderer that only ever looked at ``state``
    and never re-derived anything, and would not actually exercise
    ``read_snapshot`` a second time)."""
    f.make_approved()
    first = read_snapshot(INTENT_ID, f.deps())
    rerender_all(first, f.deps())
    second = read_snapshot(INTENT_ID, f.deps())
    assert second.status == first.status
    rerender_all(second, f.deps())
    updates = [c for c in f.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f.confirm_ts]
    assert len(updates) == 2
    assert updates[0][1]["json"]["blocks"] == updates[1][1]["json"]["blocks"]


# ---------------------------------------------------------------------------
# FINAL WAVE GROUP A (Critical, whole-branch Opus review): rerender_all must
# never strip the Approve/Deny buttons from a live approval prompt, nor the
# Submit button from a live confirm DM, by clobbering it with the buttonless
# render_github_status. Both are already the buttoned originals for those
# exact (kind, status) pairs, so re-rendering them is not merely redundant --
# it is destructive.
# ---------------------------------------------------------------------------


def test_rerender_all_does_not_touch_the_live_approval_prompt(f):
    """The approval coordinate, while the status is still awaiting_approval,
    is the exact buttoned message F itself just posted (render_github_
    approval). rerender_all must not chat.update it with the buttonless
    render_github_status -- doing so would strip Approve/Deny."""
    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps())
    assert state.status == ("awaiting_approval", None)
    rerender_all(state, f.deps())
    updates_on_approval = [c for c in f.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f.approval_ts]
    assert not updates_on_approval, "the live approval prompt must not be re-rendered while awaiting_approval"


def test_rerender_all_does_not_touch_the_live_confirm_dm_while_awaiting_submit(f_auto):
    """The confirmation coordinate, while the status is awaiting_submit, is
    the buttoned Submit-request message. This is the auto-route's pre-submit
    window (M1): create_request already recorded an approve decision before
    the requester ever clicked Submit, so without M1's derive_status fix this
    state would misclassify as approved_dispatching."""
    state = read_snapshot(INTENT_ID, f_auto.deps())
    assert state.status == ("awaiting_submit", None)
    rerender_all(state, f_auto.deps())
    updates_on_confirm = [
        c for c in f_auto.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f_auto.confirm_ts
    ]
    assert not updates_on_confirm, "the live Submit-request confirm DM must not be re-rendered while awaiting_submit"


def test_rerender_all_still_rerenders_the_approval_prompt_once_decided(f):
    """The guard is scoped to exactly (approval, awaiting_approval) and
    (confirmation, awaiting_submit) -- once the status moves on (e.g.
    approved_dispatching), the approval coordinate goes back to being an
    ordinary re-render target, same as before this fix."""
    f.make_approved()
    state = read_snapshot(INTENT_ID, f.deps())
    assert state.status == ("approved_dispatching", None)
    rerender_all(state, f.deps())
    updates_on_approval = [c for c in f.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f.approval_ts]
    assert updates_on_approval, "a decided request's approval message must still be re-rendered"


def test_a_redelivered_followup_and_a_later_sweep_nudge_never_strip_the_buttons(f):
    """Two more passes over the same live approval prompt -- a redelivered F
    (run_followup called twice) and a later sweep nudge (a third call) --
    must each leave the buttons in place; the guard is not a one-shot."""
    f.submitted_and_prompted()
    run_followup(INTENT_ID, f.deps())
    run_followup(INTENT_ID, f.deps())
    run_followup(INTENT_ID, f.deps())
    updates_on_approval = [c for c in f.slack.calls if c[0] == "chat.update" and c[1]["json"]["ts"] == f.approval_ts]
    assert not updates_on_approval


# ---------------------------------------------------------------------------
# Task 9 CARRY, second half: verify every auto-approve path writes
# EVIDENCE#decision=approve (grep and report -- see the task report for the
# actual grep output; this is a structural sanity check that the fixture's
# own OWN auto-route helper does the same, so a divergence would be caught
# here first).
# ---------------------------------------------------------------------------


def test_the_auto_route_fixture_helper_writes_an_approve_decision(f_auto):
    f_auto.make_approved()
    decision = f_auto.authority.read_evidence(INTENT_ID, "decision")
    assert decision == {"decision": "approve", "approver_id": "authority:auto"}


# ---------------------------------------------------------------------------
# Fix round 1 (opus review, ruling T15-R1): fixture self-tests for the two
# defects found in the PINNED fixture itself, so a future regression here is
# caught by this file rather than silently breaking Task 16/17/26's tests
# for reasons that look unrelated to whatever they actually changed.
# ---------------------------------------------------------------------------


def test_claim_is_released_ignores_the_fixtures_own_now(f):
    """Defect 1: Task 17's races dispatch a click at ``now=f.deadline +/- 1s``
    -- tens of hours after the fixture's UNADVANCED ``NOW`` -- and then check
    release WITHOUT advancing ``f.now`` to match. A ``lease_expires_at <=
    self.now`` clause would read ``False`` here even though the claim really
    was released: ``lease_expires_at`` is written as the RELEASE time
    (``release_claim``'s own ``now``), which can be far in the fixture's own
    future relative to ``self.now``. Presence of ``released_reason`` alone is
    the correct, clock-independent discriminator (T15-R1).
    """
    key = "SELFTEST#claim-is-released"
    far_future = f.now + timedelta(hours=47)
    f.replay.begin_claim(key, claimant="w1", now=f.now)
    f.replay.release_claim(key, claimant="w1", now=far_future, reason="test_release")

    assert f.claim_is_released(key) is True, (
        "a real release, at a `now` far ahead of the fixture's own unadvanced `self.now`, must still read as released"
    )


def test_claim_is_released_is_false_for_a_live_unreleased_claim(f):
    """The other half: a live claim with no ``released_reason`` must not be
    misreported as released just because ``state == "pending"`` alone."""
    key = "SELFTEST#claim-is-released-live"
    f.replay.begin_claim(key, claimant="w1", now=f.now)

    assert f.claim_is_released(key) is False


def test_landed_message_ts_survives_the_scripted_failure_firing(f):
    """Defect 2: ``api_call`` clears ``self._script["fail_next_post"]`` back
    to ``None`` the instant the scripted failure actually fires (so a SECOND
    post attempt is not also scripted to fail) -- and every real caller
    invokes ``landed_message()`` AFTER that post has already happened. Reading
    ``landed_ts`` off ``fail_next_post`` therefore always read ``None`` by
    the time anything asked for it. ``last_landed_ts`` is a separate slot,
    set once at ``fail_next_post()`` call time and never cleared by
    ``api_call``.
    """
    f.slack.fail_next_post(definite=False, landed_ts="777.000100")
    try:
        f.gateway.call("chat.postMessage", {"channel": "C0APPROVALS1", "text": "x"})
    except Exception:  # noqa: BLE001 -- the scripted failure itself; only its side effect matters here
        pass

    assert f.slack.landed_message()["ts"] == "777.000100"


# ---------------------------------------------------------------------------
# Task 16: F (b) -- the approval post and its recovery (T6-R3)
# ---------------------------------------------------------------------------


def resolve(f):
    return resolve_approval_post(read_snapshot(INTENT_ID, f.deps()), f.deps())


def test_success_records_the_coordinate_then_completes_the_claim(f):
    f.submitted()
    assert resolve(f) == "posted"
    ts = f.last_post_ts()
    assert f.protected.lookup("C0APPROVALS1", ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": ts}
    assert (
        f.authority.read_pending(INTENT_ID)["pending_due_at"]
        == f.authority.read_pending(INTENT_ID)["approval_deadline"]
    )


def test_the_posted_approval_prompt_shows_the_policy_maximum(f):
    """M2 (final wave, group B; spec 5.5): the approval prompt's Duration
    line must read "N h requested - up to M h by policy", where M is
    EVIDENCE#evaluation.approved_duration_hours -- never the hardcoded
    None _render_context used before this fix, which silently dropped the
    "up to M h" clause from every approval message."""
    f.submitted()
    f.authority.save_evidence(INTENT_ID, evidence_id="evaluation", payload={"approved_duration_hours": 2}, now=f.now)
    assert resolve(f) == "posted"
    posts = [c for c in f.slack.calls if c[0] == "chat.postMessage" and c[1]["json"].get("channel") == "C0APPROVALS1"]
    assert posts, "no approval prompt was posted"
    blocks_text = str(posts[-1][1]["json"]["blocks"])
    assert "up to 2 h by policy" in blocks_text


def test_a_definite_failure_releases_so_the_next_nudge_posts_once(f):
    """T16-R1: `released_reason` alone never authorizes a direct post --
    `attempt_started_at` survives `release_claim` (it only sets
    `released_reason`/`released_at`), so the takeover still searches first
    (T6-R3(a)). Only a COMPLETED search finding nothing authorizes the next
    post (T6-R3(b)): one search, then exactly one post."""
    f.submitted()
    f.slack.fail_next_post(definite=True)
    assert resolve(f) == "definite_failure"
    f.advance(seconds=1)
    f.slack.history_pages([[]])
    assert resolve(f) == "posted"
    assert f.approval_posts() == 2  # one failed attempt, one success; the failed one landed nothing
    assert len([c for c in f.slack.calls if c[0] == "conversations.history"]) == 1


def test_an_ambiguous_outcome_is_never_re_posted(f):
    """R7: the attempt may have landed."""
    f.submitted()
    f.slack.fail_next_post(definite=False)
    assert resolve(f) == "ambiguous"
    f.advance(seconds=121)
    f.slack.history_pages([[]])
    assert resolve(f) == "unresolved"
    assert f.approval_posts() == 1
    f.advance(seconds=600)
    assert resolve(f) == "unresolved"
    assert f.approval_posts() == 1


def test_an_ambiguous_post_found_on_page_three_is_recorded_without_posting(f):
    f.submitted()
    f.slack.fail_next_post(definite=False, landed_ts="777.000100")
    resolve(f)
    f.advance(seconds=121)
    f.slack.history_pages([[{"ts": "1.0", "bot_id": "B_OURS"}], [], [f.slack.landed_message()]])
    assert resolve(f) == "recovered"
    assert f.protected.lookup("C0APPROVALS1", "777.000100") == (INTENT_ID, "approval")
    assert f.approval_posts() == 1


def test_a_crash_between_post_and_record_is_recovered_by_search(f, monkeypatch):
    f.submitted()
    monkeypatch.setattr(f.gateway, "record_protected", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("crash")))
    with pytest.raises(RuntimeError):
        resolve(f)
    monkeypatch.undo()
    f.advance(seconds=121)
    f.slack.history_pages([[f.slack.landed_message(ts=f.last_post_ts())]])
    assert resolve(f) == "recovered"
    assert f.approval_posts() == 1


def test_an_expired_claim_searches_before_posting(f):
    f.submitted()
    f.replay.begin_claim(f"APPROVAL_POST#{INTENT_ID}", claimant="dead", now=f.now)
    f.replay.annotate_claim(
        f"APPROVAL_POST#{INTENT_ID}", claimant="dead", fields={"attempt_started_at": f.now.isoformat()}
    )
    f.advance(seconds=121)
    f.slack.history_pages([[]])
    assert resolve(f) == "unresolved"
    assert f.approval_posts() == 0


def test_a_search_path_takeover_keeps_the_original_attempt_time(f):
    """PF6: the next searcher, and the operator runbook, need the window."""
    f.submitted()
    f.slack.fail_next_post(definite=False)
    resolve(f)
    started = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")["attempt_started_at"]
    f.advance(seconds=121)
    f.slack.history_error("internal_error")  # a non-scope Slack failure: the search raises
    with pytest.raises(Exception):
        resolve(f)
    assert f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")["attempt_started_at"] == started


def test_a_crash_before_annotation_leaves_nothing_posted_so_posting_is_safe(f):
    f.submitted()
    f.replay.begin_claim(f"APPROVAL_POST#{INTENT_ID}", claimant="dead", now=f.now)  # no annotate_claim
    f.advance(seconds=121)
    assert resolve(f) == "posted"
    assert f.approval_posts() == 1
    assert not [c for c in f.slack.calls if c[0] == "conversations.history"]


def test_missing_history_scope_goes_straight_to_the_operator(f):
    f.submitted()
    f.slack.fail_next_post(definite=False)
    resolve(f)
    f.advance(seconds=121)
    f.slack.history_error("missing_scope")
    assert resolve(f) == "unresolved"


def test_an_unset_channel_takes_no_claim(f):
    f.submitted()
    f.config["approval_channel"] = None
    assert resolve(f) == "no_channel"
    assert f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}") is None


def test_a_click_on_a_posted_but_unrecorded_message_fails_closed(f):
    """Spec 4.5 step 6."""
    with pytest.raises(DecisionRefused) as refused:
        f.harness.dispatch(_evidence(channel_id="C0APPROVALS1", message_ts="999.000100"))
    assert refused.value.reason == "unrecognised_approval_message"


# ---------------------------------------------------------------------------
# Task 16 fix round: rule (d) pins -- the search window's lower bound must
# come from `first_attempt_started_at`, stored once, never a re-annotated
# value; `annotate_claim` must only ever WRITE it when it was absent.
# ---------------------------------------------------------------------------


def test_a_repost_after_a_definite_failure_keeps_the_original_first_attempt_time(f):
    """(c) + (d) together: a fresh attempt_started_at is written on every
    post, but first_attempt_started_at, once written, is never overwritten.
    T16-R1: the takeover still searches first even after a definite-failure
    release (attempt_started_at survives it) -- a completed miss is what
    authorizes the repost."""
    f.submitted()
    f.slack.fail_next_post(definite=True)
    assert resolve(f) == "definite_failure"
    first_claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    original_first_attempt = first_claim["first_attempt_started_at"]
    original_attempt = first_claim["attempt_started_at"]

    f.advance(seconds=30)
    f.slack.history_pages([[]])
    assert resolve(f) == "posted"

    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["first_attempt_started_at"] == original_first_attempt
    assert claim["attempt_started_at"] != original_attempt


def test_a_missing_scope_after_a_definite_release_still_goes_to_the_operator(f):
    """T16-R1 fix round (Opus review, item 1): on the RELEASED path
    (released_reason present), a search that Slack itself refuses
    (missing_scope) must still end at `unresolved` -- `released_reason`
    authorizing a post applies ONLY to a search that actually COMPLETED and
    found nothing (T6-R3(b)), never to one that could not run at all.
    Without a dedicated test, the mutant `missing_scope -> found = None`
    (folding a refused search into a completed miss) survives, because
    every OTHER released_reason test scripts a completed empty search, never
    a refused one."""
    f.submitted()
    f.slack.fail_next_post(definite=True)
    assert resolve(f) == "definite_failure"
    f.advance(seconds=1)
    f.slack.history_error("missing_scope")
    assert resolve(f) == "unresolved"
    assert f.approval_posts() == 1  # the one failed attempt; no repost


def test_a_pagination_guard_failure_after_a_definite_release_still_goes_to_the_operator(f, monkeypatch):
    """T16-R1 fix round (Opus review, item 1): the other half -- a search
    that raises `GatewayError` (the pagination guard: a repeated cursor or
    the page cap) on the RELEASED path must also end at `unresolved`, never
    fall through to a post. Without a dedicated test, the mutant
    `except GatewayError: found = None` (folding a search that never
    completed into a completed miss) survives.

    ``find_approval_post`` itself is what raises the pagination guard's
    ``GatewayError`` (a repeated cursor or the page-count cap, both internal
    to that method) -- reproducing either through the scripted fixture
    would only re-test the gateway's own guard, already covered by
    ``test_slack_gateway.py``. Patched directly here so this test proves
    only what THIS module does with that exception.
    """
    f.submitted()
    f.slack.fail_next_post(definite=True)
    assert resolve(f) == "definite_failure"
    f.advance(seconds=1)

    from src.security.slack_gateway import GatewayError

    def _raise_pagination_guard(*, channel, intent_id, attempt_started_at):
        raise GatewayError("find_approval_post exceeded 50 pages without exhausting next_cursor")

    monkeypatch.setattr(f.gateway, "find_approval_post", _raise_pagination_guard)
    assert resolve(f) == "unresolved"
    assert f.approval_posts() == 1  # the one failed attempt; no repost


def test_the_search_window_is_derived_from_first_attempt_started_at_not_the_latest(f):
    """A claim seeded with a first_attempt_started_at far earlier than its
    (re-annotated) attempt_started_at must be searched from the FIRST value
    -- never only from the latest annotation (rule (d))."""
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"
    first_at = f.now
    f.replay.begin_claim(key, claimant="dead", now=f.now)
    f.replay.annotate_claim(
        key,
        claimant="dead",
        fields={
            "first_attempt_started_at": first_at.isoformat(),
            "attempt_started_at": (first_at + timedelta(seconds=300)).isoformat(),
        },
    )
    f.advance(seconds=500)
    f.slack.history_pages([[], []])
    assert resolve(f) == "unresolved"

    history_calls = [c for c in f.slack.calls if c[0] == "conversations.history"]
    assert history_calls, "expected at least one conversations.history call"
    oldest_values = {c[1]["params"]["oldest"] for c in history_calls}
    expected_oldest = f"{(first_at - timedelta(seconds=5)).timestamp():.6f}"
    assert expected_oldest in oldest_values, (
        f"expected a search from first_attempt_started_at ({expected_oldest!r}) "
        f"among the searched windows, got oldest values {oldest_values!r}"
    )


def test_a_later_ambiguous_attempt_landing_outside_the_first_window_is_still_found(f, monkeypatch):
    """Deviation C: `_search_approval_post` searches BOTH
    `first_attempt_started_at` and the latest `attempt_started_at` when they
    differ -- a later (re-annotated) attempt's landed message can sit
    outside the FIRST attempt's 125-second window entirely, and searching
    only `first` would then falsely report `unresolved` for a post that
    really is there. `_search_approval_post`'s order is fixed
    (first_attempt_iso before attempt_started_at_iso, per its own
    docstring), so the FIRST scripted page (empty) is consumed by the
    `first_attempt_started_at` window's search, and the SECOND scripted
    page (the landed message) by the `attempt_started_at` window's search.

    Mutation-proves Deviation C: restricting the searched set to
    `{first_attempt_iso}` alone makes this test fail (only one
    conversations.history call, never finding the match)."""
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"
    first_at = f.now
    landed_ts = "999.000200"
    f.replay.begin_claim(key, claimant="dead", now=f.now)
    f.replay.annotate_claim(
        key,
        claimant="dead",
        fields={
            "first_attempt_started_at": first_at.isoformat(),
            "attempt_started_at": (first_at + timedelta(seconds=300)).isoformat(),
        },
    )
    f.advance(seconds=500)
    # `_ScriptedSlack.history_pages` is a single list consumed IN ORDER
    # across every `conversations.history` call regardless of which search
    # window made it, and its cursor logic keeps a `find_approval_post` call
    # paginating as long as pages REMAIN in that shared list -- so a plain
    # `history_pages([[], [landed]])` would let the FIRST window's own call
    # page straight through to the landed page before ever returning,
    # collapsing this into a single-window search. Wrapping ``api_call`` to
    # re-script exactly one fresh empty page right after the first
    # `conversations.history` call keeps each window's `find_approval_post`
    # call independently complete after its own single page, so the SECOND
    # window is what actually finds the match.
    f.slack.history_pages([[]])
    real_api_call = f.slack.api_call
    history_call_count = [0]

    def _api_call(api_method, **kwargs):
        result = real_api_call(api_method, **kwargs)
        if api_method == "conversations.history":
            history_call_count[0] += 1
            if history_call_count[0] == 1:
                # Re-arm the script AFTER the first call has already
                # consumed its (empty) page and returned an empty
                # next_cursor -- only NOW does the landed page become
                # available, for the SECOND window's own first call.
                f.slack.history_pages([[f.slack.landed_message(ts=landed_ts)]])
        return result

    monkeypatch.setattr(f.slack, "api_call", _api_call)

    assert resolve(f) == "recovered"
    assert f.protected.lookup("C0APPROVALS1", landed_ts) == (INTENT_ID, "approval")

    history_calls = [c for c in f.slack.calls if c[0] == "conversations.history"]
    assert len(history_calls) == 2, (
        f"expected exactly 2 conversations.history calls (one per distinct attempt window), got {len(history_calls)}"
    )
    oldest_values = [c[1]["params"]["oldest"] for c in history_calls]
    expected_first_oldest = f"{(first_at - timedelta(seconds=5)).timestamp():.6f}"
    expected_latest_oldest = f"{(first_at + timedelta(seconds=300) - timedelta(seconds=5)).timestamp():.6f}"
    assert oldest_values == [expected_first_oldest, expected_latest_oldest], (
        f"expected the first_attempt_started_at window searched BEFORE the "
        f"latest attempt_started_at window, got {oldest_values!r}"
    )




def test_a_definite_release_after_an_earlier_ambiguous_landing_still_finds_it_by_search(f):
    """Holder A posts AMBIGUOUSLY and the message actually lands, then A
    crashes before completing its claim. Holder B takes the abandoned claim
    over and fails DEFINITELY before ever searching or posting (e.g. its own
    token fetch breaks) and releases with reason="definite_failure" --
    `released_reason` is now on the row, but `attempt_started_at` is STILL
    A's original value (release_claim never touches it). Holder C must
    search from that value (T6-R3(a): ANY attempt_started_at -> search
    first, regardless of released_reason) and find A's landed message,
    recording it -- NEVER posting a second one just because the row it took
    over carries a released_reason.

    Mutation-proves the T16-R1 fix: restoring the rejected
    "released_reason in previous -> skip the search, post directly" branch
    makes this test fail (C would post a duplicate instead of finding A's).
    """
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"

    # Holder A: annotates, "posts" (modeled directly: the message really
    # lands at a known ts), then crashes before ever calling complete_claim
    # -- exactly what an ambiguous ApprovalPostFailed leaves behind.
    a_started_at = f.now
    f.replay.begin_claim(key, claimant="A", now=f.now)
    f.replay.annotate_claim(
        key,
        claimant="A",
        fields={
            "first_attempt_started_at": a_started_at.isoformat(),
            "attempt_started_at": a_started_at.isoformat(),
        },
    )
    from src.security.slack_rendering import RenderContext

    landed_ts = "555.000100"
    f.slack.fail_next_post(definite=False, landed_ts=landed_ts)
    intent = f.harness.authority.read_intent_for_action(INTENT_ID).intent
    context = RenderContext(
        repository_name=None, approved_duration_hours=None, approval_channel=None, requires_human=None
    )
    try:
        f.gateway.post_github_approval(
            channel="C0APPROVALS1",
            intent=intent,
            context=context,
            attempt_started_at=a_started_at.isoformat(),
        )
    except Exception:  # noqa: BLE001 -- the scripted ambiguous failure; the "landing" is what matters
        pass

    # Holder B: takes the abandoned claim over (A's lease has long expired),
    # fails DEFINITELY before ever searching or posting, and releases.
    # attempt_started_at (A's) survives release_claim untouched.
    f.advance(seconds=200)
    b_outcome = f.replay.begin_claim(key, claimant="B", now=f.now)
    assert b_outcome.previous is not None
    assert b_outcome.previous.get("attempt_started_at") == a_started_at.isoformat()
    f.replay.release_claim(key, claimant="B", now=f.now, reason="definite_failure")
    b_claim = f.replay.read_claim(key)
    assert "released_reason" in b_claim
    assert b_claim["attempt_started_at"] == a_started_at.isoformat()

    # Holder C: the next ordinary nudge. Must search (not post) despite the
    # released_reason on the row, and must find A's landed message.
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=landed_ts)]])
    assert resolve(f) == "recovered"
    assert f.protected.lookup("C0APPROVALS1", landed_ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": landed_ts}
    # Exactly the ONE message A's direct post call above produced -- C must
    # not have posted a second one.
    assert f.approval_posts() == 1


# ---------------------------------------------------------------------------
# T16-R1 fix round (Opus review, item 5): the replayed-path evidence backfill
# and the no-ts guard, both previously untested (their mutants survived).
# ---------------------------------------------------------------------------


def test_a_replayed_claim_with_missing_evidence_backfills_it_and_reports_not_needed(f):
    """A claim already COMPLETE (a prior run finished the whole post +
    complete_claim, recording its result) but whose slack_approval evidence
    row is somehow still absent -- e.g. an out-of-band repair, or evidence
    read through a stale replica -- must have this run BACKFILL it from the
    claim's own durable result rather than silently reporting `not_needed`
    with nothing to show for it. This is the ``outcome.replayed`` branch
    the brief's own claim-state table describes as "record from its result
    if slack_approval is somehow missing"."""
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"
    ts = "444.000100"
    f.replay.begin_claim(key, claimant="A", now=f.now)
    f.replay.complete_claim(key, claimant="A", result={"channel": "C0APPROVALS1", "ts": ts}, now=f.now)

    assert f.authority.read_evidence(INTENT_ID, "slack_approval") is None  # precondition: not yet backfilled
    assert resolve(f) == "not_needed"
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": ts}
    # No post was made by THIS run -- the claim was already complete.
    assert not [c for c in f.slack.calls if c[0] == "chat.postMessage"]


def test_a_replayed_claim_backfill_race_is_not_a_failure(f, monkeypatch):
    """A concurrent run backfilling the same evidence between this caller's
    read_snapshot and its own claim read raises IntentConflict from
    save_evidence -- both writers agree on the outcome, so this is not a
    failure this caller should propagate."""
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"
    ts = "444.000200"
    f.replay.begin_claim(key, claimant="A", now=f.now)
    f.replay.complete_claim(key, claimant="A", result={"channel": "C0APPROVALS1", "ts": ts}, now=f.now)

    from src.github_jit.authority_store import IntentConflict

    def _raise_conflict(*args, **kwargs):
        raise IntentConflict("already recorded by a concurrent run", stored={"channel": "C0APPROVALS1", "ts": ts})

    monkeypatch.setattr(f.authority, "save_evidence", _raise_conflict)
    assert resolve(f) == "not_needed"


def test_a_claim_with_evidence_already_recorded_never_attempts_a_second_write(f, monkeypatch):
    """FIX ROUND 2, item 4: a prior version of this test tried to pin an
    inner `state.slack_approval is None` re-check inside the replayed
    branch, but that condition was DEAD -- `resolve_approval_post`'s own
    opening gate (`state.slack_approval is not None -> return "not_needed"`)
    always runs first and is the ONLY caller-reachable path once evidence is
    recorded, so the inner condition could never be exercised by any real
    call and has been REMOVED (see the replayed branch's own updated
    comment). What actually needs pinning is the single real invariant this
    was trying to protect: once `slack_approval` evidence exists, NO
    `resolve_approval_post` call -- however it got here -- ever attempts a
    second `save_evidence` write for it, via the outer gate alone."""
    f.submitted()
    key = f"APPROVAL_POST#{INTENT_ID}"
    ts = "444.000300"

    f.authority.save_evidence(
        INTENT_ID, evidence_id="slack_approval", payload={"channel": "C0APPROVALS1", "ts": ts}, now=f.now
    )
    f.replay.begin_claim(key, claimant="A", now=f.now)
    f.replay.complete_claim(key, claimant="A", result={"channel": "C0APPROVALS1", "ts": ts}, now=f.now)

    real_save_evidence = f.authority.save_evidence
    save_evidence_calls = []

    def _spy_save_evidence(*args, **kwargs):
        save_evidence_calls.append((args, kwargs))
        return real_save_evidence(*args, **kwargs)

    monkeypatch.setattr(f.authority, "save_evidence", _spy_save_evidence)

    assert resolve(f) == "not_needed"
    assert not save_evidence_calls


def test_a_post_response_with_no_ts_raises_and_leaves_the_claim_recoverable(f, monkeypatch):
    """T6-R3 fix round item 5: `post_github_approval` returning `ok: true`
    with no `ts` is not a shape the gateway is documented to produce, but
    silently recording a `None` coordinate would corrupt the protected-
    message store. `resolve_approval_post` must raise instead of returning
    a status string, leaving the claim annotated-but-not-completed so the
    next run's search resolves it -- exactly like an ambiguous outcome."""
    f.submitted()

    def _post_with_no_ts(**kwargs):
        return {"ok": True, "channel": "C0APPROVALS1"}  # no "ts"

    monkeypatch.setattr(f.gateway, "post_github_approval", _post_with_no_ts)

    from src.security.slack_gateway import GatewayError

    with pytest.raises(GatewayError):
        resolve(f)

    # The claim is still live (annotated, not completed, not released) --
    # a subsequent search-and-recover run must be able to take it over.
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim is not None
    assert claim["state"] == "pending"
    assert "attempt_started_at" in claim
    assert "released_reason" not in claim
    assert f.approval_posts() == 0  # the malformed response was not a real post


# ---------------------------------------------------------------------------
# T16-R1 fix round (Opus review, item 2): a human decision landing between
# `_record_approval_post`'s `read_pending` and its `complete_claim` moves the
# row's phase off `approval`, failing `repush_approval_due`'s own condition
# with a REAL `CoCommitRejected` from REAL DynamoDB semantics -- the same
# deterministic-race technique Task 12's fix round 1 (I1) established.
# ---------------------------------------------------------------------------


def test_a_decision_landing_between_read_pending_and_complete_claim_still_records_the_post(f, monkeypatch):
    """A human approves the request in the exact window between
    `_record_approval_post`'s `read_pending` (which sees the row still in
    the approval phase and builds a `repush_approval_due` transact item off
    it) and its `complete_claim` (which co-commits that repush). The
    approve transaction moves `phase` to `dispatch`, so the repush's own
    `phase = :approval` condition fails -- a genuine `CoCommitRejected`,
    not a mocked exception -- while the claim's OWN condition (index 0)
    still holds, since the approve transaction never touches the replay
    table at all.

    `resolve_approval_post` must recover from this by dropping the (now
    invalid) repush and completing with ONLY the evidence item: the claim
    still completes, `slack_approval` still gets recorded, and the post is
    never silently lost or retried into a duplicate."""
    f.submitted()

    real_read_pending = f.authority.read_pending
    call_count = [0]

    def _read_pending_then_let_approval_win(intent_id):
        row = real_read_pending(intent_id)
        call_count[0] += 1
        if call_count[0] == 1:
            # Simulate a concurrent human decision committing its own
            # dispatch_put_on_approve transaction right after this read --
            # a REAL DynamoDB condition failure will result on the repush
            # this caller is about to build from the row `row` already has
            # in hand (the approval-phase snapshot, now stale).
            f.authority.transact_write(
                [
                    f.authority.evidence_transact_item(
                        INTENT_ID,
                        evidence_id="decision",
                        payload={"decision": "approve", "approver_id": APPROVER},
                        now=f.now,
                    ),
                    pending_mod.dispatch_put_on_approve(
                        f.authority.table_name, INTENT_ID, now=f.now, approval_deadline=row["approval_deadline"]
                    ),
                ]
            )
        return row

    monkeypatch.setattr(f.authority, "read_pending", _read_pending_then_let_approval_win)

    assert resolve(f) == "posted"
    ts = f.last_post_ts()
    assert f.protected.lookup("C0APPROVALS1", ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": ts}
    # The repush never landed -- the row is in the dispatch phase now
    # (the concurrent decision's own write), not still carrying the
    # approval-phase due time this run would otherwise have re-pushed.
    assert f.authority.read_pending(INTENT_ID)["phase"] == pending_mod.PHASE_DISPATCH
    # The claim itself is COMPLETE -- not stranded mid-post.
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"


# ---------------------------------------------------------------------------
# Fix round 2 (Opus re-review): round 1 item 4 introduced an Important
# regression -- deny's own closed_put (decision_dispatch.py) Puts a
# phase=closed row with NO approval_deadline at all (a Put REPLACES the
# item), so a deny landing before _record_approval_post's OWN read_pending
# (not merely before complete_claim, which the item-2 test above covers) hit
# the "approval_deadline missing -> raise" guard AFTER the post and
# record_protected had already run -- evidence never recorded, claim stuck
# pending forever, prompt keeps live buttons, invisible to the
# phase=approval-gated Task 22b alert.
# ---------------------------------------------------------------------------


def test_a_deny_landing_right_after_the_real_post_still_records_the_result(f, monkeypatch):
    """Item 1(a): a deny commits between the post and _record_approval_post's
    OWN read_pending (not merely before complete_claim) -- this read_pending
    call itself sees phase=closed with no approval_deadline. Must still
    complete the claim with the evidence item alone (no repush), not raise."""
    f.submitted()

    real_post = f.gateway.post_github_approval

    def _post_then_let_deny_win(**kwargs):
        response = real_post(**kwargs)
        # Simulate a concurrent human DENY committing its own closed_put
        # transaction right after the real post -- a REAL deny transaction,
        # not a mocked exception, landing before _record_approval_post's own
        # read_pending ever runs.
        f.authority.transact_write(
            [
                f.authority.evidence_transact_item(
                    INTENT_ID,
                    evidence_id="decision",
                    payload={"decision": "deny", "approver_id": APPROVER},
                    now=f.now,
                ),
                pending_mod.closed_put(
                    f.authority.table_name,
                    INTENT_ID,
                    now=f.now,
                    closed_reason="denied",
                    condition="deny",
                ),
            ]
        )
        return response

    monkeypatch.setattr(f.gateway, "post_github_approval", _post_then_let_deny_win)

    assert resolve(f) == "posted"
    ts = f.last_post_ts()
    assert f.protected.lookup("C0APPROVALS1", ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": ts}
    assert f.authority.read_pending(INTENT_ID)["phase"] == pending_mod.PHASE_CLOSED
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"


def test_a_pending_row_that_vanishes_entirely_still_records_the_result(f, monkeypatch):
    """Item 1(a), the other half: `_record_approval_post`'s OWN
    `read_pending` returns `None` entirely (not merely a different phase --
    the row is genuinely gone). Must be treated exactly like "not still in
    the approval phase": drop the repush, complete with the evidence item
    alone. No known write path deletes a PENDING row outright, but the
    guard must not silently mis-treat a missing row as if it were still an
    approval-phase row needing its deadline (which would crash on
    `row.get(...)` against `None`, or -- under the round-1 regression this
    replaces -- unconditionally raise)."""
    f.submitted()

    real_read_pending = f.authority.read_pending
    call_count = [0]

    def _read_pending_vanishes_once(intent_id):
        call_count[0] += 1
        # Call 1 is `read_snapshot`'s own read (feeds `resolve_approval_post`'s
        # opening gate via `state.pending` -- must stay real, or the gate
        # itself would see `pending is None` and short-circuit to
        # `not_needed` before `_record_approval_post` is ever reached). Call
        # 2 is `_record_approval_post`'s OWN `read_pending` -- THIS is the
        # one to make vanish.
        if call_count[0] == 2:
            return None
        return real_read_pending(intent_id)

    monkeypatch.setattr(f.authority, "read_pending", _read_pending_vanishes_once)

    assert resolve(f) == "posted"
    ts = f.last_post_ts()
    assert f.protected.lookup("C0APPROVALS1", ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": ts}
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"


def test_an_approval_phase_row_with_no_deadline_still_raises(f, monkeypatch):
    """Item 1(b): the fail-fast guard must still fire for a row genuinely
    STILL in the approval phase but somehow missing its approval_deadline
    (a real data invariant violation, never the routine deny-race shape)."""
    f.submitted()

    real_read_pending = f.authority.read_pending

    def _read_pending_missing_deadline(intent_id):
        row = real_read_pending(intent_id)
        if row is not None and row.get("phase") == pending_mod.PHASE_APPROVAL:
            row = {k: v for k, v in row.items() if k != "approval_deadline"}
        return row

    monkeypatch.setattr(f.authority, "read_pending", _read_pending_missing_deadline)

    from src.security.slack_gateway import GatewayError

    with pytest.raises(GatewayError):
        resolve(f)


def test_a_cocommit_rejected_with_the_row_still_in_approval_phase_propagates(f, monkeypatch):
    """Item 2: force a CoCommitRejected while the re-read row is STILL in
    the approval phase (not the deny/approve race this handler exists to
    absorb) -- must propagate, never silently swallow a repush a caller may
    be relying on."""
    f.submitted()

    from src.security.store import CoCommitRejected

    real_complete_claim = f.replay.complete_claim
    call_count = [0]

    def _complete_claim_first_call_rejected(*args, **kwargs):
        call_count[0] += 1
        if call_count[0] == 1:
            raise CoCommitRejected("forced for test", failed_indices=(1,))
        return real_complete_claim(*args, **kwargs)

    monkeypatch.setattr(f.replay, "complete_claim", _complete_claim_first_call_rejected)

    with pytest.raises(CoCommitRejected):
        resolve(f)

    # The claim is still live -- the forced rejection never actually wrote
    # anything, so a takeover can still resolve this normally.
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim is not None
    assert claim["state"] == "pending"


def test_a_second_cocommit_rejected_on_the_evidence_only_retry_is_treated_as_already_recorded(f, monkeypatch):
    """Item 3: the evidence-only retry's OWN complete_claim call can also
    raise CoCommitRejected -- with only the evidence item now co-committed,
    that can only mean a concurrent writer already recorded the SAME
    evidence. The claim's own condition still held, so this is
    success-already-recorded, not a failure to propagate.

    Built on the SAME real deny-race shape as the item-1(a) test (a real
    deny commits between the post and _record_approval_post's read_pending,
    so the FIRST complete_claim call gets a genuine CoCommitRejected off the
    now-invalid repush and the phase re-check naturally proceeds to the
    evidence-only retry) -- with the evidence-only retry's OWN
    complete_claim call ALSO forced to raise CoCommitRejected exactly once,
    simulating a concurrent writer that recorded the identical evidence in
    between."""
    f.submitted()

    from src.security.store import CoCommitRejected

    real_post = f.gateway.post_github_approval

    def _post_then_let_deny_win(**kwargs):
        response = real_post(**kwargs)
        f.authority.transact_write(
            [
                f.authority.evidence_transact_item(
                    INTENT_ID,
                    evidence_id="decision",
                    payload={"decision": "deny", "approver_id": APPROVER},
                    now=f.now,
                ),
                pending_mod.closed_put(
                    f.authority.table_name,
                    INTENT_ID,
                    now=f.now,
                    closed_reason="denied",
                    condition="deny",
                ),
            ]
        )
        return response

    monkeypatch.setattr(f.gateway, "post_github_approval", _post_then_let_deny_win)

    real_complete_claim = f.replay.complete_claim

    def _reject_the_evidence_only_retry_once(*args, **kwargs):
        extra_items = kwargs.get("extra_transact_items")
        # Call 1 (extra = [evidence, repush]) is the main attempt -- let the
        # REAL deny race reject it genuinely (repush's own condition fails
        # since the row is now closed): pass through to the real store.
        # Call 2 (extra = [evidence] alone) is THIS module's own
        # CoCommitRejected handler's evidence-only retry -- force IT to also
        # raise, simulating a concurrent writer that beat this retry to
        # recording the identical evidence. Call 3 (extra = []) is item 3's
        # own final fallback -- let it through for real, completing the
        # claim.
        if extra_items is not None and len(extra_items) == 1:
            raise CoCommitRejected("forced for test", failed_indices=(0,))
        return real_complete_claim(*args, **kwargs)

    monkeypatch.setattr(f.replay, "complete_claim", _reject_the_evidence_only_retry_once)

    assert resolve(f) == "posted"
    ts = f.last_post_ts()
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"
    assert claim["result"] == {"channel": "C0APPROVALS1", "ts": ts}


# ---------------------------------------------------------------------------
# Task 25: operator resolution of an unresolved approval post
# ---------------------------------------------------------------------------


AMBIGUOUS_LANDED_TS = "444.000100"


def _mark_unresolved_via_ambiguous_search_miss(f) -> str:
    """Drive a claim to `unresolved` the same way production does (an
    ambiguous post, then a completed search finding nothing), and return the
    claimant string recorded on the row -- the operator tools must act AS
    that claimant, never a fresh one of their own.

    ``landed_ts=AMBIGUOUS_LANDED_TS`` scripts what the ambiguous attempt
    ACTUALLY posted -- the fake ``chat.postMessage`` raises before returning
    a response for an ambiguous failure, so there is no real ``_ts`` on the
    call the way a successful post has; callers that need to refer to "the
    message the ambiguous attempt landed" (an operator naming its ts, or a
    later search finding it) use this constant, via
    ``f.slack.landed_message()``.
    """
    f.submitted()
    f.slack.fail_next_post(definite=False, landed_ts=AMBIGUOUS_LANDED_TS)
    assert resolve(f) == "ambiguous"
    f.advance(seconds=121)
    f.slack.history_pages([[]])
    assert resolve(f) == "unresolved"
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["unresolved"] is True
    return claim["claimant"]


def test_resolve_unresolved_by_ts_records_a_genuine_message_and_completes_the_claim(f):
    """The operator found the real message in Slack's own UI (naming a ts
    the automatic search never had a chance to see -- e.g. one the search's
    own window had already passed). ``fetch_approval_post_by_ts`` asks Slack
    for exactly that ts, so the fixture must have it there to find."""
    from src.security.github_followup import resolve_unresolved_by_ts

    _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS  # the message the ambiguous attempt actually posted
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    outcome = resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps())

    assert outcome == "resolved"
    assert f.protected.lookup("C0APPROVALS1", real_ts) == (INTENT_ID, "approval")
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": real_ts}
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"
    # the approval-phase due time is re-pushed, same as the automatic path
    assert (
        f.authority.read_pending(INTENT_ID)["pending_due_at"]
        == f.authority.read_pending(INTENT_ID)["approval_deadline"]
    )


def test_resolve_unresolved_by_ts_fetches_from_the_configured_approval_channel(f):
    """Fix round 1 (Opus review, I4/Channel): `_ScriptedSlack.api_call`
    ignores the channel it is given -- scripted history pages are returned
    regardless -- so nothing in the earlier tests actually proved
    `resolve_unresolved_by_ts` passes the CONFIGURED approval channel to
    `fetch_approval_post_by_ts` rather than, say, a hardcoded or malformed
    one. Asserts directly against the recorded `conversations.history`
    call's own `params["channel"]`."""
    from src.security.github_followup import resolve_unresolved_by_ts

    _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    assert resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps()) == "resolved"

    history_calls = [c for c in f.slack.calls if c[0] == "conversations.history"]
    assert history_calls, "expected at least one conversations.history call"
    assert history_calls[-1][1]["params"]["channel"] == APPROVAL_CHANNEL


def test_resolve_unresolved_by_ts_refuses_a_message_from_another_bot(f):
    """Fix round 1 (Opus review): the message's METADATA is otherwise VALID
    (right `event_type`, right `intent_id`) -- ONLY the bot/app identity is
    foreign. Without this, the earlier version of this test (no metadata at
    all) was refused by the metadata check alone, never actually exercising
    `_is_our_approval`'s bot-identity comparison -- the SAME matcher
    `find_approval_post` uses -- which is the specific claim this test's
    name makes."""
    from src.security.github_followup import resolve_unresolved_by_ts

    _mark_unresolved_via_ambiguous_search_miss(f)
    foreign_ts = "555.000100"
    f.slack.history_pages(
        [
            [
                {
                    "ts": foreign_ts,
                    "bot_id": "B_SOMEONE_ELSE",
                    "app_id": "A_SOMEONE_ELSE",
                    "metadata": _OUR_APPROVAL_METADATA(INTENT_ID),
                }
            ]
        ]
    )

    outcome = resolve_unresolved_by_ts(INTENT_ID, foreign_ts, f.deps())

    assert outcome == "not_our_approval_post"
    assert f.protected.lookup("C0APPROVALS1", foreign_ts) is None
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") is None
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "pending"
    assert claim["unresolved"] is True


def test_resolve_unresolved_by_ts_refuses_a_message_with_another_intents_metadata(f):
    """`_is_our_approval` checks the intent_id inside the message's own
    metadata -- a message that is genuinely ours, but tagged for a DIFFERENT
    intent, must not be recordable as THIS intent's approval post."""
    from src.security.github_followup import resolve_unresolved_by_ts

    _mark_unresolved_via_ambiguous_search_miss(f)
    other_ts = "556.000100"
    f.slack.history_pages(
        [[{"ts": other_ts, "bot_id": "B_OURS", "app_id": "A_OURS", "metadata": _OUR_APPROVAL_METADATA("intent-other")}]]
    )

    outcome = resolve_unresolved_by_ts(INTENT_ID, other_ts, f.deps())

    assert outcome == "not_our_approval_post"
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") is None
    assert f.protected.lookup("C0APPROVALS1", other_ts) is None
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "pending"
    assert claim["unresolved"] is True


def test_resolve_unresolved_by_ts_refuses_a_claim_that_is_not_unresolved(f):
    """A live (not-yet-unresolved) or already-complete claim must not be
    touchable by this operator action at all -- it exists ONLY to settle an
    `unresolved` row."""
    from src.security.github_followup import resolve_unresolved_by_ts

    f.submitted()
    assert resolve(f) == "posted"  # completes the claim normally, no operator involved

    outcome = resolve_unresolved_by_ts(INTENT_ID, "999.000100", f.deps())

    assert outcome == "not_unresolved"
    assert not [c for c in f.slack.calls if c[0] == "conversations.history"]


def test_resolve_unresolved_by_ts_refuses_a_live_never_unresolved_claim(f):
    """Fix round 1 (Opus review, I4/MB): a claim that is LIVE (state ==
    'pending') but has NEVER been marked `unresolved` is still automatic-
    circulation territory -- an operator action must refuse it and touch
    NOTHING, exactly like a completed claim. Proves `_unresolved_claim_row`'s
    own `not row.get("unresolved")` branch actually matters: removing it
    would let this exact claim -- a live claim someone else (or the SAME
    intent's own automatic path) genuinely owns right now -- fall through
    to a real fetch/record."""
    from src.security.github_followup import authorize_repost, resolve_unresolved_by_ts

    f.submitted()
    claim_key = f"APPROVAL_POST#{INTENT_ID}"
    f.replay.begin_claim(claim_key, claimant="live-holder", now=f.now)
    before = f.replay.read_claim(claim_key)
    assert before["state"] == "pending"
    assert "unresolved" not in before

    resolve_outcome = resolve_unresolved_by_ts(INTENT_ID, "999.000100", f.deps())
    authorize_outcome = authorize_repost(INTENT_ID, f.deps())

    assert resolve_outcome == "not_unresolved"
    assert authorize_outcome == "not_unresolved"
    assert not [c for c in f.slack.calls if c[0] == "conversations.history"]
    assert f.replay.read_claim(claim_key) == before


def test_resolve_unresolved_by_ts_refuses_a_second_time_after_a_successful_resolution(f):
    """Fix round 1 (Opus review, I4/MC): `complete_claim`'s own
    UpdateExpression only REMOVEs `lease_expires_at` -- `unresolved: True`
    SURVIVES onto the completed row (verified directly against the store).
    `_unresolved_claim_row`'s `state == "pending"` check is what stops a
    SECOND operator call from reaching a live fetch/record against an
    already-resolved claim; without it, the leftover `unresolved` flag alone
    would look like a fresh, actionable row forever."""
    from src.security.github_followup import resolve_unresolved_by_ts

    _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])
    assert resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps()) == "resolved"

    claim_key = f"APPROVAL_POST#{INTENT_ID}"
    completed = f.replay.read_claim(claim_key)
    assert completed["state"] == "complete"
    assert completed["unresolved"] is True  # confirmed: survives complete_claim

    history_calls_before = len([c for c in f.slack.calls if c[0] == "conversations.history"])
    outcome = resolve_unresolved_by_ts(INTENT_ID, "555.000200", f.deps())

    assert outcome == "not_unresolved"
    assert f.replay.read_claim(claim_key) == completed
    # no second fetch_approval_post_by_ts (also a conversations.history call)
    assert len([c for c in f.slack.calls if c[0] == "conversations.history"]) == history_calls_before


def test_resolve_unresolved_by_ts_reports_busy_and_releases_nothing_on_a_lost_claim(f, monkeypatch):
    """Fix round 1 (Opus review, I4/MD): a plain `ClaimLost` from
    `complete_claim` (a genuine takeover, NOT a co-committed item losing its
    own race) must report `"busy"` -- and must not attempt to release
    anything it no longer holds. Spies `release_claim` to prove this call
    never even tries."""
    from src.security.github_followup import resolve_unresolved_by_ts
    from src.security.store import ClaimLost

    claimant = _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    def _raise_claim_lost(*args, **kwargs):
        raise ClaimLost("forced for test")

    monkeypatch.setattr(f.replay, "complete_claim", _raise_claim_lost)
    release_calls = []
    real_release_claim = f.replay.release_claim
    monkeypatch.setattr(
        f.replay, "release_claim", lambda *a, **k: release_calls.append((a, k)) or real_release_claim(*a, **k)
    )

    outcome = resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps())

    assert outcome == "busy"
    assert release_calls == []
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "pending"
    assert claim["unresolved"] is True
    assert claim["claimant"] == claimant


def test_resolve_unresolved_by_ts_reports_retry_when_a_cocommitted_item_loses_its_race(f, monkeypatch):
    """Fix round 1 (Opus review, minor); wording corrected in fix round 2
    (Opus re-review, Minor 2): `CoCommitRejected` IS a `ClaimLost` subclass
    but means something DIFFERENT -- this call still holds the claim (index
    0 of its own condition held); only a co-committed item (the
    approval-due repush) lost its own race. The cause is NOT a concurrent
    approve/deny (those move the row's phase to `dispatch`/`closed`, which
    `_record_approval_post` handles as an ordinary evidence-only completion,
    never a re-raised `CoCommitRejected`) -- it is a concurrent F run's own
    `repush_approval_due` changing the row's `pending_due_at` underneath
    this one while the row stays in the approval phase throughout.
    Reporting this as `"busy"` would falsely tell the caller someone else
    took the claim over. `_record_approval_post` itself re-raises a raw
    `CoCommitRejected` in exactly one case (per its own docstring): the row
    is STILL in the approval phase after the repush's condition failed,
    which this call reproduces by forcing that exact shape."""
    from src.security.github_followup import resolve_unresolved_by_ts
    from src.security.store import CoCommitRejected

    _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    call_count = [0]
    real_complete_claim = f.replay.complete_claim

    def _reject_first_call_only(*args, **kwargs):
        call_count[0] += 1
        if call_count[0] == 1:
            raise CoCommitRejected("forced for test", failed_indices=(1,))
        return real_complete_claim(*args, **kwargs)

    monkeypatch.setattr(f.replay, "complete_claim", _reject_first_call_only)

    # _record_approval_post re-reads the pending row after the FIRST
    # CoCommitRejected; forcing it to still report phase=approval (by never
    # actually letting a decision move the row) reproduces the "SOMEHOW
    # still in the approval phase after all" branch that re-raises rather
    # than falling back to the evidence-only retry.
    outcome = resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps())

    assert outcome == "retry"
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "pending"  # still ours: never released, never completed
    assert claim["unresolved"] is True


def test_resolve_unresolved_by_ts_reports_busy_on_a_cocommit_conflict_and_releases_nothing(f, monkeypatch):
    """Fix round 2 (Opus re-review, Minor 3): `CoCommitConflict` means
    DynamoDB never adjudicated a condition at all -- two writers collided
    on the SAME item in the SAME instant and one was arbitrarily cancelled
    (`store.py`'s own docstring on this exception) -- as opposed to a plain
    `ClaimLost`, where index 0's OWN condition was evaluated and found
    false. Both are handled as the same `"busy"` outcome with no release
    attempted, so there is no BEHAVIOR change here for a mutation to catch
    -- the dedicated `except CoCommitConflict` branch (added in this round)
    exists to carry the CORRECTED cause in its comment/docstring, not a new
    code path. This test is a regression guard: the only mutation that
    could kill it is removing BOTH the `CoCommitConflict` and `ClaimLost`
    catches together, which is the exact mutation already proven in fix
    round 1 (MD) for the plain-`ClaimLost` case -- `CoCommitConflict` IS a
    `ClaimLost` subclass, so that same mutation covers this path too."""
    from src.security.github_followup import resolve_unresolved_by_ts
    from src.security.store import CoCommitConflict

    claimant = _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    def _raise_cocommit_conflict(*args, **kwargs):
        raise CoCommitConflict("forced for test")

    monkeypatch.setattr(f.replay, "complete_claim", _raise_cocommit_conflict)
    release_calls = []
    real_release_claim = f.replay.release_claim
    monkeypatch.setattr(
        f.replay, "release_claim", lambda *a, **k: release_calls.append((a, k)) or real_release_claim(*a, **k)
    )

    outcome = resolve_unresolved_by_ts(INTENT_ID, real_ts, f.deps())

    assert outcome == "busy"
    assert release_calls == []
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "pending"
    assert claim["unresolved"] is True
    assert claim["claimant"] == claimant


def test_authorize_repost_produces_exactly_one_post(f):
    """`authorize_repost` returns whatever `run_followup` returns (a status
    dict), not `resolve_approval_post`'s own claim-resolution vocabulary --
    the claim's outcome is observed instead through its stored side effects
    (the post count, the completed claim, the recorded coordinate)."""
    from src.security.github_followup import authorize_repost

    _mark_unresolved_via_ambiguous_search_miss(f)
    f.advance(seconds=5)
    f.slack.history_pages([[]])  # T16-R1: the takeover still searches (released_reason present) before reposting

    outcome = authorize_repost(INTENT_ID, f.deps())

    assert outcome["intent_id"] == INTENT_ID
    assert f.approval_posts() == 2  # the original ambiguous attempt, plus this one repost
    # One history search already ran to mark the claim unresolved
    # (`_mark_unresolved_via_ambiguous_search_miss`); `authorize_repost`'s own
    # takeover runs exactly one MORE (T16-R1: it still searches before
    # reposting, even though an operator authorized it) -- two in total.
    assert len([c for c in f.slack.calls if c[0] == "conversations.history"]) == 2
    claim = f.replay.read_claim(f"APPROVAL_POST#{INTENT_ID}")
    assert claim["state"] == "complete"
    assert "unresolved" not in claim


def test_authorize_repost_finds_the_original_and_records_it_without_a_second_post(f):
    """The runbook's rule -- re-post only after confirming no copy exists --
    is enforced in code here, not merely by operator discipline: when the
    search the takeover runs finds the original message, `run_followup`
    records THAT coordinate and posts nothing new."""
    from src.security.github_followup import authorize_repost

    _mark_unresolved_via_ambiguous_search_miss(f)
    real_ts = AMBIGUOUS_LANDED_TS
    f.advance(seconds=5)
    f.slack.history_pages([[f.slack.landed_message(ts=real_ts)]])

    outcome = authorize_repost(INTENT_ID, f.deps())

    assert outcome["intent_id"] == INTENT_ID
    assert f.approval_posts() == 1  # the original only; no duplicate
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") == {"channel": "C0APPROVALS1", "ts": real_ts}


def test_authorize_repost_refuses_a_claim_that_is_not_unresolved(f):
    from src.security.github_followup import authorize_repost

    f.submitted()
    assert resolve(f) == "posted"

    outcome = authorize_repost(INTENT_ID, f.deps())

    assert outcome == "not_unresolved"
    assert f.approval_posts() == 1  # unchanged


def test_authorize_repost_reports_busy_when_a_concurrent_operator_already_cleared_it(f, monkeypatch):
    """Two operators race the same unresolved claim (the same stored
    claimant): a concurrent `clear_unresolved` lands between THIS call's own
    precondition read and its own `clear_unresolved` attempt.
    `clear_unresolved` RAISES `ClaimLost` on that race (unlike
    `release_claim`, which reports a lost race as `False`) -- both must
    report the SAME `"busy"` outcome to a caller, never let one of the two
    escape as an unhandled exception."""
    from src.security.github_followup import authorize_repost

    claimant = _mark_unresolved_via_ambiguous_search_miss(f)
    claim_key = f"APPROVAL_POST#{INTENT_ID}"
    real_clear_unresolved = f.replay.clear_unresolved

    def _race_then_clear(*args, **kwargs):
        # The FIRST call (this test's own simulated concurrent operator)
        # clears it for real; the SECOND call is `authorize_repost`'s own
        # attempt, which must now see `ClaimLost` -- exactly the shape a
        # genuine second `begin_claim`-fenced write hitting an already-
        # cleared row produces.
        real_clear_unresolved(claim_key, claimant=claimant, now=f.now)
        return real_clear_unresolved(*args, **kwargs)

    monkeypatch.setattr(f.replay, "clear_unresolved", _race_then_clear)

    outcome = authorize_repost(INTENT_ID, f.deps())

    assert outcome == "busy"
    assert f.approval_posts() == 1  # the original ambiguous attempt only; no repost


class TestTheFollowupNamesTheIntentsOrganization:
    """Both repository-name lookups pass ``intent.organization_id``: the
    catalog is per organization, so a name asked for without one is a name
    from the wrong catalog."""

    @staticmethod
    def _state_and_deps():
        from types import SimpleNamespace

        asked: list = []

        def repository_name(repository_id, *, organization_id):
            asked.append((repository_id, organization_id))
            return "repo-name"

        intent = SimpleNamespace(repository_id="R1", organization_id="ORG-INTENT", role="write")
        state = SimpleNamespace(intent=intent, evaluation={}, authorization={}, status=("granted", None))
        return state, SimpleNamespace(repository_name=repository_name), asked

    def test_the_render_context_lookup(self):
        from src.security.github_followup import _render_context

        state, deps, asked = self._state_and_deps()

        _render_context(state, deps)

        assert asked == [("R1", "ORG-INTENT")]

    def test_the_dm_text_lookup(self):
        from src.security.github_followup import _dm_text

        state, deps, asked = self._state_and_deps()
        _dm_text("granted", None, state, deps)

        assert asked == [("R1", "ORG-INTENT")]


class TestTheFollowupRendersTheOrgLogin:
    @staticmethod
    def _orgs(*pairs):
        from src.github_jit.org_config import GitHubOrganization, OrganizationConfig

        return OrganizationConfig(tuple(GitHubOrganization(i, login) for i, login in pairs))

    def test_two_configured_orgs_fill_the_login(self):
        from src.security.github_followup import _render_context

        state, deps, _ = TestTheFollowupNamesTheIntentsOrganization._state_and_deps()
        deps.organizations = self._orgs(("ORG-INTENT", "acmesecurity"), ("2", "acme-playground"))

        assert _render_context(state, deps).organization_login == "acmesecurity"

    def test_one_configured_org_leaves_todays_line(self):
        from src.security.github_followup import _render_context

        state, deps, _ = TestTheFollowupNamesTheIntentsOrganization._state_and_deps()
        deps.organizations = self._orgs(("ORG-INTENT", "acmesecurity"))

        assert _render_context(state, deps).organization_login is None

    def test_deps_without_an_org_list_leave_todays_line(self):
        from src.security.github_followup import _render_context

        state, deps, _ = TestTheFollowupNamesTheIntentsOrganization._state_and_deps()

        assert _render_context(state, deps).organization_login is None


# ---------------------------------------------------------------------------
# Task 14b: bounded lookup client, narrowed except
# ---------------------------------------------------------------------------


def test_the_notify_lookup_uses_the_dedicated_lookup_gateway_when_wired(f_web):
    class _Lookup:
        def __init__(self):
            self.emails = []

        def lookup_user_by_email(self, *, email):
            self.emails.append(email)
            return "U9"

    lookup = _Lookup()
    f_web.make_granted()
    deps = dataclasses.replace(f_web.deps(), lookup_gateway=lambda: lookup)
    run_followup(INTENT_ID, deps)
    assert lookup.emails == ["alice@example.com"]
    assert _lookups(f_web) == [], "the egress gateway's client must not be used for the lookup"
    assert [c[1]["json"]["channel"] for c in _dms(f_web)] == ["U9"]


def test_user_not_found_is_terminal_and_logged(f_web, caplog):
    f_web.slack.lookup_fails("user_not_found")
    f_web.make_granted()
    with caplog.at_level("INFO"):
        run_followup(INTENT_ID, f_web.deps())
    assert _dms(f_web) == []
    assert "github_jit.followup.requester_dm_unresolvable" in caplog.text
    assert "requester_dm_lookup_failed" not in caplog.text


def test_a_transport_error_on_the_lookup_skips_the_dm_and_the_followup_continues(f_web, caplog):
    class _Boom:
        def lookup_user_by_email(self, *, email):
            raise TimeoutError("alice@example.com took too long")

    f_web.make_granted()
    deps = dataclasses.replace(f_web.deps(), lookup_gateway=lambda: _Boom())
    with caplog.at_level("WARNING"):
        run_followup(INTENT_ID, deps)
    assert _dms(f_web) == []
    assert f_web.authority.read_evidence(INTENT_ID, "notified#dm#granted") is None
    assert "exception_class=TimeoutError" in caplog.text
    assert "alice@example.com" not in caplog.text


def test_a_programming_error_in_the_lookup_is_not_swallowed(f_web):
    class _NoMethod:
        pass

    f_web.make_granted()
    deps = dataclasses.replace(f_web.deps(), lookup_gateway=lambda: _NoMethod())
    with pytest.raises(AttributeError):
        run_followup(INTENT_ID, deps)


def test_a_stored_actor_id_with_a_control_character_gets_no_dm_and_does_not_break_the_followup(f_web, caplog):
    f_web._reseed_intent_for_actor("web:a\nb@example.com")
    f_web.make_granted()
    with caplog.at_level("WARNING"):
        run_followup(INTENT_ID, f_web.deps())
    assert _dms(f_web) == [] and _lookups(f_web) == []
    assert "requester_id_unusable" in caplog.text


def test_followup_leaves_another_kind_alone(f):
    """A submitted request that would get an approval prompt, were it a repository request."""
    f.submitted()
    f.authority._table.update_item(  # noqa: SLF001
        Key={"pk": f"INTENT#{f.intent_id}", "sk": "INTENT"},
        UpdateExpression="SET target_kind = :kind",
        ExpressionAttributeValues={":kind": "team"},
    )
    deps = f.deps()
    rows_before = f.authority._table.scan(ConsistentRead=True)["Items"]  # noqa: SLF001

    assert run_followup(INTENT_ID, deps) == {"status": "unsupported_kind"}

    assert f.slack.calls == []
    assert f.authority_invokes == []
    assert f.authority._table.scan(ConsistentRead=True)["Items"] == rows_before  # noqa: SLF001
