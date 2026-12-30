"""Tests for src.core.agent_grants -- the agent_session state machine.

Unit-level tests (`fake_dynamo`) exercise agent_grants' own decision logic:
caps, dedupe, ownership/authorization, and the replay/race idempotency the
conditional transitions promise. One separate moto-backed class at the
bottom proves the real DynamoDB ConditionExpression strings behave the same
way -- see its docstring for why that coverage exists at all.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.core import agent_grants
from src.core.errors import InvalidState, NotAuthorized, PolicyViolation, Transient

BASE = {
    "user_email": "dev@acme.example",
    "slack_user_id": "U1",
    "provider": "aws",
    "account_id": "123456789012",
    "scopes": ["s3-read"],
    "reason": "inspect staging logs bucket",
}

#: The account get_account() returns for BASE's account_id/provider by
#: default. A bare {"account_id": ...} with no cloud_provider key would fail
#: the C1 provider-vs-account guard the moment any test used it, so every
#: fixture/mock in this file that stands in for "a real, matching account"
#: carries this shape.
_ACCOUNT = {"account_id": "123456789012", "cloud_provider": "aws"}


@pytest.fixture(autouse=True)
def _rules_allow():
    with (
        patch("src.core.agent_grants.evaluate_request") as ev,
        patch("src.core.agent_grants.get_account", return_value=_ACCOUNT),
    ):
        ev.return_value = type("D", (), {"action": "allow", "rule_id": "r"})()
        yield ev


@pytest.fixture(autouse=True)
def _stub_grant_tombstones():
    """Task 18: _find_dedupe_candidate now also checks
    tombstones_service.is_grant_tombstoned on every candidate before reusing
    it. tombstones.py talks to real boto3 (it is not backed by fake_dynamo),
    so every test in this file must have it stubbed or a dedupe-path test
    would hit NoCredentialsError against a real (absent) AWS session. Default
    False ("nothing is tombstoned") -- the one test that needs the opposite
    overrides this patch within its own body.
    """
    with patch("src.core.agent_grants.tombstones_service.is_grant_tombstoned", return_value=False) as mock:
        yield mock


@pytest.fixture(autouse=True)
def _stub_confirmation_scheduler(monkeypatch):
    """Keep create_agent_request's Task 8 scheduling call off real boto3 for
    every other test in this file -- mirrors _stub_role_policy_read's own
    rationale in tests/conftest.py. Tests exercising the scheduling behavior
    itself override this patch (or assert on its call args) within their own
    body.
    """
    monkeypatch.setenv("REVOKE_LAMBDA_ARN", "arn:aws:lambda:us-east-1:123456789012:function:revoke")
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::123456789012:role/scheduler")
    with patch("src.core.agent_grants.create_one_shot_schedule") as sched:
        yield sched


class TestCreateAgentRequest:
    def test_create_freezes_facts_and_status(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"
        # Task 18: create_agent_request now stamps "v1" -- every row this
        # codebase wrote BEFORE that flip stays "none" forever (D14), but a
        # freshly-created row must always be vendable.
        assert req.grant_kind == "agent_session" and req.vending_generation == "v1"
        assert req.request_facts_sha256 and req.request_facts_json
        assert req.credential_ttl_class == "read"

    def test_write_scope_caps_duration_at_two_hours(self, fake_dynamo):
        with pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(
                **{
                    **BASE,
                    "scopes": ["s3-object-write"],
                    "selectors": {"s3-object-write": ["my-bucket/x/"]},
                    "duration_hours": 3,
                }
            )

    def test_write_scope_grants_write_ttl_class_and_defaults_duration_to_its_cap(self, fake_dynamo):
        req = agent_grants.create_agent_request(
            **{**BASE, "scopes": ["s3-object-write"], "selectors": {"s3-object-write": ["my-bucket/x/"]}}
        )
        assert req.credential_ttl_class == "write"
        assert req.requested_duration_hours == 2  # s3-object-write's own max_duration_hours

    def test_mixed_read_and_write_scopes_produce_write_ttl_class_and_the_narrower_duration_cap(self, fake_dynamo):
        req = agent_grants.create_agent_request(
            **{**BASE, "scopes": ["s3-read", "s3-object-write"], "selectors": {"s3-object-write": ["my-bucket/x/"]}}
        )
        assert req.credential_ttl_class == "write"
        assert req.requested_duration_hours == 2  # min(8, 2)

    def test_read_only_scope_defaults_duration_to_its_own_cap(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)  # s3-read alone, max_duration_hours=8
        assert req.requested_duration_hours == 8
        assert req.credential_ttl_class == "read"

    def test_needs_admin_is_persisted_for_a_later_reader_to_see_without_reevaluating(self, fake_dynamo):
        with (
            patch("src.core.agent_grants.evaluate_request") as ev,
            patch("src.core.agent_grants.get_account", return_value=_ACCOUNT),
        ):
            ev.return_value = type("D", (), {"action": "require_approval", "rule_id": "r"})()
            req = agent_grants.create_agent_request(**BASE)
            assert req.admin_decision_status == "required"

    def test_needs_admin_is_absent_when_no_scope_requires_approval(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        assert req.admin_decision_status is None

    def test_second_request_blocked_by_dm_slot(self, fake_dynamo):
        agent_grants.create_agent_request(**BASE)
        with pytest.raises(PolicyViolation, match="pending agent confirmation"):
            agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

    def test_reason_too_short_is_rejected_before_dm_slot_claimed(self, fake_dynamo):
        with pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(**{**BASE, "reason": "short"})
        # A rejected request must never hold the slot -- the very next
        # request from the same owner must succeed.
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"

    def test_unknown_account_is_rejected(self, fake_dynamo):
        with patch("src.core.agent_grants.get_account", return_value=None), pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(**BASE)

    def test_scope_denied_by_policy_raises_naming_the_scope(self, fake_dynamo):
        with (
            patch("src.core.agent_grants.evaluate_request") as ev,
            patch("src.core.agent_grants.get_account", return_value=_ACCOUNT),
        ):
            ev.return_value = type("D", (), {"action": "deny", "rule_id": "r"})()
            with pytest.raises(PolicyViolation, match="s3-read"):
                agent_grants.create_agent_request(**BASE)

    def test_teaching_message_from_catalog_propagates_verbatim(self, fake_dynamo):
        # A mandatory-selector scope requested with no selector ->
        # compile_session_policy's own PolicyViolation message must reach
        # the caller unmodified (never rewrapped).
        with pytest.raises(PolicyViolation, match="requires a selector"):
            agent_grants.create_agent_request(**{**BASE, "scopes": ["s3-object-write"]})

    def test_empty_scopes_list_raises_policy_violation_not_value_error(self, fake_dynamo):
        # M1: min() over an empty sequence in _resolve_duration would raise a
        # bare ValueError if this were not guarded explicitly -- callers of
        # this module only ever catch the typed core errors.
        with pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(**{**BASE, "scopes": []})


class TestProviderAccountGuard:
    """C1: `provider` is caller-chosen and must be checked against the real
    account -- otherwise a deny rule scoped to one provider is bypassed by
    requesting the SAME account_id under a different provider name.
    """

    def test_provider_mismatched_with_the_real_account_raises(self, fake_dynamo):
        # account_id "123456789012" genuinely belongs to aws (per _ACCOUNT);
        # requesting it as tencent must raise rather than silently evaluating
        # policy against a provider the account was never reachable through.
        with patch("src.core.agent_grants.get_account", return_value=_ACCOUNT), pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(**{**BASE, "provider": "tencent"})

    def test_unsupported_provider_raises(self, fake_dynamo):
        with (
            patch(
                "src.core.agent_grants.get_account",
                return_value={"account_id": "123456789012", "cloud_provider": "il"},
            ),
            pytest.raises(PolicyViolation),
        ):
            agent_grants.create_agent_request(**{**BASE, "provider": "il"})

    def test_scope_provider_disagreeing_with_the_claimed_provider_raises(self, fake_dynamo):
        """Task 21 fix: _validate_provider_for_account only checks `provider`
        against the ACCOUNT; compile_session_policy's mixed-provider guard
        only checks the requested scopes against EACH OTHER. Neither closes
        provider="aws" + scopes=["cos-read"] (an all-tencent, internally
        consistent scope list) against an aws account -- that combination
        would otherwise freeze a CAM document onto a nominally-aws grant row
        while showing the owner "Provider: aws" in their confirmation DM.
        This must raise before ever reaching compile_session_policy."""
        with pytest.raises(PolicyViolation, match="cos-read"):
            agent_grants.create_agent_request(**{**BASE, "provider": "aws", "scopes": ["cos-read"]})

    def test_matching_scope_and_claimed_provider_passes_validation_up_to_rules(self, fake_dynamo):
        """Companion positive case: provider="tencent" + a tencent scope
        against a real tencent account must clear the new guard cleanly and
        proceed into rules evaluation (the autouse _rules_allow fixture
        stubs evaluate_request to always allow, so a successful create here
        proves the guard did not spuriously reject a coherent request)."""
        tencent_account = {"account_id": "2-900000001004", "cloud_provider": "tencent"}
        with patch("src.core.agent_grants.get_account", return_value=tencent_account):
            req = agent_grants.create_agent_request(
                **{**BASE, "provider": "tencent", "account_id": "2-900000001004", "scopes": ["cos-read"]}
            )
        assert req.status == "pending_owner_confirmation"


class TestDedupe:
    def test_dedupe_requires_exact_scope_equality(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        same = agent_grants.create_agent_request(**BASE)
        assert same.request_id == first.request_id  # identical -> reuse, no new click
        narrower = agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})
        assert narrower.request_id != first.request_id  # different -> NEW request, never broader creds

    def test_dedupe_skips_a_match_with_too_little_remaining_lifetime(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        # Simulate the grant being nearly expired -- well under the 900s floor.
        fake_dynamo.requests[first.request_id].expires_at = (
            datetime.now(timezone.utc) + timedelta(seconds=60)
        ).isoformat()

        fresh = agent_grants.create_agent_request(**BASE)
        assert fresh.request_id != first.request_id

    def test_dedupe_skips_a_match_shorter_than_an_explicitly_requested_duration(self, fake_dynamo):
        first = agent_grants.create_agent_request(**{**BASE, "duration_hours": 1})
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        # Approved grant has ~1h remaining; a fresh request explicitly asking
        # for 4h must not reuse it even though every other field matches.
        fake_dynamo.requests[first.request_id].expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).isoformat()

        fresh = agent_grants.create_agent_request(**{**BASE, "duration_hours": 4})
        assert fresh.request_id != first.request_id

    def test_dedupe_walks_multiple_pages_of_approved_requests(self, fake_dynamo):
        # Page-walk coverage: query_requests_by_status returns everything in
        # one page from the fake, so patch it directly to prove the walk
        # itself (not just a single-page happy path) reaches a later page.
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        approved_row = fake_dynamo.requests[first.request_id]

        calls = {"n": 0}

        def paged_query(status, *, limit=100, start_key=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return [], {"cursor": 1}
            return [approved_row], None

        with patch("src.core.agent_grants.dynamo_service.query_requests_by_status", side_effect=paged_query):
            same = agent_grants.create_agent_request(**BASE)
        assert same.request_id == first.request_id
        assert calls["n"] == 2

    def test_dedupe_does_not_claim_a_new_slot(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        # Slot released by the owner decision above; dedupe must return the
        # existing approved row WITHOUT re-claiming (and thus re-blocking) it.
        same = agent_grants.create_agent_request(**BASE)
        assert same.request_id == first.request_id
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots

    def test_dedupe_skips_a_candidate_whose_facts_digest_no_longer_matches(self, fake_dynamo):
        # M3: a stored row whose frozen facts have been tampered with (or
        # corrupted) must never be handed back as a trustworthy reuse --
        # dedupe must fall through to creating a fresh request instead.
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        fake_dynamo.requests[first.request_id].request_facts_json = "{}"

        fresh = agent_grants.create_agent_request(**BASE)
        assert fresh.request_id != first.request_id

    def test_dedupe_matches_regardless_of_email_case(self, fake_dynamo):
        # M2: the DM slot and the dedupe walk must agree on how they
        # normalize the owner's email, or a differently-cased request from
        # the SAME owner would neither dedupe against nor be blocked by the
        # other's slot.
        first = agent_grants.create_agent_request(**{**BASE, "user_email": "Dev@Acme.Example"})
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        same = agent_grants.create_agent_request(**{**BASE, "user_email": "dev@acme.example"})
        assert same.request_id == first.request_id

    def test_dedupe_skips_a_pre_flip_none_generation_candidate(self, fake_dynamo):
        """Task 18 hardening: a row stamped vending_generation="none" can
        never actually be vended (src.core.vending.vend's own
        not_vendable_generation guard) -- reusing it via dedupe would hand
        the caller a request_id useless for get_agent_session_credentials.
        Falls through to a genuine fresh create instead."""
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        fake_dynamo.requests[first.request_id].vending_generation = "none"

        fresh = agent_grants.create_agent_request(**BASE)
        assert fresh.request_id != first.request_id
        assert fresh.vending_generation == "v1"

    def test_dedupe_skips_a_tombstoned_candidate(self, fake_dynamo, _stub_grant_tombstones):
        """A candidate whose grant has since been tombstoned (revoked out
        from under it, e.g. by an SCIM deprovision sweep) must never be
        handed back as if it were still live."""
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)

        _stub_grant_tombstones.side_effect = lambda request_id: request_id == first.request_id

        fresh = agent_grants.create_agent_request(**BASE)
        assert fresh.request_id != first.request_id

    def test_dedupe_still_reuses_a_vendable_untombstoned_candidate(self, fake_dynamo, _stub_grant_tombstones):
        """Control case for the two hardening tests above: a normal
        vending_generation="v1", non-tombstoned candidate is still reused
        exactly as before."""
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(first.request_id, "U1", approve=True)
        assert fake_dynamo.requests[first.request_id].vending_generation == "v1"

        same = agent_grants.create_agent_request(**BASE)
        assert same.request_id == first.request_id
        _stub_grant_tombstones.assert_called()


def _seed_agent_request(
    fake_dynamo, *, email=BASE["user_email"], status="denied", created_at, scopes=("ec2-inventory-core",)
):
    """Insert a minimal agent_session row directly into the fake table --
    mirrors TestDedupe's own direct ``fake_dynamo.requests[...]`` mutation.
    Bypasses create_agent_request entirely (which would immediately hit the
    single-outstanding-DM-slot cap on the second call) so a rolling-limit
    test can cheaply seed many prior requests for one owner.
    """
    from src.models.request import AccessRequest

    request_id = f"agent-seed-{created_at}-{len(fake_dynamo.requests)}"
    fake_dynamo.requests[request_id] = AccessRequest(
        request_id=request_id,
        user_email=email,
        slack_user_id="U1",
        account_id=BASE["account_id"],
        cloud_provider=BASE["provider"],
        permission=",".join(sorted(scopes)),
        justification="seeded for rolling-limit tests",
        status=status,
        created_at=created_at,
        grant_kind="agent_session",
        vending_generation="none",
        requested_scopes=sorted(scopes),
    )
    return request_id


class TestRollingLimits:
    def _iso(self, minutes_ago: float) -> str:
        return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()

    def test_tenth_request_in_the_hour_succeeds(self, fake_dynamo):
        for i in range(9):
            _seed_agent_request(fake_dynamo, created_at=self._iso(i))
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"

    def test_eleventh_request_in_the_hour_is_refused_with_retry_after(self, fake_dynamo):
        # Oldest counted row is 55 minutes old -> ~5 minutes left in its hour.
        ages = [55, 50, 45, 40, 35, 30, 25, 20, 15, 10]
        for age in ages:
            _seed_agent_request(fake_dynamo, created_at=self._iso(age))
        with pytest.raises(
            PolicyViolation, match=r"agent request limit reached \(10/hour\).*retry in ~\d+ minutes"
        ) as exc:
            agent_grants.create_agent_request(**BASE)
        assert "retry_after_seconds=" in str(exc.value)

    def test_requests_older_than_an_hour_do_not_count_toward_the_hour_cap(self, fake_dynamo):
        for i in range(10):
            _seed_agent_request(fake_dynamo, created_at=self._iso(61 + i))
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"

    def test_deduped_reuse_does_not_count_toward_the_limit(self, fake_dynamo):
        # Seed exactly AGENT_REQUESTS_PER_HOUR (10) rows for the caller's
        # email -- already AT the cap, so any create that actually counts as
        # a new row must be refused. Then plant a dedupe-matching approved
        # row (re-pointed at the caller's email so create_agent_request's
        # exact-equality dedupe walk picks it up) and call create_agent_request
        # with the SAME scopes/account/provider. If the reuse counted as a
        # new request it would push the caller to 11 and even a REUSE call
        # would refuse before reaching the dedupe-hit return; it must
        # instead succeed by returning the existing approved row untouched.
        for i in range(agent_grants.AGENT_REQUESTS_PER_HOUR):
            _seed_agent_request(fake_dynamo, created_at=self._iso(i))
        approved = agent_grants.create_agent_request(**{**BASE, "user_email": "dedupe-seed@acme.example"})
        agent_grants.owner_decision(approved.request_id, "U1", approve=True)
        approved_row = fake_dynamo.requests[approved.request_id]
        approved_row.user_email = BASE["user_email"]
        approved_row.created_at = self._iso(1)

        same = agent_grants.create_agent_request(**BASE)
        assert same.request_id == approved.request_id

        # A genuinely NEW (non-deduping) request at this point must be
        # refused -- the cap is still enforced for anything that is not a
        # dedupe reuse.
        with pytest.raises(PolicyViolation, match=r"10/hour"):
            agent_grants.create_agent_request(
                **{**BASE, "scopes": ["s3-object-write"], "selectors": {"s3-object-write": ["my-bucket/x/"]}}
            )

    def test_day_cap_enforced_independently_of_the_hour_cap(self, fake_dynamo):
        # 20 rows spread across the last 23 hours -- none within the last
        # hour (so the hour cap never fires), but the day cap must still
        # refuse the 21st.
        for i in range(20):
            _seed_agent_request(fake_dynamo, created_at=self._iso(70 + i * 60))
        with pytest.raises(PolicyViolation, match=r"agent request limit reached \(20/day\)"):
            agent_grants.create_agent_request(**BASE)

    def test_interleaved_denied_and_timeout_rows_count_toward_the_limit(self, fake_dynamo):
        statuses = ["denied", "owner_confirmation_timeout"] * 5
        for i, status in enumerate(statuses):
            _seed_agent_request(fake_dynamo, created_at=self._iso(i), status=status)
        with pytest.raises(PolicyViolation, match=r"10/hour"):
            agent_grants.create_agent_request(**BASE)

    def test_rate_limited_attempt_emits_audit_event(self, fake_dynamo):
        for i in range(10):
            _seed_agent_request(fake_dynamo, created_at=self._iso(i))
        with patch("src.core.agent_grants.audit.emit") as emit, pytest.raises(PolicyViolation):
            agent_grants.create_agent_request(**BASE)
        actions = [call.args[0] for call in emit.call_args_list]
        assert "agent.request.rate_limited" in actions

    def test_truncated_hour_window_fails_open_but_still_lets_the_day_check_refuse(self, fake_dynamo):
        # dynamo_service.count_agent_requests_since returning truncated=True
        # for the hour window (unit-level: the real page-cap truncation
        # itself is covered by the moto-backed tests in tests/test_dynamo.py)
        # must never refuse the request FOR THAT WINDOW -- but the loop must
        # still reach and enforce the day window. Both windows here report a
        # count/limit shape that would refuse if evaluated: the hour window
        # is truncated (so it must fail open, not raise) and the day window
        # is genuinely over its cap (so it must still raise). A refactor
        # that turned the hour window's `continue` into a `return` would
        # incorrectly skip the day check entirely and this test would see
        # a successful create instead of a day-cap PolicyViolation.
        def fake_count(email, since_iso):
            since = datetime.fromisoformat(since_iso)
            if datetime.now(timezone.utc) - since <= timedelta(hours=1, minutes=1):
                return 999, True  # hour window: truncated, way "over" if trusted
            return 999, False  # day window: genuinely over its cap, not truncated

        with (
            patch("src.core.agent_grants.dynamo_service.count_agent_requests_since", side_effect=fake_count),
            patch("src.core.agent_grants.audit.emit") as emit,
            pytest.raises(PolicyViolation, match=r"/day"),
        ):
            agent_grants.create_agent_request(**BASE)

        actions = [call.args[0] for call in emit.call_args_list]
        assert "agent.request.rate_limit_degraded" in actions
        assert "agent.request.rate_limited" in actions  # the day window's own refusal
        degraded_call = next(c for c in emit.call_args_list if c.args[0] == "agent.request.rate_limit_degraded")
        assert degraded_call.kwargs["details"]["window"] == "hour"
        assert degraded_call.kwargs["details"]["page_cap"] == agent_grants.dynamo_service.AGENT_REQUEST_COUNT_MAX_PAGES
        rate_limited_call = next(c for c in emit.call_args_list if c.args[0] == "agent.request.rate_limited")
        assert rate_limited_call.kwargs["details"]["window"] == "day"

    def test_other_users_requests_do_not_count(self, fake_dynamo):
        for i in range(10):
            _seed_agent_request(fake_dynamo, email="someone-else@acme.example", created_at=self._iso(i))
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"

    def test_non_agent_session_requests_do_not_count(self, fake_dynamo):
        from src.models.request import AccessRequest

        for i in range(10):
            request_id = f"human-{i}"
            fake_dynamo.requests[request_id] = AccessRequest(
                request_id=request_id,
                user_email=BASE["user_email"],
                slack_user_id="U1",
                account_id=BASE["account_id"],
                cloud_provider=BASE["provider"],
                permission="ReadOnly",
                justification="human request, not agent-initiated",
                status="denied",
                created_at=self._iso(i),
                grant_kind=None,
            )
        req = agent_grants.create_agent_request(**BASE)
        assert req.status == "pending_owner_confirmation"

    def test_retry_after_uses_the_nth_oldest_row_not_the_single_oldest_when_over_the_cap(self, fake_dynamo):
        # 12 rows already exist (2 PAST the 10/hour cap, as if the caller
        # kept retrying after earlier refusals). The row whose expiry brings
        # the count back to 10 is the (12 - 10 + 1) = 3rd-oldest, not the
        # very oldest -- ages here (minutes ago): 59 (oldest) .. 48 (newest).
        # 3rd-oldest is age 57 -> ~3 minutes left in ITS hour. Using the
        # single oldest (age 59) would wrongly report ~1 minute.
        ages = [59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48]
        for age in ages:
            _seed_agent_request(fake_dynamo, created_at=self._iso(age))
        with pytest.raises(PolicyViolation) as exc:
            agent_grants.create_agent_request(**BASE)
        message = str(exc.value)
        assert "12/hour" not in message and "10/hour" in message  # limit is still 10, count is 12
        retry_after = int(message.split("retry_after_seconds=")[1].rstrip(")"))
        # age 57 -> ~180s left before it turns 60 minutes old; allow slack
        # for wall-clock drift between seeding and the assertion.
        assert 150 <= retry_after <= 210

    def test_rate_limit_refusal_leaves_a_genuinely_held_dm_slot_untouched(self, fake_dynamo):
        # Pins enforce-before-claim the OTHER direction from the existing DM
        # -slot tests: here the slot is genuinely held by a REAL request (not
        # a race/self-heal scenario), the caller is separately AT the
        # rolling cap, and a rate-limited refusal must never touch that
        # slot. A slot-leaking refactor (e.g. one that claims the slot
        # before checking the rolling limit, or that releases/overwrites it
        # on the rate-limit exception path) would fail this test.
        holder = agent_grants.create_agent_request(**BASE)
        slot_key = f"agent-slot#{BASE['user_email']}"
        assert fake_dynamo.slots[slot_key]["held_by"] == holder.request_id

        for i in range(agent_grants.AGENT_REQUESTS_PER_HOUR):
            _seed_agent_request(fake_dynamo, created_at=self._iso(i))

        with pytest.raises(PolicyViolation, match=r"10/hour"):
            agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

        assert fake_dynamo.slots[slot_key]["held_by"] == holder.request_id


class TestIsOwnerConfirmationExpired:
    """Direct tests for the shared predicate (Task 11): src.api.mcp_tools's
    get_request_status now depends on this as PUBLIC core surface (not just
    an internal refactor of owner_decision's own inline check), so it needs
    its own coverage rather than relying solely on owner_decision's tests."""

    def _row(self, **overrides):
        row = agent_grants.create_agent_request(**BASE)
        for key, value in overrides.items():
            setattr(row, key, value)
        return row

    def test_pending_row_past_the_window_is_expired(self, fake_dynamo):
        stale_created_at = (
            datetime.now(timezone.utc) - timedelta(minutes=agent_grants.AGENT_CONFIRMATION_TIMEOUT_MINUTES + 1)
        ).isoformat()
        row = self._row(created_at=stale_created_at)
        assert agent_grants.is_owner_confirmation_expired(row) is True

    def test_pending_row_within_the_window_is_not_expired(self, fake_dynamo):
        row = self._row()  # created_at is "now" via create_agent_request
        assert agent_grants.is_owner_confirmation_expired(row) is False

    def test_non_pending_status_is_never_expired_even_with_an_ancient_created_at(self, fake_dynamo):
        # A settled/other-status row must stay out of the repair path
        # entirely, regardless of how old created_at is -- only a row still
        # sitting in pending_owner_confirmation can be "expired" by this
        # predicate.
        row = self._row(status="approved", created_at="2000-01-01T00:00:00+00:00")
        assert agent_grants.is_owner_confirmation_expired(row) is False

    def test_unparseable_created_at_is_not_expired(self, fake_dynamo):
        row = self._row(created_at="not-a-timestamp")
        assert agent_grants.is_owner_confirmation_expired(row) is False

    def test_naive_created_at_is_not_expired(self, fake_dynamo):
        # No tzinfo -- refuse to guess at staleness rather than comparing a
        # naive datetime against an aware `now()` (which would raise).
        row = self._row(created_at="2000-01-01T00:00:00")
        assert agent_grants.is_owner_confirmation_expired(row) is False


class TestOwnerDecision:
    def test_owner_decision_is_owner_only_and_idempotent(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        with pytest.raises(NotAuthorized):
            agent_grants.owner_decision(req.request_id, "U-OTHER", approve=True)
        a1 = agent_grants.owner_decision(req.request_id, "U1", approve=True)
        a2 = agent_grants.owner_decision(req.request_id, "U1", approve=True)  # replay
        assert a1.status == a2.status == "approved"

    def test_owner_decision_releases_dm_slot(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        assert f"agent-slot#{BASE['user_email']}" in fake_dynamo.slots
        agent_grants.owner_decision(req.request_id, "U1", approve=True)
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots

    def test_owner_deny_transitions_to_denied_and_releases_slot(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        denied = agent_grants.owner_decision(req.request_id, "U1", approve=False)
        assert denied.status == "denied"
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots
        # A denied row must still record WHO denied it -- routed through the
        # same agent-decision helper as approval, not the generic status
        # transition, which stamps no attribution at all.
        assert denied.owner_confirmed_by == "U1"
        assert denied.owner_confirmation_status == "denied"

    def test_owner_decision_conflicting_replay_raises(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(req.request_id, "U1", approve=True)
        with pytest.raises(PolicyViolation):
            agent_grants.owner_decision(req.request_id, "U1", approve=False)

    def test_owner_decision_digest_mismatch_refuses(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        fake_dynamo.requests[req.request_id].request_facts_json = "{}"
        with pytest.raises(PolicyViolation, match="digest"):
            agent_grants.owner_decision(req.request_id, "U1", approve=True)

    def test_owner_deny_on_a_terminal_row_raises_instead_of_false_succeeding(self, fake_dynamo):
        # I1: a status that is not an actual OUTCOME of the owner transition
        # (owner_confirmation_timeout is the timeout path's terminal state,
        # never the owner decision's) must raise, not be silently treated as
        # a matching replay just because the boolean arithmetic lines up.
        req = agent_grants.create_agent_request(**BASE)
        assert agent_grants.timeout_owner_confirmation(req.request_id) is True
        with pytest.raises(InvalidState):
            agent_grants.owner_decision(req.request_id, "U1", approve=False)

    def test_owner_approve_at_click_time_rule_flip_to_deny_denies_the_row_and_releases_slot(self, fake_dynamo):
        # I2: re-evaluation at click time must never leave the button
        # wedged -- pending forever with the slot held, unresolvable by the
        # owner and blocking every future request from them.
        req = agent_grants.create_agent_request(**BASE)
        with patch("src.core.agent_grants.evaluate_request") as ev:
            ev.return_value = type("D", (), {"action": "deny", "rule_id": "r"})()
            done = agent_grants.owner_decision(req.request_id, "U1", approve=True)
        assert done.status == "denied"
        assert done.denial_reason and "rule changed" in done.denial_reason
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots
        # And a fresh request from the same owner is not blocked afterward.
        again = agent_grants.create_agent_request(**BASE)
        assert again.status == "pending_owner_confirmation"


class TestAdminDecision:
    def test_admin_required_path_keeps_decisions_separate(self, fake_dynamo):
        with (
            patch("src.core.agent_grants.evaluate_request") as ev,
            patch("src.core.agent_grants.get_account", return_value=_ACCOUNT),
            patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]),
        ):
            ev.return_value = type("D", (), {"action": "require_approval", "rule_id": "r"})()
            req = agent_grants.create_agent_request(**BASE)
            mid = agent_grants.owner_decision(req.request_id, "U1", approve=True)
            assert mid.status == "pending_admin_approval"
            with pytest.raises(NotAuthorized):
                agent_grants.admin_decision(req.request_id, "U-NOT-ADMIN", approve=True)
            done = agent_grants.admin_decision(req.request_id, "UADMIN", approve=True)
            assert done.status == "approved"
            assert done.owner_confirmed_by == "U1" and done.admin_approver_id == "UADMIN"
            # approver_id (the LEGACY single-approver field) stays untouched --
            # admin_approver_id is a distinct field for agent_session rows.
            assert done.approver_id is None

    def test_admin_deny_is_terminal(self, fake_dynamo):
        with (
            patch("src.core.agent_grants.evaluate_request") as ev,
            patch("src.core.agent_grants.get_account", return_value=_ACCOUNT),
            patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]),
        ):
            ev.return_value = type("D", (), {"action": "require_approval", "rule_id": "r"})()
            req = agent_grants.create_agent_request(**BASE)
            agent_grants.owner_decision(req.request_id, "U1", approve=True)
            done = agent_grants.admin_decision(req.request_id, "UADMIN", approve=False)
            assert done.status == "denied"

    def test_admin_decision_on_a_row_still_awaiting_the_owner_raises_instead_of_false_succeeding(self, fake_dynamo):
        # I1 (admin side): a pending_owner_confirmation row is not an outcome
        # of the ADMIN transition at all. Before the fix, admin_decision's
        # replay predicate matched approve=False here (already_approved is
        # False for any non-"approved" status) and returned the untransitioned
        # row as if it had genuinely been denied.
        with patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]):
            req = agent_grants.create_agent_request(**BASE)
            assert req.status == "pending_owner_confirmation"
            with pytest.raises(InvalidState):
                agent_grants.admin_decision(req.request_id, "UADMIN", approve=False)


class TestAdminApprovalRechecksTheRules:
    @staticmethod
    def _pending_admin(ev):
        ev.return_value = type("D", (), {"action": "require_approval", "rule_id": "r"})()
        req = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(req.request_id, "U1", approve=True)
        return req

    def test_a_deny_added_while_waiting_closes_the_request_with_the_reason(self, fake_dynamo, _rules_allow):
        with patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]):
            req = self._pending_admin(_rules_allow)
            _rules_allow.return_value = type("D", (), {"action": "deny", "rule_id": "no-s3"})()

            done = agent_grants.admin_decision(req.request_id, "UADMIN", approve=True)

        assert done.status == "denied"
        assert "rule=no-s3" in done.denial_reason

    def test_unreadable_rules_neither_approve_nor_deny(self, fake_dynamo, _rules_allow):
        with patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]):
            req = self._pending_admin(_rules_allow)
            _rules_allow.side_effect = RuntimeError("table unavailable")

            with pytest.raises(Transient, match="could not be read"):
                agent_grants.admin_decision(req.request_id, "UADMIN", approve=True)
            assert fake_dynamo.requests[req.request_id].status == "pending_admin_approval"

            _rules_allow.side_effect = None
            assert agent_grants.admin_decision(req.request_id, "UADMIN", approve=True).status == "approved"


class TestTimeout:
    def test_timeout_races_click_single_winner(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        agent_grants.owner_decision(req.request_id, "U1", approve=True)
        assert agent_grants.timeout_owner_confirmation(req.request_id) is False

    def test_timeout_transitions_and_releases_slot(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)
        assert agent_grants.timeout_owner_confirmation(req.request_id) is True
        assert fake_dynamo.requests[req.request_id].status == "owner_confirmation_timeout"
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots

    def test_a_timeout_is_audited_even_if_releasing_the_slot_fails(self, fake_dynamo):
        req = agent_grants.create_agent_request(**BASE)

        with (
            patch.object(agent_grants.dynamo_service, "release_agent_dm_slot", side_effect=RuntimeError("throttled")),
            patch.object(agent_grants.audit, "emit") as emit,
            pytest.raises(RuntimeError),
        ):
            agent_grants.timeout_owner_confirmation(req.request_id)

        assert emit.call_args.args[0] == "agent.request.timeout"

    @pytest.mark.parametrize("path", ["timeout", "click"])
    def test_finding_a_request_already_timed_out_releases_its_slot(self, fake_dynamo, path):
        req = agent_grants.create_agent_request(**BASE)
        fake_dynamo.requests[req.request_id].status = "owner_confirmation_timeout"

        if path == "timeout":
            assert agent_grants.timeout_owner_confirmation(req.request_id) is False
        else:
            with pytest.raises(InvalidState):
                agent_grants.owner_decision(req.request_id, "U1", approve=True)

        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots

    def test_click_past_the_deadline_self_materializes_the_timeout(self, fake_dynamo):
        """(c): a click that arrives at minute 16 must not be processed as a
        normal decision -- owner_decision self-materializes the timeout
        (row -> owner_confirmation_timeout, slot released) and raises
        InvalidState so the Slack adapter renders the terminal state."""
        req = agent_grants.create_agent_request(**BASE)
        stored = fake_dynamo.requests[req.request_id]
        stored.created_at = (datetime.fromisoformat(stored.created_at) - timedelta(minutes=16)).isoformat()

        with pytest.raises(InvalidState) as excinfo:
            agent_grants.owner_decision(req.request_id, "U1", approve=True)

        assert excinfo.value.current_status == "owner_confirmation_timeout"
        assert fake_dynamo.requests[req.request_id].status == "owner_confirmation_timeout"
        assert f"agent-slot#{BASE['user_email']}" not in fake_dynamo.slots

    def test_click_before_the_deadline_processes_normally(self, fake_dynamo):
        """(d): a click at minute 14 is still within the window and must be
        processed as a normal owner decision, not short-circuited."""
        req = agent_grants.create_agent_request(**BASE)
        stored = fake_dynamo.requests[req.request_id]
        stored.created_at = (datetime.fromisoformat(stored.created_at) - timedelta(minutes=14)).isoformat()

        done = agent_grants.owner_decision(req.request_id, "U1", approve=True)
        assert done.status == "approved"

    def test_logical_expiry_does_not_apply_to_admin_decision(self, fake_dynamo):
        """admin_decision has no time-boxed window in Phase 1 -- a late admin
        click on a row that has been sitting in pending_admin_approval for
        over 15 minutes must still be processed normally."""
        with (
            patch("src.core.agent_grants.evaluate_request") as ev,
            patch("src.core.agent_grants.get_admin_users", return_value=["UADMIN"]),
        ):
            ev.return_value = type("D", (), {"action": "require_approval", "rule_id": "r"})()
            req = agent_grants.create_agent_request(**BASE)
            agent_grants.owner_decision(req.request_id, "U1", approve=True)
            stored = fake_dynamo.requests[req.request_id]
            stored.created_at = (datetime.fromisoformat(stored.created_at) - timedelta(minutes=20)).isoformat()

            done = agent_grants.admin_decision(req.request_id, "UADMIN", approve=True)
            assert done.status == "approved"


class TestConfirmationScheduling:
    """(a)/(b): create_agent_request schedules exactly one owner-confirmation
    timeout entry, and a scheduling failure must not strand the request or
    the DM slot.
    """

    def test_create_schedules_exactly_one_timeout_entry(self, fake_dynamo, _stub_confirmation_scheduler):
        req = agent_grants.create_agent_request(**BASE)

        _stub_confirmation_scheduler.assert_called_once()
        _, kwargs = _stub_confirmation_scheduler.call_args
        assert kwargs["name"] == f"agent-confirm-timeout-{req.request_id}"
        assert kwargs["delay_seconds"] == agent_grants.AGENT_CONFIRMATION_TIMEOUT_MINUTES * 60
        assert kwargs["target_arn"] == "arn:aws:lambda:us-east-1:123456789012:function:revoke"
        assert kwargs["scheduler_role_arn"] == "arn:aws:iam::123456789012:role/scheduler"
        assert kwargs["payload"] == {
            "action": "agent_confirmation_timeout",
            "request_id": req.request_id,
        }
        assert kwargs["caller"] == "agent-confirmation-timeout"

    def test_schedule_name_stays_within_eventbridge_scheduler_s_64_char_limit(
        self, fake_dynamo, _stub_confirmation_scheduler
    ):
        """EventBridge Scheduler schedule names are capped at 64 characters.
        request_id is `agent-{uuid4}` (6 + 36 = 42 chars) and the schedule
        name prefixes it with `agent-confirm-timeout-` (22 chars) for
        exactly 64 -- pinned here at the CURRENT exact length (not just
        `<= 64`) so a future prefix or id format change that pushes this
        over the limit is forced to notice, rather than silently shipping a
        schedule name EventBridge Scheduler rejects at create time.
        """
        req = agent_grants.create_agent_request(**BASE)

        _, kwargs = _stub_confirmation_scheduler.call_args
        name = kwargs["name"]
        assert name == f"agent-confirm-timeout-{req.request_id}"
        assert len(name) == 64, (
            f"schedule name {name!r} is {len(name)} chars, not the pinned 64 -- "
            "a prefix/id format change must re-verify this stays <= EventBridge "
            "Scheduler's 64-char schedule-name limit"
        )

    def test_scheduling_failure_does_not_strand_the_request_or_slot(
        self, fake_dynamo, _stub_confirmation_scheduler, caplog
    ):
        _stub_confirmation_scheduler.side_effect = RuntimeError("scheduler unavailable")

        with caplog.at_level("ERROR"):
            req = agent_grants.create_agent_request(**BASE)

        assert req.status == "pending_owner_confirmation"
        assert fake_dynamo.requests[req.request_id].status == "pending_owner_confirmation"
        # The slot must still be held by this request -- logical expiry (not
        # a stranded slot) is what protects the owner if the timeout was
        # never actually scheduled.
        assert fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]["held_by"] == req.request_id
        assert any("schedul" in record.message.lower() for record in caplog.records)


class TestStaleSlotSelfHeal:
    """Review follow-up: if the owner-confirmation timeout schedule failed to
    CREATE (test_scheduling_failure_does_not_strand_the_request_or_slot
    above) and the owner never clicks, nothing else was ever calling
    timeout_owner_confirmation for that row -- the slot would be held
    forever, permanently blocking every future request from this owner. A
    losing claim now self-heals: it reads the current holder, and if that
    holder is stale (past its own created_at + 15min), times it out via the
    SAME timeout_owner_confirmation transition the scheduler would have
    driven, then retries the claim exactly once.

    The missing-holder-row ("orphan") branch is additionally age-gated on
    the slot's own claimed_at against a 60s grace
    (AGENT_SLOT_ORPHAN_GRACE_SECONDS): claim_agent_dm_slot's PutItem and
    create_agent_request's later save_access_request are separate writes
    with real work between them, so a second, concurrent create for the SAME
    owner that loses the slot race can observe the winner's row as
    "missing" purely because it has not been persisted YET -- deleting the
    slot in that window would race the in-flight winner and let both
    callers DM the owner.
    """

    def test_stale_holder_claim_self_heals_and_the_stale_request_times_out(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        stale_holder = fake_dynamo.requests[first.request_id]
        stale_holder.created_at = (datetime.fromisoformat(stale_holder.created_at) - timedelta(minutes=16)).isoformat()

        second = agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

        # The self-heal freed the slot for the SECOND request, and did so via
        # the real timeout transition -- the first request's row genuinely
        # landed in owner_confirmation_timeout, not just a deleted slot row.
        assert second.status == "pending_owner_confirmation"
        assert fake_dynamo.requests[first.request_id].status == "owner_confirmation_timeout"
        assert fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]["held_by"] == second.request_id

    def test_an_already_timed_out_holder_is_released_on_the_next_claim(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        holder = fake_dynamo.requests[first.request_id]
        holder.created_at = (datetime.fromisoformat(holder.created_at) - timedelta(minutes=16)).isoformat()
        holder.status = "owner_confirmation_timeout"  # closed, but the slot row stayed behind

        second = agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

        assert fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]["held_by"] == second.request_id

    def test_releasing_a_timed_out_request_never_touches_a_newer_claim(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)
        agent_grants.timeout_owner_confirmation(first.request_id)
        second = agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

        assert agent_grants.timeout_owner_confirmation(first.request_id) is False

        assert fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]["held_by"] == second.request_id

    def test_fresh_holder_claim_still_refuses(self, fake_dynamo):
        first = agent_grants.create_agent_request(**BASE)

        with pytest.raises(PolicyViolation, match="pending agent confirmation"):
            agent_grants.create_agent_request(**{**BASE, "scopes": ["ec2-inventory-core"]})

        # The live holder is untouched -- no false-positive timeout.
        assert fake_dynamo.requests[first.request_id].status == "pending_owner_confirmation"
        assert fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]["held_by"] == first.request_id

    def test_missing_holder_row_orphan_slot_is_cleaned_and_claim_succeeds(self, fake_dynamo):
        # Simulate a slot claimed for a request whose row was never actually
        # written (or was deleted) -- the slot key is present but
        # fake_dynamo.requests has nothing under that request_id. claimed_at
        # is 2020 -- well past the 60s orphan grace -- so this is genuinely
        # stale, not an in-flight create.
        key = f"agent-slot#{BASE['user_email']}"
        fake_dynamo.slots[key] = {
            "request_id": key,
            "held_by": "agent-orphan",
            "claimed_at": "2020-01-01T00:00:00+00:00",
        }

        req = agent_grants.create_agent_request(**BASE)

        assert req.status == "pending_owner_confirmation"
        assert fake_dynamo.slots[key]["held_by"] == req.request_id

    def test_missing_holder_row_within_the_orphan_grace_window_is_not_touched(self, fake_dynamo):
        """A missing holder row that was claimed only 5 seconds ago looks
        identical to a genuinely orphaned slot from the outside -- but it is
        far more likely a concurrent create is still between its own
        claim_agent_dm_slot and save_access_request calls. The self-heal
        must refuse to delete the slot in that window: it raises the
        existing PolicyViolation, exactly as if the holder were live, and
        the slot is left completely intact for the in-flight winner to
        finish its own create."""
        key = f"agent-slot#{BASE['user_email']}"
        recent_claim = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        fake_dynamo.slots[key] = {
            "request_id": key,
            "held_by": "agent-in-flight",
            "claimed_at": recent_claim,
        }

        with pytest.raises(PolicyViolation, match="pending agent confirmation"):
            agent_grants.create_agent_request(**BASE)

        # The slot is untouched -- still held by the in-flight creator.
        assert fake_dynamo.slots[key]["held_by"] == "agent-in-flight"
        assert fake_dynamo.slots[key]["claimed_at"] == recent_claim


class TestSlotEmailCasefolding:
    """M2: claim_agent_dm_slot/release_agent_dm_slot must casefold the owner
    email into the slot key so the slot and the dedupe walk (which already
    casefolds user_email) agree on identity.
    """

    def test_second_request_with_differently_cased_email_is_still_blocked_by_the_slot(self, fake_dynamo):
        agent_grants.create_agent_request(**{**BASE, "user_email": "Dev@Acme.Example"})
        with pytest.raises(PolicyViolation, match="pending agent confirmation"):
            agent_grants.create_agent_request(
                **{**BASE, "user_email": "dev@acme.example", "scopes": ["ec2-inventory-core"]}
            )


class TestSlotRowDoesNotLeakIntoStatusListings:
    """Pins the guard the Task 6 brief asked to verify: the DM-slot row has
    no `status` attribute, so it is structurally invisible to both
    status-keyed GSIs on the access_requests table (status-index, by_status)
    -- DynamoDB never projects an item into a GSI whose key attribute the
    item lacks. Asserted directly against what claim_agent_dm_slot writes,
    not inferred, so a future edit that adds a `status` key here fails this
    test immediately.
    """

    def test_slot_row_has_no_status_attribute(self, fake_dynamo):
        agent_grants.create_agent_request(**BASE)
        slot_row = fake_dynamo.slots[f"agent-slot#{BASE['user_email']}"]
        assert "status" not in slot_row

    def test_slot_row_never_appears_in_a_status_query(self, fake_dynamo):
        agent_grants.create_agent_request(**BASE)
        # query_requests_by_status only ever walks fake_dynamo.requests, which
        # the slot claim never touches -- the slot lives in a disjoint dict
        # precisely because the real table's GSIs would never index it either.
        pending, _ = fake_dynamo.query_requests_by_status("pending_owner_confirmation")
        assert all(r.request_id != f"agent-slot#{BASE['user_email']}" for r in pending)


class TestRealDynamoConditionalSemantics:
    """The unit tests above fake every ConditionExpression string away, so
    those strings themselves get zero coverage from this module's other
    tests. This class runs claim/claim-again/release/release-again against
    real (moto) DynamoDB to prove the two riskiest lines -- the slot's
    attribute_not_exists PutItem guard and its held_by-conditioned
    DeleteItem -- actually enforce what agent_grants assumes they do.
    """

    def test_claim_release_conditional_semantics_against_real_dynamodb(self):
        with mock_aws():
            client = boto3.client("dynamodb", region_name="us-east-1")
            client.create_table(
                TableName="test-access-requests",
                KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            from src.services import dynamo as dynamo_service

            dynamo_service.reset_dynamodb()
            try:
                assert dynamo_service.claim_agent_dm_slot("owner@example.com", "req-1") is True
                # Second claim by a different request must lose.
                assert dynamo_service.claim_agent_dm_slot("owner@example.com", "req-2") is False

                table = boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
                stored = table.get_item(Key={"request_id": "agent-slot#owner@example.com"})["Item"]
                assert "status" not in stored

                # A release from the LOSING request must not touch the winner's claim.
                dynamo_service.release_agent_dm_slot("owner@example.com", "req-2")
                assert table.get_item(Key={"request_id": "agent-slot#owner@example.com"}).get("Item") is not None

                # The winner's release actually clears it.
                dynamo_service.release_agent_dm_slot("owner@example.com", "req-1")
                assert table.get_item(Key={"request_id": "agent-slot#owner@example.com"}).get("Item") is None

                # A second release of an already-released slot is a no-op, not an error.
                dynamo_service.release_agent_dm_slot("owner@example.com", "req-1")

                # Slot is free again for a new claim.
                assert dynamo_service.claim_agent_dm_slot("owner@example.com", "req-3") is True
            finally:
                dynamo_service.reset_dynamodb()

    def test_admin_decision_stores_the_denial_reason_in_real_dynamodb(self):
        with mock_aws():
            client = boto3.client("dynamodb", region_name="us-east-1")
            client.create_table(
                TableName="test-access-requests",
                KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            table = boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
            table.put_item(Item={"request_id": "agent-1", "status": "pending_admin_approval"})
            from src.services import dynamo as dynamo_service

            dynamo_service.reset_dynamodb()
            try:
                assert dynamo_service.transition_agent_admin_decision(
                    "agent-1",
                    expected_status="pending_admin_approval",
                    next_status="denied",
                    admin_approver_id="UADMIN",
                    admin_decided_at="2026-01-01T00:00:00+00:00",
                    denial_reason="rule changed since request",
                )
                stored = table.get_item(Key={"request_id": "agent-1"})["Item"]
                assert stored["denial_reason"] == "rule changed since request"
            finally:
                dynamo_service.reset_dynamodb()
