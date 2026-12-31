"""Core lease request and extension (Plan 2, Task 4): atomic, idempotent, flag-gated.

The store runs on moto (real ``TransactWriteItems`` semantics). The directory,
the ruleset and the work queue are seams: ``team.teams_for``,
``policies.evaluate_request`` and the injected ``enqueue`` callable. Audit rows
are captured one level below ``audit.emit`` (at ``put_audit_event``) so the
closed ``ACTIONS`` allowlist is really exercised: ``emit`` silently drops an
action that is not registered.

The flag is driven through ``FLAG_SANDBOX_LEASES`` and ``flags._killed``, never
by patching ``is_enabled``.
"""

import threading
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

from src.core import audit, flags
from src.core.errors import IdempotencyConflict, InvalidState, NotAuthorized, NotFound, PolicyViolation, Transient
from src.core.policies import RuleDecision
from src.core.sandbox import leases, team

TABLE = "test-sandbox-leases"
ALICE = "alice@example.com"
JUSTIFICATION = "Load testing the new ingest path"
AWS_ACCOUNT = "111122223333"


@pytest.fixture
def store():
    import boto3
    from moto import mock_aws

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "kind", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
                {"AttributeName": "isb_lease_id", "AttributeType": "S"},
                {"AttributeName": "pending_notice", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "kind-status-index",
                    "KeySchema": [
                        {"AttributeName": "kind", "KeyType": "HASH"},
                        {"AttributeName": "status", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "kind-created-index",
                    "KeySchema": [
                        {"AttributeName": "kind", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "isb-lease-index",
                    "KeySchema": [{"AttributeName": "isb_lease_id", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "pending-notice-index",
                    "KeySchema": [{"AttributeName": "pending_notice", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
        )
        from src.services import sandbox_lease_store

        sandbox_lease_store.reset_dynamodb()
        yield sandbox_lease_store
        sandbox_lease_store.reset_dynamodb()


class Queue:
    """A recording ``enqueue``; ``fail`` makes it raise like an SQS outage."""

    def __init__(self):
        self.sent: list[tuple[str, dict, str]] = []
        self.fail: Exception | None = None

    def __call__(self, action, payload, *, group):
        if self.fail is not None:
            raise self.fail
        self.sent.append((action, dict(payload), group))


@pytest.fixture
def queue():
    return Queue()


@pytest.fixture
def world(store, monkeypatch):
    """Flag on, one team, an allow rule, no sandbox config, audit captured."""
    monkeypatch.setenv("SANDBOX_LEASES_TABLE", TABLE)
    monkeypatch.setenv("FLAG_SANDBOX_LEASES", "true")
    killed: set[str] = set()
    monkeypatch.setattr(flags, "_killed", lambda name: name in killed)

    state = {
        "teams": ["Platform"],
        "action": "allow",
        "config": {},
        "decisions": [],
        "killed": killed,
    }

    def teams_for(email):
        if isinstance(state["teams"], Exception):
            raise state["teams"]
        return list(state["teams"])

    def evaluate_request(email, provider, account_id, permission, **kwargs):
        state["decisions"].append((email, provider, account_id, permission))
        if isinstance(state["action"], Exception):
            raise state["action"]
        return RuleDecision(action=state["action"], rule_id="rule-1")

    monkeypatch.setattr(team, "teams_for", teams_for)
    monkeypatch.setattr(leases.policies, "evaluate_request", evaluate_request)
    monkeypatch.setattr(leases, "get_config_value", lambda key, **kw: state["config"].get(key))
    with patch("src.core.audit.put_audit_event") as put:
        state["audit"] = put
        yield state


def _audit_rows(world, action=None):
    rows = [call.args[0] for call in world["audit"].call_args_list]
    return [row for row in rows if action is None or row["action"] == action]


def _request(
    world, queue, *, key="k1", email=ALICE, source="web", justification=JUSTIFICATION, jira_ref=None, team=None
):
    return leases.request_lease(
        holder_email=email,
        source=source,
        justification=justification,
        jira_ref=jira_ref,
        team=team,
        idempotency_key=key,
        enqueue=queue,
    )


def _lease_rows(store):
    items = store._table().scan()["Items"]
    return [item for item in items if item.get("kind") == "lease"]


def _iso(moment):
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _activate(store, lease_id, *, started_at=None, account_id=AWS_ACCOUNT):
    started = started_at or datetime.now(UTC) - timedelta(days=5)
    assert store.claim(
        lease_id,
        from_statuses={"requested"},
        to_status="active",
        set_fields={
            "account_id": account_id,
            "started_at": _iso(started),
            "expires_at": _iso(started + timedelta(days=15)),
        },
    )
    return started


def _extend(queue, lease_id, *, key="e1", email=ALICE, source="web"):
    return leases.extend_lease(holder_email=email, source=source, lease_id=lease_id, idempotency_key=key, enqueue=queue)


class TestRegistration:
    def test_the_flag_is_a_dark_rollout_flag_owned_by_platform(self):
        flag = flags.FLAGS["sandbox.leases"]

        assert flag.tier == "rollout"
        assert flag.default is False
        assert flag.owner == "platform"
        assert flag.remove_by is None
        assert flags.env_var_name("sandbox.leases") == "FLAG_SANDBOX_LEASES"
        assert "NEW AWS sandbox lease and extension requests" in flag.description
        assert "\n" not in flag.description

    @pytest.mark.parametrize(
        "action",
        [
            "sandbox.lease_requested",
            "sandbox.lease_refused",
            "sandbox.lease_activated",
            "sandbox.lease_extension_requested",
            "sandbox.lease_extended",
            "sandbox.lease_extend_failed",
            "sandbox.lease_frozen",
            "sandbox.lease_unfrozen",
            "sandbox.lease_ended",
            "sandbox.lease_failed",
            "sandbox.grants_swept",
        ],
    )
    def test_every_audit_action_is_registered(self, action):
        assert action in audit.ACTIONS

    def test_the_copy_is_the_planned_wording(self):
        assert leases.WEB_ONLY_MESSAGE == "A sandbox can only be requested by a signed-in person in the web console."
        assert leases.APPROVAL_UNSUPPORTED_MESSAGE == (
            "Sandbox requests that need approval aren't supported yet. "
            "Ask an admin to change the sandbox rule to allow or deny."
        )
        assert leases.ONE_LEASE_MESSAGE == "You already have a sandbox. Find it under Sandbox › My sandbox."
        assert leases.NO_TEAM_MESSAGE == (
            "You're not in a team group in the directory, so a sandbox can't be tagged to a team. "
            "Ask IT to add you to your Team-… group."
        )
        assert leases.PAUSED_MESSAGE == "New sandboxes are paused right now."

    def test_the_default_enqueue_is_unwired_and_says_so(self):
        from src.core.sandbox import work_hook

        previous = work_hook.registered()
        work_hook.register(None)
        try:
            with pytest.raises(leases.EnqueueUnavailable):
                leases.default_enqueue("sandbox_provision", {"lease_id": "L1"}, group="lease#L1")
        finally:
            work_hook.register(*previous)

    def test_the_default_enqueue_calls_the_enqueuer_the_entrypoint_registered(self):
        from src.core.sandbox import work_hook

        sent = []
        previous = work_hook.registered()
        work_hook.register(lambda action, payload, *, group: sent.append((action, payload, group)), lambda: True)
        try:
            leases.default_enqueue("sandbox_provision", {"lease_id": "L1"}, group="lease#L1")
        finally:
            work_hook.register(*previous)

        assert sent == [("sandbox_provision", {"lease_id": "L1"}, "lease#L1")]

    def test_the_default_enqueue_lets_queue_disabled_propagate_to_the_swallowing_caller(self):
        from src.core.sandbox import work_hook

        with pytest.raises(work_hook.QueueDisabled):
            leases.default_enqueue("sandbox_provision", {"lease_id": "L1"}, group="lease#L1")


class TestFingerprint:
    def test_it_is_a_stable_sha256_of_the_three_fields(self):
        first = leases.fingerprint("why", "RND-1", "Platform")

        assert first == leases.fingerprint("why", "RND-1", "Platform")
        assert len(first) == 64
        int(first, 16)

    @pytest.mark.parametrize(
        "other",
        [
            ("why!", "RND-1", "Platform"),
            ("why", "RND-2", "Platform"),
            ("why", None, "Platform"),
            ("why", "RND-1", None),
        ],
    )
    def test_any_changed_field_changes_it(self, other):
        assert leases.fingerprint("why", "RND-1", "Platform") != leases.fingerprint(*other)

    def test_the_team_is_covered_as_sent(self):
        assert leases.fingerprint("why", None, None) != leases.fingerprint("why", None, "Platform")


class TestRefusedWhileIsbCannotBeBuilt:
    """Final review I-3. The api Lambda cannot build the ISB client (the ExternalId is in SSM, readable only by the
    revoke role), so it reads the marker the revoke side keeps fresh while ITS build fails."""

    def _marked(self, store, *, minutes_ago=0):
        store.note_isb_unavailable(now=datetime.now(UTC) - timedelta(minutes=minutes_ago))

    def test_a_new_request_is_refused_with_a_retryable_error_and_creates_nothing(self, world, queue, store):
        self._marked(store)

        with pytest.raises(Transient) as refused:
            _request(world, queue)

        assert refused.value.reason_code == "sandbox_isb_unavailable"
        assert "try again" in str(refused.value).lower()
        assert _lease_rows(store) == []
        assert store.get_holder(ALICE) is None  # no reservation held: the holder can ask again later
        assert queue.sent == []

    def test_the_refusal_lapses_with_the_marker(self, world, queue, store):
        self._marked(store, minutes_ago=31)

        assert _request(world, queue)["status"] == "requested"

    def test_a_replay_of_an_accepted_request_still_answers(self, world, queue, store):
        first = _request(world, queue)
        self._marked(store)

        assert _request(world, queue)["lease_id"] == first["lease_id"]

    def test_an_unreadable_marker_does_not_block_requests(self, world, queue, store, caplog):
        error = ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "GetItem")
        with patch.object(leases.store, "isb_unavailable_recently", side_effect=error):
            lease = _request(world, queue)

        assert lease["status"] == "requested"
        assert "ISB availability" in caplog.text

    def test_a_paused_lane_is_still_paused_not_unavailable(self, world, queue, store, monkeypatch):
        self._marked(store)
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(PolicyViolation):
            _request(world, queue)


class TestRequestHappyPath:
    def test_a_single_team_holder_gets_a_requested_lease_and_one_enqueue(self, world, queue, store):
        lease = _request(world, queue, jira_ref="RND-1234")

        assert lease["status"] == "requested"
        assert lease["holder_email"] == ALICE
        assert lease["team"] == "Platform"
        assert lease["justification"] == JUSTIFICATION
        assert lease["jira_ref"] == "RND-1234"
        assert lease["idempotency_key"] == "k1"
        assert lease["source"] == "web"
        assert lease["fingerprint"] == leases.fingerprint(JUSTIFICATION, "RND-1234", None)
        assert store.get_lease(lease["lease_id"])["status"] == "requested"
        assert store.get_holder(ALICE)["open_lease_id"] == lease["lease_id"]
        assert queue.sent == [("sandbox_provision", {"lease_id": lease["lease_id"]}, f"lease#{lease['lease_id']}")]

    def test_the_row_carries_none_of_the_retired_fields(self, world, queue):
        lease = _request(world, queue)

        assert not [name for name in lease if name.startswith("notice_")]
        assert "activation_owner" not in lease
        assert lease["notices"] == {}

    def test_a_blank_jira_ref_is_stored_as_absent(self, world, queue):
        lease = _request(world, queue, jira_ref="  ")

        assert "jira_ref" not in lease

    def test_the_holder_email_is_casefolded_everywhere(self, world, queue, store):
        lease = _request(world, queue, email="  Alice@Example.COM ")

        assert lease["holder_email"] == ALICE
        assert store.get_holder(ALICE)["open_lease_id"] == lease["lease_id"]
        assert world["decisions"] == [(ALICE, "aws-sandbox", "*", "lease")]
        assert _audit_rows(world, "sandbox.lease_requested")[0]["actor"] == ALICE

    def test_a_jira_url_is_accepted(self, world, queue):
        lease = _request(world, queue, jira_ref="https://example.atlassian.net/browse/RND-1234")

        assert lease["jira_ref"] == "https://example.atlassian.net/browse/RND-1234"

    def test_the_request_is_audited_as_the_web_user(self, world, queue):
        lease = _request(world, queue)

        (row,) = _audit_rows(world, "sandbox.lease_requested")
        assert row["actor"] == ALICE
        assert row["actor_type"] == "oauth_user"
        assert row["details"]["lease_id"] == lease["lease_id"]
        assert row["details"]["team"] == "Platform"


class TestRefusals:
    def test_flag_off_refuses_a_new_request_with_the_paused_copy(self, world, queue, store, monkeypatch):
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(PolicyViolation, match="New sandboxes are paused right now."):
            _request(world, queue)

        assert _lease_rows(store) == []
        assert queue.sent == []

    def test_an_unset_flag_is_paused(self, world, queue, monkeypatch):
        monkeypatch.delenv("FLAG_SANDBOX_LEASES")

        with pytest.raises(PolicyViolation, match="paused"):
            _request(world, queue)

    def test_a_killed_flag_is_paused(self, world, queue):
        world["killed"].add("sandbox.leases")

        with pytest.raises(PolicyViolation, match="paused"):
            _request(world, queue)

    @pytest.mark.parametrize("source", ["slack", "mcp", "api", "", None])
    def test_a_non_web_source_is_not_authorized(self, world, queue, store, source):
        with pytest.raises(NotAuthorized, match="signed-in person in the web console"):
            _request(world, queue, source=source)

        assert _lease_rows(store) == []

    @pytest.mark.parametrize("justification", ["", "   ", "\n\t", None])
    def test_a_blank_justification_is_refused(self, world, queue, justification):
        with pytest.raises(PolicyViolation, match="justification"):
            _request(world, queue, justification=justification)

    @pytest.mark.parametrize(
        "jira_ref",
        [
            "rnd-1234",
            "RND1234",
            "RND-",
            "R-1",
            "RND-12a",
            "RND-\u0661\u0662\u0663",
            "http://example.com/x",
            "https://",
            "ftp://x/1",
            "RND-1 RND-2",
        ],
    )
    def test_a_malformed_jira_ref_is_refused(self, world, queue, jira_ref):
        with pytest.raises(PolicyViolation, match="Jira"):
            _request(world, queue, jira_ref=jira_ref)

    def test_no_team_group_is_refused_with_the_no_team_copy_and_audited(self, world, queue, store):
        world["teams"] = []

        with pytest.raises(PolicyViolation, match="Ask IT to add you to your Team-"):
            _request(world, queue)

        assert _lease_rows(store) == []
        (row,) = _audit_rows(world, "sandbox.lease_refused")
        assert row["details"]["reason"] == "no_team"

    def test_a_supplied_team_that_is_not_the_only_team_is_refused(self, world, queue):
        with pytest.raises(PolicyViolation, match="team"):
            _request(world, queue, team="Sales")

    def test_a_supplied_team_matching_the_only_team_is_fine(self, world, queue):
        assert _request(world, queue, team="Platform")["team"] == "Platform"

    def test_several_teams_without_a_choice_is_refused(self, world, queue):
        world["teams"] = ["Platform", "Sales"]

        with pytest.raises(PolicyViolation, match="Choose one of your teams"):
            _request(world, queue)

    def test_several_teams_with_a_team_that_is_not_theirs_is_refused(self, world, queue):
        world["teams"] = ["Platform", "Sales"]

        with pytest.raises(PolicyViolation, match="Choose one of your teams"):
            _request(world, queue, team="Finance")

    def test_several_teams_with_one_of_their_own_is_accepted(self, world, queue):
        world["teams"] = ["Platform", "Sales"]

        assert _request(world, queue, team="Sales")["team"] == "Sales"

    def test_a_directory_failure_is_transient_and_creates_nothing(self, world, queue, store):
        world["teams"] = Transient("down", reason_code="directory_unavailable")

        with pytest.raises(Transient) as raised:
            _request(world, queue)

        assert raised.value.reason_code == "directory_unavailable"
        assert _lease_rows(store) == []

    def test_a_deny_rule_refuses_and_is_audited(self, world, queue, store):
        world["action"] = "deny"

        with pytest.raises(PolicyViolation, match="not eligible"):
            _request(world, queue)

        assert _lease_rows(store) == []
        assert queue.sent == []
        (row,) = _audit_rows(world, "sandbox.lease_refused")
        assert row["details"]["reason"] == "deny"
        assert row["details"]["rule_id"] == "rule-1"

    def test_require_approval_is_a_refusal_with_the_c6_copy(self, world, queue, store):
        world["action"] = "require_approval"

        with pytest.raises(PolicyViolation, match="need approval aren't supported yet"):
            _request(world, queue)

        assert _lease_rows(store) == []
        (row,) = _audit_rows(world, "sandbox.lease_refused")
        assert row["details"]["reason"] == "require_approval"

    def test_the_ruleset_is_asked_about_aws_sandbox_lease(self, world, queue):
        _request(world, queue)

        assert world["decisions"] == [(ALICE, "aws-sandbox", "*", "lease")]

    def test_an_unreadable_ruleset_is_transient_and_never_allows(self, world, queue, store):
        world["action"] = RuntimeError("ruleset document missing")

        with pytest.raises(Transient) as raised:
            _request(world, queue)

        assert raised.value.reason_code == "ruleset_unavailable"
        assert _lease_rows(store) == []

    def test_an_unknown_rule_action_is_not_an_allow(self, world, queue, store):
        world["action"] = "maybe"

        with pytest.raises(PolicyViolation):
            _request(world, queue)

        assert _lease_rows(store) == []

    def test_a_second_open_lease_is_refused_with_the_one_lease_copy(self, world, queue, store):
        first = _request(world, queue, key="k1")

        with pytest.raises(InvalidState, match="You already have a sandbox"):
            _request(world, queue, key="k2")

        assert [row["lease_id"] for row in _lease_rows(store)] == [first["lease_id"]]
        assert len(queue.sent) == 1
        assert _audit_rows(world, "sandbox.lease_refused")[-1]["details"]["reason"] == "one_lease"

    def test_a_missing_idempotency_key_is_refused(self, world, queue):
        with pytest.raises(PolicyViolation, match="Idempotency-Key"):
            _request(world, queue, key="")


class TestIdempotency:
    def test_a_replay_returns_the_original_lease_and_enqueues_nothing(self, world, queue, store):
        first = _request(world, queue, key="k1")
        sent_before = list(queue.sent)

        again = _request(world, queue, key="k1")

        assert again["lease_id"] == first["lease_id"]
        assert queue.sent == sent_before
        assert len(_lease_rows(store)) == 1
        assert len(_audit_rows(world, "sandbox.lease_requested")) == 1

    def test_a_replay_reaches_the_record_through_a_differently_cased_email(self, world, queue):
        first = _request(world, queue, key="k1", email="alice@example.com")

        assert _request(world, queue, key="k1", email="ALICE@Example.com")["lease_id"] == first["lease_id"]

    def test_same_key_different_payload_is_idempotency_conflict(self, world, queue, store):
        _request(world, queue, key="k1", justification="one thing")

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", justification="another thing")

        assert len(_lease_rows(store)) == 1
        assert len(queue.sent) == 1

    def test_the_same_key_with_a_different_jira_ref_or_team_is_a_conflict(self, world, queue):
        world["teams"] = ["Platform", "Sales"]
        _request(world, queue, key="k1", team="Sales", jira_ref="RND-1")

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", team="Platform", jira_ref="RND-1")
        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", team="Sales", jira_ref="RND-2")

    def test_the_fingerprint_covers_the_team_as_sent(self, world, queue):
        """One team, so a request with and without ``team`` resolve the same.
        As sent, they are different bodies: replay the first with the team added
        and it is a conflict, not a silent match."""
        _request(world, queue, key="k1", team=None)

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", team="Platform")

    def test_replay_returns_terminal_outcome(self, world, queue, store):
        first = _request(world, queue, key="k1")
        assert store.finish(first["lease_id"], from_statuses={"requested"}, to_status="failed", end_reason="pool_empty")

        again = _request(world, queue, key="k1")

        assert again["lease_id"] == first["lease_id"]
        assert again["status"] == "failed"
        assert again["end_reason"] == "pool_empty"
        assert len(queue.sent) == 1

    def test_replay_after_reservation_release_and_a_second_lease_returns_original(self, world, queue, store):
        """F4: finish, retry, create and finish another lease, retry the first
        key. The original outcome comes back; no new lease; no enqueue."""
        first = _request(world, queue, key="k1")
        assert store.finish(first["lease_id"], from_statuses={"requested"}, to_status="failed", end_reason="admin")

        assert _request(world, queue, key="k1")["lease_id"] == first["lease_id"]

        second = _request(world, queue, key="k2")
        assert second["lease_id"] != first["lease_id"]
        assert store.finish(second["lease_id"], from_statuses={"requested"}, to_status="ended", end_reason="expired")
        sent_before = list(queue.sent)
        rows_before = len(_lease_rows(store))

        again = _request(world, queue, key="k1")

        assert again["lease_id"] == first["lease_id"]
        assert again["status"] == "failed"
        assert again["end_reason"] == "admin"
        assert queue.sent == sent_before
        assert len(_lease_rows(store)) == rows_before == 2

    def test_replay_works_while_paused(self, world, queue, monkeypatch):
        first = _request(world, queue, key="k1")
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")
        sent_before = list(queue.sent)

        again = _request(world, queue, key="k1")

        assert again["lease_id"] == first["lease_id"]
        assert queue.sent == sent_before

    def test_a_conflicting_replay_is_a_conflict_even_while_paused(self, world, queue, monkeypatch):
        _request(world, queue, key="k1")
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", justification="something else")

    def test_a_new_key_while_paused_is_still_refused(self, world, queue, monkeypatch):
        _request(world, queue, key="k1")
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(PolicyViolation, match="paused"):
            _request(world, queue, key="k2")

    def test_an_expired_but_undeleted_idempotency_key_is_not_a_one_lease_refusal(self, world, queue, store):
        """DynamoDB TTL deletion lags: the item still exists, so the create loses on
        it, yet ``get_idempotency`` ignores it. That must not read as "you already
        have a sandbox"."""
        first = _request(world, queue, key="k1")
        assert store.finish(first["lease_id"], from_statuses={"requested"}, to_status="failed", end_reason="admin")
        store._table().update_item(
            Key={"pk": f"idem#{ALICE}#k1"},
            UpdateExpression="SET #ttl = :past",
            ExpressionAttributeNames={"#ttl": "ttl"},
            ExpressionAttributeValues={":past": 1},
        )
        sent_before = list(queue.sent)

        with pytest.raises(InvalidState, match="already been used"):
            _request(world, queue, key="k1")

        assert len(_lease_rows(store)) == 1
        assert queue.sent == sent_before
        assert not [
            row for row in _audit_rows(world, "sandbox.lease_refused") if row["details"]["reason"] == "one_lease"
        ]

    def test_the_idempotency_lookup_is_the_first_read(self, world, queue, monkeypatch):
        """Before the flag, the source, the directory and the ruleset."""
        order: list[str] = []
        real = leases.store.get_idempotency

        def spy(*args, **kwargs):
            order.append("idempotency")
            return real(*args, **kwargs)

        monkeypatch.setattr(leases.store, "get_idempotency", spy)
        monkeypatch.setattr(team, "teams_for", lambda email: order.append("team") or ["Platform"])
        monkeypatch.setattr(
            leases.policies, "evaluate_request", lambda *a, **k: order.append("rules") or RuleDecision("allow", "r")
        )
        real_is_enabled = leases.is_enabled
        monkeypatch.setattr(leases, "is_enabled", lambda name: order.append("flag") or real_is_enabled(name))

        _request(world, queue)

        assert order[:2] == ["idempotency", "flag"]
        assert order.index("team") < order.index("rules")


class TestConcurrency:
    @pytest.fixture
    def serialised_transactions(self, store, monkeypatch):
        """moto does NOT isolate concurrent ``TransactWriteItems`` (two threads
        can both pass their conditions); real DynamoDB does. The transaction
        call is serialised with a lock; the threads, the barrier and every
        condition expression are real."""
        store.get_holder("warm@example.com")
        real_client = store._client()
        isolation = threading.Lock()

        class IsolatedClient:
            def transact_write_items(self, **kwargs):
                with isolation:
                    return real_client.transact_write_items(**kwargs)

            def __getattr__(self, name):
                return getattr(real_client, name)

        monkeypatch.setattr(store, "_client", lambda: IsolatedClient())

    def _race(self, world, queue, keys):
        barrier = threading.Barrier(len(keys))
        outcomes: dict[str, object] = {}

        def attempt(key):
            barrier.wait()
            try:
                outcomes[key] = _request(world, queue, key=key)
            except Exception as error:  # noqa: BLE001 -- the outcome IS the test's evidence
                outcomes[key] = error

        threads = [threading.Thread(target=attempt, args=(key,)) for key in keys]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return outcomes

    def test_concurrent_requests_same_key_create_one_lease_and_one_enqueue(
        self, world, queue, store, serialised_transactions
    ):
        for round_no in range(5):
            email = f"racer{round_no}@example.com"
            barrier = threading.Barrier(2)
            outcomes: list[object] = []

            def attempt(email=email, barrier=barrier, outcomes=outcomes):
                barrier.wait()
                try:
                    outcomes.append(_request(world, queue, key=f"same-{email}", email=email))
                except Exception as error:  # noqa: BLE001
                    outcomes.append(error)

            threads = [threading.Thread(target=attempt) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            assert all(isinstance(outcome, dict) for outcome in outcomes), outcomes
            assert len({outcome["lease_id"] for outcome in outcomes}) == 1
            mine = [row for row in _lease_rows(store) if row["holder_email"] == email]
            assert len(mine) == 1
            assert [sent for sent in queue.sent if sent[1]["lease_id"] == mine[0]["lease_id"]] == [
                ("sandbox_provision", {"lease_id": mine[0]["lease_id"]}, f"lease#{mine[0]['lease_id']}")
            ]

    def test_concurrent_requests_different_keys_one_wins_other_gets_one_lease_refusal(
        self, world, queue, store, serialised_transactions
    ):
        outcomes = self._race(world, queue, ["key-a", "key-b"])

        winners = [value for value in outcomes.values() if isinstance(value, dict)]
        losers = [value for value in outcomes.values() if isinstance(value, InvalidState)]
        assert len(winners) == 1 and len(losers) == 1, outcomes
        assert "You already have a sandbox" in str(losers[0])
        assert [row["lease_id"] for row in _lease_rows(store)] == [winners[0]["lease_id"]]
        assert len(queue.sent) == 1

    def test_the_lost_race_for_one_key_re_reads_and_returns_the_winner(self, world, queue, store, monkeypatch):
        """Deterministic interleaving of the same-key race: A finishes; B had
        already looked up the key and found nothing, so it reaches the
        transaction, loses it, re-reads and returns A's lease."""
        winner = _request(world, queue, key="k1")
        real = leases.store.get_idempotency
        calls = {"n": 0}

        def stale_first_read(*args, **kwargs):
            calls["n"] += 1
            return None if calls["n"] == 1 else real(*args, **kwargs)

        monkeypatch.setattr(leases.store, "get_idempotency", stale_first_read)

        loser = _request(world, queue, key="k1")

        assert calls["n"] >= 2
        assert loser["lease_id"] == winner["lease_id"]
        assert len(_lease_rows(store)) == 1
        assert len(queue.sent) == 1

    def test_the_lost_race_with_a_different_payload_is_a_conflict_not_a_one_lease_refusal(
        self, world, queue, store, monkeypatch
    ):
        _request(world, queue, key="k1", justification="first")
        real = leases.store.get_idempotency
        calls = {"n": 0}

        def stale_first_read(*args, **kwargs):
            calls["n"] += 1
            return None if calls["n"] == 1 else real(*args, **kwargs)

        monkeypatch.setattr(leases.store, "get_idempotency", stale_first_read)

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", justification="second")

        assert len(_lease_rows(store)) == 1
        assert len(queue.sent) == 1

    def test_the_lost_race_for_the_slot_with_a_new_key_is_the_one_lease_refusal(self, world, queue, store):
        first = _request(world, queue, key="k1")

        with pytest.raises(InvalidState, match="You already have a sandbox"):
            _request(world, queue, key="k2")

        assert [row["lease_id"] for row in _lease_rows(store)] == [first["lease_id"]]
        assert len(queue.sent) == 1


def _conflict_error(code="TransactionConflict"):
    """What real DynamoDB raises for the LOSER of two simultaneous transactions."""
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
            "CancellationReasons": [{"Code": code}, {"Code": code}, {"Code": "None"}],
        },
        "TransactWriteItems",
    )


class TestContendedTransaction:
    """The moto fixture serialises transactions, so ``TransactionConflict`` is
    injected: the store's transact call raises a real-shaped cancellation. A
    double-click must never surface a raw ``ClientError`` (a 500)."""

    @pytest.fixture
    def contend(self, store, monkeypatch):
        """Make the NEXT transaction(s) lose with ``code``; ``stale_idempotency``
        also makes the first idempotency read miss (the loser looked before the winner wrote)."""
        state = {"error": None}
        real_client = store._client()

        class Client:
            def transact_write_items(self, **kwargs):
                if state["error"] is not None:
                    raise state["error"]
                return real_client.transact_write_items(**kwargs)

            def __getattr__(self, name):
                return getattr(real_client, name)

        monkeypatch.setattr(store, "_client", lambda: Client())
        real_get = leases.store.get_idempotency

        def stale_first(*args, **kwargs):
            if state.pop("stale", False):
                return None
            return real_get(*args, **kwargs)

        monkeypatch.setattr(leases.store, "get_idempotency", stale_first)
        return state

    def test_same_key_conflict_replays_the_winner_with_one_enqueue(self, world, queue, store, contend):
        winner = _request(world, queue, key="k1")
        contend.update(error=_conflict_error(), stale=True)

        loser = _request(world, queue, key="k1")

        assert loser["lease_id"] == winner["lease_id"]
        assert len(_lease_rows(store)) == 1
        assert len(queue.sent) == 1

    def test_same_key_conflict_with_a_different_body_is_an_idempotency_conflict(self, world, queue, store, contend):
        _request(world, queue, key="k1", justification="first")
        contend.update(error=_conflict_error(), stale=True)

        with pytest.raises(IdempotencyConflict):
            _request(world, queue, key="k1", justification="second")

        assert len(_lease_rows(store)) == 1
        assert len(queue.sent) == 1

    def test_different_key_conflict_is_the_one_lease_refusal(self, world, queue, store, contend):
        winner = _request(world, queue, key="k1")
        contend.update(error=_conflict_error())

        with pytest.raises(InvalidState, match="You already have a sandbox"):
            _request(world, queue, key="k2")

        assert [row["lease_id"] for row in _lease_rows(store)] == [winner["lease_id"]]
        assert len(queue.sent) == 1

    @pytest.mark.parametrize("code", ["TransactionConflict", "ProvisionedThroughputExceeded", "ThrottlingError"])
    def test_a_conflict_with_no_visible_winner_is_a_retryable_transient(self, world, queue, store, contend, code):
        contend.update(error=_conflict_error(code))

        with pytest.raises(Transient) as raised:
            _request(world, queue, key="k1")

        assert raised.value.reason_code == "sandbox_request_conflict"
        assert _lease_rows(store) == []
        assert queue.sent == []

    def test_the_retry_with_the_same_key_after_a_transient_conflict_creates_one_lease(
        self, world, queue, store, contend
    ):
        contend.update(error=_conflict_error())
        with pytest.raises(Transient):
            _request(world, queue, key="k1")
        contend.update(error=None)

        lease = _request(world, queue, key="k1")

        assert [row["lease_id"] for row in _lease_rows(store)] == [lease["lease_id"]]
        assert len(queue.sent) == 1

    def test_a_non_contention_cancellation_is_not_swallowed(self, world, queue, contend):
        contend.update(error=_conflict_error("ValidationError"))

        with pytest.raises(ClientError):
            _request(world, queue, key="k1")


class TestContendedExtension:
    """``extend_lease``'s conditional write is a plain UpdateItem, not a
    transaction, but DynamoDB still rejects it with ``TransactionConflictException``
    while a transaction (``finish``) holds the lease row. Never a raw ``ClientError``."""

    def _active(self, world, queue, store):
        lease = _request(world, queue)
        _activate(store, lease["lease_id"])
        queue.sent.clear()
        return lease["lease_id"]

    def _contend(self, monkeypatch, code="TransactionConflictException"):
        def lose(*args, **kwargs):
            raise ClientError({"Error": {"Code": code, "Message": "conflict"}}, "UpdateItem")

        monkeypatch.setattr(leases.store, "claim", lose)

    def _stale_first_read(self, monkeypatch, snapshot):
        real = leases.store.get_lease
        calls = {"n": 0}

        def read(lease_id, **kwargs):
            calls["n"] += 1
            return snapshot if calls["n"] == 1 else real(lease_id, **kwargs)

        monkeypatch.setattr(leases.store, "get_lease", read)

    def test_a_conflict_after_the_same_key_won_replays_with_one_enqueue(self, world, queue, store, monkeypatch):
        lease_id = self._active(world, queue, store)
        before = store.get_lease(lease_id)
        first = _extend(queue, lease_id, key="e1")
        self._stale_first_read(monkeypatch, before)
        self._contend(monkeypatch)

        again = _extend(queue, lease_id, key="e1")

        assert again["extension"] == first["extension"]
        assert len(queue.sent) == 1

    def test_a_conflict_after_another_key_won_is_already_extended(self, world, queue, store, monkeypatch):
        lease_id = self._active(world, queue, store)
        before = store.get_lease(lease_id)
        _extend(queue, lease_id, key="e1")
        self._stale_first_read(monkeypatch, before)
        self._contend(monkeypatch)

        with pytest.raises(InvalidState, match="already extended"):
            _extend(queue, lease_id, key="e2")

        assert len(queue.sent) == 1

    @pytest.mark.parametrize(
        "code", ["TransactionConflictException", "ProvisionedThroughputExceededException", "ThrottlingException"]
    )
    def test_a_conflict_with_no_visible_winner_is_a_retryable_transient(self, world, queue, store, monkeypatch, code):
        lease_id = self._active(world, queue, store)
        self._contend(monkeypatch, code)

        with pytest.raises(Transient) as raised:
            _extend(queue, lease_id)

        assert raised.value.reason_code == "sandbox_request_conflict"
        assert "extension" not in store.get_lease(lease_id)
        assert queue.sent == []

    def test_any_other_client_error_is_not_swallowed(self, world, queue, store, monkeypatch):
        lease_id = self._active(world, queue, store)
        self._contend(monkeypatch, "ValidationException")

        with pytest.raises(ClientError):
            _extend(queue, lease_id)


class TestEnqueueFailure:
    def test_enqueue_failure_keeps_requested_and_returns_lease(self, world, queue, store, caplog):
        queue.fail = RuntimeError("sqs unavailable")

        with caplog.at_level("ERROR"):
            lease = _request(world, queue)

        assert lease["status"] == "requested"
        assert store.get_lease(lease["lease_id"])["status"] == "requested"
        assert store.get_holder(ALICE)["open_lease_id"] == lease["lease_id"]
        assert len(_audit_rows(world, "sandbox.lease_requested")) == 1
        failure = next(record for record in caplog.records if record.levelname == "ERROR")
        assert lease["lease_id"] in failure.getMessage()
        assert "RuntimeError" in failure.getMessage()
        assert "sqs unavailable" not in failure.getMessage()

    def test_a_disabled_queue_is_not_fatal_either(self, world, store):
        lease = leases.request_lease(
            holder_email=ALICE,
            source="web",
            justification=JUSTIFICATION,
            jira_ref=None,
            team=None,
            idempotency_key="k1",
        )

        assert store.get_lease(lease["lease_id"])["status"] == "requested"

    def test_a_replay_after_an_enqueue_failure_does_not_enqueue(self, world, queue):
        queue.fail = RuntimeError("sqs unavailable")
        first = _request(world, queue)
        queue.fail = None

        assert _request(world, queue)["lease_id"] == first["lease_id"]
        assert queue.sent == []


class TestExtend:
    def _active(self, world, queue, store, **kwargs):
        lease = _request(world, queue)
        started = _activate(store, lease["lease_id"], **kwargs)
        queue.sent.clear()
        return lease["lease_id"], started

    def test_an_extension_is_recorded_pending_and_enqueued_on_the_account_group(self, world, queue, store):
        lease_id, started = self._active(world, queue, store)

        result = _extend(queue, lease_id)

        extension = store.get_lease(lease_id)["extension"]
        assert extension["key"] == "e1"
        assert extension["status"] == "pending"
        assert extension["attempts"] == 0
        assert extension["requested_at"]
        assert result["extension"]["key"] == "e1"
        assert result["status"] == "active"
        assert queue.sent == [("sandbox_extend", {"lease_id": lease_id}, f"account#{AWS_ACCOUNT}")]
        (row,) = _audit_rows(world, "sandbox.lease_extension_requested")
        assert row["actor"] == ALICE and row["actor_type"] == "oauth_user"
        assert row["details"]["lease_id"] == lease_id

    def test_extend_target_is_from_start(self, world, queue, store):
        """started_at + the configured total days, not now + days."""
        lease_id, started = self._active(world, queue, store, started_at=datetime.now(UTC) - timedelta(days=9))

        _extend(queue, lease_id)

        target = datetime.fromisoformat(store.get_lease(lease_id)["extension"]["target_expires_at"])
        assert target == started + timedelta(days=30)

    def test_the_total_days_come_from_config(self, world, queue, store):
        world["config"]["sandbox_extend_total_days"] = 21
        lease_id, started = self._active(world, queue, store)

        _extend(queue, lease_id)

        target = datetime.fromisoformat(store.get_lease(lease_id)["extension"]["target_expires_at"])
        assert target == started + timedelta(days=21)

    @pytest.mark.parametrize("bad", [0, -3, "soon", True, 2.5])
    def test_a_garbage_total_days_value_raises_instead_of_defaulting(self, world, queue, store, bad):
        world["config"]["sandbox_extend_total_days"] = bad
        lease_id, _ = self._active(world, queue, store)

        with pytest.raises(Transient) as raised:
            _extend(queue, lease_id)

        assert raised.value.reason_code == "sandbox_terms_invalid"
        assert "extension" not in store.get_lease(lease_id)
        assert queue.sent == []

    def test_extend_replay_same_key(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)
        first = _extend(queue, lease_id, key="e1")
        sent_before = list(queue.sent)

        again = _extend(queue, lease_id, key="e1")

        assert again["extension"] == first["extension"]
        assert queue.sent == sent_before
        assert len(_audit_rows(world, "sandbox.lease_extension_requested")) == 1

    def test_extend_second_key_refused(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)
        _extend(queue, lease_id, key="e1")

        with pytest.raises(InvalidState, match="This sandbox was already extended."):
            _extend(queue, lease_id, key="e2")

        assert store.get_lease(lease_id)["extension"]["key"] == "e1"
        assert len(queue.sent) == 1

    def test_extend_frozen_refused(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)
        assert store.claim(lease_id, from_statuses={"active"}, to_status="frozen", set_fields={})

        with pytest.raises(InvalidState) as raised:
            _extend(queue, lease_id)

        assert raised.value.current_status == "frozen"
        assert "extension" not in store.get_lease(lease_id)
        assert queue.sent == []

    @pytest.mark.parametrize("status", ["requested", "provisioning", "activating"])
    def test_a_lease_that_is_not_active_yet_is_refused(self, world, queue, store, status):
        lease = _request(world, queue)
        if status != "requested":
            assert store.claim(lease["lease_id"], from_statuses={"requested"}, to_status=status, set_fields={})
        queue.sent.clear()

        with pytest.raises(InvalidState):
            _extend(queue, lease["lease_id"])

        assert queue.sent == []

    def test_an_ended_lease_is_refused(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)
        assert store.finish(lease_id, from_statuses={"active"}, to_status="ended", end_reason="expired")

        with pytest.raises(InvalidState):
            _extend(queue, lease_id)

    def test_an_unknown_lease_is_not_found(self, world, queue):
        with pytest.raises(NotFound):
            _extend(queue, "no-such-lease")

    def test_someone_elses_lease_is_not_found_and_untouched(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)

        with pytest.raises(NotFound):
            _extend(queue, lease_id, email="mallory@example.com")

        assert "extension" not in store.get_lease(lease_id)
        assert queue.sent == []

    def test_the_holder_match_is_casefolded(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)

        result = _extend(queue, lease_id, email="  ALICE@example.com ")

        assert result["extension"]["status"] == "pending"

    def test_flag_off_pauses_a_new_extension(self, world, queue, store, monkeypatch):
        lease_id, _ = self._active(world, queue, store)
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(PolicyViolation, match="New sandboxes are paused right now."):
            _extend(queue, lease_id)

        assert "extension" not in store.get_lease(lease_id)

    def test_an_extension_replay_still_works_while_paused(self, world, queue, store, monkeypatch):
        lease_id, _ = self._active(world, queue, store)
        first = _extend(queue, lease_id, key="e1")
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")
        sent_before = list(queue.sent)

        again = _extend(queue, lease_id, key="e1")

        assert again["extension"] == first["extension"]
        assert queue.sent == sent_before

    def test_a_second_key_while_paused_is_still_the_already_extended_answer(self, world, queue, store, monkeypatch):
        lease_id, _ = self._active(world, queue, store)
        _extend(queue, lease_id, key="e1")
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        with pytest.raises(InvalidState, match="already extended"):
            _extend(queue, lease_id, key="e2")

    def test_a_non_web_source_is_not_authorized(self, world, queue, store):
        lease_id, _ = self._active(world, queue, store)

        with pytest.raises(NotAuthorized):
            _extend(queue, lease_id, source="api")

        assert "extension" not in store.get_lease(lease_id)

    def test_an_active_lease_without_a_start_time_is_refused(self, world, queue, store):
        lease = _request(world, queue)
        assert store.claim(lease["lease_id"], from_statuses={"requested"}, to_status="active", set_fields={})
        queue.sent.clear()

        with pytest.raises(InvalidState):
            _extend(queue, lease["lease_id"])

        assert queue.sent == []

    def test_the_conditional_write_is_what_stops_a_stale_second_key(self, world, queue, store, monkeypatch):
        """B read the lease BEFORE A's extension landed. B's pre-check passes;
        only the conditional write refuses it."""
        lease_id, _ = self._active(world, queue, store)
        before = store.get_lease(lease_id)
        _extend(queue, lease_id, key="e1")
        real = leases.store.get_lease
        calls = {"n": 0}

        def stale_first_read(lease_id_arg, **kwargs):
            calls["n"] += 1
            return before if calls["n"] == 1 else real(lease_id_arg, **kwargs)

        monkeypatch.setattr(leases.store, "get_lease", stale_first_read)
        sent_before = list(queue.sent)

        with pytest.raises(InvalidState, match="already extended"):
            _extend(queue, lease_id, key="e2")

        assert calls["n"] >= 2
        assert store.get_lease(lease_id)["extension"]["key"] == "e1"
        assert queue.sent == sent_before

    def test_the_conditional_write_turns_a_stale_same_key_into_a_replay(self, world, queue, store, monkeypatch):
        lease_id, _ = self._active(world, queue, store)
        before = store.get_lease(lease_id)
        first = _extend(queue, lease_id, key="e1")
        real = leases.store.get_lease
        calls = {"n": 0}

        def stale_first_read(lease_id_arg, **kwargs):
            calls["n"] += 1
            return before if calls["n"] == 1 else real(lease_id_arg, **kwargs)

        monkeypatch.setattr(leases.store, "get_lease", stale_first_read)
        sent_before = list(queue.sent)

        again = _extend(queue, lease_id, key="e1")

        assert calls["n"] >= 2
        assert again["extension"] == first["extension"]
        assert queue.sent == sent_before

    def test_an_enqueue_failure_is_not_fatal(self, world, queue, store, caplog):
        lease_id, _ = self._active(world, queue, store)
        queue.fail = RuntimeError("sqs unavailable")

        with caplog.at_level("ERROR"):
            result = _extend(queue, lease_id)

        assert result["extension"]["status"] == "pending"
        assert store.get_lease(lease_id)["extension"]["status"] == "pending"
        assert any(lease_id in record.getMessage() for record in caplog.records if record.levelname == "ERROR")


class TestMyView:
    @pytest.mark.parametrize(
        "account, expected",
        [({"available_roles": [{"name": "PowerUserAccess"}, {"name": "ViewOnlyAccess"}]}, "PowerUserAccess"), ({}, None)],
    )
    def test_the_default_role_is_the_first_the_leased_account_offers(
        self, world, queue, store, monkeypatch, account, expected
    ):
        lease = _request(world, queue)
        assert leases.mine(ALICE)["default_role"] is None  # nothing to request until the lease is active
        row = {**store.get_lease(lease["lease_id"]), "status": "active", "account_id": AWS_ACCOUNT}
        monkeypatch.setattr(leases, "my_view", lambda email: {"lease": row, "accepting": True})
        monkeypatch.setattr(leases, "_grants_for", lambda _lease: [])
        monkeypatch.setattr(leases, "get_account", lambda account_id: {**account, "account_id": account_id})

        assert leases.mine(ALICE)["default_role"] == expected

    def test_a_holder_with_nothing_gets_an_empty_view(self, world):
        view = leases.my_view(ALICE)

        assert view["lease"] is None
        assert view["teams"] == ["Platform"]
        assert view["accepting"] is True
        assert view["terms"] == {"lease_days": 15, "extend_total_days": 30, "notice_usd": 200, "freeze_usd": 400}

    def test_the_open_lease_is_returned(self, world, queue):
        lease = _request(world, queue)

        assert leases.my_view("Alice@Example.com")["lease"]["lease_id"] == lease["lease_id"]

    def test_a_recent_terminal_lease_is_returned(self, world, queue, store):
        lease = _request(world, queue)
        assert store.finish(lease["lease_id"], from_statuses={"requested"}, to_status="ended", end_reason="expired")

        view = leases.my_view(ALICE)

        assert view["lease"]["lease_id"] == lease["lease_id"]
        assert view["lease"]["status"] == "ended"

    def _age(self, store, lease_id, *, created_days_ago, expires_days_ago=None):
        """Backdate a lease (and the holder's last_lease_at, which mirrors created_at)."""
        now = datetime.now(UTC)
        created = _iso(now - timedelta(days=created_days_ago))
        names = {"#c": "created_at"}
        values = {":c": created}
        update = "SET #c = :c"
        if expires_days_ago is not None:
            names["#e"] = "expires_at"
            values[":e"] = _iso(now - timedelta(days=expires_days_ago))
            update += ", #e = :e"
        store._table().update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression=update,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        store._table().update_item(
            Key={"pk": f"holder#{ALICE}"},
            UpdateExpression="SET last_lease_at = :c",
            ExpressionAttributeValues={":c": created},
        )

    def _ended(self, world, queue, store, *, status="ended", end_reason="expired"):
        lease = _request(world, queue)
        assert store.finish(lease["lease_id"], from_statuses={"requested"}, to_status=status, end_reason=end_reason)
        return lease["lease_id"]

    def test_an_extended_lease_that_ended_an_hour_ago_is_shown(self, world, queue, store):
        """Created 31 days ago, ran 30 days from its start, ended an hour ago: the
        window runs from the END, so the holder still sees what happened."""
        lease_id = self._ended(world, queue, store)
        self._age(store, lease_id, created_days_ago=31, expires_days_ago=1 / 24)

        view = leases.my_view(ALICE)

        assert view["lease"]["lease_id"] == lease_id
        assert view["lease"]["status"] == "ended"

    def test_a_lease_that_ended_thirty_one_days_ago_is_not_shown(self, world, queue, store):
        lease_id = self._ended(world, queue, store)
        self._age(store, lease_id, created_days_ago=61, expires_days_ago=31)

        assert leases.my_view(ALICE)["lease"] is None

    def test_a_lease_that_ended_twenty_nine_days_ago_is_shown(self, world, queue, store):
        lease_id = self._ended(world, queue, store)
        self._age(store, lease_id, created_days_ago=59, expires_days_ago=29)

        assert leases.my_view(ALICE)["lease"]["lease_id"] == lease_id

    def test_a_lease_ended_early_before_its_expiry_is_shown(self, world, queue, store):
        lease_id = self._ended(world, queue, store, end_reason="budget_exceeded")
        self._age(store, lease_id, created_days_ago=3, expires_days_ago=-12)

        assert leases.my_view(ALICE)["lease"]["lease_id"] == lease_id

    def test_an_open_lease_from_forty_days_ago_is_shown(self, world, queue, store):
        lease = _request(world, queue)
        self._age(store, lease["lease_id"], created_days_ago=40)

        assert leases.my_view(ALICE)["lease"]["lease_id"] == lease["lease_id"]

    def test_a_failed_lease_without_an_expiry_is_measured_from_its_creation(self, world, queue, store):
        lease_id = self._ended(world, queue, store, status="failed", end_reason="pool_empty")
        assert "expires_at" not in store.get_lease(lease_id)
        self._age(store, lease_id, created_days_ago=5)
        assert leases.my_view(ALICE)["lease"]["lease_id"] == lease_id

        self._age(store, lease_id, created_days_ago=31)
        assert leases.my_view(ALICE)["lease"] is None

    def test_a_terminal_lease_with_no_usable_timestamp_is_not_shown(self, world, queue, store):
        lease_id = self._ended(world, queue, store)
        store._table().update_item(
            Key={"pk": f"lease#{lease_id}"},
            UpdateExpression="SET created_at = :bad, expires_at = :bad",
            ExpressionAttributeValues={":bad": "not-a-time"},
        )

        assert leases.my_view(ALICE)["lease"] is None

    def test_visible_lease_is_the_one_helper_the_me_capability_must_use(self, world, queue, store):
        assert leases.visible_lease(ALICE) is None
        lease_id = self._ended(world, queue, store)
        self._age(store, lease_id, created_days_ago=31, expires_days_ago=1)

        assert leases.visible_lease("Alice@Example.com")["lease_id"] == lease_id

    def test_the_open_lease_wins_over_an_older_one(self, world, queue, store):
        first = _request(world, queue, key="k1")
        assert store.finish(first["lease_id"], from_statuses={"requested"}, to_status="failed", end_reason="admin")
        second = _request(world, queue, key="k2")

        assert leases.my_view(ALICE)["lease"]["lease_id"] == second["lease_id"]

    def test_accepting_follows_the_flag_and_the_view_still_reads_while_paused(self, world, queue, monkeypatch):
        lease = _request(world, queue)
        monkeypatch.setenv("FLAG_SANDBOX_LEASES", "false")

        view = leases.my_view(ALICE)

        assert view["accepting"] is False
        assert view["lease"]["lease_id"] == lease["lease_id"]

    def test_accepting_is_false_when_killed(self, world):
        world["killed"].add("sandbox.leases")

        assert leases.my_view(ALICE)["accepting"] is False

    def test_the_terms_follow_config(self, world):
        world["config"].update(
            {
                "sandbox_lease_days": 10,
                "sandbox_extend_total_days": 20,
                "sandbox_notice_usd": 150,
                "sandbox_freeze_usd": 300,
            }
        )

        assert leases.my_view(ALICE)["terms"] == {
            "lease_days": 10,
            "extend_total_days": 20,
            "notice_usd": 150,
            "freeze_usd": 300,
        }

    def test_a_garbage_term_falls_back_to_its_default_in_the_read_view(self, world):
        world["config"]["sandbox_notice_usd"] = "lots"

        assert leases.my_view(ALICE)["terms"]["notice_usd"] == 200

    def test_a_directory_failure_leaves_teams_unknown_and_the_lease_readable(self, world, queue):
        """``teams`` is None (unknown, retry), never [] (which reads as "not in a
        team"); the rest of the page still renders."""
        lease = _request(world, queue)
        world["teams"] = Transient("down", reason_code="directory_unavailable")

        view = leases.my_view(ALICE)

        assert view["teams"] is None
        assert view["lease"]["lease_id"] == lease["lease_id"]
        assert view["accepting"] is True
