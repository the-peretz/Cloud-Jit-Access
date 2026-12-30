"""Task 12: the async SCIM de-provisioning enqueue and its worker.

Two families of test live here, and they prove different things:

* Most worker tests patch ``is_eligible`` to drive the BRANCHING (which grants
  the sweep decides to revoke). They deliberately say nothing about whether
  eligibility itself is correct -- that is ``tests/core/``' job.
* ``TestFailClosedThroughRealPolicies`` patches only the DynamoDB-facing
  bindings and runs the REAL ``core.policies``, because the group-DELETE case
  (the group row is gone by the time the worker runs) is a claim about
  eligibility resolution, not about branching. It carries a fence assertion so
  it cannot pass because the policy was accidentally absent -- the autouse
  ``tests/conftest.py::_stub_role_policy_read`` fixture defaults every test's
  policy table to empty, which is OPEN, which is everyone-eligible.
"""

import contextlib
import json
from unittest.mock import Mock, patch

import pytest

from src.core.errors import InvalidState, NotFound, Transient
from src.core.policies import RuleDecision
from src.services import scim_deprovision


@pytest.fixture(autouse=True)
def _no_other_directory_rows():
    """The worker asks who else had the current address; these tests have no directory table."""
    with patch("src.core.scim_store.list_user_records", return_value=[]):
        yield


def _grant(request_id, *, provider="tencent", account_id="acct-1", permission="Admin"):
    grant = Mock()
    grant.request_id = request_id
    grant.cloud_provider = provider
    grant.account_id = account_id
    grant.permission = permission
    grant.user_email = "dana@acme.example"
    return grant


@pytest.fixture
def scim_user():
    """The scim_id -> email fallback. Patched even when the payload carries an
    email, so no test can silently reach the real DynamoDB read."""
    with patch.object(scim_deprovision, "get_scim_user_by_scim_id") as mock:
        mock.return_value = {
            "scim_id": "u-1",
            "email": "dana@acme.example",
            "active": False,
            "group_ids": [],
        }
        yield mock


@pytest.fixture(autouse=True)
def _stub_agent_sweep_dependencies():
    """Task 18: process_scim_deprovision now ALSO walks agent_session rows
    (dynamo_service.query_requests_by_status) and tombstones grants/token
    families (tombstones_service), and lists the user's token records
    (list_oauth_token_records) for family tombstoning. None of these are
    backed by fake_dynamo -- they talk to real boto3 -- so every test in this
    file needs them stubbed to safe empty defaults or a pre-existing test
    exercising only the HUMAN-grant half would spuriously hit
    NoCredentialsError and alert operators. Tests exercising the agent-row
    sweep or token-family tombstoning directly override these within their
    own body.
    """
    with (
        patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([], None)) as query,
        patch.object(scim_deprovision.tombstones_service, "tombstone_grant") as tombstone_grant,
        patch.object(scim_deprovision.tombstones_service, "tombstone_token_family") as tombstone_family,
        patch.object(scim_deprovision.tombstones_service, "close_sign_ins"),
        patch.object(scim_deprovision, "list_oauth_token_records", return_value=[]) as list_tokens,
        patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as human_walk,
        # Task 10: an offboarding also writes the Oracle Cloud marker, walks ``processing`` rows and reads the
        # config to decide on the second pass. All three talk to real boto3; the Oracle Cloud behaviour is pinned
        # in tests/services/test_lane_deprovision.py.
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)),
        patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value=None),
    ):
        yield {
            "query_requests_by_status": query,
            "tombstone_grant": tombstone_grant,
            "tombstone_token_family": tombstone_family,
            "list_oauth_token_records": list_tokens,
            "list_active_grants": human_walk,
        }


class TestEnqueue:
    def test_invoke_shape_mirrors_grant_reconciliation(self, monkeypatch):
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
        monkeypatch.setenv("SELF_INVOKE_QUALIFIER", "live")
        client = Mock()
        client.invoke.return_value = {"StatusCode": 202}
        with patch.object(scim_deprovision.boto3, "client", return_value=client):
            scim_deprovision.enqueue_scim_deprovision("u-1", reason="deactivated", email="dana@acme.example")
        kwargs = client.invoke.call_args.kwargs
        assert kwargs["FunctionName"] == "cloud-access-bot-revoke"
        assert kwargs["Qualifier"] == "live"
        assert kwargs["InvocationType"] == "Event"
        payload = json.loads(kwargs["Payload"])
        assert payload == {
            "action": "scim_deprovision",
            "user_scim_id": "u-1",
            "reason": "deactivated",
            "email": "dana@acme.example",
        }

    def test_qualifier_defaults_to_live(self, monkeypatch):
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "fn")
        monkeypatch.delenv("SELF_INVOKE_QUALIFIER", raising=False)
        client = Mock()
        client.invoke.return_value = {"StatusCode": 202}
        with patch.object(scim_deprovision.boto3, "client", return_value=client):
            scim_deprovision.enqueue_scim_deprovision("u-1", reason="deleted")
        assert client.invoke.call_args.kwargs["Qualifier"] == "live"

    def test_a_non_202_status_raises(self, monkeypatch):
        """MUTATION SENTINEL: dropping the StatusCode == 202 assertion makes an
        invoke AWS refused look like a queued sweep -- a silent access leak."""
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "fn")
        client = Mock()
        client.invoke.return_value = {"StatusCode": 200}
        with patch.object(scim_deprovision.boto3, "client", return_value=client):
            with pytest.raises(RuntimeError):
                scim_deprovision.enqueue_scim_deprovision("u-1", reason="deleted")

    def test_a_missing_status_code_raises(self, monkeypatch):
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "fn")
        client = Mock()
        client.invoke.return_value = {}
        with patch.object(scim_deprovision.boto3, "client", return_value=client):
            with pytest.raises(RuntimeError):
                scim_deprovision.enqueue_scim_deprovision("u-1", reason="deleted")

    def test_an_unknown_reason_raises_before_any_invoke(self):
        with patch.object(scim_deprovision.boto3, "client") as boto:
            with pytest.raises(ValueError, match="reason"):
                scim_deprovision.enqueue_scim_deprovision("u-1", reason="because")
            boto.assert_not_called()

    def test_a_blank_scim_id_raises(self):
        with pytest.raises(ValueError):
            scim_deprovision.enqueue_scim_deprovision("  ", reason="deleted")

    def test_a_missing_function_name_raises(self, monkeypatch):
        monkeypatch.delenv("REVOKE_LAMBDA_NAME", raising=False)
        with pytest.raises(RuntimeError):
            scim_deprovision.enqueue_scim_deprovision("u-1", reason="deleted")

    def test_a_payload_without_an_email_omits_the_key(self, monkeypatch):
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "fn")
        client = Mock()
        client.invoke.return_value = {"StatusCode": 202}
        with patch.object(scim_deprovision.boto3, "client", return_value=client):
            scim_deprovision.enqueue_scim_deprovision("u-1", reason="deleted")
        payload = json.loads(client.invoke.call_args.kwargs["Payload"])
        assert "email" not in payload


class TestCursorExhaustion:
    """``core.grants.list_active_grants``' own docstring: a short page is NOT
    exhaustion; only ``cursor is None`` is. A single call would leak grants --
    for an offboarding path that is exactly the bug this phase exists to close.
    """

    def test_the_worker_follows_the_cursor_to_the_end(self, scim_user):
        """MUTATION SENTINEL: a single list_active_grants call sees only r1."""
        pages = [
            ([_grant("r1")], {"status": "granted", "key": {"request_id": "r1"}}),
            ([_grant("r2")], {"status": "approved", "key": {"request_id": "r2"}}),
            ([_grant("r3")], None),
        ]
        with (
            patch.object(scim_deprovision, "list_active_grants", side_effect=pages) as listing,
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert listing.call_count == 3
        assert result["revoked"] == 3
        assert {c.args[0] for c in revoke.call_args_list} == {"r1", "r2", "r3"}

    def test_a_short_first_page_with_a_cursor_is_not_exhaustion(self, scim_user):
        """The docstring's exact warning: post-filtering makes page length
        meaningless. One grant on page one and a live cursor must not stop."""
        pages = [
            ([_grant("r1")], {"status": "granted", "key": {"request_id": "r1"}}),
            ([_grant("r2"), _grant("r3")], None),
        ]
        with (
            patch.object(scim_deprovision, "list_active_grants", side_effect=pages),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 3
        assert {c.args[0] for c in revoke.call_args_list} == {"r1", "r2", "r3"}

    def test_the_cursor_is_threaded_back_as_start_key(self, scim_user):
        cursor = {"status": "granted", "key": {"request_id": "r1"}}
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                side_effect=[([_grant("r1")], cursor), ([], None)],
            ) as listing,
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert listing.call_args_list[0].kwargs.get("start_key") is None
        assert listing.call_args_list[1].kwargs["start_key"] == cursor

    def test_an_empty_page_with_a_cursor_does_not_stop_the_walk(self, scim_user):
        """MUTATION SENTINEL: the exact failure an ``if not grants: break``
        shortcut would cause -- an empty page is a post-filter artifact."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                side_effect=[([], {"status": "granted", "key": {}}), ([_grant("r9")], None)],
            ),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert revoke.call_args.args[0] == "r9"

    def test_the_listing_is_scoped_to_the_requester_email(self, scim_user):
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as listing,
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert listing.call_args.kwargs["requester_scope"] == "dana@acme.example"

    def test_a_runaway_walk_is_bounded(self, scim_user):
        """A never-None cursor (a bug upstream) must not spin the Lambda to
        timeout; the walk stops and REPORTS it rather than claiming success."""
        forever = ([_grant("r")], {"status": "granted", "key": {}})
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=forever) as listing,
            patch.object(scim_deprovision, "revoke"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["truncated"] is True
        assert listing.call_count == scim_deprovision.MAX_DEPROVISION_PAGES

    def test_a_runaway_human_walk_still_runs_the_agent_sweep(self, scim_user, _stub_agent_sweep_dependencies):
        """The page-bound break falls through to the agent-session sweep,
        not an early return -- a runaway HUMAN walk must not leave a
        departed employee's agent grants unswept."""
        forever = ([_grant("r")], {"status": "granted", "key": {}})
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=forever),
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["query_requests_by_status"].assert_called()

    def test_a_mid_walk_human_listing_failure_still_runs_the_agent_sweep(
        self,
        scim_user,
        _stub_agent_sweep_dependencies,
    ):
        """Regression: an earlier version of this returned directly on a
        mid-walk list_active_grants exception, silently SKIPPING the
        agent-session sweep entirely -- a departed employee's approved agent
        grants would stay live and vendable while the result read as if the
        agent half completed cleanly with nothing to do
        (agent_grants_truncated=False, agent_grants_revoked=0). One dead
        subsystem (the human-grant walk) must not leave the agent-grant
        sweep unswept."""
        agent_row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision, "list_active_grants", side_effect=RuntimeError("dynamo down")),
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                return_value=([agent_row], None),
            ) as agent_walk,
            patch.object(scim_deprovision, "revoke") as mock_revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        agent_walk.assert_called()
        mock_revoke.assert_called_once()
        assert mock_revoke.call_args.args[0] == "agent-1"
        assert result["truncated"] is True  # the human half really did fail
        assert result["agent_grants_revoked"] == 1  # but the agent half still ran

    def test_a_completed_walk_is_not_truncated(self, scim_user):
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "revoke"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["truncated"] is False


class TestDeactivationRevokesEverything:
    def test_every_active_grant_is_revoked_regardless_of_policy(self, scim_user):
        """MUTATION SENTINEL: routing deactivation through the eligibility
        filter is caught by ``eligible.assert_not_called()``, NOT by the count.

        The count cannot catch it: a deactivated SCIM row makes
        ``_user_group_ids`` return ``None``, so a real eligibility check would
        deny everything and the revoke count would look identical. Offboarding
        must not depend on that coincidence -- it must not ask at all.
        """
        grants = [_grant("r1", permission="Admin"), _grant("r2", permission="ReadOnly")]
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=(grants, None)),
            patch.object(scim_deprovision, "is_eligible") as eligible,
            patch.object(scim_deprovision, "revoke"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 2
        eligible.assert_not_called()  # offboarding does not consult policy

    def test_deactivation_revokes_a_grant_the_user_is_still_eligible_for(self, scim_user):
        """The count-visible half of the same rule: even with eligibility
        emphatically TRUE, offboarding still takes the grant."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "is_eligible", return_value=True),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert revoke.call_args.args[0] == "r1"

    def test_deleted_behaves_like_deactivated(self, scim_user):
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "is_eligible", return_value=True) as eligible,
            patch.object(scim_deprovision, "revoke"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deleted",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        eligible.assert_not_called()

    def test_the_revoke_call_shape_matches_the_shipped_signature(self, scim_user):
        """MUTATION SENTINEL: actor_type must be ``"system"`` -- our machinery
        did this, downstream of the IdP event -- and source ``"scim"``."""
        client = Mock()
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=client,
            )
        args, kwargs = revoke.call_args
        assert args == ("r1", "scim-deprovision", "scim")
        assert kwargs["client"] is client
        assert kwargs["actor_type"] == "system"
        assert "deactivated" in kwargs["reason"]

    def test_the_revoke_source_is_a_valid_source_vocabulary_member(self):
        """``core.grants.revoke`` runs ``validate_source``, which RAISES on an
        unknown value. Pin that ``"scim"`` really is in the vocabulary, or every
        worker revoke would blow up in production while these mocks stay green.
        """
        from src.core.sources import SOURCES, validate_source

        assert "scim" in SOURCES
        assert validate_source("scim") == "scim"

    def test_the_revoke_actor_type_is_a_valid_audit_vocabulary_member(self):
        """``core.audit.ACTOR_TYPES`` is a closed frozenset and ``emit`` warns
        and writes NOTHING for an unknown one. Pin the worker's actor_type."""
        from src.core.audit import ACTOR_TYPES

        assert "system" in ACTOR_TYPES


class TestMemberRemovalRevokesOnlyNewlyIneligible:
    def test_only_the_ineligible_grants_are_revoked(self, scim_user):
        grants = [
            _grant("keep", permission="ReadOnly"),
            _grant("drop", permission="Admin"),
        ]
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=(grants, None)),
            patch.object(
                scim_deprovision,
                "is_eligible",
                side_effect=lambda email, provider, account_id, permission: permission != "Admin",
            ),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert revoke.call_args.args[0] == "drop"

    def test_a_still_eligible_grant_survives_a_group_removal(self, scim_user):
        """MUTATION SENTINEL: making member-removal revoke ALL grants is caught
        here. Open default: losing ONE group cannot revoke access that never
        required that group."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1", permission="ReadOnly")], None),
            ),
            patch.object(scim_deprovision, "is_eligible", return_value=True),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 0
        revoke.assert_not_called()

    def test_eligibility_is_evaluated_per_grant_with_its_own_account(self, scim_user):
        grants = [_grant("r1", account_id="acct-1"), _grant("r2", account_id="acct-2")]
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=(grants, None)),
            patch.object(scim_deprovision, "is_eligible", return_value=True) as eligible,
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert {c.args[2] for c in eligible.call_args_list} == {"acct-1", "acct-2"}

    def test_eligibility_is_called_positionally_in_the_shipped_order(self, scim_user):
        """``is_eligible(email, provider, account_id, permission)``."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=(
                    [_grant("r1", provider="aws", account_id="a-9", permission="Billing")],
                    None,
                ),
            ),
            patch.object(scim_deprovision, "is_eligible", return_value=True) as eligible,
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert eligible.call_args.args == (
            "dana@acme.example",
            "aws",
            "a-9",
            "Billing",
        )

    def test_an_eligibility_read_failure_does_not_revoke(self, scim_user):
        """``is_eligible`` already swallows store failures and denies internally
        (``_user_group_ids`` returns None on error). If it nonetheless raises,
        the grant is reported failed rather than silently kept OR silently
        revoked -- an ambiguous read must not become a revocation decision."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "is_eligible", side_effect=RuntimeError("table down")),
            patch.object(scim_deprovision, "revoke") as revoke,
            patch.object(scim_deprovision, "notify_reconciliation_operators"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        revoke.assert_not_called()
        assert result["failed"] == 1


class TestFailClosedThroughRealPolicies:
    """The group-DELETE case, through the REAL ``core.policies``.

    When a SCIM group is deleted, the group row is GONE by the time the worker
    runs, so the rule's ``principal.groups`` names an id that no longer
    resolves. Task 8's fail-closed rule says a stale group id is treated as
    empty and can never grant eligibility -- which is what makes the sweep
    revoke rather than quietly keep the grant.

    Patch targets matter: ``core.policies`` does ``from src.core.policy_store
    import get_ruleset, get_scim_group_ids, get_scim_user_by_email`` at module
    scope, so ``load_ruleset_snapshot`` calls the ``src.core.policies``
    binding. Patching ``src.core.policy_store.get_ruleset`` is a NO-OP.
    """

    RULESET = {
        "policy_id": "ruleset",
        "version": 1,
        # deny-by-default for this ONE permission is what makes "the only
        # named group is stale" translate into an actual denial: a rule whose
        # principal.groups never intersects the live set simply never
        # matches, so it is the DEFAULT (not the rule) that must refuse here.
        # ReadOnly (used by test_an_unpolicied_permission_survives_the_same_
        # sweep below) matches no rule either and therefore inherits the same
        # default -- so that test pins default_action="allow" via its own
        # narrower ruleset instead of sharing this one.
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r_admin_group",
                "providers": ["tencent"],
                "accounts": ["*"],
                "permissions": ["Admin"],
                "principal": {"groups": ["g-deleted"], "users": []},
                "action": "allow",
                "enabled": True,
            }
        ],
    }
    USER = {
        "scim_id": "u-1",
        "email": "dana@acme.example",
        "active": True,
        "group_ids": ["g-deleted"],
    }

    def test_the_policy_really_denies_when_its_only_group_is_gone(self):
        """FENCE. Without this, the sweep test below could pass because the
        autouse ``_stub_role_policy_read`` fixture left the table on its open
        default (== everyone eligible) and the worker revoked for the wrong
        reason."""
        from src.core import policies

        with (
            patch.object(policies, "get_ruleset", return_value=self.RULESET),
            patch.object(policies, "get_scim_group_ids", return_value={"g-live"}),
            patch.object(policies, "get_scim_user_by_email", return_value=self.USER),
        ):
            assert policies.is_eligible("dana@acme.example", "tencent", "acct-1", "Admin") is False

    def test_the_same_policy_permits_while_the_group_still_exists(self):
        """The other half of the fence: the denial above is caused by the group
        being GONE, not by a rule that denies unconditionally."""
        from src.core import policies

        with (
            patch.object(policies, "get_ruleset", return_value=self.RULESET),
            patch.object(policies, "get_scim_group_ids", return_value={"g-deleted", "g-live"}),
            patch.object(policies, "get_scim_user_by_email", return_value=self.USER),
        ):
            assert policies.is_eligible("dana@acme.example", "tencent", "acct-1", "Admin") is True

    def test_a_group_delete_sweep_revokes_through_real_eligibility(self, scim_user):
        """The worker, its real ``is_eligible``, and a vanished group row."""
        from src.core import policies

        with (
            patch.object(policies, "get_ruleset", return_value=self.RULESET),
            patch.object(policies, "get_scim_group_ids", return_value={"g-live"}),
            patch.object(policies, "get_scim_user_by_email", return_value=self.USER),
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1", permission="Admin")], None),
            ),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert revoke.call_args.args[0] == "r1"

    def test_an_unpolicied_permission_survives_the_same_sweep(self, scim_user):
        """Same vanished group, but the grant's permission (``ReadOnly``)
        matches no rule at all and the document's ``default_action`` is
        ``allow`` -- it is kept. This is what stops the sweep above from
        being a blanket revoke wearing a policy costume. A ruleset of its
        own (rather than ``self.RULESET``, whose ``default_action`` is
        ``deny`` for the ``Admin``-only scenario above) is what makes "no
        rule matched" resolve to the open outcome this test is about."""
        from src.core import policies

        open_ruleset = {**self.RULESET, "default_action": "allow"}
        with (
            patch.object(policies, "get_ruleset", return_value=open_ruleset),
            patch.object(policies, "get_scim_group_ids", return_value={"g-live"}),
            patch.object(policies, "get_scim_user_by_email", return_value=self.USER),
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1", permission="ReadOnly")], None),
            ),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "group_membership_removed",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 0
        revoke.assert_not_called()


class TestIdempotencyAndFailureIsolation:
    def test_an_already_revoked_grant_is_skipped_not_fatal(self, scim_user):
        """MUTATION SENTINEL: dropping the ``InvalidState`` skip turns an
        already-closed row into a ``failed``, and (worse) an unhandled raise
        would abort the rest of the sweep."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1"), _grant("r2")], None),
            ),
            patch.object(
                scim_deprovision,
                "revoke",
                side_effect=[InvalidState("already revoked"), None],
            ),
            patch.object(scim_deprovision, "notify_reconciliation_operators") as notify,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert result["skipped"] == 1
        assert result["failed"] == 0
        notify.assert_not_called()  # an idempotent skip is not an incident

    def test_a_vanished_grant_is_skipped(self, scim_user):
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "revoke", side_effect=NotFound("gone")),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["skipped"] == 1
        assert result["failed"] == 0

    def test_one_failed_revoke_does_not_abort_the_others(self, scim_user):
        """MUTATION SENTINEL: letting the first failure raise leaves r2 and r3
        live -- a departed user keeps cloud access because an unrelated grant's
        provider was down."""
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1"), _grant("r2"), _grant("r3")], None),
            ),
            patch.object(
                scim_deprovision,
                "revoke",
                side_effect=[Transient("provider down", reason_code="x"), None, None],
            ),
            patch.object(scim_deprovision, "notify_reconciliation_operators"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 2
        assert result["failed"] == 1

    def test_a_failure_on_the_first_page_does_not_stop_later_pages(self, scim_user):
        """Failure isolation and cursor exhaustion interact: a blown revoke on
        page one must not also cost us page two."""
        pages = [
            ([_grant("r1")], {"status": "granted", "key": {}}),
            ([_grant("r2")], None),
        ]
        with (
            patch.object(scim_deprovision, "list_active_grants", side_effect=pages),
            patch.object(
                scim_deprovision,
                "revoke",
                side_effect=[Transient("down", reason_code="x"), None],
            ),
            patch.object(scim_deprovision, "notify_reconciliation_operators"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["failed"] == 1
        assert result["revoked"] == 1

    def test_a_failed_revoke_notifies_operators(self, scim_user):
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "revoke", side_effect=Transient("down", reason_code="x")),
            patch.object(scim_deprovision, "notify_reconciliation_operators") as notify,
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        notify.assert_called_once()
        assert notify.call_args.kwargs["reason"] == "scim_deprovision_failed"

    def test_the_operator_alert_reason_is_a_real_message_key(self):
        """``notify_reconciliation_operators`` raises ``ValueError`` for a reason
        it has no message for. Every failure-path test above patches it, so
        without this pin the alert would be green in tests and DEAD in prod."""
        from src.services import grant_reconciliation, ops_notify

        client = Mock()
        with patch.object(
            ops_notify,
            "get_config_value",
            side_effect=lambda key: "C123" if key == "ops_channel" else [],
        ):
            assert (
                grant_reconciliation.notify_reconciliation_operators(client, reason="scim_deprovision_failed") is True
            )
        assert client.chat_postMessage.call_count == 1

    def test_a_failed_operator_notification_is_not_fatal(self, scim_user):
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                return_value=([_grant("r1")], None),
            ),
            patch.object(scim_deprovision, "revoke", side_effect=Transient("down", reason_code="x")),
            patch.object(
                scim_deprovision,
                "notify_reconciliation_operators",
                side_effect=RuntimeError("slack down"),
            ),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["failed"] == 1

    def test_a_listing_failure_is_reported_not_raised(self, scim_user):
        """A page read that blows up must not lose the grants already revoked,
        and must not make Lambda retry the whole sweep from scratch."""
        pages = [
            ([_grant("r1")], {"status": "granted", "key": {}}),
            RuntimeError("dynamo down"),
        ]
        with (
            patch.object(scim_deprovision, "list_active_grants", side_effect=pages),
            patch.object(scim_deprovision, "revoke"),
            patch.object(scim_deprovision, "notify_reconciliation_operators"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 1
        assert result["truncated"] is True

    def test_no_grants_is_a_clean_no_op(self, scim_user):
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "revoke") as revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["revoked"] == 0
        revoke.assert_not_called()


class TestEmailResolution:
    def test_a_payload_email_is_used_without_a_store_read(self, scim_user):
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as listing,
            patch.object(scim_deprovision, "revoke"),
        ):
            scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deleted",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        scim_user.assert_not_called()
        assert listing.call_args.kwargs["requester_scope"] == "dana@acme.example"

    def test_a_payload_without_an_email_resolves_it_from_the_scim_id(self):
        with (
            patch.object(
                scim_deprovision,
                "get_scim_user_by_scim_id",
                return_value={"email": "dana@acme.example"},
            ),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as listing,
        ):
            scim_deprovision.process_scim_deprovision({"user_scim_id": "u-1", "reason": "deleted"}, client=Mock())
        assert listing.call_args.kwargs["requester_scope"] == "dana@acme.example"

    def test_an_unresolvable_email_is_a_logged_no_op_not_a_crash(self):
        """A deleted user's row may already be gone. Reporting beats raising --
        raising would make Lambda retry a payload that can never resolve."""
        with (
            patch.object(scim_deprovision, "get_scim_user_by_scim_id", return_value=None),
            patch.object(scim_deprovision, "list_active_grants") as listing,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deleted"}, client=Mock()
            )
        listing.assert_not_called()
        assert result["revoked"] == 0
        assert result["unresolved"] is True

    def test_a_failed_scim_read_is_an_unresolved_no_op(self):
        with (
            patch.object(
                scim_deprovision,
                "get_scim_user_by_scim_id",
                side_effect=RuntimeError("table down"),
            ),
            patch.object(scim_deprovision, "list_active_grants") as listing,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deleted"}, client=Mock()
            )
        listing.assert_not_called()
        assert result["unresolved"] is True

    def test_a_resolved_sweep_is_not_marked_unresolved(self, scim_user):
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "revoke"),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {
                    "user_scim_id": "u-1",
                    "reason": "deactivated",
                    "email": "dana@acme.example",
                },
                client=Mock(),
            )
        assert result["unresolved"] is False

    def test_a_malformed_event_raises_ValueError(self):
        with pytest.raises(ValueError):
            scim_deprovision.process_scim_deprovision({"reason": "deleted"}, client=Mock())

    def test_an_unknown_reason_in_the_payload_raises_ValueError(self):
        with pytest.raises(ValueError, match="reason"):
            scim_deprovision.process_scim_deprovision({"user_scim_id": "u-1", "reason": "because"}, client=Mock())


class TestOauthTokenRevocation:
    """Spec section 4: eligibility already dies via policy when a user is
    de-provisioned; this closes AUTHENTICATION too. Without it a departed
    employee keeps a valid 12h access token and a 30d refresh token, and can
    keep calling every read tool until both expire."""

    def test_deactivation_revokes_the_users_oauth_tokens(self):
        with (
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=3) as revoked,
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated"},
                client=Mock(),
            )
        revoked.assert_called_once_with("alice@acme.example")
        assert result["oauth_tokens_revoked"] == 3

    def test_deletion_revokes_too(self):
        with (
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=1) as revoked,
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deleted"},
                client=Mock(),
            )
        revoked.assert_called_once()

    def test_losing_one_group_does_NOT_revoke_tokens(self):
        """Losing a group changes what you may REQUEST, not who you are. The
        grant sweep re-evaluates eligibility per grant; logging the person out
        entirely would be a different, wrong action."""
        with (
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email") as revoked,
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed"},
                client=Mock(),
            )
        revoked.assert_not_called()
        assert result["oauth_tokens_revoked"] == 0

    def test_revocation_happens_BEFORE_the_grant_sweep(self):
        """Ordering is fail-closed: kill authentication first, then walk the
        grants. If the walk fails or truncates, the departed user is already
        locked out; the reverse order would leave them holding a live token
        while the sweep retries."""
        calls = []
        with (
            patch.object(
                scim_deprovision, "revoke_oauth_tokens_for_email", side_effect=lambda e: calls.append("revoke") or 1
            ),
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(
                scim_deprovision, "list_active_grants", side_effect=lambda **kw: calls.append("list") or ([], None)
            ),
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated"},
                client=Mock(),
            )
        assert calls == ["revoke", "list"]

    def test_a_revocation_failure_does_not_abort_the_grant_sweep(self):
        """Failure isolation, matching this module's existing stance: one dead
        subsystem must not leave the rest of a departed user's access live."""
        with (
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", side_effect=RuntimeError("dynamo down")),
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as listed,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated"},
                client=Mock(),
            )
        listed.assert_called_once()
        assert result["oauth_tokens_revoked"] == 0
        assert result["oauth_revocation_failed"] is True

    def test_an_unresolved_email_revokes_nothing(self):
        """No email means no target. Revoking against a blank email must never
        become a wildcard -- store.revoke_tokens_for_email refuses one anyway,
        but the caller must not even try."""
        with (
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email") as revoked,
            patch.object(scim_deprovision, "_resolve_email", return_value=None),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated"},
                client=Mock(),
            )
        revoked.assert_not_called()
        assert result["unresolved"] is True


def _agent_row(
    request_id, *, provider="aws", account_id="123456789012", scopes=("s3-read",), email="dana@acme.example"
):
    row = Mock()
    row.request_id = request_id
    row.grant_kind = "agent_session"
    row.cloud_provider = provider
    row.account_id = account_id
    row.requested_scopes = list(scopes)
    row.user_email = email
    return row


class TestAgentSessionSweep:
    """Task 18: process_scim_deprovision now ALSO sweeps agent_session rows
    -- list_active_grants (the human-grant walk) deliberately never returns
    them, so this is a genuinely separate code path exercised here, not
    incidentally covered by the human-grant test classes above."""

    def test_deactivation_revokes_an_agent_row_and_tombstones_it(self, scim_user, _stub_agent_sweep_dependencies):
        row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke") as mock_revoke,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_revoke.assert_called_once()
        args, kwargs = mock_revoke.call_args
        assert args[0] == "agent-1"
        assert kwargs["actor_type"] == "system"
        _stub_agent_sweep_dependencies["tombstone_grant"].assert_called_once_with(
            "agent-1",
            reason="scim deprovision sweep",
        )
        assert result["agent_grants_revoked"] == 1
        assert result["agent_grants_skipped"] == 0
        assert result["agent_grants_failed"] == 0

    def test_deactivation_never_consults_eligibility_for_agent_rows_either(
        self,
        scim_user,
        _stub_agent_sweep_dependencies,
    ):
        """Mirrors TestDeactivationRevokesEverything's own human-grant
        assertion: a departed employee's agent grants are revoked
        unconditionally, without an eligibility re-check."""
        row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke"),
            patch.object(scim_deprovision, "is_eligible") as mock_eligible,
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_eligible.assert_not_called()

    def test_group_removal_revokes_only_newly_ineligible_agent_scopes(
        self,
        scim_user,
        _stub_agent_sweep_dependencies,
    ):
        """Uses evaluate_request (not is_eligible) -- the agent sweep must
        re-evaluate with agent_initiated=True, the same flag the grant was
        originally authorized under (agent_grants._evaluate_scopes calls
        evaluate_request identically at create/owner-click time). Asserting
        on the call kwargs also pins that agent_initiated=True is actually
        threaded through, not merely that SOME decision was reached."""
        still_ok = _agent_row("agent-keep", scopes=("s3-read",))
        now_denied = _agent_row("agent-revoke", scopes=("s3-object-write",))

        def _decide(email, provider, account_id, *, permission, agent_initiated=False):
            assert agent_initiated is True
            action = "deny" if permission == "s3-object-write" else "allow"
            return RuleDecision(action=action, rule_id=None)

        with (
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                return_value=([still_ok, now_denied], None),
            ),
            patch.object(scim_deprovision, "revoke") as mock_revoke,
            patch.object(scim_deprovision, "evaluate_request", side_effect=_decide),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_revoke.assert_called_once()
        assert mock_revoke.call_args.args[0] == "agent-revoke"
        assert result["agent_grants_revoked"] == 1

    def test_group_removal_still_eligible_agent_row_is_untouched(self, scim_user, _stub_agent_sweep_dependencies):
        row = _agent_row("agent-keep")
        allow_decision = RuleDecision(action="allow", rule_id=None)
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke") as mock_revoke,
            patch.object(scim_deprovision, "evaluate_request", return_value=allow_decision),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_revoke.assert_not_called()
        assert result["agent_grants_revoked"] == 0
        assert result["agent_grants_skipped"] == 0

    def test_group_removal_calls_evaluate_request_with_agent_initiated_true(
        self,
        scim_user,
        _stub_agent_sweep_dependencies,
    ):
        """Direct regression pin for the advisor-flagged bug: an earlier
        version called is_eligible (which has no agent_initiated parameter
        and always evaluates as agent_initiated=False), silently
        re-evaluating an agent-authorized grant as if it were a human
        request -- a rule keyed on that flag could flip the answer either
        way."""
        row = _agent_row("agent-keep", scopes=("s3-read", "s3-object-write"))
        allow_decision = RuleDecision(action="allow", rule_id=None)
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke"),
            patch.object(
                scim_deprovision,
                "evaluate_request",
                return_value=allow_decision,
            ) as mock_evaluate,
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert mock_evaluate.call_count == 2
        for call in mock_evaluate.call_args_list:
            assert call.kwargs.get("agent_initiated") is True
        called_permissions = {call.kwargs.get("permission") for call in mock_evaluate.call_args_list}
        assert called_permissions == {"s3-read", "s3-object-write"}

    def test_rows_belonging_to_other_users_are_filtered_out(self, scim_user, _stub_agent_sweep_dependencies):
        other = _agent_row("agent-other", email="someone-else@acme.example")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([other], None)),
            patch.object(scim_deprovision, "revoke") as mock_revoke,
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_revoke.assert_not_called()

    def test_non_agent_session_rows_are_filtered_out(self, scim_user, _stub_agent_sweep_dependencies):
        human_row = Mock()
        human_row.grant_kind = None
        human_row.user_email = "dana@acme.example"
        with (
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                return_value=([human_row], None),
            ),
            patch.object(scim_deprovision, "revoke") as mock_revoke,
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        mock_revoke.assert_not_called()

    def test_invalid_state_is_skipped_but_STILL_tombstoned(self, scim_user, _stub_agent_sweep_dependencies):
        """The tombstone-retry-gap ruling: InvalidState (already revoked,
        expired, or raced away) must not skip the tombstone write -- a
        revoked-but-untombstoned row is a live vending exposure."""
        row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(
                scim_deprovision, "revoke", side_effect=InvalidState("already gone", current_status="revoked")
            ),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["tombstone_grant"].assert_called_once_with(
            "agent-1",
            reason="scim deprovision sweep",
        )
        assert result["agent_grants_skipped"] == 1
        assert result["agent_grants_revoked"] == 0

    def test_not_found_is_skipped_but_STILL_tombstoned(self, scim_user, _stub_agent_sweep_dependencies):
        row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke", side_effect=NotFound("gone")),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["tombstone_grant"].assert_called_once_with(
            "agent-1",
            reason="scim deprovision sweep",
        )
        assert result["agent_grants_skipped"] == 1

    def test_a_failed_revoke_is_counted_and_alerts_but_tombstoning_still_runs(
        self,
        scim_user,
        _stub_agent_sweep_dependencies,
    ):
        row = _agent_row("agent-1")
        with (
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([row], None)),
            patch.object(scim_deprovision, "revoke", side_effect=RuntimeError("dynamo down")),
            patch.object(scim_deprovision, "notify_reconciliation_operators") as notify,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["agent_grants_failed"] == 1
        assert result["agent_grants_revoked"] == 0
        _stub_agent_sweep_dependencies["tombstone_grant"].assert_called_once_with(
            "agent-1",
            reason="scim deprovision sweep",
        )
        notify.assert_called()

    def test_a_failed_agent_revoke_does_not_abort_the_walk(self, scim_user, _stub_agent_sweep_dependencies):
        first = _agent_row("agent-1")
        second = _agent_row("agent-2")
        with (
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                return_value=([first, second], None),
            ),
            patch.object(scim_deprovision, "revoke", side_effect=[RuntimeError("boom"), None]),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["agent_grants_failed"] == 1
        assert result["agent_grants_revoked"] == 1

    def test_listing_failure_reports_truncated_and_alerts(self, scim_user, _stub_agent_sweep_dependencies):
        with (
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                side_effect=RuntimeError("dynamo down"),
            ),
            patch.object(scim_deprovision, "notify_reconciliation_operators") as notify,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["agent_grants_truncated"] is True
        notify.assert_called()

    def test_page_bound_reports_truncated(self, scim_user, _stub_agent_sweep_dependencies):
        def _always_more_pages(status, *, limit, start_key=None):
            return [], {"cursor": "more"}

        with patch.object(
            scim_deprovision.dynamo_service,
            "query_requests_by_status",
            side_effect=_always_more_pages,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["agent_grants_truncated"] is True

    def test_blank_email_sweeps_nothing(self, _stub_agent_sweep_dependencies):
        with patch.object(scim_deprovision, "_resolve_email", return_value=None):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["query_requests_by_status"].assert_not_called()
        assert result["unresolved"] is True

    def test_agent_sweep_runs_after_the_human_grant_walk(self, scim_user, _stub_agent_sweep_dependencies):
        calls = []
        with (
            patch.object(
                scim_deprovision,
                "list_active_grants",
                side_effect=lambda **kw: calls.append("human") or ([], None),
            ),
            patch.object(
                scim_deprovision.dynamo_service,
                "query_requests_by_status",
                side_effect=lambda *a, **kw: calls.append("agent") or ([], None),
            ),
        ):
            scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert calls == ["human", "agent"]


class TestTokenFamilyTombstoning:
    """Task 18, spec 3.9: departing user's OAuth session families get
    tombstoned alongside the row-level token revocation."""

    def test_deactivation_tombstones_every_distinct_family(self, scim_user, _stub_agent_sweep_dependencies):
        records = [
            {"email": "dana@acme.example", "session_id": "fam-1"},
            {"email": "dana@acme.example", "session_id": "fam-1"},  # same family, two tokens
            {"email": "dana@acme.example", "session_id": "fam-2"},
            {"email": "someone-else@acme.example", "session_id": "fam-other"},
        ]
        with patch.object(scim_deprovision, "list_oauth_token_records", return_value=records):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        tombstone_calls = {
            call.args[0] for call in _stub_agent_sweep_dependencies["tombstone_token_family"].call_args_list
        }
        assert tombstone_calls == {"fam-1", "fam-2"}
        assert result["token_families_tombstoned"] == 2

    def test_group_removal_never_tombstones_families(self, scim_user, _stub_agent_sweep_dependencies):
        records = [{"email": "dana@acme.example", "session_id": "fam-1"}]
        with patch.object(scim_deprovision, "list_oauth_token_records", return_value=records):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed", "email": "dana@acme.example"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["tombstone_token_family"].assert_not_called()
        assert result["token_families_tombstoned"] == 0

    def test_blank_or_missing_session_ids_are_skipped(self, scim_user, _stub_agent_sweep_dependencies):
        records = [
            {"email": "dana@acme.example", "session_id": ""},
            {"email": "dana@acme.example"},
            {"email": "dana@acme.example", "session_id": None},
        ]
        with patch.object(scim_deprovision, "list_oauth_token_records", return_value=records):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        _stub_agent_sweep_dependencies["tombstone_token_family"].assert_not_called()
        assert result["token_families_tombstoned"] == 0

    def test_a_tombstone_failure_does_not_abort_the_rest_of_the_sweep(self, scim_user, _stub_agent_sweep_dependencies):
        records = [
            {"email": "dana@acme.example", "session_id": "fam-1"},
            {"email": "dana@acme.example", "session_id": "fam-2"},
        ]
        _stub_agent_sweep_dependencies["tombstone_token_family"].side_effect = [RuntimeError("dynamo down"), None]
        with patch.object(scim_deprovision, "list_oauth_token_records", return_value=records):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["token_families_tombstoned"] == 1

    def test_listing_failure_does_not_abort_the_rest_of_the_sweep(self, scim_user, _stub_agent_sweep_dependencies):
        with (
            patch.object(scim_deprovision, "list_oauth_token_records", side_effect=RuntimeError("dynamo down")),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)) as human_walk,
            patch.object(scim_deprovision.dynamo_service, "query_requests_by_status") as agent_walk,
        ):
            agent_walk.return_value = ([], None)
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "dana@acme.example"},
                client=Mock(),
            )
        assert result["token_families_tombstoned"] == 0
        human_walk.assert_called_once()
        agent_walk.assert_called_once()


class TestTheRoutersSpeakTheWorkersVocabulary:
    """Every reason the SCIM routers pass must be in ``DEPROVISION_REASONS``.

    This is the same failure class as a missing ``_OPERATOR_MESSAGES`` key, in a
    path nothing else covers. ``enqueue_scim_deprovision`` raises ``ValueError``
    on an unknown reason, and BOTH routers call it inside a ``try/except
    Exception`` that swallows everything -- the SCIM response must never depend
    on the enqueue. Meanwhile every Task 6/7 contract test patches
    ``enqueue_scim_deprovision`` by name, so a typo'd literal would make that
    offboarding path a permanent silent no-op with the whole suite green.
    """

    def test_the_groups_router_constant_is_a_known_reason(self):
        from src.api.scim.routers.groups import MEMBERSHIP_REMOVED_REASON

        assert MEMBERSHIP_REMOVED_REASON in scim_deprovision.DEPROVISION_REASONS

    @pytest.mark.parametrize("reason", ["deactivated", "deleted"])
    def test_the_users_router_reason_literals_are_known_reasons(self, reason):
        """Read out of the router's SOURCE, not retyped here: a hand-written
        literal would pass even if the router's own literal were wrong."""
        import inspect
        import re

        from src.api.scim.routers import users

        source = inspect.getsource(users)
        literals = set(re.findall(r'reason="([a-z_]+)"', source))
        assert reason in literals, f"users.py no longer passes reason={reason!r}"
        assert reason in scim_deprovision.DEPROVISION_REASONS

    def test_every_reason_literal_in_both_routers_is_a_known_reason(self):
        """The catch-all: whatever the routers pass today, the worker accepts."""
        import inspect
        import re

        from src.api.scim.routers import groups, users

        literals = set()
        for module in (users, groups):
            literals |= set(re.findall(r'reason="([a-z_]+)"', inspect.getsource(module)))
        unknown = literals - scim_deprovision.DEPROVISION_REASONS
        assert not unknown, f"routers pass reasons the worker rejects: {unknown}"


class TestGitHubJitDeprovision:
    """Task 18: a departing employee's GitHub JIT leases.

    THE ARCHITECTURE, and why it is not "write the tables directly". The
    revoke Lambda's role (``revoke_exec``) holds NO github_jit access at all,
    and giving it entitlement writes would be the opposite of the brief's
    "through the protected authority". So this half only ENQUEUES: it sends
    ``{"action": "deprovision_github_grant", ...}`` to the revoke queue, and
    the github-revoke WORKER -- which already holds the entitlement write and
    already owns the restore-vs-delete decision -- performs
    ``cancel_grant`` and then the ordinary cleanup.

    DENIAL-ONLY, STRUCTURALLY. The only two operations reachable from a public
    SCIM event are ``cancel_grant`` (truncates a lease) and the cleanup that
    follows it. Nothing on this path can grant, extend, or uncancel: the
    revoke worker has no signing key and no authority-table write, and
    ``record_cancellation`` is append-only by construction.

    THE SAFETY NET, worth stating because it is what makes a best-effort
    enqueue acceptable: ``cancel_grant`` sets ``due_at = now``, so even if the
    SQS send fails the grant is still found by the expiry sweep. A lost
    enqueue delays cleanup; it cannot lose it.
    """

    def test_offboarding_enqueues_every_github_lease_for_cleanup(self, scim_user):
        """The counterpart to the cloud-grant sweep: a departing employee's
        GitHub leases must be torn down too, not just their cloud access."""
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=2) as enqueue,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "alice@corp.com"},
                client=Mock(),
            )

        assert result["github_leases_enqueued"] == 2
        assert enqueue.call_args.kwargs["email"] == "alice@corp.com"

    def test_a_group_removal_does_not_tear_down_github_leases(self, scim_user):
        """``group_membership_removed`` is an ELIGIBILITY change, not a
        departure. GitHub JIT eligibility is evaluated by its own ordered
        ruleset at request time, and re-deriving it here would be a second,
        weaker copy of that decision -- so only true offboarding reasons
        (``deactivated``/``deleted``) tear leases down."""
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup") as enqueue,
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "group_membership_removed", "email": "alice@corp.com"},
                client=Mock(),
            )

        enqueue.assert_not_called()
        assert result["github_leases_enqueued"] == 0

    def test_a_broken_github_sweep_does_not_abort_the_cloud_grant_sweep(self, scim_user):
        """FAILURE ISOLATION, the same posture this module already applies to
        OAuth revocation and token-family tombstoning. One dead subsystem must
        not leave ANOTHER subsystem's live access unswept."""
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([_grant("r1")], None)),
            patch.object(scim_deprovision, "revoke") as revoke,
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", side_effect=RuntimeError("dynamodb down")),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deactivated", "email": "alice@corp.com"},
                client=Mock(),
            )

        assert result["github_cleanup_failed"] is True
        # THE CLOUD SWEEP STILL RAN -- that is the whole point.
        assert revoke.called
        assert result["revoked"] == 1

    def test_the_result_always_carries_the_github_keys(self, scim_user):
        """Every key in this result is always present so a caller can read any
        of them unconditionally -- the module's stated contract."""
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0),
        ):
            result = scim_deprovision.process_scim_deprovision(
                {"user_scim_id": "u-1", "reason": "deleted", "email": "alice@corp.com"},
                client=Mock(),
            )

        assert "github_leases_enqueued" in result
        assert result["github_cleanup_failed"] is False


class TestGitHubJitCleanupEnqueue:
    """``enqueue_github_jit_cleanup`` itself: what it sends, and to where."""

    def test_it_sends_one_denial_only_message_per_live_lease(self, monkeypatch):
        """THE MESSAGE NAMES AN ENTITLEMENT AND A GRANT, NOTHING ELSE. No
        role, no login, no permission -- the worker re-reads all of that from
        durable state, so a forged or edited message can never steer WHAT
        happens, only name something whose real state still governs."""
        monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/1/q")
        sqs = Mock()
        leases = [("5550001/9990001/77001", "g-1"), ("5550001/9990002/77001", "g-2")]
        with (
            patch.object(scim_deprovision, "_github_jit_leases_for", return_value=(leases, [])),
            patch.object(scim_deprovision.boto3, "client", return_value=sqs),
        ):
            sent = scim_deprovision.enqueue_github_jit_cleanup(email="alice@corp.com")

        assert sent == 2
        bodies = [json.loads(call.kwargs["MessageBody"]) for call in sqs.send_message.call_args_list]
        assert bodies == [
            {"action": "deprovision_github_grant", "entitlement_key": leases[0][0], "grant_id": "g-1"},
            {"action": "deprovision_github_grant", "entitlement_key": leases[1][0], "grant_id": "g-2"},
        ]
        assert all("role" not in body and "permission" not in body for body in bodies)

    def test_nothing_is_sent_when_the_user_holds_no_github_leases(self, monkeypatch):
        monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/1/q")
        sqs = Mock()
        with (
            patch.object(scim_deprovision, "_github_jit_leases_for", return_value=([], [])),
            patch.object(scim_deprovision.boto3, "client", return_value=sqs),
        ):
            sent = scim_deprovision.enqueue_github_jit_cleanup(email="alice@corp.com")

        assert sent == 0
        sqs.send_message.assert_not_called()

    def test_an_unset_queue_url_raises_rather_than_silently_skipping(self, monkeypatch):
        """The same failure mode ``REVOKE_LAMBDA_NAME`` has burned this
        codebase with twice: nothing anywhere reports a missing variable, and
        offboarding silently never runs. Raising makes it visible in logs and
        alarms; the caller's try/except keeps it off the IdP's response."""
        monkeypatch.delenv("GITHUB_REVOKE_QUEUE_URL", raising=False)

        with pytest.raises(RuntimeError, match="revoke queue"):
            scim_deprovision.enqueue_github_jit_cleanup(email="alice@corp.com")

    def test_lease_enumeration_matches_the_corporate_identity_exactly(self, monkeypatch):
        """THE alice/malice INVARIANT, on the GitHub side.

        ``list_active_grants`` documents this for cloud grants -- an
        EXACT-match scope, never a substring, because "alice@corp.com" is a
        substring of "malice@corp.com". The same hazard exists here and is
        worse: a substring match would enqueue cancellation of a DIFFERENT,
        still-employed person's leases, tearing down access nobody asked to
        remove. Mutation testing found it: swapping ``==`` for ``in`` left
        every other test green.
        """
        from types import SimpleNamespace

        identities = SimpleNamespace(
            identities=[
                SimpleNamespace(name_id="malice@corp.com", github_user_id="99", github_login="m"),
                SimpleNamespace(name_id="alice@corp.com", github_user_id="77", github_login="a"),
            ]
        )
        catalog = SimpleNamespace(organization_id="org-1", repositories=[SimpleNamespace(repository_id="r1")])
        store = Mock()
        store.read_active_grants_for_action.return_value = []

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "1:acme")
        monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", "E")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "C")
        with (
            patch("src.github_jit.identity.read_identity_snapshot", return_value=identities),
            patch("src.github_jit.catalog.read_catalog_snapshot", return_value=catalog),
            patch("src.github_jit.catalog.CatalogStore"),
            patch("src.github_jit.entitlement_store.EntitlementStore", return_value=store),
        ):
            leases, failed = scim_deprovision._github_jit_leases_for("alice@corp.com")

        assert (leases, failed) == ([], [])
        # ONLY alice's user id was ever looked up. A substring match would
        # have queried malice's 99 as well.
        keys = [call.args[0] for call in store.read_active_grants_for_action.call_args_list]
        assert keys == ["org-1/r1/77"]


class TestGitHubJitLeasesAcrossOrganizations:
    """SCIM offboarding walks every configured organization, each against its
    OWN identity and catalog snapshots. Snapshots are never merged."""

    ACME = "10000001"
    PLAYGROUND = "100000002"

    @staticmethod
    def _snapshots(by_org):
        """``by_org``: org id -> (name_id -> github_user_id, [repository ids]),
        or ``None`` for an org with no published snapshot."""
        from types import SimpleNamespace

        def identities_for(_store, *, organization_id):
            entry = by_org[organization_id]
            if entry is None:
                raise LookupError("not published")
            users, _repos = entry
            return SimpleNamespace(
                identities=[
                    SimpleNamespace(name_id=name, github_user_id=uid, github_login=name) for name, uid in users.items()
                ]
            )

        def catalog_for(_store, *, organization_id):
            entry = by_org[organization_id]
            if entry is None:
                raise LookupError("not published")
            _users, repos = entry
            return SimpleNamespace(
                organization_id=organization_id,
                repositories=[SimpleNamespace(repository_id=repo) for repo in repos],
            )

        return identities_for, catalog_for

    @contextlib.contextmanager
    def _faked_stores(self, monkeypatch, by_org, *, held=None):
        """Only the stores are faked; ``held`` is the set of entitlement keys
        that carry a live grant. Yields the entitlement store double."""
        from types import SimpleNamespace

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{self.ACME}:acmesecurity,{self.PLAYGROUND}:acme-playground")
        monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", "E")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "C")
        identities_for, catalog_for = self._snapshots(by_org)
        held = held or set()
        store = Mock()
        store.read_active_grants_for_action.side_effect = lambda key: (
            [SimpleNamespace(grant_id=f"g-{key}", revoked=False)] if key in held else []
        )
        with (
            patch("src.github_jit.identity.read_identity_snapshot", side_effect=identities_for),
            patch("src.github_jit.catalog.read_catalog_snapshot", side_effect=catalog_for),
            patch("src.github_jit.catalog.CatalogStore"),
            patch("src.github_jit.entitlement_store.EntitlementStore", return_value=store),
        ):
            yield store

    def _leases(self, monkeypatch, by_org, *, held=None, email="alice@corp.com"):
        with self._faked_stores(monkeypatch, by_org, held=held) as store:
            return scim_deprovision._github_jit_leases_for(email), store

    def test_a_person_in_both_orgs_is_offboarded_from_both(self, monkeypatch):
        acme_key = f"{self.ACME}/r1/77"
        pg_key = f"{self.PLAYGROUND}/r9/88"
        by_org = {
            self.ACME: ({"alice@corp.com": "77"}, ["r1"]),
            self.PLAYGROUND: ({"alice@corp.com": "88"}, ["r9"]),
        }

        (leases, failed), _store = self._leases(monkeypatch, by_org, held={acme_key, pg_key})

        assert failed == []
        assert sorted(leases) == sorted([(acme_key, f"g-{acme_key}"), (pg_key, f"g-{pg_key}")])

    def test_identity_snapshots_are_never_merged_across_orgs(self, monkeypatch):
        """The same email maps to DIFFERENT user ids in the two orgs. A merged
        view would see one corporate identity linked to two accounts and
        refuse (duplicate_user_identity); separate views yield two key sets."""
        by_org = {
            self.ACME: ({"alice@corp.com": "77"}, ["r1", "r2"]),
            self.PLAYGROUND: ({"alice@corp.com": "88"}, ["r9"]),
        }

        (leases, failed), store = self._leases(monkeypatch, by_org)

        assert failed == [] and leases == []
        looked_up = sorted(call.args[0] for call in store.read_active_grants_for_action.call_args_list)
        assert looked_up == sorted([f"{self.ACME}/r1/77", f"{self.ACME}/r2/77", f"{self.PLAYGROUND}/r9/88"])

    def test_a_missing_playground_snapshot_still_enqueues_acmesecurity_then_raises(self, monkeypatch, caplog):
        acme_key = f"{self.ACME}/r1/77"
        by_org = {self.ACME: ({"alice@corp.com": "77"}, ["r1"]), self.PLAYGROUND: None}
        monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/1/q")
        sqs = Mock()

        with (
            caplog.at_level("ERROR"),
            patch.object(scim_deprovision.boto3, "client", return_value=sqs),
            pytest.raises(RuntimeError) as raised,
        ):
            self._run_enqueue(monkeypatch, by_org, held={acme_key})

        assert self.PLAYGROUND in str(raised.value) and self.ACME not in str(raised.value)
        bodies = [json.loads(call.kwargs["MessageBody"]) for call in sqs.send_message.call_args_list]
        assert [b["entitlement_key"] for b in bodies] == [acme_key], "the other org must be cleaned BEFORE the raise"
        assert f"github_jit.scim.snapshot_unavailable organization={self.PLAYGROUND}" in caplog.text

    def test_all_orgs_missing_raises_like_today(self, monkeypatch):
        by_org = {self.ACME: None, self.PLAYGROUND: None}
        monkeypatch.setenv("GITHUB_REVOKE_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/1/q")
        sqs = Mock()

        with (
            patch.object(scim_deprovision.boto3, "client", return_value=sqs),
            pytest.raises(RuntimeError, match="no published GitHub JIT snapshot") as raised,
        ):
            self._run_enqueue(monkeypatch, by_org)

        assert self.ACME in str(raised.value) and self.PLAYGROUND in str(raised.value)
        sqs.send_message.assert_not_called()

    def _run_enqueue(self, monkeypatch, by_org, *, held=None):
        with self._faked_stores(monkeypatch, by_org, held=held):
            return scim_deprovision.enqueue_github_jit_cleanup(email="alice@corp.com")

    def test_a_malformed_organization_list_fails_fast(self, monkeypatch):
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "10000001:acmesecurity,")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "C")
        with patch("src.github_jit.catalog.CatalogStore"), pytest.raises(ValueError):
            scim_deprovision._github_jit_leases_for("alice@corp.com")


class TestLostTokenLogging:
    """Every step the worker abandons logs the fixed token an alarm matches."""

    @staticmethod
    def _lost(caplog):
        return [r.getMessage() for r in caplog.records if "cloud_access.scim.deprovision_lost" in r.getMessage()]

    def test_unresolved_email_logs_the_lost_token(self, caplog):
        with (
            caplog.at_level("ERROR"),
            patch.object(scim_deprovision, "_resolve_email", return_value=None),
        ):
            scim_deprovision.process_scim_deprovision({"user_scim_id": "u-1", "reason": "deleted"}, client=Mock())
        lost = self._lost(caplog)
        assert len(lost) == 1 and "stage=unresolved_email reason=deleted" in lost[0]

    def test_oauth_revocation_failure_logs_the_lost_token(self, caplog):
        with (
            caplog.at_level("ERROR"),
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", side_effect=RuntimeError("down")),
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", return_value=0),
            patch.object(scim_deprovision, "enqueue_github_team_cleanup", return_value=0),
        ):
            scim_deprovision.process_scim_deprovision({"user_scim_id": "u-1", "reason": "deactivated"}, client=Mock())
        lost = self._lost(caplog)
        assert len(lost) == 1 and "stage=oauth_tokens reason=deactivated" in lost[0]

    def test_github_cleanup_failure_logs_the_lost_token(self, caplog):
        with (
            caplog.at_level("ERROR"),
            patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=0),
            patch.object(scim_deprovision, "_resolve_email", return_value="alice@acme.example"),
            patch.object(scim_deprovision, "list_active_grants", return_value=([], None)),
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", side_effect=RuntimeError("down")),
            patch.object(scim_deprovision, "enqueue_github_team_cleanup", return_value=0),
        ):
            scim_deprovision.process_scim_deprovision({"user_scim_id": "u-1", "reason": "deactivated"}, client=Mock())
        lost = self._lost(caplog)
        assert len(lost) == 1 and "stage=github_cleanup reason=deactivated" in lost[0]
