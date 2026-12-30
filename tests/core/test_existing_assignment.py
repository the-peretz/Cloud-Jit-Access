"""A role the requester already holds outside the platform is refused, so no expiry can remove it."""

from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals
from src.core.grant_coverage import Coverage
from src.models.request import AccessRequest
from src.services import direct_assignment, grant_execution

SNAPSHOT = {"provider_principal_id": "u-1", "provider_permission_id": "p-1"}


@pytest.fixture(autouse=True)
def _existing_assignment_check_off():
    """Overrides the suite-wide stub: these tests exercise the real check."""
    yield


def _request(provider="tencent", check=direct_assignment.REQUIRED, **extra):
    request = AccessRequest.create(
        user_email="a@example.com",
        slack_user_id="U1",
        account_id="100000000001",
        cloud_provider=provider,
        permission="Admin",
        justification="j",
    )
    request.status = "processing"
    request.processing_attempt_id = "attempt-1"
    request.direct_assignment_check = check
    for name, value in extra.items():
        setattr(request, name, value)
    return request


def _provider(exists=True):
    provider = MagicMock()
    provider.has_direct_assignment.return_value = exists
    provider.assign_role.return_value = {"status": "success", "success": True, "error": None}
    return provider


@pytest.fixture
def platform():
    """No other request accounts for the assignment unless a test says so."""
    with (
        patch.object(direct_assignment, "classify_coverage", return_value=Coverage("uncovered", None)) as coverage,
        patch("src.core.grant_coverage.query_requests_by_status", return_value=([], None)) as siblings,
        patch.object(direct_assignment, "mark_direct_assignment_checked", return_value=True) as mark,
        patch.object(direct_assignment, "release_direct_assignment_check") as release,
    ):
        yield MagicMock(coverage=coverage, siblings=siblings, mark=mark, release=release)


@pytest.mark.parametrize("cloud", ["aws", "aws-gov", "tencent", "alicloud"])
def test_applies_to_single_assignment_providers(cloud):
    assert direct_assignment.applies(cloud)


@pytest.mark.parametrize("cloud", ["gcp", "oci", "azure-primary", "unknown"])
def test_does_not_apply_elsewhere(cloud):
    assert not direct_assignment.applies(cloud)


def test_existing_assignment_is_refused_before_creating(platform):
    provider = _provider()

    result = direct_assignment.guarded_assign(provider, _request(), SNAPSHOT)

    assert result == {"status": "failure", "success": False, "error": direct_assignment.ALREADY_ASSIGNED}
    provider.assign_role.assert_not_called()
    platform.mark.assert_not_called()


def test_no_assignment_marks_the_attempt_before_creating(platform):
    provider = _provider(exists=False)
    request = _request()
    provider.assign_role.side_effect = lambda *a, **k: (
        platform.mark.assert_called_once_with(request.request_id, "attempt-1")
        or {"status": "pending", "success": False, "error": None}
    )

    direct_assignment.guarded_assign(provider, request, SNAPSHOT)

    assert request.direct_assignment_check == "attempt-1"
    platform.release.assert_not_called()


def test_a_retry_is_not_refused_for_its_own_earlier_attempt(platform):
    provider = _provider()

    result = direct_assignment.guarded_assign(provider, _request(check="attempt-0"), SNAPSHOT)

    assert result["success"] is True
    provider.has_direct_assignment.assert_not_called()


def test_a_row_from_an_earlier_version_is_not_checked(platform):
    provider = _provider()

    assert direct_assignment.guarded_assign(provider, _request(check=None), SNAPSHOT)["success"] is True
    provider.has_direct_assignment.assert_not_called()


def test_a_definite_failure_requires_the_check_again(platform):
    provider = _provider(exists=False)
    provider.assign_role.return_value = {"status": "failure", "success": False, "error": "no"}
    request = _request()

    direct_assignment.guarded_assign(provider, request, SNAPSHOT)

    platform.release.assert_called_once_with(request.request_id, "attempt-1", direct_assignment.DECLINED)


def test_a_declined_request_is_looked_up_again(platform):
    provider = _provider()

    result = direct_assignment.guarded_assign(provider, _request(check=direct_assignment.DECLINED), SNAPSHOT)

    assert result["error"] == direct_assignment.ALREADY_ASSIGNED
    provider.assign_role.assert_not_called()


@pytest.mark.parametrize("check", [direct_assignment.REQUIRED, direct_assignment.DECLINED])
def test_a_failed_check_leaves_the_state_as_it_was(platform, check):
    platform.mark.side_effect = RuntimeError("write outcome unknown")

    direct_assignment.guarded_assign(_provider(exists=False), _request(check=check), SNAPSHOT)

    assert platform.release.call_args.args[2] == check


def test_a_live_platform_grant_accounts_for_the_assignment(platform):
    platform.coverage.return_value = Coverage("covered", MagicMock())

    assert direct_assignment.guarded_assign(_provider(), _request(), SNAPSHOT)["success"] is True
    assert platform.coverage.call_args.kwargs["expires_at"] is None


@pytest.mark.parametrize(
    "check, accepted",
    [("attempt-x", True), (direct_assignment.REQUIRED, False), (direct_assignment.DECLINED, False)],
)
def test_an_in_progress_request_counts_only_once_it_reached_the_provider(platform, check, accepted):
    sibling = _request(check=check, status="grant_pending")
    platform.siblings.side_effect = lambda status, **_: ([sibling] if status == "grant_pending" else [], None)

    result = direct_assignment.guarded_assign(_provider(), _request(), SNAPSHOT)

    assert result["success"] is accepted


@pytest.mark.parametrize("broken", ["lookup", "coverage"])
def test_an_unreadable_state_creates_nothing(platform, broken):
    provider = _provider()
    if broken == "lookup":
        provider.has_direct_assignment.side_effect = RuntimeError("throttled")
    else:
        platform.coverage.return_value = Coverage("unknown", None)

    result = direct_assignment.guarded_assign(provider, _request(), SNAPSHOT)

    assert result["error"] == direct_assignment.CHECK_FAILED
    provider.assign_role.assert_not_called()


def test_the_direct_path_runs_the_check(platform):
    provider = _provider()
    with (
        patch.object(grant_execution, "require_provider_enabled"),
        patch.object(grant_execution, "require_sandbox_access_allowed", return_value=None),
        patch.object(grant_execution, "grant_worker_enabled", return_value=False),
    ):
        result = grant_execution.execute_assign_role(provider, _request(), dict(SNAPSHOT))

    assert result["error"] == direct_assignment.ALREADY_ASSIGNED


def test_approval_records_the_refusal_and_cancels_the_schedule(platform):
    request = _request()
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-x"
    with (
        patch.object(approvals, "cancel_revocation_schedule", return_value=True) as cancel,
        patch.object(approvals, "transition_processing_request", return_value=True) as transition,
        patch.object(approvals, "_sync_copies"),
    ):
        assert approvals._record_provider_failure(
            request.request_id,
            "U2",
            "attempt-1",
            MagicMock(),
            MagicMock(),
            scheduler_arn=request.scheduler_arn,
            request=request,
            denial_reason=direct_assignment.ALREADY_ASSIGNED,
        )
    cancel.assert_called_once()
    assert transition.call_args.kwargs["clear_schedule"] is True


def test_approving_an_already_assigned_role_fails_the_request_and_removes_the_schedule(monkeypatch):
    from src.handlers.actions import handle_approve_lazy

    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true")
    current = _request(provider="alicloud", check=None, status="pending")
    provider = _provider()
    provider.prepare_role_assignment.return_value = {"success": True, **SNAPSHOT}
    catalog = {
        "account_id": current.account_id,
        "account_name": "Pilot",
        "cloud_provider": "alicloud",
        "available_roles": [{"name": "Admin", "time_limited": True, "duration_hours": 1}],
    }

    def schedule(request, *_args, **_kwargs):
        request.scheduler_arn = "arn:schedule"
        request.expires_at = "2999-01-01T00:00:00+00:00"

    body = {
        "user": {"id": "U_ADMIN"},
        "actions": [{"value": current.request_id}],
        "channel": {"id": "C1"},
        "message": {"ts": "1.2"},
    }
    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.config.get_config_value", return_value=["U_ADMIN"]),
        patch("src.core.approvals.get_access_request", return_value=current),
        patch("src.core.approvals.claim_request_processing", return_value=True),
        patch("src.core.approvals.get_account", return_value=catalog),
        patch("src.core.approvals.get_provider", return_value=provider),
        patch("src.core.approvals.maybe_schedule_revocation", side_effect=schedule),
        patch("src.core.approvals.persist_processing_grant_safety", return_value=True) as persist,
        patch("src.core.approvals.cancel_revocation_schedule", return_value=True) as cancel,
        patch("src.core.approvals.transition_processing_request", return_value=True) as transition,
        patch.object(direct_assignment, "classify_coverage", return_value=Coverage("uncovered", None)),
        patch("src.core.grant_coverage.query_requests_by_status", return_value=([], None)),
        patch("src.services.notifications.send_lane_refusal_notice") as notice,
    ):
        handle_approve_lazy(body, MagicMock(), MagicMock())

    assert persist.call_args.kwargs["require_direct_assignment_check"] is True
    provider.assign_role.assert_not_called()
    cancel.assert_called_once_with("arn:schedule")
    assert transition.call_args.kwargs["status"] == "failed"
    assert transition.call_args.kwargs["clear_schedule"] is True
    assert transition.call_args.kwargs["denial_reason"] == direct_assignment.ALREADY_ASSIGNED
    assert notice.call_args.kwargs["text"] == direct_assignment.ALREADY_ASSIGNED


@pytest.mark.parametrize(
    "status, check, deletes",
    [
        ("processing", direct_assignment.REQUIRED, False),
        ("failed", direct_assignment.REQUIRED, False),
        ("processing", direct_assignment.DECLINED, True),
        ("failed", direct_assignment.DECLINED, True),
        ("processing", "attempt-1", True),
        ("approved", direct_assignment.REQUIRED, True),
        ("processing", None, True),
    ],
)
def test_expiry_removes_nothing_for_a_request_that_never_reached_the_provider(status, check, deletes):
    import src.app_revoke as revoke_module

    stored = _request(check=check, status=status, request_id="req-x")
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": "req-x",
        "account_id": stored.account_id,
        "user_email": stored.user_email,
        "role_name": "Admin",
        "cloud_provider": "tencent",
        "schedule_name": "revoke-req-x",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=stored),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke._covering_grant", return_value=None),
        patch("src.app_revoke.expire_request_for_matching_schedule", return_value=False),
    ):
        revoke_module.lambda_handler(event, {})

    assert provider.revoke_role.called is deletes


def test_the_mark_moves_only_from_required_and_is_kept_by_later_attempts(monkeypatch):
    import boto3
    from moto import mock_aws

    from src.services import dynamo

    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        table = resource.create_table(
            TableName="requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)
        monkeypatch.setattr(dynamo, "get_table_name", lambda _name: "requests")
        table.put_item(Item={"request_id": "r", "status": "processing", "processing_attempt_id": "a1"})

        def mark():
            return table.get_item(Key={"request_id": "r"})["Item"].get("direct_assignment_check")

        def persist():
            assert dynamo.persist_processing_grant_safety(
                "r", attempt_id="a1", grant_started_at="2026-01-01T00:00:00+00:00", require_direct_assignment_check=True
            )

        persist()
        assert mark() == "required"
        assert dynamo.mark_direct_assignment_checked("r", "a1") is True
        assert dynamo.mark_direct_assignment_checked("r", "a1") is False
        persist()
        assert mark() == "a1"
        dynamo.release_direct_assignment_check("r", "another-attempt", "declined")
        assert mark() == "a1"
        direct_assignment.release_check("r", "a1")
        assert mark() == "declined"
        persist()
        assert mark() == "declined"
        assert dynamo.mark_direct_assignment_checked("r", "a1") is True


@pytest.mark.parametrize("attempt", [None, 1], ids=["first-fire", "retry"])
def test_expiry_removes_an_assignment_created_after_it_read_the_row(monkeypatch, attempt):
    """A reclaimed attempt passes the check and creates between the expiry's read and its status write."""
    import boto3
    from moto import mock_aws

    import src.app_revoke as revoke_module
    from src.services import dynamo

    monkeypatch.setenv("FLAG_REVOKE_EXPIRY_RETRY", "true")
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        table = resource.create_table(
            TableName="requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)
        monkeypatch.setattr(dynamo, "get_table_name", lambda _name: "requests")
        expires_at = "2026-07-14T08:00:00+00:00"
        stored = _request(
            request_id="req-x",
            scheduler_name="revoke-req-x",
            scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-x",
            expires_at=expires_at,
            **SNAPSHOT,
        )
        table.put_item(Item=stored.to_item())
        live = []
        provider = _provider(exists=False)
        provider.assign_role.side_effect = lambda *a, **k: live.append(1) or {"status": "success", "success": True}
        provider.revoke_role.side_effect = lambda *a, **k: live.clear() or {"success": True}

        def create_during_expiry(*_args, **_kwargs):
            if not provider.assign_role.called:
                row = dynamo.get_access_request("req-x", consistent=True)
                direct_assignment.guarded_assign(provider, row, dict(SNAPSHOT))

        event = {
            "request_id": "req-x",
            "account_id": stored.account_id,
            "user_email": stored.user_email,
            "role_name": "Admin",
            "cloud_provider": "tencent",
            "schedule_name": "revoke-req-x",
            "expires_at": expires_at,
            **({"attempt": attempt} if attempt else {}),
        }
        with (
            patch.object(revoke_module, "get_provider", return_value=provider),
            patch.object(revoke_module, "_covering_grant", side_effect=create_during_expiry),
            patch.object(revoke_module, "emit_access_ended"),
            patch.object(revoke_module, "_get_slack_client"),
            patch("src.core.grant_coverage.query_requests_by_status", return_value=([], None)),
            patch.object(direct_assignment, "classify_coverage", return_value=Coverage("uncovered", None)),
        ):
            response = revoke_module.run_scheduled_expiry(event, None)
        item = table.get_item(Key={"request_id": "req-x"})["Item"]

    assert response == {"statusCode": 200, "body": "ok"}
    assert item["status"] == "expired"
    assert live == []
    if attempt:
        assert item["expiry_attempts"] == 1
