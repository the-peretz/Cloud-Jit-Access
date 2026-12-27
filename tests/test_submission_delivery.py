from datetime import datetime, timedelta, timezone
import json
from unittest.mock import MagicMock, call

import boto3
import pytest
from moto import mock_aws

from src.models.request import AccessRequest


def _submission_body(view_id="V123"):
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "enterprise": None,
        "user": {"id": "U12345"},
        "view": {"id": view_id},
    }


@pytest.fixture
def submission_table():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {
                    "AttributeName": "submission_delivery_status",
                    "AttributeType": "S",
                },
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-index",
                    "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "submission-delivery-status-index",
                    "KeySchema": [
                        {
                            "AttributeName": "submission_delivery_status",
                            "KeyType": "HASH",
                        }
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        import src.services.dynamo as dynamo_service

        dynamo_service.reset_dynamodb()
        yield
        dynamo_service.reset_dynamodb()


def _stored_submission(request_id="submission-request-1"):
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
        request_id=request_id,
    )
    request.submission_identity = '["T123","","A123","U12345","V123"]'
    request.submission_account_name = "Production-Main"
    request.submission_approval_channel = "C12345678"
    request.submission_admin_user_ids = ["U87654321"]
    request.submission_delivery_status = "pending"
    request.submission_delivered_destinations = []
    return request


def _stored_rejection(request_id="submission-rejection-1"):
    request = _stored_submission(request_id)
    request.user_email = ""
    request.status = "rejected"
    request.resolved_at = "2026-07-13T14:00:00+00:00"
    request.status_updated_at = request.resolved_at
    request.submission_account_name = None
    request.submission_approval_channel = None
    request.submission_admin_user_ids = None
    request.submission_message_kind = "rejection"
    request.submission_requester_target = request.slack_user_id
    request.submission_rejection_reason = "policy_validation_failed"
    return request


def _stored_provisional(request_id="submission-provisional-1"):
    request = _stored_submission(request_id)
    request.user_email = ""
    request.submission_account_name = None
    request.submission_approval_channel = None
    request.submission_admin_user_ids = None
    request.submission_delivery_status = "initializing"
    return request


def test_submission_identity_is_deterministic_and_scoped_to_slack_event():
    import src.services.submission_delivery as delivery_service

    derive = getattr(delivery_service, "derive_submission_identity", None)
    assert callable(derive)

    first_request_id, first_identity = derive(_submission_body())
    retry_request_id, retry_identity = derive(_submission_body())
    assert retry_request_id == first_request_id
    assert retry_identity == first_identity

    other_team = _submission_body()
    other_team["team"] = {"id": "T999"}
    assert derive(other_team)[0] != first_request_id


def test_enqueue_submission_delivery_self_invokes_live_alias(monkeypatch):
    import src.services.submission_delivery as delivery_service

    enqueue = getattr(delivery_service, "enqueue_submission_delivery", None)
    assert callable(enqueue)
    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access")
    monkeypatch.delenv("SELF_INVOKE_QUALIFIER", raising=False)
    monkeypatch.setattr(delivery_service.boto3, "client", lambda _: lambda_client)

    enqueue("submission-request-1")

    invocation = lambda_client.invoke.call_args.kwargs
    assert invocation["FunctionName"] == "cloud-access"
    assert invocation["Qualifier"] == "live"
    assert invocation["InvocationType"] == "Event"
    assert json.loads(invocation["Payload"]) == {
        "action": "deliver_submission",
        "request_id": "submission-request-1",
    }


@pytest.mark.parametrize("request_id", [None, "", "   ", 123])
def test_enqueue_submission_delivery_rejects_invalid_request_id(request_id):
    import src.services.submission_delivery as delivery_service

    enqueue = getattr(delivery_service, "enqueue_submission_delivery", None)
    assert callable(enqueue)
    with pytest.raises(ValueError, match="request_id"):
        enqueue(request_id)


def test_enqueue_submission_delivery_requires_async_acceptance(monkeypatch):
    import src.services.submission_delivery as delivery_service

    enqueue = getattr(delivery_service, "enqueue_submission_delivery", None)
    assert callable(enqueue)
    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 200}
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access")
    monkeypatch.setattr(delivery_service.boto3, "client", lambda _: lambda_client)

    with pytest.raises(RuntimeError, match="not accepted"):
        enqueue("submission-request-1")


def test_internal_delivery_uses_shared_processor_and_lambda_request_owner(monkeypatch):
    import src.services.submission_delivery as delivery_service

    handle_event = getattr(delivery_service, "handle_submission_delivery_event", None)
    assert callable(handle_event)
    request = _stored_submission("submission-internal-delivery")
    process = MagicMock(return_value=request)
    monkeypatch.setattr(delivery_service, "process_submission_request", process)
    client = MagicMock()

    result = handle_event(
        {"action": "deliver_submission", "request_id": request.request_id},
        client,
        owner_id="lambda-request-1",
    )

    process.assert_called_once_with(
        client,
        request.request_id,
        owner_id="lambda-request-1",
    )
    assert result == {"statusCode": 200, "result": "delivered"}


def test_internal_delivery_missing_request_is_safe_noop(monkeypatch):
    import src.services.submission_delivery as delivery_service

    handle_event = getattr(delivery_service, "handle_submission_delivery_event", None)
    assert callable(handle_event)
    process = MagicMock(return_value=None)
    monkeypatch.setattr(delivery_service, "process_submission_request", process)

    result = handle_event(
        {"action": "deliver_submission", "request_id": "submission-missing"},
        MagicMock(),
        owner_id="lambda-request-1",
    )

    assert result == {"statusCode": 200, "result": "missing"}
    process.assert_called_once()


def test_internal_delivery_failure_propagates_for_aws_retry(monkeypatch):
    import src.services.submission_delivery as delivery_service

    handle_event = getattr(delivery_service, "handle_submission_delivery_event", None)
    assert callable(handle_event)
    failure = RuntimeError("Slack unavailable")
    monkeypatch.setattr(
        delivery_service,
        "process_submission_request",
        MagicMock(side_effect=failure),
    )

    with pytest.raises(RuntimeError) as raised:
        handle_event(
            {"action": "deliver_submission", "request_id": "submission-internal-failure"},
            MagicMock(),
            owner_id="lambda-request-1",
        )

    assert raised.value is failure


def test_submission_processor_transient_read_leaves_initializing(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    process = getattr(delivery_service, "process_submission_request", None)
    assert callable(process)
    provisional = _stored_provisional("processor-transient-read")
    dynamo_service.save_access_request(provisional)
    transient_error = RuntimeError("Dynamo account read unavailable")
    monkeypatch.setattr(
        delivery_service,
        "get_account",
        MagicMock(side_effect=transient_error),
    )
    client = MagicMock()

    with pytest.raises(RuntimeError) as raised:
        process(
            client,
            provisional.request_id,
            owner_id="processor-owner-1",
        )

    assert raised.value is transient_error
    stored = dynamo_service.get_access_request(provisional.request_id, consistent=True)
    assert stored.submission_delivery_status == "initializing"
    assert stored.status == "pending"
    client.chat_postMessage.assert_not_called()


def test_submission_processor_crash_after_initialize_resumes_ready_without_reinit(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    process = getattr(delivery_service, "process_submission_request", None)
    assert callable(process)
    provisional = _stored_provisional("processor-crash-after-initialize")
    dynamo_service.save_access_request(provisional)
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": True, "duration_hours": 1}],
    }
    get_account = MagicMock(return_value=account)
    get_config = MagicMock(
        side_effect=lambda key, *, consistent=False: {
            "approval_channel": "C12345678",
            "admin_users": ["U87654321"],
        }[key]
    )
    # This stub is an EXHAUSTIVE dict (a KeyError on anything unlisted). The
    # eligibility path this test drives no longer reads "policy_default" --
    # Task 3 rewired it onto the ordered-ruleset document (autouse
    # ``tests/conftest.py::_stub_role_policy_read`` seeds an open,
    # ruleless one), so only "auto_approve" remains here.
    auto_approve_config = MagicMock(
        side_effect=lambda key, *, consistent=False: {
            "auto_approve": False,
        }[key]
    )
    crash = RuntimeError("crashed immediately after initialization")
    deliver = MagicMock(side_effect=[crash, None])
    monkeypatch.setattr(delivery_service, "get_account", get_account)
    monkeypatch.setattr(delivery_service, "get_config_value", get_config)
    monkeypatch.setattr("src.core.config.get_config_value", auto_approve_config)
    monkeypatch.setattr(delivery_service, "deliver_submission_notifications", deliver)
    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": "user@company.com"}}}

    with pytest.raises(RuntimeError) as raised:
        process(client, provisional.request_id, owner_id="processor-owner-1")
    assert raised.value is crash
    ready = dynamo_service.get_access_request(provisional.request_id, consistent=True)
    assert ready.submission_delivery_status == "pending"
    assert ready.submission_message_kind == "approval"

    process(client, provisional.request_id, owner_id="processor-owner-2")

    get_account.assert_called_once()
    assert client.users_info.call_count == 1
    assert get_config.call_args_list == [
        call("approval_channel", consistent=True),
        call("admin_users", consistent=True),
    ]
    # The point of this assertion is that the RESUMED run does not re-do
    # initialization work -- it pins each config read happening exactly
    # ONCE, not which reads exist. Eligibility no longer reads a config key
    # at all (it reads the ordered-ruleset document instead), so only the
    # auto-approve read remains here.
    assert auto_approve_config.call_args_list == [
        call("auto_approve", consistent=True),
    ]
    assert deliver.call_count == 2


def test_submission_processor_deterministic_failure_delivers_durable_rejection(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    process = getattr(delivery_service, "process_submission_request", None)
    assert callable(process)
    provisional = _stored_provisional("processor-policy-rejection")
    dynamo_service.save_access_request(provisional)
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=None))
    client = MagicMock()

    delivered = process(
        client,
        provisional.request_id,
        owner_id="processor-owner-rejection",
    )

    assert delivered.status == "rejected"
    assert delivered.resolved_at is not None
    assert delivered.submission_message_kind == "rejection"
    assert delivered.submission_delivery_status == "delivered"
    client.chat_postMessage.assert_called_once()
    rejection_call = client.chat_postMessage.call_args
    assert rejection_call.kwargs["channel"] == provisional.slack_user_id
    assert "blocks" not in rejection_call.kwargs


@pytest.mark.parametrize(
    "case",
    [
        "missing-account",
        "account-id-mismatch",
        "provider-mismatch",
        "missing-policy",
        "duplicate-role",
        "invalid-time-limited",
        "invalid-duration",
        "permission-mismatch",
        "missing-account-name",
    ],
)
def test_submission_processor_policy_failures_become_durable_rejections(
    submission_table,
    monkeypatch,
    case,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    provisional = _stored_provisional(f"processor-policy-{case}")
    dynamo_service.save_access_request(provisional)
    valid_role = {
        "name": provisional.permission,
        "time_limited": True,
        "duration_hours": 1,
    }
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [valid_role],
    }
    if case == "missing-account":
        account = None
    elif case == "account-id-mismatch":
        account["account_id"] = "different-account"
    elif case == "provider-mismatch":
        account["cloud_provider"] = "alicloud"
    elif case == "missing-policy":
        account.pop("available_roles")
    elif case == "duplicate-role":
        account["available_roles"] = [valid_role, dict(valid_role)]
    elif case == "invalid-time-limited":
        account["available_roles"][0]["time_limited"] = "true"
    elif case == "invalid-duration":
        account["available_roles"][0]["duration_hours"] = 0
    elif case == "permission-mismatch":
        account["available_roles"][0]["name"] = "OtherPermission"
    elif case == "missing-account-name":
        account["account_name"] = ""
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    client = MagicMock()

    delivered = delivery_service.process_submission_request(
        client,
        provisional.request_id,
        owner_id="processor-policy-owner",
    )

    assert delivered.status == "rejected"
    assert delivered.submission_rejection_reason == "policy_validation_failed"
    assert delivered.submission_delivery_status == "delivered"
    client.users_info.assert_not_called()
    assert client.chat_postMessage.call_count == 1


class _FakeSlackResponse:
    """Stand-in for slack_sdk.web.SlackResponse.

    The real users_info() call returns a SlackResponse object, not a plain
    dict. It is NOT an instance of dict, but it exposes the payload via a
    `.data` dict attribute and delegates `.get`/`__getitem__` to that data,
    mirroring the real class's behavior closely enough for this test.
    """

    def __init__(self, data):
        self.data = data

    def get(self, key, default=None):
        return self.data.get(key, default)

    def __getitem__(self, key):
        return self.data[key]


def test_resolve_requester_email_reads_slack_response_data_attribute():
    import src.services.submission_delivery as delivery_service

    user_info = _FakeSlackResponse({"ok": True, "user": {"profile": {"email": "u@acme.example"}}})
    assert not isinstance(user_info, dict)
    client = MagicMock()
    client.users_info.return_value = user_info

    email = delivery_service._resolve_requester_email(client, "U12345")

    assert email == "u@acme.example"
    assert client.users_info.call_count == 1


@pytest.mark.parametrize(
    "user_info",
    [
        None,
        {},
        {"user": {}},
        {"user": {"profile": {}}},
        {"user": {"profile": {"email": "   "}}},
        {"user": {"profile": {"email": 123}}},
    ],
)
def test_submission_processor_missing_email_is_retryable_not_rejected(
    submission_table,
    monkeypatch,
    user_info,
):
    # A missing Slack profile email is treated as transient: the request stays
    # "initializing" (so redrive retries it) instead of being permanently
    # rejected with a misleading policy-flavored message. The email lookup is
    # retried in-process before giving up, and NO Slack message is sent.
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    provisional = _stored_provisional("processor-email-transient")
    dynamo_service.save_access_request(provisional)
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": False}],
    }
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    get_config = MagicMock()
    monkeypatch.setattr(delivery_service, "get_config_value", get_config)
    client = MagicMock()
    client.users_info.return_value = user_info

    with pytest.raises(delivery_service._SubmissionInitializationTransient) as raised:
        delivery_service.process_submission_request(
            client,
            provisional.request_id,
            owner_id="processor-email-owner",
        )
    assert raised.value.reason_code == "profile_email_unavailable"

    stored = dynamo_service.get_access_request(provisional.request_id, consistent=True)
    assert stored.submission_delivery_status == "initializing"
    assert stored.status != "rejected"
    assert stored.submission_rejection_reason is None
    # Lookup retried the configured number of times; no delivery config read,
    # no Slack message posted.
    assert client.users_info.call_count == delivery_service.SUBMISSION_EMAIL_LOOKUP_ATTEMPTS
    get_config.assert_not_called()
    client.chat_postMessage.assert_not_called()


def test_submission_processor_email_lookup_recovers_on_retry(
    submission_table,
    monkeypatch,
):
    # A transient empty response followed by a good one resolves without failing.
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    provisional = _stored_provisional("processor-email-recovers")
    dynamo_service.save_access_request(provisional)
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": False}],
    }
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    monkeypatch.setattr(
        delivery_service,
        "get_config_value",
        MagicMock(
            side_effect=lambda key, *, consistent=False: {
                "approval_channel": "C12345678",
                "admin_users": ["U87654321"],
            }[key]
        ),
    )
    monkeypatch.setattr(
        "src.core.config.get_config_value",
        MagicMock(side_effect=lambda key, *, consistent=False: {"auto_approve": False}[key]),
    )
    deliver = MagicMock(side_effect=lambda client, request, **kwargs: request)
    monkeypatch.setattr(delivery_service, "deliver_submission_notifications", deliver)
    client = MagicMock()
    client.users_info.side_effect = [
        {"user": {"profile": {}}},  # transient miss
        {"user": {"profile": {"email": "user@company.com"}}},  # recovers
    ]

    delivery_service.process_submission_request(
        client,
        provisional.request_id,
        owner_id="processor-email-recover-owner",
    )

    assert client.users_info.call_count == 2
    ready = dynamo_service.get_access_request(provisional.request_id, consistent=True)
    assert ready.user_email == "user@company.com"
    assert ready.submission_delivery_status in ("pending", "delivering", "delivered")


def test_submission_processor_invalid_delivery_config_becomes_durable_rejection(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    provisional = _stored_provisional("processor-config-rejection")
    dynamo_service.save_access_request(provisional)
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": False}],
    }
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    monkeypatch.setattr(
        delivery_service,
        "get_config_value",
        MagicMock(
            side_effect=lambda key, *, consistent=False: {
                "approval_channel": "invalid-channel",
                "admin_users": [],
            }[key]
        ),
    )
    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": "user@company.com"}}}

    delivered = delivery_service.process_submission_request(
        client,
        provisional.request_id,
        owner_id="processor-config-owner",
    )

    assert delivered.status == "rejected"
    assert delivered.submission_rejection_reason == "delivery_config_invalid"
    assert client.chat_postMessage.call_count == 1


def test_submission_processor_ready_legacy_duplicate_skips_initialization(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    process = getattr(delivery_service, "process_submission_request", None)
    assert callable(process)
    ready = _stored_submission("processor-ready-legacy")
    assert ready.submission_message_kind is None
    dynamo_service.save_access_request(ready)
    get_account = MagicMock()
    get_config = MagicMock()
    deliver = MagicMock(return_value=ready)
    monkeypatch.setattr(delivery_service, "get_account", get_account)
    monkeypatch.setattr(delivery_service, "get_config_value", get_config)
    monkeypatch.setattr(delivery_service, "deliver_submission_notifications", deliver)
    client = MagicMock()

    result = process(client, ready.request_id, owner_id="processor-owner-ready")

    assert result.request_id == ready.request_id
    get_account.assert_not_called()
    get_config.assert_not_called()
    client.users_info.assert_not_called()
    delivered_request = deliver.call_args.args[1]
    assert delivered_request.request_id == ready.request_id


def test_redrive_enqueues_every_candidate_and_reports_count(monkeypatch):
    import src.services.submission_delivery as delivery_service

    redrive = getattr(delivery_service, "redrive_submission_deliveries", None)
    assert callable(redrive)
    pending_request = _stored_submission("redrive-pending")
    delivering_request = _stored_submission("redrive-delivering")
    delivering_request.submission_delivery_status = "delivering"
    initializing_request = _stored_provisional("redrive-initializing")
    cursors = {
        "pending": {
            "request_id": "pending-before",
            "submission_delivery_status": "pending",
        },
        "delivering": {
            "request_id": "delivering-before",
            "submission_delivery_status": "delivering",
        },
        "initializing": {
            "request_id": "initializing-before",
            "submission_delivery_status": "initializing",
        },
    }
    next_cursors = {
        "pending": {
            "request_id": "pending-after",
            "submission_delivery_status": "pending",
        },
        "delivering": {
            "request_id": "delivering-after",
            "submission_delivery_status": "delivering",
        },
        "initializing": {
            "request_id": "initializing-after",
            "submission_delivery_status": "initializing",
        },
    }
    load_cursor = MagicMock(side_effect=lambda status: cursors[status])

    def list_candidates(*, delivery_status, lease_seconds, start_key):
        assert lease_seconds == delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS
        assert start_key == cursors[delivery_status]
        requests = {
            "pending": [pending_request],
            "delivering": [delivering_request],
            "initializing": [initializing_request],
        }
        return requests[delivery_status], next_cursors[delivery_status]

    enqueue = MagicMock()
    save_cursor = MagicMock()
    monkeypatch.setattr(
        delivery_service,
        "get_submission_redrive_cursor",
        load_cursor,
    )
    monkeypatch.setattr(
        delivery_service,
        "list_submission_requests_for_redrive",
        list_candidates,
    )
    monkeypatch.setattr(delivery_service, "enqueue_submission_delivery", enqueue)
    monkeypatch.setattr(
        delivery_service,
        "save_submission_redrive_cursor",
        save_cursor,
    )

    result = redrive()

    assert result == {"statusCode": 200, "result": "redriven", "queued": 3}
    assert [call.args[0] for call in enqueue.call_args_list] == [
        "redrive-pending",
        "redrive-delivering",
        "redrive-initializing",
    ]
    assert load_cursor.call_args_list == [
        call("pending"),
        call("delivering"),
        call("initializing"),
    ]
    assert save_cursor.call_args_list == [
        call("pending", next_cursors["pending"]),
        call("delivering", next_cursors["delivering"]),
        call("initializing", next_cursors["initializing"]),
    ]


def test_redrive_aggregates_enqueue_failures_after_attempting_all(monkeypatch):
    import src.services.submission_delivery as delivery_service

    redrive = getattr(delivery_service, "redrive_submission_deliveries", None)
    assert callable(redrive)
    pending_requests = [
        _stored_submission("redrive-1"),
        _stored_submission("redrive-2"),
    ]
    delivering_request = _stored_submission("redrive-3")
    delivering_request.submission_delivery_status = "delivering"
    initializing_request = _stored_provisional("redrive-4")
    attempted = []
    cursors = {
        "pending": None,
        "delivering": None,
        "initializing": None,
    }
    next_cursors = {
        "pending": {
            "request_id": "pending-after",
            "submission_delivery_status": "pending",
        },
        "delivering": {
            "request_id": "delivering-after",
            "submission_delivery_status": "delivering",
        },
        "initializing": {
            "request_id": "initializing-after",
            "submission_delivery_status": "initializing",
        },
    }
    save_cursor = MagicMock()

    def enqueue(request_id):
        attempted.append(request_id)
        if request_id == "redrive-2":
            raise RuntimeError("Lambda enqueue unavailable")

    monkeypatch.setattr(
        delivery_service,
        "list_submission_requests_for_redrive",
        MagicMock(
            side_effect=lambda *, delivery_status, lease_seconds, start_key: (
                pending_requests
                if delivery_status == "pending"
                else ([delivering_request] if delivery_status == "delivering" else [initializing_request]),
                next_cursors[delivery_status],
            )
        ),
    )
    monkeypatch.setattr(
        delivery_service,
        "get_submission_redrive_cursor",
        MagicMock(side_effect=lambda status: cursors[status]),
    )
    monkeypatch.setattr(
        delivery_service,
        "save_submission_redrive_cursor",
        save_cursor,
    )
    monkeypatch.setattr(delivery_service, "enqueue_submission_delivery", enqueue)

    with pytest.raises(RuntimeError, match="1 submission delivery"):
        redrive()

    assert attempted == ["redrive-1", "redrive-2", "redrive-3", "redrive-4"]
    assert save_cursor.call_args_list == [
        call("pending", next_cursors["pending"]),
        call("delivering", next_cursors["delivering"]),
        call("initializing", next_cursors["initializing"]),
    ]


def test_redrive_failed_item_is_revisited_after_cursor_wrap(monkeypatch):
    import src.services.submission_delivery as delivery_service

    pending_cursor = {
        "request_id": "pending-page-1",
        "submission_delivery_status": "pending",
    }
    stored_cursors = {"pending": None, "delivering": None, "initializing": None}
    attempted = []

    def load_cursor(delivery_status):
        return stored_cursors[delivery_status]

    def save_cursor(delivery_status, cursor):
        stored_cursors[delivery_status] = cursor

    def list_candidates(*, delivery_status, lease_seconds, start_key):
        assert lease_seconds == delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS
        if delivery_status != "pending":
            return [], None
        if start_key is None:
            return [
                _stored_submission("redrive-poison"),
                _stored_submission("redrive-later-1"),
            ], pending_cursor
        assert start_key == pending_cursor
        return [_stored_submission("redrive-later-2")], None

    def enqueue(request_id):
        attempted.append(request_id)
        if request_id == "redrive-poison":
            raise RuntimeError("poison submission")

    monkeypatch.setattr(
        delivery_service,
        "get_submission_redrive_cursor",
        load_cursor,
    )
    monkeypatch.setattr(
        delivery_service,
        "save_submission_redrive_cursor",
        save_cursor,
    )
    monkeypatch.setattr(
        delivery_service,
        "list_submission_requests_for_redrive",
        list_candidates,
    )
    monkeypatch.setattr(delivery_service, "enqueue_submission_delivery", enqueue)

    with pytest.raises(RuntimeError, match="1 submission delivery"):
        delivery_service.redrive_submission_deliveries()
    assert stored_cursors["pending"] == pending_cursor

    assert delivery_service.redrive_submission_deliveries() == {
        "statusCode": 200,
        "result": "redriven",
        "queued": 1,
    }
    assert stored_cursors["pending"] is None

    with pytest.raises(RuntimeError, match="1 submission delivery"):
        delivery_service.redrive_submission_deliveries()

    assert attempted == [
        "redrive-poison",
        "redrive-later-1",
        "redrive-later-2",
        "redrive-poison",
        "redrive-later-1",
    ]


@pytest.mark.parametrize(
    "body",
    [
        _submission_body(view_id=None),
        _submission_body(view_id=""),
        {**_submission_body(), "api_app_id": None},
        {**_submission_body(), "team": None, "enterprise": None},
    ],
)
def test_submission_identity_rejects_missing_stable_slack_identity(body):
    from src.services.submission_delivery import derive_submission_identity

    with pytest.raises(ValueError, match="identity"):
        derive_submission_identity(body)


def test_partial_delivery_resumes_and_reuses_client_message_ids(submission_table):
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import deliver_submission_notifications

    request = _stored_submission()
    dynamo_service.save_access_request(request)
    first_client = MagicMock()
    failure = RuntimeError("Slack failed after the first destination")
    first_client.chat_postMessage.side_effect = [None, failure]

    with pytest.raises(RuntimeError) as raised:
        deliver_submission_notifications(
            first_client,
            request,
            owner_id="owner-1",
        )
    assert raised.value is failure
    assert first_client.chat_postMessage.call_count == 2
    first_channel_call, failed_admin_call = first_client.chat_postMessage.call_args_list

    partial = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert partial.submission_delivery_status == "pending"
    assert partial.submission_delivered_destinations == ["approval:C12345678"]

    retry_client = MagicMock()
    deliver_submission_notifications(
        retry_client,
        partial,
        owner_id="owner-2",
    )

    assert retry_client.chat_postMessage.call_count == 2
    retry_admin_call, requester_call = retry_client.chat_postMessage.call_args_list
    assert retry_admin_call.kwargs["channel"] == "U87654321"
    assert retry_admin_call.kwargs["client_msg_id"] == failed_admin_call.kwargs["client_msg_id"]
    assert requester_call.kwargs["channel"] == "U12345"
    assert first_channel_call.kwargs["client_msg_id"] != requester_call.kwargs["client_msg_id"]

    delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert delivered.submission_delivery_status == "delivered"

    completed_client = MagicMock()
    deliver_submission_notifications(
        completed_client,
        delivered,
        owner_id="owner-3",
    )
    completed_client.chat_postMessage.assert_not_called()


def test_rejection_delivery_retries_same_requester_message_without_admin_approval(
    submission_table,
):
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import deliver_submission_notifications

    request = _stored_rejection()
    dynamo_service.save_access_request(request)
    transient_error = RuntimeError("Slack temporarily unavailable")
    first_client = MagicMock()
    first_client.chat_postMessage.side_effect = transient_error

    with pytest.raises(RuntimeError) as raised:
        deliver_submission_notifications(
            first_client,
            request,
            owner_id="rejection-owner-1",
        )
    assert raised.value is transient_error
    first_call = first_client.chat_postMessage.call_args
    assert first_call.kwargs["channel"] == "U12345"
    assert "blocks" not in first_call.kwargs

    partial = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert partial.status == "rejected"
    assert partial.submission_delivery_status == "pending"
    assert partial.submission_delivered_destinations == []

    retry_client = MagicMock()
    deliver_submission_notifications(
        retry_client,
        partial,
        owner_id="rejection-owner-2",
    )

    retry_call = retry_client.chat_postMessage.call_args
    assert retry_call.kwargs["channel"] == "U12345"
    assert retry_call.kwargs["client_msg_id"] == first_call.kwargs["client_msg_id"]
    assert "blocks" not in retry_call.kwargs
    delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert delivered.status == "rejected"
    assert delivered.submission_delivery_status == "delivered"


def test_fresh_concurrent_delivery_is_not_run_twice(submission_table):
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import (
        SubmissionDeliveryInProgress,
        deliver_submission_notifications,
    )

    request = _stored_submission("submission-concurrent")
    dynamo_service.save_access_request(request)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-active",
            lease_seconds=60,
        )
        is True
    )

    client = MagicMock()
    with pytest.raises(SubmissionDeliveryInProgress):
        deliver_submission_notifications(client, request, owner_id="owner-other")
    client.chat_postMessage.assert_not_called()


def test_stale_delivery_worker_is_reclaimed(submission_table, monkeypatch):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    request = _stored_submission("submission-stale")
    dynamo_service.save_access_request(request)
    started = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: started)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-dead",
            lease_seconds=delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS,
        )
        is True
    )
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: started + timedelta(seconds=delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS + 1),
    )

    client = MagicMock()
    delivery_service.deliver_submission_notifications(
        client,
        request,
        owner_id="owner-recovery",
    )

    assert client.chat_postMessage.call_count == 3
    delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert delivered.submission_delivery_status == "delivered"


def test_reclaimed_active_worker_stops_before_sending_next_destination(
    submission_table,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    import src.services.submission_delivery as delivery_service

    request = _stored_submission("submission-active-reclaimed")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    current_time = {"value": first_claim}
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: current_time["value"],
    )
    real_mark = delivery_service.mark_submission_destination_delivered

    def mark_then_reclaim(request_id, *, owner_id, destination):
        marked = real_mark(
            request_id,
            owner_id=owner_id,
            destination=destination,
        )
        current_time["value"] = first_claim + timedelta(seconds=delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS + 1)
        assert (
            dynamo_service.claim_submission_delivery(
                request_id,
                owner_id="owner-replacement",
                lease_seconds=delivery_service.SUBMISSION_DELIVERY_LEASE_SECONDS,
            )
            is True
        )
        return marked

    monkeypatch.setattr(
        delivery_service,
        "mark_submission_destination_delivered",
        mark_then_reclaim,
    )
    client = MagicMock()

    with pytest.raises(delivery_service.SubmissionDeliveryLeaseLost):
        delivery_service.deliver_submission_notifications(
            client,
            request,
            owner_id="owner-stale",
        )

    assert client.chat_postMessage.call_count == 1
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_owner == "owner-replacement"
    assert stored.submission_delivered_destinations == ["approval:C12345678"]


def _stored_auto_approved(request_id="submission-auto-1"):
    request = _stored_submission(request_id)
    request.submission_message_kind = "auto_approved"
    return request


def test_auto_approved_delivery_posts_channel_notice_and_skips_admin_dms(
    submission_table,
):
    import src.services.dynamo as dynamo_service
    from src.services.submission_delivery import deliver_submission_notifications

    request = _stored_auto_approved()
    dynamo_service.save_access_request(request)
    client = MagicMock()

    deliver_submission_notifications(client, request, owner_id="owner-auto")

    # Channel audit notice + requester confirmation only; no admin DM fan-out.
    assert client.chat_postMessage.call_count == 2
    channel_call, requester_call = client.chat_postMessage.call_args_list
    assert channel_call.kwargs["channel"] == "C12345678"
    # Buttonless: the auto-approved notice carries blocks but no action buttons.
    channel_blocks = channel_call.kwargs["blocks"]
    assert not any(block.get("type") == "actions" for block in channel_blocks)
    assert requester_call.kwargs["channel"] == "U12345"

    delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert delivered.submission_delivery_status == "delivered"
    assert delivered.submission_delivered_destinations == [
        "auto_approved:C12345678",
        "requester:U12345",
    ]


def test_resolve_snapshot_marks_auto_approved_when_toggle_enabled(
    submission_table,
    monkeypatch,
):
    import src.services.submission_delivery as delivery_service

    provisional = _stored_provisional("processor-auto-approve")
    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": True, "duration_hours": 1}],
    }
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    monkeypatch.setattr(
        delivery_service,
        "get_config_value",
        MagicMock(
            side_effect=lambda key, *, consistent=False: {
                "approval_channel": "C12345678",
                "admin_users": ["U87654321"],
            }[key]
        ),
    )
    monkeypatch.setattr(
        "src.core.config.get_config_value",
        MagicMock(side_effect=lambda key, *, consistent=False: {"auto_approve": True}[key]),
    )
    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": "user@company.com"}}}

    snapshot = delivery_service._resolve_submission_snapshot(client, provisional)
    assert snapshot["message_kind"] == "auto_approved"


# --- Task 9: the eligibility enforcement call site in the lazy seam ---------
#
# _resolve_submission_snapshot is the seam EVERY entry path traverses, and the
# only place the Slack path has a `user_email` at all (build_provisional
# hardcodes user_email=""). It is therefore the second of the two enforcement
# call sites for core.policies.check_eligibility.


def _snapshot_env(monkeypatch, provisional, *, auto_approve=False):
    """Wire a snapshot resolution whose only remaining variable is eligibility."""
    import src.services.submission_delivery as delivery_service

    account = {
        "account_id": provisional.account_id,
        "account_name": "Production-Main",
        "cloud_provider": provisional.cloud_provider,
        "available_roles": [{"name": provisional.permission, "time_limited": True, "duration_hours": 1}],
    }
    monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
    monkeypatch.setattr(
        delivery_service,
        "get_config_value",
        MagicMock(
            side_effect=lambda key, *, consistent=False: {
                "approval_channel": "C12345678",
                "admin_users": ["U87654321"],
            }[key]
        ),
    )
    monkeypatch.setattr(
        "src.core.config.get_config_value",
        MagicMock(side_effect=lambda key, *, consistent=False: {"auto_approve": auto_approve}[key]),
    )
    # No explicit ruleset installed here == the autouse
    # tests/conftest.py::_stub_role_policy_read fixture's open, ruleless
    # default -- the platform default.
    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": "user@company.com"}}}
    return client


class TestSnapshotChecksEligibility:
    def test_an_ineligible_requester_rejects_terminally(self, monkeypatch):
        """TERMINAL, not transient: losing eligibility is a durable IdP-driven
        fact and a redrive would retry it forever."""
        import src.services.submission_delivery as delivery_service
        from src.core.errors import PolicyViolation

        provisional = _stored_provisional("snapshot-eligibility-denied")
        client = _snapshot_env(monkeypatch, provisional)
        monkeypatch.setattr(
            delivery_service,
            "check_eligibility",
            MagicMock(side_effect=PolicyViolation("nope")),
        )

        with pytest.raises(delivery_service._SubmissionInitializationRejected) as raised:
            delivery_service._resolve_submission_snapshot(client, provisional)
        assert raised.value.reason_code == "eligibility_denied"
        # Explicitly NOT the retryable class -- the two are siblings, so an
        # isinstance check is the only thing that pins terminality.
        assert not isinstance(raised.value, delivery_service._SubmissionInitializationTransient)

    def test_a_transient_email_failure_stays_transient(self, monkeypatch):
        """Ordering fence. If the eligibility check ran BEFORE the email was
        resolved it would see user_email="" -> no ScimUser row -> fail-closed
        DENY -> a TERMINAL rejection of a request that should have been
        retried. Fail-closed in the wrong direction."""
        import src.services.submission_delivery as delivery_service

        provisional = _stored_provisional("snapshot-email-transient")
        client = _snapshot_env(monkeypatch, provisional)
        monkeypatch.setattr(
            delivery_service,
            "_resolve_requester_email",
            MagicMock(return_value=None),
        )
        # A ruleset that denies everyone: the real check_eligibility must
        # never be consulted with an empty email.
        monkeypatch.setattr(
            "src.core.policies.get_ruleset",
            MagicMock(
                return_value={
                    "policy_id": "ruleset",
                    "version": 1,
                    "default_action": "deny",
                    "rules": [],
                }
            ),
        )

        with pytest.raises(delivery_service._SubmissionInitializationTransient) as raised:
            delivery_service._resolve_submission_snapshot(client, provisional)
        assert raised.value.reason_code == "profile_email_unavailable"

    def test_the_check_runs_after_the_email_is_resolved(self, monkeypatch):
        import src.services.submission_delivery as delivery_service

        provisional = _stored_provisional("snapshot-eligibility-order")
        client = _snapshot_env(monkeypatch, provisional)
        order = []
        monkeypatch.setattr(
            delivery_service,
            "_resolve_requester_email",
            MagicMock(side_effect=lambda *a, **k: order.append("email") or "user@company.com"),
        )
        monkeypatch.setattr(
            delivery_service,
            "check_eligibility",
            MagicMock(side_effect=lambda *a, **k: order.append("eligibility")),
        )

        delivery_service._resolve_submission_snapshot(client, provisional)
        assert order == ["email", "eligibility"]

    def test_the_check_runs_with_the_resolved_email_and_request_coordinates(self, monkeypatch):
        import src.services.submission_delivery as delivery_service

        provisional = _stored_provisional("snapshot-eligibility-args")
        client = _snapshot_env(monkeypatch, provisional)
        check = MagicMock()
        monkeypatch.setattr(delivery_service, "check_eligibility", check)

        delivery_service._resolve_submission_snapshot(client, provisional)
        assert check.call_args.args == (
            "user@company.com",
            provisional.cloud_provider,
            provisional.account_id,
            provisional.permission,
        )

    def test_the_denial_is_audited_through_the_real_emit(self, monkeypatch):
        """audit.ACTIONS is a closed frozenset and emit returns None for an
        unknown action, so only patching the STORAGE seam proves the row lands."""
        import src.services.submission_delivery as delivery_service
        from src.core.errors import PolicyViolation

        provisional = _stored_provisional("snapshot-eligibility-audit")
        client = _snapshot_env(monkeypatch, provisional)
        monkeypatch.setattr(
            delivery_service,
            "check_eligibility",
            MagicMock(side_effect=PolicyViolation("nope")),
        )
        put_event = MagicMock()
        monkeypatch.setattr("src.core.audit.put_audit_event", put_event)

        with pytest.raises(delivery_service._SubmissionInitializationRejected):
            delivery_service._resolve_submission_snapshot(client, provisional)

        put_event.assert_called_once()
        item = put_event.call_args.args[0]
        assert item["action"] == "request.eligibility_denied"
        assert item["actor"] == "user@company.com"
        assert item["actor_type"] == "user"
        assert item["request_id"] == provisional.request_id

    def test_an_open_policy_still_permits(self, monkeypatch):
        """Regression fence for the open default, with the REAL
        check_eligibility -- only the ruleset document is the autouse
        ``tests/conftest.py::_stub_role_policy_read`` fixture's open,
        ruleless default, and nothing here overrides it."""
        import src.services.submission_delivery as delivery_service

        provisional = _stored_provisional("snapshot-eligibility-open")
        client = _snapshot_env(monkeypatch, provisional)

        snapshot = delivery_service._resolve_submission_snapshot(client, provisional)
        assert snapshot["user_email"] == "user@company.com"
        assert snapshot["message_kind"] == "approval"


def test_the_rejection_dm_carries_the_stored_reason_code(monkeypatch):
    """The user-facing copy is reason-specific, so the stored reason code must
    actually reach send_submission_rejection -- otherwise an eligibility denial
    renders the misleading policy-flavored default."""
    import src.services.submission_delivery as delivery_service

    request = _stored_rejection("rejection-reason-passthrough")
    request.submission_rejection_reason = "eligibility_denied"
    sent = MagicMock()
    monkeypatch.setattr(delivery_service.notifications, "send_submission_rejection", sent)
    client = MagicMock()

    delivery_service._send_destination(
        client,
        request,
        destination_key="requester",
        destination_kind="rejection",
        channel=request.slack_user_id,
    )
    assert sent.call_args.kwargs["reason_code"] == "eligibility_denied"
