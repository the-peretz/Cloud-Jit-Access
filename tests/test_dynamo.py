import boto3
import pytest
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError
from moto import mock_aws
from src.config import get_table_name
from src.models.request import AccessRequest


@pytest.fixture
def dynamodb():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-accounts",
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "account_id", "AttributeType": "S"},
                {"AttributeName": "cloud_provider", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "cloud_provider-index",
                    "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName="CloudAccess-DeprovisionMarkers",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName="test-access-requests",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {
                    "AttributeName": "submission_delivery_status",
                    "AttributeType": "S",
                },
                {"AttributeName": "created_at", "AttributeType": "S"},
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
                {
                    "IndexName": "by_status",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        # The policy table, keyed exactly as src/services/dynamo.py's
        # `_role_policy_item` family reads and writes it: a single `policy_id`
        # HASH, no GSI. Named via get_table_name("role_policies") rather than a
        # literal so the fixture cannot drift from src/config.py's TABLE_MAP.
        client.create_table(
            TableName=get_table_name("role_policies"),
            KeySchema=[{"AttributeName": "policy_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "policy_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName="test-config",
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName="test-audit-log",
            KeySchema=[
                {"AttributeName": "date", "KeyType": "HASH"},
                {"AttributeName": "timestamp", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "date", "AttributeType": "S"},
                {"AttributeName": "timestamp", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        res = boto3.resource("dynamodb", region_name="us-east-1")
        res.Table("test-accounts").put_item(
            Item={
                "account_id": "100012345678",
                "account_name": "Production-Main",
                "cloud_provider": "tencent",
                "environment": "production",
                "available_roles": ["AdminPermissions"],
                "approval_required": True,
                "created_at": "2026-03-07T00:00:00Z",
            }
        )
        res.Table("test-accounts").put_item(
            Item={
                "account_id": "100087654321",
                "account_name": "Dev-Sandbox",
                "cloud_provider": "tencent",
                "environment": "dev",
                "available_roles": ["AdminPermissions"],
                "approval_required": False,
                "created_at": "2026-03-07T00:00:00Z",
            }
        )
        res.Table("test-config").put_item(Item={"config_key": "admin_users", "config_value": '["U99999"]'})
        res.Table("test-config").put_item(Item={"config_key": "approval_channel", "config_value": '"C12345CHANNEL"'})
        yield


def test_get_accounts_by_provider(dynamodb):
    from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

    reset_dynamodb()
    accounts = get_accounts_by_provider("tencent")
    assert len(accounts) == 2
    names = [a["account_name"] for a in accounts]
    assert "Production-Main" in names
    assert "Dev-Sandbox" in names


def test_get_accounts_by_provider_with_search(dynamodb):
    from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

    reset_dynamodb()
    accounts = get_accounts_by_provider("tencent", search="Prod")
    assert len(accounts) == 1
    assert accounts[0]["account_name"] == "Production-Main"


def test_get_accounts_by_provider_typed_search_skips_poison_account_names(dynamodb):
    from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

    table = boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
    table.put_item(Item={"account_id": "poison-missing", "cloud_provider": "tencent"})
    table.put_item(
        Item={
            "account_id": "poison-number",
            "account_name": 123,
            "cloud_provider": "tencent",
        }
    )
    reset_dynamodb()

    accounts = get_accounts_by_provider("tencent", search="Prod")

    assert [account["account_id"] for account in accounts] == ["100012345678"]


def test_get_accounts_by_provider_empty_search_tolerates_poison_account_names(dynamodb):
    from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

    table = boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
    table.put_item(Item={"account_id": "poison-missing", "cloud_provider": "tencent"})
    table.put_item(
        Item={
            "account_id": "poison-number",
            "account_name": 123,
            "cloud_provider": "tencent",
        }
    )
    reset_dynamodb()

    accounts = get_accounts_by_provider("tencent", search="")

    assert {account["account_id"] for account in accounts} == {
        "100012345678",
        "100087654321",
        "poison-missing",
        "poison-number",
    }


class TestAccountSearchById:
    def test_search_matches_account_id_substring(self, dynamodb):
        from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

        reset_dynamodb()
        accounts = get_accounts_by_provider("tencent", search="12345678")
        assert [a["account_id"] for a in accounts] == ["100012345678"]

    def test_search_still_matches_name(self, dynamodb):
        from src.services.dynamo import get_accounts_by_provider, reset_dynamodb

        reset_dynamodb()
        accounts = get_accounts_by_provider("tencent", search="prod")
        assert len(accounts) == 1
        assert accounts[0]["account_name"] == "Production-Main"


def test_get_account(dynamodb):
    from src.services.dynamo import get_account, reset_dynamodb

    reset_dynamodb()
    account = get_account("100012345678")
    assert account["account_name"] == "Production-Main"
    assert account["approval_required"] is True


def test_get_account_not_found(dynamodb):
    from src.services.dynamo import get_account, reset_dynamodb

    reset_dynamodb()
    assert get_account("nonexistent") is None


def test_save_and_get_access_request(dynamodb):
    from src.services.dynamo import save_access_request, get_access_request, reset_dynamodb

    reset_dynamodb()
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(req)
    retrieved = get_access_request(req.request_id)
    assert retrieved is not None
    assert retrieved.user_email == "user@company.com"
    assert retrieved.status == "pending"


def _make_submission_request(request_id="submission-request-1"):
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


def _make_provisional_submission(request_id="provisional-request-1"):
    request = _make_submission_request(request_id)
    request.user_email = ""
    request.submission_account_name = None
    request.submission_approval_channel = None
    request.submission_admin_user_ids = None
    request.submission_delivery_status = "initializing"
    return request


def _patch_submission_update_error(
    monkeypatch,
    dynamo_service,
    error,
    *,
    commit,
):
    real_dynamodb = dynamo_service._get_dynamodb()
    real_table = real_dynamodb.Table("test-access-requests")

    class FailingTable:
        def update_item(self, **kwargs):
            if commit:
                real_table.update_item(**kwargs)
            raise error

        def get_item(self, **kwargs):
            return real_table.get_item(**kwargs)

    class FailingDynamoDB:
        def Table(self, table_name):
            if table_name == "test-access-requests":
                return FailingTable()
            return real_dynamodb.Table(table_name)

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", FailingDynamoDB)


def test_create_or_get_submission_request_is_conditional_and_payload_fenced(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    create_or_get = getattr(dynamo_service, "create_or_get_submission_request", None)
    assert callable(create_or_get)

    expected = _make_submission_request()
    stored, created = create_or_get(expected)
    assert created is True
    assert stored.request_id == expected.request_id

    duplicate = _make_submission_request()
    duplicate.user_email = "changed-profile-email@company.com"
    duplicate.submission_account_name = "Renamed-After-Submission"
    duplicate.submission_approval_channel = "C-NEW"
    duplicate.submission_admin_user_ids = ["U-NEW"]
    stored, created = create_or_get(duplicate)
    assert created is False
    assert stored.user_email == "user@company.com"
    assert stored.submission_account_name == "Production-Main"
    assert stored.submission_approval_channel == "C12345678"

    mismatch = _make_submission_request()
    mismatch.justification = "Different signed payload"
    with pytest.raises(ValueError, match="payload"):
        create_or_get(mismatch)


def test_create_submission_reconciles_put_committed_then_error(dynamodb, monkeypatch):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-ambiguous-put")
    real_dynamodb = dynamo_service._get_dynamodb()
    real_table = real_dynamodb.Table("test-access-requests")
    ambiguous_error = RuntimeError("connection dropped after commit")

    class AmbiguousTable:
        def put_item(self, **kwargs):
            real_table.put_item(**kwargs)
            raise ambiguous_error

        def get_item(self, **kwargs):
            return real_table.get_item(**kwargs)

    class AmbiguousDynamoDB:
        def Table(self, table_name):
            if table_name == "test-access-requests":
                return AmbiguousTable()
            return real_dynamodb.Table(table_name)

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", AmbiguousDynamoDB)

    stored, created = dynamo_service.create_or_get_submission_request(request)
    assert created is False
    assert stored.request_id == request.request_id


def test_initialize_provisional_submission_is_exact_fenced_and_idempotent(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    provisional = _make_provisional_submission()
    dynamo_service.save_access_request(provisional)

    initialized = dynamo_service.initialize_submission_request(
        provisional,
        user_email="user@company.com",
        account_name="Production-Main",
        approval_channel="C12345678",
        admin_user_ids=["U87654321"],
    )

    assert initialized.user_email == "user@company.com"
    assert initialized.status == "pending"
    assert initialized.submission_account_name == "Production-Main"
    assert initialized.submission_approval_channel == "C12345678"
    assert initialized.submission_admin_user_ids == ["U87654321"]
    assert initialized.submission_message_kind == "approval"
    assert initialized.submission_requester_target == "U12345"
    assert initialized.submission_delivery_status == "pending"

    duplicate = dynamo_service.initialize_submission_request(
        provisional,
        user_email="changed-after-ready@company.com",
        account_name="Changed-After-Ready",
        approval_channel="C99999999",
        admin_user_ids=[],
    )
    assert duplicate.user_email == "user@company.com"
    assert duplicate.submission_account_name == "Production-Main"

    mismatched = _make_provisional_submission(provisional.request_id)
    mismatched.justification = "different signed payload"
    with pytest.raises(ValueError, match="immutable"):
        dynamo_service.initialize_submission_request(
            mismatched,
            user_email="user@company.com",
            account_name="Production-Main",
            approval_channel="C12345678",
            admin_user_ids=[],
        )


def test_initialize_provisional_exactly_fences_and_preserves_business_status(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    provisional = _make_provisional_submission("provisional-processing")
    provisional.status = "processing"
    dynamo_service.save_access_request(provisional)

    initialized = dynamo_service.initialize_submission_request(
        provisional,
        user_email="user@company.com",
        account_name="Production-Main",
        approval_channel="C12345678",
        admin_user_ids=[],
    )

    assert initialized.status == "processing"
    assert initialized.submission_delivery_status == "pending"


def test_initialize_provisional_reconciles_update_committed_then_error(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    provisional = _make_provisional_submission("provisional-ambiguous-initialize")
    dynamo_service.save_access_request(provisional)
    ambiguous_error = RuntimeError("connection dropped after initialize commit")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        ambiguous_error,
        commit=True,
    )

    initialized = dynamo_service.initialize_submission_request(
        provisional,
        user_email="user@company.com",
        account_name="Production-Main",
        approval_channel="C12345678",
        admin_user_ids=["U87654321"],
    )

    assert initialized.submission_delivery_status == "pending"
    assert initialized.submission_message_kind == "approval"


def test_reject_provisional_submission_persists_requester_only_outbox(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    now = datetime(2026, 7, 13, 14, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: now)
    provisional = _make_provisional_submission("provisional-rejected")
    dynamo_service.save_access_request(provisional)

    rejected = dynamo_service.reject_submission_request(
        provisional,
        reason_code="profile_email_unavailable",
    )

    assert rejected.status == "rejected"
    assert rejected.resolved_at == now.isoformat()
    assert rejected.status_updated_at == now.isoformat()
    assert rejected.user_email == ""
    assert rejected.submission_message_kind == "rejection"
    assert rejected.submission_requester_target == "U12345"
    assert rejected.submission_rejection_reason == "profile_email_unavailable"
    assert rejected.submission_delivery_status == "pending"
    assert rejected.submission_account_name is None
    assert rejected.submission_approval_channel is None
    assert rejected.submission_admin_user_ids is None
    assert rejected.submission_delivered_destinations == []


def test_submission_delivery_claim_progress_release_and_completion_are_fenced(
    dynamodb,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request()
    dynamo_service.save_access_request(request)

    claim = getattr(dynamo_service, "claim_submission_delivery", None)
    mark = getattr(dynamo_service, "mark_submission_destination_delivered", None)
    release = getattr(dynamo_service, "release_submission_delivery", None)
    complete = getattr(dynamo_service, "complete_submission_delivery", None)
    assert all(callable(function) for function in (claim, mark, release, complete))

    assert claim(request.request_id, owner_id="owner-1", lease_seconds=60) is True
    assert claim(request.request_id, owner_id="owner-2", lease_seconds=60) is False
    assert mark(request.request_id, owner_id="owner-2", destination="approval:C12345678") is False
    assert mark(request.request_id, owner_id="owner-1", destination="approval:C12345678") is True
    # A pre-existing destination is not proof that this exact timestamped write
    # committed; callers reload durable progress instead of claiming ambiguity.
    assert mark(request.request_id, owner_id="owner-1", destination="approval:C12345678") is False
    assert release(request.request_id, owner_id="owner-1") is True

    partially_delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert partially_delivered.submission_delivery_status == "pending"
    assert partially_delivered.submission_delivered_destinations == ["approval:C12345678"]

    assert claim(request.request_id, owner_id="owner-2", lease_seconds=60) is True
    assert mark(request.request_id, owner_id="owner-2", destination="approval:U87654321") is True
    assert mark(request.request_id, owner_id="owner-2", destination="requester:U12345") is True
    required = ("approval:C12345678", "approval:U87654321", "requester:U12345")
    assert complete(request.request_id, owner_id="owner-1", required_destinations=required) is False
    assert complete(request.request_id, owner_id="owner-2", required_destinations=required) is True

    delivered = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert delivered.submission_delivery_status == "delivered"
    assert delivered.submission_delivery_owner is None
    assert delivered.submission_delivered_at is not None


def test_submission_delivery_stale_lease_reclaims_and_fences_old_owner(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-stale-lease")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-old",
            lease_seconds=60,
        )
        is True
    )

    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: first_claim + timedelta(seconds=61),
    )
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-new",
            lease_seconds=60,
        )
        is True
    )
    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-new",
            destination="approval:C12345678",
        )
        is True
    )
    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-old",
            destination="approval:C12345678",
        )
        is False
    )
    assert (
        dynamo_service.release_submission_delivery(
            request.request_id,
            owner_id="owner-old",
        )
        is False
    )
    current = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert current.submission_delivery_status == "delivering"
    assert current.submission_delivery_owner == "owner-new"


def test_submission_claim_reconciles_only_exact_committed_owner_timestamp(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-ambiguous-claim")
    dynamo_service.save_access_request(request)
    claimed_at = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at)
    ambiguous_error = RuntimeError("claim committed then connection dropped")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        ambiguous_error,
        commit=True,
    )

    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-claim",
            lease_seconds=60,
        )
        is True
    )
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_owner == "owner-claim"
    assert stored.submission_delivery_started_at == claimed_at.isoformat()


def test_submission_claim_does_not_reconcile_uncommitted_or_old_timestamp(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-uncommitted-claim")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-same",
            lease_seconds=60,
        )
        is True
    )

    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: first_claim + timedelta(seconds=1),
    )
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-same",
            lease_seconds=60,
        )
        is False
    )

    other = _make_submission_request("submission-never-claimed")
    dynamo_service.save_access_request(other)
    uncommitted_error = RuntimeError("claim update never committed")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        uncommitted_error,
        commit=False,
    )
    with pytest.raises(RuntimeError, match="never committed"):
        dynamo_service.claim_submission_delivery(
            other.request_id,
            owner_id="owner-new",
            lease_seconds=60,
        )


def test_submission_renew_reconciles_committed_write_and_fences_other_owner(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    renew = getattr(dynamo_service, "renew_submission_delivery", None)
    assert callable(renew)
    request = _make_submission_request("submission-ambiguous-renew")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    renewed_at = first_claim + timedelta(seconds=20)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-renew",
            lease_seconds=60,
        )
        is True
    )
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: renewed_at)
    ambiguous_error = RuntimeError("renew committed then connection dropped")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        ambiguous_error,
        commit=True,
    )

    assert renew(request.request_id, owner_id="owner-renew") is True
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_started_at == renewed_at.isoformat()
    assert renew(request.request_id, owner_id="owner-other") is False


def test_submission_renew_does_not_reconcile_uncommitted_write(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    renew = getattr(dynamo_service, "renew_submission_delivery", None)
    assert callable(renew)
    request = _make_submission_request("submission-uncommitted-renew")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-renew",
            lease_seconds=60,
        )
        is True
    )
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: first_claim + timedelta(seconds=20),
    )
    uncommitted_error = RuntimeError("renew update never committed")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        uncommitted_error,
        commit=False,
    )

    with pytest.raises(RuntimeError, match="never committed"):
        renew(request.request_id, owner_id="owner-renew")


def test_submission_release_reconciles_only_its_committed_transition(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-ambiguous-release")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    released_at = first_claim + timedelta(seconds=20)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-release",
            lease_seconds=60,
        )
        is True
    )
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: released_at)
    ambiguous_error = RuntimeError("release committed then connection dropped")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        ambiguous_error,
        commit=True,
    )

    assert (
        dynamo_service.release_submission_delivery(
            request.request_id,
            owner_id="owner-release",
        )
        is True
    )
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_status == "pending"
    assert stored.submission_delivery_transition_owner == "owner-release"
    assert stored.submission_delivery_transitioned_at == released_at.isoformat()


def test_submission_release_does_not_reconcile_uncommitted_write(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-uncommitted-release")
    dynamo_service.save_access_request(request)
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc),
    )
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-release",
            lease_seconds=60,
        )
        is True
    )
    uncommitted_error = RuntimeError("release update never committed")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        uncommitted_error,
        commit=False,
    )

    with pytest.raises(RuntimeError, match="never committed"):
        dynamo_service.release_submission_delivery(
            request.request_id,
            owner_id="owner-release",
        )


def test_submission_completion_reconciles_only_its_committed_transition(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-ambiguous-completion")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    completed_at = first_claim + timedelta(seconds=20)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-complete",
            lease_seconds=60,
        )
        is True
    )
    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-complete",
            destination="approval:C12345678",
        )
        is True
    )
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: completed_at)
    ambiguous_error = RuntimeError("completion committed then connection dropped")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        ambiguous_error,
        commit=True,
    )

    assert (
        dynamo_service.complete_submission_delivery(
            request.request_id,
            owner_id="owner-complete",
            required_destinations=("approval:C12345678",),
        )
        is True
    )
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_status == "delivered"
    assert stored.submission_delivery_transition_owner == "owner-complete"
    assert stored.submission_delivery_transitioned_at == completed_at.isoformat()


def test_submission_completion_does_not_reconcile_uncommitted_write(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-uncommitted-completion")
    dynamo_service.save_access_request(request)
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc),
    )
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-complete",
            lease_seconds=60,
        )
        is True
    )
    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-complete",
            destination="approval:C12345678",
        )
        is True
    )
    uncommitted_error = RuntimeError("completion update never committed")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        uncommitted_error,
        commit=False,
    )

    with pytest.raises(RuntimeError, match="never committed"):
        dynamo_service.complete_submission_delivery(
            request.request_id,
            owner_id="owner-complete",
            required_destinations=("approval:C12345678",),
        )


def test_submission_progress_reconciles_update_committed_then_error(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-ambiguous-progress")
    dynamo_service.save_access_request(request)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-1",
            lease_seconds=60,
        )
        is True
    )

    real_dynamodb = dynamo_service._get_dynamodb()
    real_table = real_dynamodb.Table("test-access-requests")
    ambiguous_error = RuntimeError("connection dropped after update commit")

    class AmbiguousTable:
        def update_item(self, **kwargs):
            real_table.update_item(**kwargs)
            raise ambiguous_error

        def get_item(self, **kwargs):
            return real_table.get_item(**kwargs)

    class AmbiguousDynamoDB:
        def Table(self, table_name):
            if table_name == "test-access-requests":
                return AmbiguousTable()
            return real_dynamodb.Table(table_name)

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", AmbiguousDynamoDB)

    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-1",
            destination="approval:C12345678",
        )
        is True
    )
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_owner == "owner-1"
    assert stored.submission_delivered_destinations == ["approval:C12345678"]


def test_submission_progress_refreshes_delivery_lease_timestamp(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-progress-renews-lease")
    dynamo_service.save_access_request(request)
    claimed_at = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    progress_at = claimed_at + timedelta(seconds=30)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-progress",
            lease_seconds=60,
        )
        is True
    )
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: progress_at)

    assert (
        dynamo_service.mark_submission_destination_delivered(
            request.request_id,
            owner_id="owner-progress",
            destination="approval:C12345678",
        )
        is True
    )

    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_started_at == progress_at.isoformat()


def test_uncommitted_stale_release_does_not_unlock_replacement_owner(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    request = _make_submission_request("submission-stale-release-ambiguous")
    dynamo_service.save_access_request(request)
    first_claim = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
    replacement_claim = first_claim + timedelta(seconds=61)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: first_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-stale",
            lease_seconds=60,
        )
        is True
    )
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: replacement_claim)
    assert (
        dynamo_service.claim_submission_delivery(
            request.request_id,
            owner_id="owner-replacement",
            lease_seconds=60,
        )
        is True
    )
    uncommitted_error = RuntimeError("stale release response was ambiguous")
    _patch_submission_update_error(
        monkeypatch,
        dynamo_service,
        uncommitted_error,
        commit=False,
    )

    assert (
        dynamo_service.release_submission_delivery(
            request.request_id,
            owner_id="owner-stale",
        )
        is False
    )
    stored = dynamo_service.get_access_request(request.request_id, consistent=True)
    assert stored.submission_delivery_status == "delivering"
    assert stored.submission_delivery_owner == "owner-replacement"
    assert stored.submission_delivery_started_at == replacement_claim.isoformat()


def test_submission_redrive_queries_all_business_statuses_and_skips_fresh_delivery(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    list_redrive = getattr(
        dynamo_service,
        "list_submission_requests_for_redrive",
        None,
    )
    assert callable(list_redrive)
    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: now)

    approved = _make_submission_request("redrive-approved")
    approved.status = "approved"
    denied = _make_submission_request("redrive-denied")
    denied.status = "denied"
    processing = _make_submission_request("redrive-processing")
    processing.status = "processing"
    stale = _make_submission_request("redrive-stale")
    stale.status = "approved"
    stale.submission_delivery_status = "delivering"
    stale.submission_delivery_owner = "owner-dead"
    stale.submission_delivery_started_at = (now - timedelta(seconds=61)).isoformat()
    fresh = _make_submission_request("redrive-fresh")
    fresh.status = "denied"
    fresh.submission_delivery_status = "delivering"
    fresh.submission_delivery_owner = "owner-live"
    fresh.submission_delivery_started_at = (now - timedelta(seconds=30)).isoformat()
    delivered = _make_submission_request("redrive-delivered")
    delivered.submission_delivery_status = "delivered"
    missing = _make_submission_request("redrive-missing-outbox")
    missing.submission_delivery_status = None
    for request in (
        approved,
        denied,
        processing,
        stale,
        fresh,
        delivered,
        missing,
    ):
        dynamo_service.save_access_request(request)

    pending_candidates, pending_cursor = list_redrive(
        delivery_status="pending",
        lease_seconds=60,
        max_pages=5,
        max_items=100,
    )
    delivering_candidates, delivering_cursor = list_redrive(
        delivery_status="delivering",
        lease_seconds=60,
        max_pages=5,
        max_items=100,
    )

    assert {request.request_id for request in pending_candidates} == {
        "redrive-approved",
        "redrive-denied",
        "redrive-processing",
    }
    assert [request.request_id for request in delivering_candidates] == ["redrive-stale"]
    assert pending_cursor is None
    assert delivering_cursor is None


def test_submission_redrive_initializing_partition_spans_business_statuses(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    requests = []
    for business_status in ("pending", "approved", "denied", "processing"):
        request = _make_provisional_submission(f"initializing-{business_status}")
        request.status = business_status
        requests.append(request)
        dynamo_service.save_access_request(request)

    candidates, next_cursor = dynamo_service.list_submission_requests_for_redrive(
        delivery_status="initializing",
        lease_seconds=60,
    )

    assert {request.request_id for request in candidates} == {
        "initializing-pending",
        "initializing-approved",
        "initializing-denied",
        "initializing-processing",
    }
    assert next_cursor is None
    assert dynamo_service.SUBMISSION_REDRIVE_MAX_PAGES_PER_STATUS == 2
    assert dynamo_service.SUBMISSION_REDRIVE_MAX_ITEMS_PER_STATUS == 50


def test_submission_redrive_query_bounds_pages_and_examined_items(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    list_redrive = getattr(
        dynamo_service,
        "list_submission_requests_for_redrive",
        None,
    )
    assert callable(list_redrive)
    pages = [
        {
            "Items": [
                _make_submission_request("bounded-1").to_item(),
                _make_submission_request("bounded-2").to_item(),
            ],
            "LastEvaluatedKey": {
                "request_id": "bounded-2",
                "submission_delivery_status": "pending",
            },
        },
        {
            "Items": [_make_submission_request("bounded-3").to_item()],
            "LastEvaluatedKey": {
                "request_id": "bounded-3",
                "submission_delivery_status": "pending",
            },
        },
        {
            "Items": [_make_submission_request("must-not-be-read").to_item()],
        },
    ]
    calls = []

    class PaginatedTable:
        def query(self, **kwargs):
            calls.append(kwargs)
            return pages[len(calls) - 1]

    class PaginatedDynamoDB:
        def Table(self, table_name):
            assert table_name == "test-access-requests"
            return PaginatedTable()

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", PaginatedDynamoDB)

    initial_cursor = {
        "request_id": "bounded-0",
        "submission_delivery_status": "pending",
    }
    candidates, next_cursor = list_redrive(
        delivery_status="pending",
        lease_seconds=60,
        max_pages=2,
        max_items=3,
        start_key=initial_cursor,
    )

    assert [request.request_id for request in candidates] == [
        "bounded-1",
        "bounded-2",
        "bounded-3",
    ]
    assert len(calls) == 2
    assert calls[0]["IndexName"] == "submission-delivery-status-index"
    assert calls[0]["Limit"] == 3
    assert calls[0]["ExclusiveStartKey"] == initial_cursor
    assert calls[1]["Limit"] == 1
    assert calls[1]["ExclusiveStartKey"] == pages[0]["LastEvaluatedKey"]
    assert next_cursor == pages[1]["LastEvaluatedKey"]


def test_submission_redrive_cursor_round_trips_and_clears(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    load_cursor = getattr(dynamo_service, "get_submission_redrive_cursor", None)
    save_cursor = getattr(dynamo_service, "save_submission_redrive_cursor", None)
    assert callable(load_cursor)
    assert callable(save_cursor)
    pending_cursor = {
        "request_id": "cursor-pending",
        "submission_delivery_status": "pending",
    }
    delivering_cursor = {
        "request_id": "cursor-delivering",
        "submission_delivery_status": "delivering",
    }
    initializing_cursor = {
        "request_id": "cursor-initializing",
        "submission_delivery_status": "initializing",
    }

    assert load_cursor("pending") is None
    assert load_cursor("delivering") is None
    assert load_cursor("initializing") is None
    save_cursor("pending", pending_cursor)
    save_cursor("delivering", delivering_cursor)
    save_cursor("initializing", initializing_cursor)
    assert load_cursor("pending") == pending_cursor
    assert load_cursor("delivering") == delivering_cursor
    assert load_cursor("initializing") == initializing_cursor
    save_cursor("pending", None)
    assert load_cursor("pending") is None
    assert load_cursor("delivering") == delivering_cursor
    assert load_cursor("initializing") == initializing_cursor


def test_submission_redrive_cursor_rejects_mismatched_delivery_status(dynamodb):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()

    with pytest.raises(ValueError, match="submission redrive cursor is invalid"):
        dynamo_service.save_submission_redrive_cursor(
            "pending",
            {
                "request_id": "cursor-request",
                "submission_delivery_status": "delivering",
            },
        )


def test_submission_redrive_skips_corrupt_row_and_continues_across_pages(
    dynamodb,
    caplog,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service

    dynamo_service.reset_dynamodb()
    cursor = {
        "request_id": "sensitive-corrupt-row-id",
        "submission_delivery_status": "pending",
    }
    pages = [
        {
            "Items": [cursor],
            "LastEvaluatedKey": cursor,
        },
        {"Items": [_make_submission_request("redrive-valid-after-corrupt").to_item()]},
    ]
    calls = []

    class PaginatedTable:
        def query(self, **kwargs):
            calls.append(kwargs)
            return pages[len(calls) - 1]

    class PaginatedDynamoDB:
        def Table(self, table_name):
            assert table_name == "test-access-requests"
            return PaginatedTable()

    monkeypatch.setattr(
        dynamo_service,
        "_get_dynamodb",
        PaginatedDynamoDB,
    )

    with caplog.at_level("WARNING"):
        candidates, next_cursor = dynamo_service.list_submission_requests_for_redrive(
            delivery_status="pending",
            lease_seconds=60,
            max_pages=2,
            max_items=100,
        )

    assert len(calls) == 2
    assert calls[1]["ExclusiveStartKey"] == cursor
    assert [request.request_id for request in candidates] == ["redrive-valid-after-corrupt"]
    assert next_cursor is None
    assert "partition=pending" in caplog.text
    assert "exception_class=KeyError" in caplog.text
    assert "sensitive-corrupt-row-id" not in caplog.text


def test_update_request_status(dynamodb):
    from src.services.dynamo import save_access_request, update_request_status, get_access_request, reset_dynamodb

    reset_dynamodb()
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(req)
    update_request_status(req.request_id, "approved", approver_id="U99999")
    updated = get_access_request(req.request_id)
    assert updated.status == "approved"
    assert updated.approver_id == "U99999"
    assert updated.resolved_at is not None


def test_transition_request_status_is_atomic(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        reset_dynamodb,
        save_access_request,
        transition_request_status,
    )

    reset_dynamodb()
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(req)

    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("pending", "failed"),
            status="processing",
            approver_id="U_ADMIN",
        )
        is True
    )
    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("pending", "failed"),
            status="processing",
            approver_id="U_OTHER",
        )
        is False
    )

    updated = get_access_request(req.request_id)
    assert updated.status == "processing"
    assert updated.approver_id == "U_ADMIN"
    item = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table("test-access-requests")
        .get_item(Key={"request_id": req.request_id})["Item"]
    )
    assert item["status_updated_at"] == item["processing_started_at"]


def test_processing_lease_reclaims_stale_attempt_and_fences_old_owner(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_processing_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    save_access_request(request)
    claimed_at = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at)

    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN_1",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )
    first = get_access_request(request.request_id, consistent=True)
    assert first.status == "processing"
    assert first.processing_started_at == claimed_at.isoformat()
    assert first.processing_attempt_id == "attempt-1"

    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at + timedelta(seconds=599))
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN_2",
            attempt_id="attempt-2",
            lease_seconds=600,
        )
        is False
    )

    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at + timedelta(seconds=600))
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN_2",
            attempt_id="attempt-2",
            lease_seconds=600,
        )
        is True
    )
    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="failed",
        )
        is False
    )
    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-2",
            status="granted",
        )
        is True
    )
    completed = get_access_request(request.request_id, consistent=True)
    assert completed.status == "granted"
    assert completed.processing_attempt_id == "attempt-2"
    assert completed.granted_at == (claimed_at + timedelta(seconds=600)).isoformat()


def test_processing_claim_clears_stale_operation_metadata(dynamodb, monkeypatch):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "processing"
    request.processing_started_at = "2026-07-13T10:00:00+00:00"
    request.processing_attempt_id = "stale-attempt"
    request.provider_operation_id = "stale-task"
    request.resolved_at = "2026-07-13T10:01:00+00:00"
    save_access_request(request)
    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
    )

    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="new-attempt",
            lease_seconds=600,
        )
        is True
    )
    claimed = get_access_request(request.request_id, consistent=True)
    assert claimed.processing_attempt_id == "new-attempt"
    assert claimed.provider_operation_id is None
    assert claimed.resolved_at is None


def test_new_failed_retry_clears_old_safety_but_stale_processing_reclaim_preserves_it(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        persist_processing_grant_safety,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: now)

    failed = AccessRequest.create(
        user_email="failed@company.com",
        slack_user_id="U_FAILED",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Retry",
    )
    failed.status = "failed"
    failed.grant_started_at = "2026-07-13T08:00:00+00:00"
    failed.granted_at = failed.grant_started_at
    failed.reconciliation_generation = 3
    failed.reconciliation_owner = "old-owner"
    save_access_request(failed)

    assert (
        claim_request_processing(
            failed.request_id,
            approver_id="U_ADMIN",
            attempt_id="retry-attempt",
            lease_seconds=600,
        )
        is True
    )
    retried = get_access_request(failed.request_id, consistent=True)
    assert retried.grant_started_at is None
    assert retried.scheduler_arn is None
    assert retried.reconciliation_generation is None
    assert (
        persist_processing_grant_safety(
            failed.request_id,
            attempt_id="retry-attempt",
            grant_started_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )

    ambiguous = AccessRequest.create(
        user_email="ambiguous@company.com",
        slack_user_id="U_AMBIGUOUS",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Ambiguous",
    )
    ambiguous.status = "processing"
    ambiguous.processing_started_at = "2026-07-13T10:00:00+00:00"
    ambiguous.processing_attempt_id = "old-attempt"
    ambiguous.grant_started_at = "2026-07-13T10:01:00+00:00"
    ambiguous.scheduler_arn = "arn:schedule/group/revoke-ambiguous"
    ambiguous.scheduler_name = "revoke-ambiguous"
    ambiguous.expires_at = "2026-07-13T22:01:00+00:00"
    save_access_request(ambiguous)

    assert (
        claim_request_processing(
            ambiguous.request_id,
            approver_id="U_ADMIN",
            attempt_id="reclaim-attempt",
            lease_seconds=600,
        )
        is True
    )
    reclaimed = get_access_request(ambiguous.request_id, consistent=True)
    assert reclaimed.grant_started_at == "2026-07-13T10:01:00+00:00"
    assert reclaimed.scheduler_name == "revoke-ambiguous"
    assert (
        persist_processing_grant_safety(
            ambiguous.request_id,
            attempt_id="reclaim-attempt",
            grant_started_at="2026-07-13T12:00:00+00:00",
        )
        is False
    )


def test_processing_claim_reclaims_legacy_row_without_started_at(dynamodb):
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    request.status = "processing"
    request.processing_attempt_id = "legacy-attempt"
    save_access_request(request)

    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="recovered-attempt",
            lease_seconds=600,
        )
        is True
    )
    recovered = get_access_request(request.request_id, consistent=True)
    assert recovered.processing_attempt_id == "recovered-attempt"
    assert recovered.processing_started_at is not None


def test_processing_transition_requires_operation_id_for_grant_pending(dynamodb):
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_grant_pending_request, transition_processing_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )
    with pytest.raises(ValueError, match="operation_id"):
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="grant_pending",
        )
    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="grant_pending",
            operation_id="task-1",
            grant_started_at="2026-07-13T08:00:00+00:00",
        )
        is True
    )
    pending = get_access_request(request.request_id, consistent=True)
    assert pending.status == "grant_pending"
    assert pending.provider_operation_id == "task-1"
    assert pending.reconciliation_generation == 0

    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="wrong-attempt",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="failed",
        )
        is False
    )

    from src.services.dynamo import claim_grant_reconciliation

    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-1",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-duplicate",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:30+00:00",
        )
        is False
    )
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=2,
            owner_id="owner-out-of-order",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:30+00:00",
        )
        is False
    )

    from src.services.dynamo import mark_grant_reconciliation_alerted

    assert (
        mark_grant_reconciliation_alerted(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    assert (
        mark_grant_reconciliation_alerted(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
        )
        is False
    )
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="wrong-owner",
            status="granted",
        )
        is False
    )
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="granted",
        )
        is True
    )
    granted = get_access_request(request.request_id, consistent=True)
    assert granted.status == "granted"
    assert granted.granted_at is not None


def test_grant_pending_transition_atomically_persists_original_deadline_metadata(
    dynamodb,
):
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_grant_pending_request, transition_processing_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )
    grant_started_at = "2026-07-13T08:01:30+00:00"
    expires_at = "2026-07-13T20:01:30+00:00"
    scheduler_arn = "arn:aws:scheduler:region:account:schedule/group/revoke-request"

    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="grant_pending",
            operation_id="task-1",
            grant_started_at=grant_started_at,
            scheduler_arn=scheduler_arn,
            expires_at=expires_at,
        )
        is True
    )
    pending = get_access_request(request.request_id, consistent=True)
    assert pending.grant_started_at == grant_started_at
    assert pending.granted_at == grant_started_at
    assert pending.scheduler_arn == scheduler_arn
    assert pending.expires_at == expires_at

    from src.services.dynamo import claim_grant_reconciliation

    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-1",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )

    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="granted",
        )
        is True
    )
    granted = get_access_request(request.request_id, consistent=True)
    assert granted.grant_started_at == grant_started_at
    assert granted.granted_at == grant_started_at
    assert granted.scheduler_arn == scheduler_arn
    assert granted.expires_at == expires_at


def test_reconciliation_claim_lease_reclaims_prior_generation_without_increment(
    dynamodb,
):
    from src.services.dynamo import (
        claim_grant_reconciliation,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_grant_pending_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "grant_pending"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 0
    save_access_request(request)

    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-1",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    first = get_access_request(request.request_id, consistent=True)
    assert first.reconciliation_generation == 1
    assert first.reconciliation_owner == "owner-1"
    assert first.reconciliation_claimed_at == "2026-07-13T12:00:00+00:00"

    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="fresh-duplicate",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:30+00:00",
        )
        is False
    )
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-2",
            lease_seconds=60,
            claimed_at="2026-07-13T12:01:01+00:00",
        )
        is True
    )

    reclaimed = get_access_request(request.request_id, consistent=True)
    assert reclaimed.reconciliation_generation == 1
    assert reclaimed.reconciliation_owner == "owner-2"
    assert reclaimed.reconciliation_claimed_at == "2026-07-13T12:01:01+00:00"
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="granted",
        )
        is False
    )
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-2",
            status="granted",
        )
        is True
    )


def test_reconciliation_claim_release_and_manual_marker_are_exactly_fenced(dynamodb):
    from src.services.dynamo import (
        claim_grant_reconciliation,
        get_access_request,
        mark_grant_reconciliation_manual_review,
        release_grant_reconciliation_claim,
        restart_grant_reconciliation_after_manual_review,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_grant_pending_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "grant_pending"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 3
    request.reconciliation_owner = "owner-1"
    request.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    save_access_request(request)

    assert (
        mark_grant_reconciliation_manual_review(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T11:59:59+00:00",
        )
        is False
    )
    assert (
        mark_grant_reconciliation_manual_review(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    marked = get_access_request(request.request_id, consistent=True)
    assert marked.reconciliation_manual_review_at is not None
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=2,
            owner_id="automatic-worker",
            lease_seconds=60,
            claimed_at="2026-07-13T12:02:00+00:00",
        )
        is False
    )

    assert (
        restart_grant_reconciliation_after_manual_review(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=2,
        )
        is False
    )
    assert (
        restart_grant_reconciliation_after_manual_review(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
        )
        is True
    )
    restarted = get_access_request(request.request_id, consistent=True)
    assert restarted.reconciliation_generation == 3
    assert restarted.reconciliation_owner is None
    assert restarted.reconciliation_claimed_at is None
    assert restarted.reconciliation_alerted_at is None
    assert restarted.reconciliation_manual_review_at is None
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
            reconciliation_owner="owner-1",
            status="granted",
        )
        is False
    )

    restarted.reconciliation_owner = "owner-1"
    restarted.reconciliation_claimed_at = "2026-07-13T12:00:00+00:00"
    restarted.reconciliation_manual_review_at = "2026-07-13T12:01:00+00:00"
    save_access_request(restarted)

    assert (
        release_grant_reconciliation_claim(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T11:59:59+00:00",
        )
        is False
    )
    assert (
        release_grant_reconciliation_claim(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=3,
            reconciliation_owner="owner-1",
            reconciliation_claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    released = get_access_request(request.request_id, consistent=True)
    assert released.reconciliation_generation == 3
    assert released.reconciliation_owner is None
    assert released.reconciliation_claimed_at is None


def test_grant_redrive_scanner_selects_unclaimed_and_stale_rows_only(dynamodb):
    from unittest.mock import patch

    from src.services.dynamo import (
        get_grant_reconciliation_redrive_cursor,
        list_grant_reconciliations_for_redrive,
        reset_dynamodb,
        save_access_request,
        save_grant_reconciliation_redrive_cursor,
    )

    reset_dynamodb()

    def pending(request_id, generation):
        item = AccessRequest.create(
            request_id=request_id,
            user_email="user@company.com",
            slack_user_id="U12345",
            account_id="100012345678",
            cloud_provider="alicloud",
            permission="AdminAccess",
            justification="Need access",
        )
        item.status = "grant_pending"
        item.processing_attempt_id = "attempt-1"
        item.provider_operation_id = "task-1"
        item.reconciliation_generation = generation
        return item

    unclaimed = pending("redrive-unclaimed", 2)
    stale = pending("redrive-stale", 4)
    stale.reconciliation_owner = "old-owner"
    stale.reconciliation_claimed_at = "2026-07-13T11:58:00+00:00"
    fresh = pending("redrive-fresh", 3)
    fresh.reconciliation_owner = "fresh-owner"
    fresh.reconciliation_claimed_at = "2026-07-13T11:59:30+00:00"
    alerted = pending("redrive-alerted", 5)
    alerted.reconciliation_alerted_at = "2026-07-13T11:00:00+00:00"
    manual = pending("redrive-manual", 5)
    manual.reconciliation_manual_review_at = "2026-07-13T11:00:00+00:00"
    for item in (unclaimed, stale, fresh, alerted, manual):
        save_access_request(item)

    boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").put_item(
        Item={"request_id": "redrive-malformed", "status": "grant_pending"}
    )

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    with patch("src.services.dynamo._utc_now", return_value=now):
        candidates, next_cursor = list_grant_reconciliations_for_redrive(lease_seconds=60)

    assert {request.request_id: expected_generation for request, expected_generation in candidates} == {
        "redrive-unclaimed": 2,
        "redrive-stale": 3,
    }
    assert next_cursor is None

    cursor = {"request_id": "redrive-cursor", "status": "grant_pending"}
    assert get_grant_reconciliation_redrive_cursor() is None
    save_grant_reconciliation_redrive_cursor(cursor)
    assert get_grant_reconciliation_redrive_cursor() == cursor
    save_grant_reconciliation_redrive_cursor(None)
    assert get_grant_reconciliation_redrive_cursor() is None


def test_grant_redrive_scanner_is_bounded_and_skips_poison_pages(monkeypatch):
    from src.services import dynamo as dynamo_service

    cursor = {"request_id": "cursor-1", "status": "grant_pending"}
    next_cursor = {"request_id": "cursor-2", "status": "grant_pending"}
    valid = AccessRequest.create(
        request_id="valid-after-poison",
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    valid.status = "grant_pending"
    valid.processing_attempt_id = "attempt-1"
    valid.provider_operation_id = "task-1"
    valid.reconciliation_generation = 7
    pages = [
        {"Items": [{"request_id": "poison", "status": "grant_pending"}], "LastEvaluatedKey": cursor},
        {"Items": [valid.to_item()], "LastEvaluatedKey": next_cursor},
    ]
    calls = []

    class FakeTable:
        def query(self, **kwargs):
            calls.append(kwargs)
            return pages[len(calls) - 1]

    class FakeDynamo:
        def Table(self, _name):
            return FakeTable()

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", lambda: FakeDynamo())
    candidates, saved_cursor = dynamo_service.list_grant_reconciliations_for_redrive(
        lease_seconds=60,
        max_pages=2,
        max_items=2,
    )

    assert [(item.request_id, generation) for item, generation in candidates] == [("valid-after-poison", 7)]
    assert calls[0]["IndexName"] == "status-index"
    assert calls[1]["ExclusiveStartKey"] == cursor
    assert saved_cursor == next_cursor


def test_generation_fenced_failure_clears_cancelled_schedule_metadata(dynamodb):
    from src.services.dynamo import (
        claim_grant_reconciliation,
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
        transition_grant_pending_request,
        transition_processing_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )
    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="grant_pending",
            operation_id="task-1",
            grant_started_at="2026-07-13T08:00:00+00:00",
            scheduler_arn="arn:schedule/group/revoke-request",
            expires_at="2026-07-13T20:00:00+00:00",
        )
        is True
    )
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            expected_generation=0,
            owner_id="owner-1",
            lease_seconds=60,
            claimed_at="2026-07-13T12:00:00+00:00",
        )
        is True
    )
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="failed",
            clear_schedule=True,
        )
        is True
    )

    failed = get_access_request(request.request_id, consistent=True)
    assert failed.status == "failed"
    assert failed.scheduler_arn is None
    assert failed.scheduler_name is None
    assert failed.expires_at is None


def test_processing_safety_metadata_is_attempt_fenced_and_immutable(dynamodb):
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        persist_processing_grant_safety,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )

    assert (
        persist_processing_grant_safety(
            request.request_id,
            attempt_id="wrong-attempt",
            grant_started_at="2026-07-13T08:00:00+00:00",
            scheduler_arn="arn:schedule:one",
            expires_at="2026-07-13T20:00:00+00:00",
        )
        is False
    )
    assert (
        persist_processing_grant_safety(
            request.request_id,
            attempt_id="attempt-1",
            grant_started_at="2026-07-13T08:00:00+00:00",
            scheduler_arn="arn:schedule:one",
            expires_at="2026-07-13T20:00:00+00:00",
        )
        is True
    )
    assert (
        persist_processing_grant_safety(
            request.request_id,
            attempt_id="attempt-1",
            grant_started_at="2026-07-13T08:01:00+00:00",
            scheduler_arn="arn:schedule:two",
            expires_at="2026-07-13T20:01:00+00:00",
        )
        is False
    )

    saved = get_access_request(request.request_id, consistent=True)
    assert saved.grant_started_at == "2026-07-13T08:00:00+00:00"
    assert saved.scheduler_arn == "arn:schedule:one"
    assert saved.expires_at == "2026-07-13T20:00:00+00:00"


def test_processing_safety_persists_provider_identity_snapshot(dynamodb):
    from src.services.dynamo import (
        claim_request_processing,
        get_access_request,
        persist_processing_grant_safety,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )

    assert (
        persist_processing_grant_safety(
            request.request_id,
            attempt_id="attempt-1",
            grant_started_at="2026-07-13T08:00:00+00:00",
            scheduler_arn="arn:schedule:one",
            expires_at="2026-07-13T20:00:00+00:00",
            provider_principal_id="uid-original",
            provider_permission_id="rc-original",
        )
        is True
    )

    saved = get_access_request(request.request_id, consistent=True)
    assert saved.provider_principal_id == "uid-original"
    assert saved.provider_permission_id == "rc-original"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("approved", True),
        ("processing", True),
        ("grant_pending", False),
        ("failed", False),
        ("denied", False),
    ],
)
def test_scheduled_expiry_only_writes_matching_applicable_request(
    dynamodb,
    status,
    expected,
):
    from src.services.dynamo import (
        expire_request_for_matching_schedule,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = status
    request.processing_started_at = "2026-07-14T07:58:00+00:00"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.scheduler_arn = f"arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-{request.request_id}"
    request.scheduler_name = f"revoke-{request.request_id}"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    save_access_request(request)

    changed = expire_request_for_matching_schedule(
        request.request_id,
        schedule_name=f"revoke-{request.request_id}",
        expires_at=request.expires_at,
    )

    assert changed is expected
    saved = get_access_request(request.request_id, consistent=True)
    assert saved.status == ("expired" if expected else status)
    if status == "processing":
        assert saved.processing_attempt_id is None
        assert saved.provider_operation_id is None
        assert saved.scheduler_arn is None
        assert saved.scheduler_name is None
        assert saved.expires_at is None


def test_scheduled_expiry_rejects_mismatched_schedule_metadata(dynamodb):
    from src.services.dynamo import (
        expire_request_for_matching_schedule,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "approved"
    request.scheduler_arn = "arn:schedule/cloud-access-bot/revoke-correct"
    request.scheduler_name = "revoke-correct"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    save_access_request(request)

    assert (
        expire_request_for_matching_schedule(
            request.request_id,
            schedule_name="revoke-late",
            expires_at=request.expires_at,
        )
        is False
    )
    assert get_access_request(request.request_id, consistent=True).status == "approved"


def test_legacy_schedule_name_backfill_is_exact_arn_and_deadline_fenced(dynamodb):
    from src.services.dynamo import (
        ensure_legacy_schedule_name,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "approved"
    request.scheduler_arn = f"arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-{request.request_id}"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    save_access_request(request)

    assert (
        ensure_legacy_schedule_name(
            request.request_id,
            scheduler_arn=f"arn:schedule/other/revoke-{request.request_id}",
            schedule_name=f"revoke-{request.request_id}",
            expires_at=request.expires_at,
        )
        is False
    )
    assert (
        ensure_legacy_schedule_name(
            request.request_id,
            scheduler_arn=request.scheduler_arn,
            schedule_name=f"revoke-{request.request_id}",
            expires_at=request.expires_at,
        )
        is True
    )
    saved = get_access_request(request.request_id, consistent=True)
    assert saved.scheduler_name == f"revoke-{request.request_id}"


def test_pending_schedule_fire_marks_expiry_due_without_becoming_deniable(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        mark_grant_expiry_due,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "grant_pending"
    request.scheduler_name = f"revoke-{request.request_id}"
    request.scheduler_arn = f"arn:schedule/group/{request.scheduler_name}"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 4
    request.reconciliation_alerted_at = "2026-07-13T12:00:00+00:00"
    request.reconciliation_manual_review_at = "2026-07-13T12:00:01+00:00"
    save_access_request(request)

    assert (
        mark_grant_expiry_due(
            request.request_id,
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
        is True
    )
    due = get_access_request(request.request_id, consistent=True)
    assert due.status == "grant_pending"
    assert due.grant_expiry_due_at is not None
    assert due.reconciliation_generation == 4
    assert due.reconciliation_alerted_at is None
    assert due.reconciliation_manual_review_at is None


def test_expiry_due_terminal_success_is_generation_and_schedule_fenced(dynamodb):
    from src.services.dynamo import (
        expire_grant_pending_after_reconciliation,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "grant_pending"
    request.scheduler_name = f"revoke-{request.request_id}"
    request.scheduler_arn = f"arn:schedule/group/{request.scheduler_name}"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    request.grant_expiry_due_at = "2026-07-14T08:00:01+00:00"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 5
    request.reconciliation_owner = "owner-1"
    save_access_request(request)

    assert (
        expire_grant_pending_after_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=5,
            reconciliation_owner="wrong-owner",
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
        is False
    )
    assert (
        expire_grant_pending_after_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=5,
            reconciliation_owner="owner-1",
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
        is True
    )
    expired = get_access_request(request.request_id, consistent=True)
    assert expired.status == "expired"
    assert expired.scheduler_arn is None
    assert expired.scheduler_name is None
    assert expired.expires_at is None
    assert expired.grant_expiry_due_at is None
    assert expired.provider_operation_id is None
    assert expired.reconciliation_owner is None


def test_expiry_tombstone_fences_racing_normal_granted_transition(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        mark_grant_expiry_due,
        reset_dynamodb,
        save_access_request,
    )
    from src.services.grant_writes import transition_grant_pending_request

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "grant_pending"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 1
    request.reconciliation_owner = "owner-1"
    request.scheduler_name = f"revoke-{request.request_id}"
    request.scheduler_arn = f"arn:schedule/group/{request.scheduler_name}"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    save_access_request(request)

    assert (
        mark_grant_expiry_due(
            request.request_id,
            schedule_name=request.scheduler_name,
            expires_at=request.expires_at,
        )
        is True
    )
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="task-1",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="granted",
        )
        is False
    )
    saved = get_access_request(request.request_id, consistent=True)
    assert saved.status == "grant_pending"
    assert saved.grant_expiry_due_at is not None


@pytest.mark.parametrize("status", ["processing", "grant_pending"])
def test_denial_cannot_claim_possible_grant_states(dynamodb, status):
    from src.services.dynamo import (
        deny_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = status
    save_access_request(request)
    assert (
        deny_access_request(
            request.request_id,
            approver_id="U_ADMIN",
            denial_attempt_id=f"deny-{status}",
            denial_reason="No",
        )
        is False
    )


def test_transition_request_status_controls_resolution_timestamp(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        reset_dynamodb,
        save_access_request,
        transition_request_status,
    )

    reset_dynamodb()
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(req)

    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("pending",),
            status="processing",
            approver_id="U_ADMIN",
        )
        is True
    )
    assert get_access_request(req.request_id).resolved_at is None

    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("processing",),
            status="failed",
            approver_id="U_ADMIN",
            resolved=True,
        )
        is True
    )
    assert get_access_request(req.request_id).resolved_at is not None

    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("failed",),
            status="processing",
            approver_id="U_ADMIN",
        )
        is True
    )
    assert get_access_request(req.request_id).resolved_at is None


def test_transition_request_status_rejects_empty_expected_statuses(dynamodb):
    from src.services.dynamo import reset_dynamodb, transition_request_status

    reset_dynamodb()

    with pytest.raises(ValueError, match="expected_statuses must not be empty"):
        transition_request_status(
            "request-id",
            expected_statuses=(),
            status="processing",
        )


@pytest.mark.parametrize("initial_status", ["pending", "failed"])
def test_deny_access_request_atomically_records_attempt_and_reason(
    dynamodb,
    monkeypatch,
    initial_status,
):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        deny_access_request,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    request.status = initial_status
    save_access_request(request)

    denied_at = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: denied_at)

    assert (
        deny_access_request(
            request.request_id,
            approver_id="U_ADMIN",
            denial_attempt_id="deny-attempt-1",
            denial_reason="Not justified",
        )
        is True
    )
    assert (
        deny_access_request(
            request.request_id,
            approver_id="U_OTHER",
            denial_attempt_id="deny-attempt-2",
            denial_reason="Different reason",
        )
        is False
    )

    denied = get_access_request(request.request_id, consistent=True)
    assert denied.status == "denied"
    assert denied.approver_id == "U_ADMIN"
    assert denied.denial_attempt_id == "deny-attempt-1"
    assert denied.denial_reason == "Not justified"
    assert denied.status_updated_at == denied_at.isoformat()
    assert denied.resolved_at == denied_at.isoformat()


def test_finalization_lease_reclaims_abandoned_attempt_and_fences_old_owner(
    dynamodb,
    monkeypatch,
):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        claim_request_finalization,
        get_access_request,
        reset_dynamodb,
        save_access_request,
        update_request_schedule_metadata,
    )
    from src.services.grant_writes import transition_request_status

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    request.status = "granted"
    save_access_request(request)

    claimed_at = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claimed_at)
    assert (
        claim_request_finalization(
            request.request_id,
            approver_id="U_ADMIN_1",
            attempt_id="attempt-1",
            lease_seconds=600,
            grant_timestamp_fallback=request.created_at,
        )
        is True
    )

    first_claim = get_access_request(request.request_id, consistent=True)
    assert first_claim.status == "finalizing"
    assert first_claim.finalization_attempt_id == "attempt-1"
    assert first_claim.finalization_started_at == claimed_at.isoformat()

    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: claimed_at + timedelta(seconds=599),
    )
    assert (
        claim_request_finalization(
            request.request_id,
            approver_id="U_ADMIN_2",
            attempt_id="attempt-2",
            lease_seconds=600,
            grant_timestamp_fallback=request.created_at,
        )
        is False
    )

    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: claimed_at + timedelta(seconds=600),
    )
    assert (
        claim_request_finalization(
            request.request_id,
            approver_id="U_ADMIN_2",
            attempt_id="attempt-2",
            lease_seconds=600,
            grant_timestamp_fallback=request.created_at,
        )
        is True
    )

    assert (
        update_request_schedule_metadata(
            request.request_id,
            "arn:stale-attempt",
            "2026-07-14T08:00:00+00:00",
            finalization_attempt_id="attempt-1",
        )
        is False
    )
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("finalizing",),
            status="approved",
            finalization_attempt_id="attempt-1",
            resolved=True,
        )
        is False
    )
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("finalizing",),
            status="granted",
            finalization_attempt_id="attempt-1",
        )
        is False
    )

    assert (
        update_request_schedule_metadata(
            request.request_id,
            "arn:current-attempt",
            "2026-07-14T08:00:00+00:00",
            finalization_attempt_id="attempt-2",
        )
        is True
    )
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("finalizing",),
            status="approved",
            finalization_attempt_id="attempt-2",
            resolved=True,
        )
        is True
    )

    completed = get_access_request(request.request_id, consistent=True)
    assert completed.status == "approved"
    assert completed.finalization_attempt_id == "attempt-2"
    assert completed.scheduler_arn == "arn:current-attempt"


def test_granted_at_is_immutable_across_finalization_recovery(dynamodb, monkeypatch):
    import src.services.dynamo as dynamo_service
    from src.services.dynamo import (
        claim_request_finalization,
        get_access_request,
        reset_dynamodb,
        save_access_request,
        transition_request_status,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    save_access_request(request)

    granted_at = datetime(2026, 7, 13, 8, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: granted_at)
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("pending",),
            status="processing",
        )
        is True
    )
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("processing",),
            status="granted",
        )
        is True
    )

    initially_granted = get_access_request(request.request_id, consistent=True)
    assert initially_granted.granted_at == granted_at.isoformat()

    monkeypatch.setattr(
        dynamo_service,
        "_utc_now",
        lambda: granted_at + timedelta(hours=2),
    )
    assert (
        claim_request_finalization(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
            grant_timestamp_fallback=request.created_at,
        )
        is True
    )
    assert (
        transition_request_status(
            request.request_id,
            expected_statuses=("finalizing",),
            status="granted",
            finalization_attempt_id="attempt-1",
        )
        is True
    )

    recovered = get_access_request(request.request_id, consistent=True)
    assert recovered.status == "granted"
    assert recovered.granted_at == granted_at.isoformat()


def test_legacy_granted_claim_preserves_original_deadline_anchor(dynamodb, monkeypatch):
    import src.services.dynamo as dynamo_service
    import src.services.revocation as revocation_service
    from src.services.dynamo import (
        claim_request_finalization,
        get_access_request,
        reset_dynamodb,
        save_access_request,
    )

    reset_dynamodb()
    status_updated_at = datetime(2026, 7, 13, 8, 0, tzinfo=timezone.utc)
    claim_time = status_updated_at + timedelta(hours=2)
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    request.status = "granted"
    request.status_updated_at = status_updated_at.isoformat()
    save_access_request(request)

    monkeypatch.setattr(dynamo_service, "_utc_now", lambda: claim_time)
    assert (
        claim_request_finalization(
            request.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
            grant_timestamp_fallback=status_updated_at.isoformat(),
        )
        is True
    )

    reloaded = get_access_request(request.request_id, consistent=True)
    assert reloaded.status == "finalizing"
    assert reloaded.status_updated_at == claim_time.isoformat()
    assert reloaded.granted_at == status_updated_at.isoformat()

    schedule_call = {}

    def create_schedule(**kwargs):
        schedule_call.update(kwargs)
        return "arn:schedule", "2026-07-13T20:00:00+00:00"

    monkeypatch.setattr(
        revocation_service,
        "create_revocation_schedule",
        create_schedule,
    )
    revocation_service.maybe_schedule_revocation(
        reloaded,
        {
            "cloud_provider": "tencent",
            "available_roles": [
                {
                    "name": "AdminPermissions",
                    "time_limited": True,
                    "duration_hours": 12,
                }
            ],
        },
        "AdminPermissions",
    )

    assert schedule_call["execute_at"] == status_updated_at + timedelta(hours=12)


def test_update_request_schedule_metadata_requires_expected_status(dynamodb):
    from src.services.dynamo import (
        claim_request_finalization,
        get_access_request,
        reset_dynamodb,
        save_access_request,
        update_request_schedule_metadata,
    )
    from src.services.grant_writes import transition_request_status

    reset_dynamodb()
    req = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="Need access",
    )
    req.status = "granted"
    save_access_request(req)
    assert (
        claim_request_finalization(
            req.request_id,
            approver_id="U_ADMIN",
            attempt_id="attempt-1",
            lease_seconds=600,
            grant_timestamp_fallback=req.created_at,
        )
        is True
    )
    item = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table("test-access-requests")
        .get_item(Key={"request_id": req.request_id})["Item"]
    )
    assert item["status_updated_at"] == item["finalization_started_at"]
    assert (
        update_request_schedule_metadata(
            req.request_id,
            "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req",
            "2026-07-14T08:00:00+00:00",
            finalization_attempt_id="attempt-1",
        )
        is True
    )
    assert (
        transition_request_status(
            req.request_id,
            expected_statuses=("finalizing",),
            status="approved",
            approver_id="U_ADMIN",
            resolved=True,
            finalization_attempt_id="attempt-1",
        )
        is True
    )
    assert (
        update_request_schedule_metadata(
            req.request_id,
            "arn:other",
            "2026-07-15T08:00:00+00:00",
            finalization_attempt_id="attempt-1",
        )
        is False
    )
    updated = get_access_request(req.request_id)
    assert updated.scheduler_arn.endswith("/revoke-req")
    assert updated.expires_at == "2026-07-14T08:00:00+00:00"


@pytest.mark.parametrize(
    "function_name,kwargs",
    [
        (
            "transition_request_status",
            {
                "expected_statuses": ("pending",),
                "status": "processing",
            },
        ),
        (
            "update_request_schedule_metadata",
            {
                "scheduler_arn": "arn:schedule",
                "expires_at": "2026-07-14T08:00:00+00:00",
                "finalization_attempt_id": "attempt-1",
            },
        ),
        (
            "deny_access_request",
            {
                "approver_id": "U_ADMIN",
                "denial_attempt_id": "deny-attempt-1",
                "denial_reason": "Not justified",
            },
        ),
    ],
)
def test_conditional_request_updates_reraise_other_client_errors(dynamodb, monkeypatch, function_name, kwargs):
    import src.services.dynamo as dynamo_service

    reset_dynamodb = dynamo_service.reset_dynamodb
    function = getattr(dynamo_service, function_name)
    reset_dynamodb()

    error = ClientError(
        {
            "Error": {
                "Code": "ProvisionedThroughputExceededException",
                "Message": "try again",
            }
        },
        "UpdateItem",
    )

    class RaisingTable:
        def update_item(self, **_kwargs):
            raise error

    class RaisingDynamoDB:
        def Table(self, _table_name):
            return RaisingTable()

    monkeypatch.setattr(dynamo_service, "_get_dynamodb", RaisingDynamoDB)

    with pytest.raises(ClientError) as raised:
        function("request-id", **kwargs)
    assert raised.value is error


def test_get_config_value(dynamodb):
    from src.services.dynamo import get_config_value, reset_dynamodb

    reset_dynamodb()
    assert get_config_value("admin_users") == ["U99999"]
    assert get_config_value("approval_channel") == "C12345CHANNEL"


def test_get_config_value_supports_strongly_consistent_dynamodb_read(dynamodb):
    from src.services.dynamo import get_config_value, reset_dynamodb

    reset_dynamodb()

    assert get_config_value("admin_users", consistent=True) == ["U99999"]


def test_get_config_value_not_found(dynamodb):
    from src.services.dynamo import get_config_value, reset_dynamodb

    reset_dynamodb()
    assert get_config_value("nonexistent") is None


def test_get_config_value_returns_a_raw_string_that_is_not_json(dynamodb):
    """A raw string stored by set_config_value must read back as itself.

    Regression for the 2026-08-13 posture incident (the since-retired
    policy-posture toggle): set_config_value writes native values, so
    set_config_value("policy_default", "deny") stored the bare string "deny"
    — and get_config_value's unconditional json.loads raised JSONDecodeError,
    which that toggle's fail-open reader swallowed silently. The admin saw
    Deny in Settings while the platform stayed open. Pinned here against a
    neutral key now that the posture toggle itself is gone -- the raw-string
    read path is a general get_config_value/set_config_value contract, not
    something specific to that one deleted feature.
    """
    from src.services.dynamo import get_config_value, set_config_value, reset_dynamodb

    reset_dynamodb()
    set_config_value("some_string_setting", "deny")
    assert get_config_value("some_string_setting") == "deny"


def test_get_config_value_still_decodes_legacy_json_strings(dynamodb):
    # The pre-set_config_value convention stored JSON-encoded strings
    # ('"deny"'); those must keep decoding to the inner value, not the quoted
    # form — both conventions coexist in the live table.
    import json as _json
    from src.services.dynamo import get_config_value, set_config_value, reset_dynamodb

    reset_dynamodb()
    set_config_value("legacy_key", _json.dumps("C0EXAMPLE02"))
    assert get_config_value("legacy_key") == "C0EXAMPLE02"


def test_sync_accounts_inserts_new_account(dynamodb):
    from src.services.dynamo import sync_accounts, get_account, reset_dynamodb

    reset_dynamodb()
    fetched = [
        {"account_id": "100012345678", "account_name": "Production-Main"},
        {"account_id": "100087654321", "account_name": "Dev-Sandbox"},
        {"account_id": "100099999999", "account_name": "New-Account"},
    ]
    result = sync_accounts("tencent", fetched)
    assert result["added"] == 1
    assert result["updated"] == 0
    assert result["deleted"] == 0
    new_acct = get_account("100099999999")
    assert new_acct is not None
    assert new_acct["account_name"] == "New-Account"
    assert new_acct["cloud_provider"] == "tencent"
    assert "available_roles" not in new_acct


def test_sync_accounts_updates_account_name(dynamodb):
    from src.services.dynamo import sync_accounts, get_account, reset_dynamodb

    reset_dynamodb()
    fetched = [
        {"account_id": "100012345678", "account_name": "Production-Main-RENAMED"},
        {"account_id": "100087654321", "account_name": "Dev-Sandbox"},
    ]
    result = sync_accounts("tencent", fetched)
    assert result["updated"] == 1
    assert result["added"] == 0
    assert result["deleted"] == 0
    acct = get_account("100012345678")
    assert acct["account_name"] == "Production-Main-RENAMED"
    # Existing fields must be preserved
    assert acct["available_roles"] == ["AdminPermissions"]
    assert acct["approval_required"] is True


def test_sync_accounts_deletes_removed_account(dynamodb):
    from src.services.dynamo import sync_accounts, get_account, reset_dynamodb

    reset_dynamodb()
    # Only return one of the two existing accounts
    fetched = [{"account_id": "100012345678", "account_name": "Production-Main"}]
    result = sync_accounts("tencent", fetched)
    assert result["deleted"] == 1
    assert get_account("100087654321") is None
    assert get_account("100012345678") is not None


def test_sync_accounts_empty_result_skips_delete(dynamodb):
    from src.services.dynamo import sync_accounts, get_accounts_by_provider, reset_dynamodb

    reset_dynamodb()
    result = sync_accounts("tencent", [])
    assert result["added"] == 0
    assert result["updated"] == 0
    assert result["deleted"] == 0
    # Both existing accounts must still be present
    accounts = get_accounts_by_provider("tencent")
    assert len(accounts) == 2


def test_sync_accounts_preserves_other_fields_on_update(dynamodb):
    from src.services.dynamo import sync_accounts, get_account, reset_dynamodb

    reset_dynamodb()
    fetched = [
        {"account_id": "100012345678", "account_name": "Production-Main-v2"},
        {"account_id": "100087654321", "account_name": "Dev-Sandbox"},
    ]
    sync_accounts("tencent", fetched)
    acct = get_account("100012345678")
    # approval_required and available_roles must be untouched
    assert acct["approval_required"] is True
    assert acct["available_roles"] == ["AdminPermissions"]
    assert acct["environment"] == "production"


def test_sync_accounts_does_not_affect_other_providers(dynamodb):
    from src.services.dynamo import sync_accounts, get_account, reset_dynamodb
    import boto3

    reset_dynamodb()
    # Seed an alicloud account manually
    boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").put_item(
        Item={
            "account_id": "ali-999",
            "account_name": "Ali-Prod",
            "cloud_provider": "alicloud",
        }
    )
    # Sync tencent with only one of the two existing tencent accounts
    fetched = [{"account_id": "100012345678", "account_name": "Production-Main"}]
    result = sync_accounts("tencent", fetched)
    assert result["deleted"] == 1  # only tencent Dev-Sandbox deleted
    # alicloud account must be untouched
    ali_acct = get_account("ali-999")
    assert ali_acct is not None
    assert ali_acct["account_name"] == "Ali-Prod"


@pytest.fixture
def users_table():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="test-tencent-users",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services.dynamo import reset_dynamodb

        reset_dynamodb()
        yield
        reset_dynamodb()


def test_get_user_id_found(users_table):
    import boto3 as _boto3
    from src.services.dynamo import get_user_id

    _boto3.resource("dynamodb", region_name="us-east-1").Table("test-tencent-users").put_item(
        Item={"email": "alice@company.com", "user_id": "u-abc123"}
    )
    assert get_user_id("test-tencent-users", "alice@company.com") == "u-abc123"


def test_get_user_id_not_found(users_table):
    from src.services.dynamo import get_user_id

    assert get_user_id("test-tencent-users", "ghost@company.com") is None


def test_sync_users_adds_new_users(users_table):
    from src.services.dynamo import sync_users, get_user_id

    fetched = [
        {"email": "alice@company.com", "user_id": "u-111"},
        {"email": "bob@company.com", "user_id": "u-222"},
    ]
    result = sync_users("test-tencent-users", fetched)
    assert result["upserted"] == 2
    assert result["deleted"] == 0
    assert get_user_id("test-tencent-users", "alice@company.com") == "u-111"
    assert get_user_id("test-tencent-users", "bob@company.com") == "u-222"


def test_sync_users_updates_stale_user_id(users_table):
    """put_item replaces a stale user_id for an existing email."""
    import boto3 as _boto3
    from src.services.dynamo import sync_users, get_user_id

    _boto3.resource("dynamodb", region_name="us-east-1").Table("test-tencent-users").put_item(
        Item={"email": "alice@company.com", "user_id": "u-OLD"}
    )
    result = sync_users("test-tencent-users", [{"email": "alice@company.com", "user_id": "u-NEW"}])
    assert result["upserted"] == 1  # existing email with changed user_id counts as upserted
    assert result["deleted"] == 0
    assert get_user_id("test-tencent-users", "alice@company.com") == "u-NEW"


def test_sync_users_deletes_removed_users(users_table):
    import boto3 as _boto3
    from src.services.dynamo import sync_users, get_user_id

    tbl = _boto3.resource("dynamodb", region_name="us-east-1").Table("test-tencent-users")
    tbl.put_item(Item={"email": "alice@company.com", "user_id": "u-111"})
    tbl.put_item(Item={"email": "bob@company.com", "user_id": "u-222"})
    result = sync_users("test-tencent-users", [{"email": "alice@company.com", "user_id": "u-111"}])
    assert result["deleted"] == 1
    assert result["upserted"] == 0
    assert get_user_id("test-tencent-users", "alice@company.com") == "u-111"
    assert get_user_id("test-tencent-users", "bob@company.com") is None


def test_sync_users_skips_delete_on_empty_fetch(users_table):
    import boto3 as _boto3
    from src.services.dynamo import sync_users, get_user_id

    _boto3.resource("dynamodb", region_name="us-east-1").Table("test-tencent-users").put_item(
        Item={"email": "alice@company.com", "user_id": "u-111"}
    )
    result = sync_users("test-tencent-users", [])
    assert result["upserted"] == 0
    assert result["deleted"] == 0
    assert get_user_id("test-tencent-users", "alice@company.com") == "u-111"


@pytest.fixture
def slack_users_table():
    """Mirrors the `users_table` fixture, but keyed to the resolved slack_users
    table name (no SLACK_USERS_TABLE env override in tests, so this is the
    default `CloudAccess-SlackUsers`) since the primitives under test go
    through get_table_name("slack_users") rather than taking a table name arg.
    """
    with mock_aws():
        from src.config import get_table_name
        from src.services.dynamo import reset_dynamodb

        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=get_table_name("slack_users"),
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        reset_dynamodb()
        yield
        reset_dynamodb()


class TestSlackUserCache:
    def test_get_returns_none_on_miss(self, slack_users_table):
        from src.services.dynamo import get_cached_slack_user_id

        assert get_cached_slack_user_id("nobody@acme.example") is None

    def test_put_then_get_round_trips(self, slack_users_table):
        from src.services.dynamo import get_cached_slack_user_id, put_cached_slack_user_id

        put_cached_slack_user_id("alice@example.test", "U123")
        assert get_cached_slack_user_id("alice@example.test") == "U123"

    def test_put_overwrites_stale_id(self, slack_users_table):
        from src.services.dynamo import get_cached_slack_user_id, put_cached_slack_user_id

        put_cached_slack_user_id("alice@example.test", "UOLD")
        put_cached_slack_user_id("alice@example.test", "UNEW")
        assert get_cached_slack_user_id("alice@example.test") == "UNEW"

    def test_reader_is_case_and_whitespace_normalizing(self, slack_users_table):
        from src.services.dynamo import get_cached_slack_user_id, put_cached_slack_user_id

        put_cached_slack_user_id("Alice@Example.Test", "U123")
        assert get_cached_slack_user_id("  alice@example.test ") == "U123"

    def test_writer_normalizes_email_key_on_write(self, slack_users_table):
        """The stored key itself is normalized, not just the read-side lookup."""
        import boto3 as _boto3
        from src.config import get_table_name
        from src.services.dynamo import put_cached_slack_user_id

        put_cached_slack_user_id("  Alice@Example.Test  ", "U123")
        table = _boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("slack_users"))
        item = table.get_item(Key={"email": "alice@example.test"}).get("Item")
        assert item is not None
        assert item["user_id"] == "U123"

    def test_sync_users_populates_the_same_attribute(self, slack_users_table):
        """The daily sync (Task 4) reuses dynamo.sync_users verbatim — attribute must match."""
        from src.config import get_table_name
        from src.services.dynamo import get_cached_slack_user_id, sync_users

        sync_users(
            get_table_name("slack_users"),
            [{"email": "a@acme.example", "user_id": "U1"}],
        )
        assert get_cached_slack_user_id("a@acme.example") == "U1"

    def test_put_rejects_blank_slack_user_id(self, slack_users_table):
        from src.services.dynamo import put_cached_slack_user_id

        with pytest.raises(ValueError):
            put_cached_slack_user_id("alice@example.test", "   ")

    def test_get_rejects_blank_email(self, slack_users_table):
        """A blank string is a malformed argument, not a miss — it raises rather
        than returning None. A well-formed email with no matching row is the
        only case that returns None (see test_get_returns_none_on_miss)."""
        from src.services.dynamo import get_cached_slack_user_id

        with pytest.raises(ValueError):
            get_cached_slack_user_id("   ")


class TestSetConfigValue:
    def test_writes_native_value(self, dynamodb):
        from src.services.dynamo import set_config_value, reset_dynamodb, get_config_value

        reset_dynamodb()
        set_config_value("aws_permission_set_ids", {"ReadOnly": "arn:ps/ro"})
        assert get_config_value("aws_permission_set_ids") == {"ReadOnly": "arn:ps/ro"}

    def test_writes_a_native_bool_not_a_json_string(self, dynamodb):
        """Phase 5 Task 8 (PUT /v1/config/auto-approve): both existing readers
        of the auto_approve flag (handlers/actions.py,
        services/submission_delivery.py) call
        get_config_value("auto_approve", consistent=True) and treat the result
        truthily. A JSON-encoded string "false" is ALSO truthy in Python, so
        the stored DynamoDB item's config_value attribute must be a real
        bool, not a str -- this reads the RAW item back (not through
        get_config_value's own decoding) so a regression that starts
        JSON-encoding booleans is caught even if get_config_value's decode
        step were to compensate for it."""
        from src.config import get_table_name
        from src.services.dynamo import set_config_value, reset_dynamodb, get_config_value

        reset_dynamodb()
        set_config_value("auto_approve", False)

        table = boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("config"))
        raw_item = table.get_item(Key={"config_key": "auto_approve"})["Item"]
        assert raw_item["config_value"] is False
        assert isinstance(raw_item["config_value"], bool)

        # And the round trip through the real reader: a stored native False
        # must read back as False, not as a truthy non-empty string.
        assert get_config_value("auto_approve", consistent=True) is False

    def test_set_auto_approve_enabled_round_trips_through_core_config(self, dynamodb):
        """The actual delegate PUT /v1/config/auto-approve calls
        (src.core.config.set_auto_approve_enabled), exercised end to end
        against real (moto) DynamoDB: enabling then disabling must each read
        back as the real bool, through the SAME reader
        (auto_approve_enabled) the route and both legacy Slack call sites
        share.

        Also asserts the RAW stored item's type directly (not only the
        decoded read through get_config_value/auto_approve_enabled), through
        the delegate itself rather than a bare set_config_value call -- a
        future edit that reintroduces json.dumps inside
        set_auto_approve_enabled (or a change to what it passes through)
        would otherwise not be caught by a decoded-value-only assertion,
        since json.loads(json.dumps(False)) also decodes back to a Python
        bool."""
        from src.config import get_table_name
        from src.core.config import auto_approve_enabled, set_auto_approve_enabled
        from src.services.dynamo import reset_dynamodb

        reset_dynamodb()

        table = boto3.resource("dynamodb", region_name="us-east-1").Table(get_table_name("config"))

        set_auto_approve_enabled(True)
        assert auto_approve_enabled() is True
        raw_true = table.get_item(Key={"config_key": "auto_approve"})["Item"]
        assert raw_true["config_value"] is True
        assert isinstance(raw_true["config_value"], bool)

        set_auto_approve_enabled(False)
        assert auto_approve_enabled() is False
        raw_false = table.get_item(Key={"config_key": "auto_approve"})["Item"]
        assert raw_false["config_value"] is False
        assert isinstance(raw_false["config_value"], bool)


class TestUpdateAccountAvailableRoles:
    def test_round_trips_for_write_amplification_guard(self, dynamodb):
        """available_roles read back from real DynamoDB (Decimal duration_hours)
        must still equal the plain-int dict apply_aws_available_roles computes,
        or the unchanged-account skip-write guard silently breaks."""
        import boto3 as _boto3
        from src.services.dynamo import (
            update_account_available_roles,
            get_accounts_by_provider,
            reset_dynamodb,
        )
        from src.services.sync import _aws_role_entry

        reset_dynamodb()
        _boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts").put_item(
            Item={"account_id": "123456789012", "account_name": "Prod", "cloud_provider": "aws"}
        )
        desired = [_aws_role_entry("AdminPermissions"), _aws_role_entry("ReadOnly")]
        update_account_available_roles("123456789012", desired)
        stored = next(a for a in get_accounts_by_provider("aws") if a["account_id"] == "123456789012")
        assert stored["available_roles"] == desired


# --- Task 9: status-index listing + actor revoke conditional write ---


def _seed_request(
    status,
    *,
    permission="AdminAccess",
    account_id="100012345678",
    cloud_provider="alicloud",
    user_email="user@company.com",
):
    from src.services.dynamo import save_access_request

    request = AccessRequest.create(
        user_email=user_email,
        slack_user_id="U12345",
        account_id=account_id,
        cloud_provider=cloud_provider,
        permission=permission,
        justification="Need access",
    )
    request.status = status
    save_access_request(request)
    return request


def test_list_requests_by_status_returns_only_matching_status(dynamodb):
    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    approved = {_seed_request("approved").request_id for _ in range(3)}
    _seed_request("pending")
    _seed_request("denied")

    requests, cursor = list_requests_by_status("approved")

    assert {r.request_id for r in requests} == approved
    assert all(r.status == "approved" for r in requests)
    assert cursor is None


def test_list_requests_by_status_paginates_with_cursor(dynamodb):
    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    seeded = {_seed_request("granted").request_id for _ in range(3)}

    first, cursor = list_requests_by_status("granted", limit=2)
    assert len(first) == 2
    assert cursor is not None

    second, final_cursor = list_requests_by_status("granted", limit=2, start_key=cursor)
    assert {r.request_id for r in first + second} == seeded
    assert final_cursor is None


def test_list_requests_by_status_empty_for_unknown_status(dynamodb):
    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    _seed_request("approved")

    requests, cursor = list_requests_by_status("revoked")

    assert requests == []
    assert cursor is None


def test_list_requests_by_status_still_queries_status_index_unchanged(dynamodb):
    """PIN: the reconciliation reader must not be repointed at ``by_status``.

    ``list_requests_by_status`` is shared with ``grant_reconciliation``, which
    has no ordering requirement -- the Explorer ordering fix added a SIBLING
    reader (``list_requests_by_status_newest_first``) instead of touching this
    one. Asserted here via a moto ``ClientError`` doorstop: attribute
    ``account_id`` is not part of either index's key schema, so passing it as
    an ``IndexName`` name would 400 if this function ever queried anything
    other than ``status-index`` -- but the direct, honest check is simpler and
    just as effective: patch boto3's own Table.query and inspect the
    IndexName it was called with.
    """
    from unittest.mock import patch

    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    _seed_request("approved")

    from src.services import dynamo as dynamo_module

    real_table = dynamo_module._get_dynamodb().Table(get_table_name("access_requests"))
    with patch.object(real_table, "query", wraps=real_table.query) as spy:
        with patch.object(dynamo_module, "_get_dynamodb") as mock_get_ddb:
            mock_get_ddb.return_value.Table.return_value = real_table
            list_requests_by_status("approved")

    assert spy.call_args.kwargs["IndexName"] == "status-index"
    assert "ScanIndexForward" not in spy.call_args.kwargs


def test_list_requests_by_status_newest_first_returns_status_index_partition_ordered(dynamodb):
    """The Explorer ordering fix: newest ``created_at`` first, via ``by_status``."""
    from src.services.dynamo import list_requests_by_status_newest_first, reset_dynamodb, save_access_request

    reset_dynamodb()
    oldest = _seed_request("granted")
    oldest.created_at = "2026-01-01T00:00:00+00:00"
    save_access_request(oldest)
    newest = _seed_request("granted")
    newest.created_at = "2026-06-01T00:00:00+00:00"
    save_access_request(newest)
    middle = _seed_request("granted")
    middle.created_at = "2026-03-01T00:00:00+00:00"
    save_access_request(middle)

    requests, cursor = list_requests_by_status_newest_first("granted")

    assert [r.request_id for r in requests] == [
        newest.request_id,
        middle.request_id,
        oldest.request_id,
    ]
    assert cursor is None


def test_list_requests_by_status_newest_first_paginates_with_cursor(dynamodb):
    from src.services.dynamo import list_requests_by_status_newest_first, reset_dynamodb

    reset_dynamodb()
    seeded = {_seed_request("granted").request_id for _ in range(3)}

    first, cursor = list_requests_by_status_newest_first("granted", limit=2)
    assert len(first) == 2
    assert cursor is not None

    second, final_cursor = list_requests_by_status_newest_first("granted", limit=2, start_key=cursor)
    assert {r.request_id for r in first + second} == seeded
    assert final_cursor is None


@pytest.mark.parametrize("status", ["approved", "granted", "finalizing", "grant_pending"])
def test_revoke_request_for_actor_writes_revocation_fields(dynamodb, status):
    import boto3 as _boto3
    from src.services.dynamo import (
        get_access_request,
        list_requests_by_status,
        reset_dynamodb,
        revoke_request_for_actor,
    )

    reset_dynamodb()
    request = _seed_request(status)

    changed = revoke_request_for_actor(
        request.request_id,
        actor="U-ADMIN",
        expected_statuses=("approved", "granted", "finalizing", "grant_pending"),
        revoked_at="2026-08-09T10:00:00+00:00",
    )

    assert changed is True
    saved = get_access_request(request.request_id, consistent=True)
    assert saved.status == "revoked"
    item = (
        _boto3.resource("dynamodb", region_name="us-east-1")
        .Table("test-access-requests")
        .get_item(Key={"request_id": request.request_id}, ConsistentRead=True)["Item"]
    )
    assert item["revoked_by"] == "U-ADMIN"
    assert item["revoked_at"] == "2026-08-09T10:00:00+00:00"
    # the new status is queryable through the status-index GSI
    listed, _ = list_requests_by_status("revoked")
    assert [r.request_id for r in listed] == [request.request_id]


def test_revoke_request_for_actor_removes_the_scheduling_attribute_set(dynamodb):
    import boto3 as _boto3
    from src.services.dynamo import (
        reset_dynamodb,
        revoke_request_for_actor,
        save_access_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
    )
    request.status = "granted"
    removable = {
        "provider_operation_id": "task-1",
        "processing_attempt_id": "attempt-1",
        "processing_started_at": "2026-08-09T07:58:00+00:00",
        "reconciliation_generation": 3,
        "reconciliation_owner": "owner-1",
        "reconciliation_claimed_at": "2026-08-09T07:59:00+00:00",
        "reconciliation_alerted_at": "2026-08-09T07:59:30+00:00",
        "reconciliation_manual_review_at": "2026-08-09T07:59:45+00:00",
        "grant_expiry_due_at": "2026-08-09T18:00:00+00:00",
        "scheduler_arn": (f"arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-{request.request_id}"),
        "scheduler_name": f"revoke-{request.request_id}",
        "expires_at": "2026-08-09T20:00:00+00:00",
        "finalization_started_at": "2026-08-09T08:00:00+00:00",
        "finalization_attempt_id": "final-1",
    }
    for field, value in removable.items():
        setattr(request, field, value)
    save_access_request(request)

    assert (
        revoke_request_for_actor(
            request.request_id,
            actor="U-ADMIN",
            expected_statuses=("granted",),
            revoked_at="2026-08-09T10:00:00+00:00",
        )
        is True
    )

    item = (
        _boto3.resource("dynamodb", region_name="us-east-1")
        .Table("test-access-requests")
        .get_item(Key={"request_id": request.request_id}, ConsistentRead=True)["Item"]
    )
    for field in removable:
        assert field not in item, f"{field} should have been REMOVEd"
    assert item["status"] == "revoked"


def test_revoke_request_for_actor_returns_false_on_concurrent_transition(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        reset_dynamodb,
        revoke_request_for_actor,
    )

    reset_dynamodb()
    request = _seed_request("granted")

    # a concurrent expiry moved the row out from under us
    assert (
        revoke_request_for_actor(
            request.request_id,
            actor="U-ADMIN",
            expected_statuses=("granted",),
            revoked_at="2026-08-09T10:00:00+00:00",
        )
        is True
    )

    # second attempt sees "revoked", which is not in expected_statuses
    assert (
        revoke_request_for_actor(
            request.request_id,
            actor="U-OTHER",
            expected_statuses=("granted",),
            revoked_at="2026-08-09T11:00:00+00:00",
        )
        is False
    )

    saved = get_access_request(request.request_id, consistent=True)
    assert saved.status == "revoked"


def test_revoke_request_for_actor_returns_false_for_inactive_status(dynamodb):
    from src.services.dynamo import (
        get_access_request,
        reset_dynamodb,
        revoke_request_for_actor,
    )

    reset_dynamodb()
    request = _seed_request("expired")

    assert (
        revoke_request_for_actor(
            request.request_id,
            actor="U-ADMIN",
            expected_statuses=("approved", "granted", "finalizing", "grant_pending"),
            revoked_at="2026-08-09T10:00:00+00:00",
        )
        is False
    )
    assert get_access_request(request.request_id, consistent=True).status == "expired"


def test_revoke_request_for_actor_rejects_empty_arguments(dynamodb):
    from src.services.dynamo import reset_dynamodb, revoke_request_for_actor

    reset_dynamodb()
    with pytest.raises(ValueError):
        revoke_request_for_actor("", actor="U1", expected_statuses=("granted",), revoked_at="2026-08-09T10:00:00+00:00")
    with pytest.raises(ValueError):
        revoke_request_for_actor(
            "req-1", actor="", expected_statuses=("granted",), revoked_at="2026-08-09T10:00:00+00:00"
        )
    with pytest.raises(ValueError):
        revoke_request_for_actor("req-1", actor="U1", expected_statuses=(), revoked_at="2026-08-09T10:00:00+00:00")


def test_list_requests_by_status_names_the_grant_it_skips(dynamodb, caplog):
    """A malformed row here is a LIVE grant that becomes invisible to the
    operator and unrevokable through this engine -- unlike the redrive listers,
    where a skipped row stays pending and the next sweep retries it. There is
    no next sweep, so the warning must name the row."""
    import boto3 as _boto3
    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    good = _seed_request("granted")
    # a row missing the required user_email attribute: from_item raises KeyError
    _boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").put_item(
        Item={
            "request_id": "req-corrupt",
            "slack_user_id": "U12345",
            "account_id": "100012345678",
            "cloud_provider": "alicloud",
            "permission": "AdminAccess",
            "justification": "Need access",
            "status": "granted",
            "created_at": "2026-08-09T00:00:00+00:00",
        }
    )

    with caplog.at_level("WARNING"):
        requests, _ = list_requests_by_status("granted")

    # the good row still comes back: one bad row must not blind the caller
    assert [r.request_id for r in requests] == [good.request_id]
    assert "request_id=req-corrupt" in caplog.text
    assert "status=granted" in caplog.text
    assert "exception_class=KeyError" in caplog.text
    assert "unrevokable" in caplog.text


def test_list_requests_by_status_skip_log_survives_an_unidentifiable_row(dynamodb, caplog):
    """The row is malformed by assumption, so identifying it must not raise."""
    import boto3 as _boto3
    from unittest.mock import patch

    from src.services.dynamo import list_requests_by_status, reset_dynamodb

    reset_dynamodb()
    _seed_request("granted")

    class Hostile(dict):
        """A row that fails from_item AND refuses to be identified."""

        def get(self, *args, **kwargs):
            raise RuntimeError("cannot read this row")

    table = _boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
    with (
        patch.object(table, "query", return_value={"Items": [Hostile()]}),
        patch("src.services.dynamo._get_dynamodb") as mock_resource,
    ):
        mock_resource.return_value.Table.return_value = table
        with caplog.at_level("WARNING"):
            requests, cursor = list_requests_by_status("granted")

    # the page is still returned rather than the whole query blowing up
    assert requests == []
    assert cursor is None
    assert "request_id=unknown" in caplog.text


class TestAuditLogPersistence:
    def _event(
        self,
        *,
        date="2026-08-08",
        event_time,
        event_id,
        action="request.created",
        actor="alice@acme.example",
        actor_type="user",
        request_id="req-1",
    ):
        return {
            "date": date,
            "timestamp": f"{event_time}#{event_id}",
            "event_id": event_id,
            "event_time": event_time,
            "actor": actor,
            "actor_type": actor_type,
            "action": action,
            "request_id": request_id,
        }

    def test_put_and_query_round_trip(self, dynamodb):
        from src.services.dynamo import put_audit_event, query_audit_events_for_date

        put_audit_event(self._event(event_time="2026-08-08T10:00:00+00:00", event_id="e1"))
        events, next_key = query_audit_events_for_date("2026-08-08")

        assert next_key is None
        assert len(events) == 1
        assert events[0]["event_id"] == "e1"
        assert events[0]["action"] == "request.created"
        assert events[0]["event_time"] == "2026-08-08T10:00:00+00:00"

    def test_identical_timestamps_do_not_overwrite(self, dynamodb):
        """The composite SK is the whole point: same instant, two events, both survive."""
        from src.services.dynamo import put_audit_event, query_audit_events_for_date

        same = "2026-08-08T10:00:00+00:00"
        put_audit_event(self._event(event_time=same, event_id="e1", action="request.approved"))
        put_audit_event(self._event(event_time=same, event_id="e2", action="grant.created"))

        events, _ = query_audit_events_for_date("2026-08-08")
        assert {e["action"] for e in events} == {"request.approved", "grant.created"}

    def test_query_is_ascending_by_timestamp(self, dynamodb):
        from src.services.dynamo import put_audit_event, query_audit_events_for_date

        put_audit_event(self._event(event_time="2026-08-08T12:00:00+00:00", event_id="late"))
        put_audit_event(self._event(event_time="2026-08-08T09:00:00+00:00", event_id="early"))

        events, _ = query_audit_events_for_date("2026-08-08")
        assert [e["event_id"] for e in events] == ["early", "late"]

    def test_query_time_range_is_inclusive_of_boundary_events(self, dynamodb):
        from src.services.dynamo import put_audit_event, query_audit_events_for_date

        for hour, eid in (("09", "a"), ("10", "b"), ("11", "c")):
            put_audit_event(self._event(event_time=f"2026-08-08T{hour}:00:00+00:00", event_id=eid))

        events, _ = query_audit_events_for_date(
            "2026-08-08",
            start_ts="2026-08-08T10:00:00+00:00",
            end_ts="2026-08-08T11:00:00+00:00",
        )
        assert [e["event_id"] for e in events] == ["b", "c"]

    def test_query_paginates_and_returns_last_key(self, dynamodb):
        from src.services.dynamo import put_audit_event, query_audit_events_for_date

        for i in range(3):
            put_audit_event(self._event(event_time=f"2026-08-08T1{i}:00:00+00:00", event_id=f"e{i}"))

        first, key = query_audit_events_for_date("2026-08-08", limit=2)
        assert len(first) == 2
        assert key is not None

        second, key2 = query_audit_events_for_date("2026-08-08", limit=2, start_key=key)
        assert [e["event_id"] for e in second] == ["e2"]
        assert key2 is None

    def test_query_for_request_filters_by_request_id_across_dates(self, dynamodb):
        from src.services.dynamo import put_audit_event, query_audit_events_for_request

        put_audit_event(self._event(event_time="2026-08-08T09:00:00+00:00", event_id="mine", request_id="req-1"))
        put_audit_event(self._event(event_time="2026-08-08T09:30:00+00:00", event_id="other", request_id="req-2"))
        put_audit_event(
            self._event(
                date="2026-08-09", event_time="2026-08-09T09:00:00+00:00", event_id="mine-next-day", request_id="req-1"
            )
        )

        events = query_audit_events_for_request("req-1", date_hint="2026-08-08")
        assert [e["event_id"] for e in events] == ["mine", "mine-next-day"]

    def test_query_for_request_returns_empty_for_unknown_id(self, dynamodb):
        from src.services.dynamo import query_audit_events_for_request

        assert query_audit_events_for_request("nope", date_hint="2026-08-08") == []


class TestRequestListIndexes:
    """The two GSIs behind GET /v1/requests. Queries only -- never a scan."""

    def _save(self, **overrides):
        from src.services.dynamo import reset_dynamodb, save_access_request

        reset_dynamodb()
        base = dict(
            request_id="req-1",
            user_email="alice@acme.example",
            slack_user_id="U1",
            account_id="123456789012",
            cloud_provider="aws",
            permission="ReadOnly",
            justification="j",
            status="pending",
            created_at="2026-08-08T09:00:00+00:00",
        )
        base.update(overrides)
        save_access_request(AccessRequest(**base))

    def test_by_status_returns_newest_first(self, dynamodb):
        from src.services.dynamo import query_requests_by_status

        self._save(request_id="old", created_at="2026-08-01T09:00:00+00:00")
        self._save(request_id="new", created_at="2026-08-08T09:00:00+00:00")

        requests, next_key = query_requests_by_status("pending")
        assert [r.request_id for r in requests] == ["new", "old"]
        assert next_key is None

    def test_by_status_excludes_other_statuses(self, dynamodb):
        from src.services.dynamo import query_requests_by_status

        self._save(request_id="p", status="pending")
        self._save(request_id="g", status="granted")

        requests, _ = query_requests_by_status("granted")
        assert [r.request_id for r in requests] == ["g"]

    def test_by_status_paginates(self, dynamodb):
        from src.services.dynamo import query_requests_by_status

        for i in range(3):
            self._save(request_id=f"r{i}", created_at=f"2026-08-0{i + 1}T09:00:00+00:00")

        first, key = query_requests_by_status("pending", limit=2)
        assert len(first) == 2 and key is not None
        second, key2 = query_requests_by_status("pending", limit=2, start_key=key)
        assert len(second) == 1 and key2 is None

    def test_a_user_email_gsi_would_break_every_provisional_write(self, dynamodb):
        """Why there is no by_requester GSI: it would break the write path.

        The design spec asks for ``by_requester (requester_email, created_at)``.
        No ``requester_email`` attribute exists -- ``AccessRequest`` persists via
        ``asdict()``, so the real attribute is ``user_email`` -- and keying the
        index on ``user_email`` is not merely sparse, it is *poisonous*:
        ``core.requests.build_provisional`` writes ``user_email=""`` and
        ``to_item()`` filters only ``None``, so the empty string is stored.
        DynamoDB skips indexing an ABSENT attribute; it REJECTS a PutItem whose
        item carries a GSI key attribute set to an empty string. Creating the
        index would therefore fail every access-request submission in
        production, not just hide in-flight rows.

        This test pins the DynamoDB behavior that forces requester scoping to be
        done by post-filtering a by_status query instead.
        """
        import boto3 as _boto3

        client = _boto3.client("dynamodb", region_name="us-east-1")
        client.update_table(
            TableName="test-access-requests",
            AttributeDefinitions=[
                {"AttributeName": "user_email", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexUpdates=[
                {
                    "Create": {
                        "IndexName": "by_requester",
                        "KeySchema": [
                            {"AttributeName": "user_email", "KeyType": "HASH"},
                            {"AttributeName": "created_at", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    }
                }
            ],
        )

        with pytest.raises(ClientError) as excinfo:
            self._save(request_id="provisional", user_email="")
        assert "empty string" in str(excinfo.value)

    def test_blank_key_value_never_queries(self, dynamodb):
        from src.services.dynamo import query_requests_by_status

        assert query_requests_by_status("") == ([], None)

    def test_non_positive_limit_is_rejected(self, dynamodb):
        from src.services.dynamo import query_requests_by_status

        with pytest.raises(ValueError):
            query_requests_by_status("pending", limit=0)

    def test_malformed_row_is_skipped_not_fatal(self, dynamodb):
        import boto3 as _boto3

        from src.services.dynamo import query_requests_by_status, reset_dynamodb

        self._save(request_id="good")
        # A row missing required AccessRequest attributes must not take the page down.
        _boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests").put_item(
            Item={
                "request_id": "broken",
                "status": "pending",
                "created_at": "2026-08-09T09:00:00+00:00",
            }
        )
        reset_dynamodb()

        requests, _ = query_requests_by_status("pending")
        assert [r.request_id for r in requests] == ["good"]


class TestAgentRequestRollingLimitQueries:
    """Task 12 (rolling per-user agent-request limits), code-review follow-up:
    the unit tests in tests/core/test_agent_grants.py exercise
    agent_grants._enforce_rolling_limits against an in-memory fake that can
    never truncate a page walk or apply a real DynamoDB FilterExpression.
    This class runs query_agent_requests_by_status_since/
    count_agent_requests_since/nth_oldest_agent_request_created_at_since
    against real (moto) DynamoDB to prove: correctness across pages, that
    the server-side FilterExpression actually filters, and that a forced
    page-cap truncation fails OPEN (undercounts, never crashes or blocks)
    exactly as agent_grants assumes.
    """

    def _save_agent(self, **overrides):
        from src.services.dynamo import reset_dynamodb, save_access_request

        reset_dynamodb()
        base = dict(
            request_id="agent-1",
            user_email="dev@acme.example",
            slack_user_id="U1",
            account_id="123456789012",
            cloud_provider="aws",
            permission="s3-read",
            justification="j",
            status="denied",
            created_at="2026-08-08T09:00:00+00:00",
            grant_kind="agent_session",
        )
        base.update(overrides)
        save_access_request(AccessRequest(**base))

    # -- query_agent_requests_by_status_since: range bound + FilterExpression

    def test_range_bound_excludes_rows_at_or_before_since(self, dynamodb):
        from src.services.dynamo import query_agent_requests_by_status_since

        self._save_agent(request_id="before", created_at="2026-08-08T08:00:00+00:00")
        self._save_agent(request_id="exactly-since", created_at="2026-08-08T09:00:00+00:00")
        self._save_agent(request_id="after", created_at="2026-08-08T09:00:01+00:00")

        requests, _ = query_agent_requests_by_status_since("denied", "2026-08-08T09:00:00+00:00")
        # gt(), not gte() -- a row with created_at EQUAL to the cutoff must
        # not count (matches the >-not->= contract every caller relies on).
        assert [r.request_id for r in requests] == ["after"]

    def test_filter_expression_excludes_a_different_users_row_from_the_page(self, dynamodb):
        from src.services.dynamo import query_agent_requests_by_status_since

        self._save_agent(request_id="mine", user_email="dev@acme.example")
        self._save_agent(request_id="theirs", user_email="someone-else@acme.example")

        requests, _ = query_agent_requests_by_status_since(
            "denied",
            "2020-01-01T00:00:00+00:00",
            requester_email="dev@acme.example",
        )
        assert [r.request_id for r in requests] == ["mine"]

    def test_filter_expression_excludes_a_non_agent_session_row_from_the_page(self, dynamodb):
        from src.services.dynamo import query_agent_requests_by_status_since

        self._save_agent(request_id="agent-row", grant_kind="agent_session")
        self._save_agent(request_id="human-row", grant_kind=None)

        requests, _ = query_agent_requests_by_status_since(
            "denied",
            "2020-01-01T00:00:00+00:00",
            requester_email="dev@acme.example",
        )
        assert [r.request_id for r in requests] == ["agent-row"]

    def test_filter_expression_is_case_sensitive_unlike_the_python_post_filter(self, dynamodb):
        # Documents the exact gap query_agent_requests_by_status_since's own
        # docstring calls out: the FilterExpression equality is case
        # -SENSITIVE, so a differently-cased requester_email filters away a
        # row that a casefolded compare would still match. Callers (the
        # count/oldest walk) must never rely on this filter alone for
        # identity -- this pins WHY.
        from src.services.dynamo import query_agent_requests_by_status_since

        self._save_agent(request_id="mixed-case", user_email="Dev@Acme.Example")

        requests, _ = query_agent_requests_by_status_since(
            "denied",
            "2020-01-01T00:00:00+00:00",
            requester_email="dev@acme.example",
        )
        assert requests == []  # filtered away server-side despite being the same person

    def test_empty_filtered_page_with_a_live_cursor_is_not_the_end(self, dynamodb):
        # DynamoDB applies Limit BEFORE FilterExpression: a page can come
        # back with zero matching items and a non-null LastEvaluatedKey
        # because the raw page was full of OTHER rows that all got
        # filtered out. A caller (or this test) that stops paging on an
        # empty `requests` list rather than a None cursor would silently
        # miss real matches on a later page.
        from src.services.dynamo import query_agent_requests_by_status_since

        # The query is newest-first (ScanIndexForward=False). "mine" is the
        # OLDEST row -- created before all 3 other-user rows -- so with
        # limit=1 the walk must page PAST the 3 newer other-user rows (each
        # one entirely filtered away, but each page still carrying a live
        # cursor) before it can reach "mine". Seeding "mine" as the newest
        # row would let it return on page 1, before any empty filtered page
        # is ever produced -- which would make this test pass even if the
        # walk wrongly stopped on an empty page instead of a None cursor.
        self._save_agent(request_id="mine", user_email="dev@acme.example", created_at="2026-08-01T09:00:00+00:00")
        for i in range(3):
            self._save_agent(
                request_id=f"other-{i}",
                user_email="someone-else@acme.example",
                created_at=f"2026-08-0{i + 2}T09:00:00+00:00",
            )

        start_key = None
        seen: list[str] = []
        for _ in range(5):  # bounded loop -- a real caller would use its own page cap
            page, start_key = query_agent_requests_by_status_since(
                "denied",
                "2020-01-01T00:00:00+00:00",
                requester_email="dev@acme.example",
                limit=1,
                start_key=start_key,
            )
            seen.extend(r.request_id for r in page)
            if start_key is None:
                break
        assert seen == ["mine"]

    # -- count_agent_requests_since / nth_oldest_agent_request_created_at_since

    def test_count_and_nth_oldest_across_multiple_pages(self, dynamodb, monkeypatch):
        import src.services.dynamo as dynamo_module
        from src.services.dynamo import count_agent_requests_since, nth_oldest_agent_request_created_at_since

        # Force one row per page -- with the real 100-item default, all 5
        # rows fit on a single page and this test would pass even if
        # pagination across pages (LastEvaluatedKey handling, matches
        # accumulating across multiple query_agent_requests_by_status_since
        # calls) were broken.
        monkeypatch.setattr(dynamo_module, "AGENT_REQUEST_COUNT_PAGE_SIZE", 1)

        ages = [f"2026-08-08T{9 + i:02d}:00:00+00:00" for i in range(5)]  # 09:00 .. 13:00
        for i, created_at in enumerate(ages):
            self._save_agent(request_id=f"r{i}", created_at=created_at)

        count, truncated = count_agent_requests_since("dev@acme.example", "2020-01-01T00:00:00+00:00")
        assert count == 5 and truncated is False
        assert nth_oldest_agent_request_created_at_since("dev@acme.example", "2020-01-01T00:00:00+00:00", 1) == ages[0]
        assert nth_oldest_agent_request_created_at_since("dev@acme.example", "2020-01-01T00:00:00+00:00", 3) == ages[2]
        assert nth_oldest_agent_request_created_at_since("dev@acme.example", "2020-01-01T00:00:00+00:00", 5) == ages[4]
        # n beyond how many rows exist -> None, not an IndexError.
        assert nth_oldest_agent_request_created_at_since("dev@acme.example", "2020-01-01T00:00:00+00:00", 6) is None

    def test_count_spans_every_countable_status(self, dynamodb):
        from src.services.dynamo import AGENT_REQUEST_COUNTABLE_STATUSES, count_agent_requests_since

        for i, status in enumerate(AGENT_REQUEST_COUNTABLE_STATUSES):
            self._save_agent(request_id=f"r{i}", status=status, created_at=f"2026-08-08T{9 + i:02d}:00:00+00:00")

        count, truncated = count_agent_requests_since("dev@acme.example", "2020-01-01T00:00:00+00:00")
        assert count == len(AGENT_REQUEST_COUNTABLE_STATUSES) and truncated is False

    def test_forced_truncation_undercounts_and_reports_truncated_true(self, dynamodb, monkeypatch):
        # Force the page cap down to 1 page of 1 item per status so a
        # SECOND matching row in the same status partition is provably
        # unreachable -- this is the real DynamoDB pagination behavior
        # agent_grants._enforce_rolling_limits assumes exists when it
        # decides to fail open and emit agent.request.rate_limit_degraded.
        import src.services.dynamo as dynamo_module

        monkeypatch.setattr(dynamo_module, "AGENT_REQUEST_COUNT_MAX_PAGES", 1)
        monkeypatch.setattr(dynamo_module, "AGENT_REQUEST_COUNT_PAGE_SIZE", 1)

        self._save_agent(request_id="r0", status="denied", created_at="2026-08-08T09:00:00+00:00")
        self._save_agent(request_id="r1", status="denied", created_at="2026-08-08T10:00:00+00:00")

        count, truncated = dynamo_module.count_agent_requests_since("dev@acme.example", "2020-01-01T00:00:00+00:00")
        # Undercounts (sees only what one page of size 1 could carry) --
        # never crashes, never silently reports a false "complete" answer.
        assert count < 2
        assert truncated is True

    def test_untruncated_walk_reports_truncated_false(self, dynamodb, monkeypatch):
        # Sibling of the truncation test above: the SAME tiny page budget,
        # but few enough rows that every status partition's cursor goes
        # None before the cap is hit -- truncated must read False here, or
        # every rolling-limit check would falsely fail open forever.
        import src.services.dynamo as dynamo_module

        monkeypatch.setattr(dynamo_module, "AGENT_REQUEST_COUNT_MAX_PAGES", 1)
        monkeypatch.setattr(dynamo_module, "AGENT_REQUEST_COUNT_PAGE_SIZE", 100)

        self._save_agent(request_id="r0", status="denied", created_at="2026-08-08T09:00:00+00:00")

        count, truncated = dynamo_module.count_agent_requests_since("dev@acme.example", "2020-01-01T00:00:00+00:00")
        assert count == 1 and truncated is False

    def test_count_returns_zero_for_a_blank_email(self, dynamodb):
        from src.services.dynamo import count_agent_requests_since

        self._save_agent(request_id="r0")
        count, truncated = count_agent_requests_since("", "2020-01-01T00:00:00+00:00")
        assert count == 0 and truncated is False


def test_failed_grant_pending_transition_removes_the_operation_id_it_fenced_on(
    dynamodb,
):
    """Regression pin for the incident's misleading forensics.

    The failed row showed NO ``provider_operation_id``, which reads like
    "the provider was never called". It is the opposite. The ``failed`` leg of
    ``_transition_provider_request`` REMOVES ``provider_operation_id``
    (src/services/dynamo.py, the ``else:`` branch's
    ``removals.append("provider_operation_id")``), while the very same write
    is CONDITIONED on ``provider_operation_id = :expected_operation_id`` and
    rejects a blank one. So a successful failed-write is positive proof the
    row HAD an operation id -- i.e. that ``create_account_assignment`` ran and
    returned a RequestId -- and the field's absence afterwards is the writer
    erasing its own fence, not evidence of a missing provider call.

    Both halves are pinned here so nobody re-reads an absent operation id as a
    never-called provider again, and so the erasure cannot silently stop.
    """
    from src.services.dynamo import (
        claim_grant_reconciliation,
        claim_request_processing,
        get_access_request,
        reset_dynamodb,
        save_access_request,
        transition_grant_pending_request,
        transition_processing_request,
    )

    reset_dynamodb()
    request = AccessRequest.create(
        user_email="user@company.com",
        slack_user_id="U12345",
        account_id="900000001016",
        cloud_provider="aws",
        permission="ps-8faef86aee5fdf80",
        justification="Need access",
    )
    save_access_request(request)
    assert (
        claim_request_processing(
            request.request_id,
            approver_id="U0EXAMPLE01",
            attempt_id="attempt-1",
            lease_seconds=600,
        )
        is True
    )
    scheduler_arn = "arn:aws:scheduler:region:account:schedule/group/revoke-request"
    assert (
        transition_processing_request(
            request.request_id,
            attempt_id="attempt-1",
            status="grant_pending",
            operation_id="aws-creation-request-id",
            grant_started_at="2026-08-13T05:24:41.008000+00:00",
            scheduler_arn=scheduler_arn,
            expires_at="2026-08-13T17:24:41+00:00",
        )
        is True
    )
    assert (
        claim_grant_reconciliation(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="aws-creation-request-id",
            expected_generation=0,
            owner_id="owner-1",
            lease_seconds=60,
            claimed_at="2026-08-13T05:24:42.188000+00:00",
        )
        is True
    )

    # The fence is real: a DIFFERENT operation id must not be able to fail it.
    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="some-other-operation-id",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="failed",
            clear_schedule=True,
        )
        is False
    )
    assert get_access_request(request.request_id, consistent=True).status == "grant_pending"

    assert (
        transition_grant_pending_request(
            request.request_id,
            attempt_id="attempt-1",
            operation_id="aws-creation-request-id",
            reconciliation_generation=1,
            reconciliation_owner="owner-1",
            status="failed",
            clear_schedule=True,
        )
        is True
    )

    failed = get_access_request(request.request_id, consistent=True)
    assert failed.status == "failed"
    # The erasure that made the live row look like a never-called provider.
    assert failed.provider_operation_id is None
    # granted_at is NOT cleared by the failed write -- which is why the live
    # row still carried 05:24:41.008 from the pre-grant safety write.
    assert failed.granted_at == "2026-08-13T05:24:41.008000+00:00"
    assert failed.scheduler_arn is None
    assert failed.expires_at is None


class TestDuplicateGuardAgainstTheRealIndex:
    """Task 8: pending_request_for_account against a REAL by_status GSI.

    The autouse ``_stub_pending_request_scan`` fixture in tests/conftest.py
    defaults the pending-request read to empty for the whole suite, which is
    what keeps 70 persistence-mocking tests from reaching boto3. That stub is
    faithful for those tests, but it means nothing else in the suite exercises
    the lookup's real query. These tests override it explicitly (moto-backed,
    real GSI, real rows) so the query itself -- key condition, newest-first
    ordering, hydration -- stays covered.
    """

    @pytest.fixture(autouse=True)
    def _use_the_real_query(self, dynamodb):
        """Undo the suite-wide stub for this class only.

        ``reset_dynamodb()`` is as load-bearing here as the patch is, and for a
        reason that does NOT show up when this class runs alone: the
        ``dynamodb`` fixture above never resets, so ``src.services.dynamo``'s
        cached boto3 resource leaks in from whichever test file ran earlier and
        points OUTSIDE this moto mock -- ``NoCredentialsError``. Every other
        group in this file resets for the same reason. Without it these four
        tests pass standalone and in full alphabetical order (a later file
        incidentally resets) but fail under ``-k``, ``-x``, sharding, or any
        collection-order change -- and they are the ONLY real-query coverage
        compensating for the suite-wide stub, so a silent break here is
        expensive. Reproduce with:
        ``pytest tests/core/test_requests_duplicate_guard.py tests/test_dynamo.py::TestDuplicateGuardAgainstTheRealIndex``

        Depends on ``dynamodb`` explicitly so the reset happens AFTER that
        fixture has created the tables inside the mock.
        """
        from unittest.mock import patch

        from src.services.dynamo import query_requests_by_status, reset_dynamodb

        reset_dynamodb()
        with patch("src.core.requests.query_requests_by_status", query_requests_by_status):
            yield

    def _store(self, *records):
        table = boto3.resource("dynamodb", region_name="us-east-1").Table("test-access-requests")
        for record in records:
            table.put_item(Item=record.to_item())

    def _pending(self, *, request_id, user_email, account_id, created_at):
        record = AccessRequest.create(
            user_email=user_email,
            slack_user_id="U01ABCDEFGH",
            account_id=account_id,
            cloud_provider="aws",
            permission="ReadOnly",
            justification="j",
            request_id=request_id,
        )
        record.created_at = created_at
        return record

    def test_it_finds_a_real_pending_row(self, dynamodb):
        from src.core.requests import pending_request_for_account

        self._store(
            self._pending(
                request_id="req-real",
                user_email="dana@acme.example",
                account_id="900000001002",
                created_at="2026-08-20T10:00:00+00:00",
            ),
        )
        found = pending_request_for_account("dana@acme.example", "900000001002")
        assert found is not None
        assert found.request_id == "req-real"

    def test_a_colleague_and_another_account_are_not_matched(self, dynamodb):
        from src.core.requests import pending_request_for_account

        self._store(
            self._pending(
                request_id="req-sam",
                user_email="sam@acme.example",
                account_id="900000001002",
                created_at="2026-08-20T10:00:00+00:00",
            ),
            self._pending(
                request_id="req-other-acct",
                user_email="dana@acme.example",
                account_id="900000001007",
                created_at="2026-08-20T10:01:00+00:00",
            ),
        )
        assert pending_request_for_account("dana@acme.example", "900000001002") is None

    def test_exclude_request_id_skips_the_row_in_a_real_query(self, dynamodb):
        """The self-exclusion both seams depend on, against the real index."""
        from src.core.requests import pending_request_for_account

        self._store(
            self._pending(
                request_id="req-mine",
                user_email="dana@acme.example",
                account_id="900000001002",
                created_at="2026-08-20T10:05:00+00:00",
            ),
            self._pending(
                request_id="req-older",
                user_email="dana@acme.example",
                account_id="900000001002",
                created_at="2026-08-20T10:00:00+00:00",
            ),
        )
        found = pending_request_for_account("dana@acme.example", "900000001002", exclude_request_id="req-mine")
        assert found is not None
        assert found.request_id == "req-older"

        only_self = pending_request_for_account("dana@acme.example", "900000001007", exclude_request_id="req-mine")
        assert only_self is None

    def test_a_non_pending_row_is_never_returned_by_the_real_query(self, dynamodb):
        from src.core.requests import pending_request_for_account

        approved = self._pending(
            request_id="req-approved",
            user_email="dana@acme.example",
            account_id="900000001002",
            created_at="2026-08-20T10:00:00+00:00",
        )
        approved.status = "approved"
        self._store(approved)
        assert pending_request_for_account("dana@acme.example", "900000001002") is None


def test_latest_agent_credential_expiry_reads_through_the_bounded_client():
    from unittest.mock import MagicMock, patch

    from src.services import dynamo

    with patch.object(dynamo, "get_interaction_dynamodb") as bounded, patch.object(dynamo, "_get_dynamodb") as default:
        for resource in (bounded, default):
            resource.return_value.Table.return_value.query = MagicMock(return_value={"Items": []})
        assert dynamo.latest_agent_credential_expiry("agent-1") is None

    default.assert_not_called()


def test_latest_agent_credential_expiry_takes_the_latest_across_the_ledger():
    from moto import mock_aws

    from src.services import dynamo

    with mock_aws():
        table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName=get_table_name("agent_issuances"),
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}, {"AttributeName": "issued_at", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "issued_at", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        dynamo.reset_dynamodb()
        try:
            assert dynamo.latest_agent_credential_expiry("agent-1") is None
            for issued_at, ttl in (("2026-01-01T00:00:00+00:00", 3600), ("2026-01-01T00:30:00+00:00", 900)):
                table.put_item(Item={"request_id": "agent-1", "issued_at": issued_at, "ttl_seconds": ttl})
            assert dynamo.latest_agent_credential_expiry("agent-1") == "2026-01-01T01:00:00+00:00"
        finally:
            dynamo.reset_dynamodb()
