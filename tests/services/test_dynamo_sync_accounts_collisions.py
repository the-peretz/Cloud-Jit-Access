from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws


@pytest.fixture
def accounts_table():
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
        from src.services.dynamo import reset_dynamodb

        reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1").Table("test-accounts")
        reset_dynamodb()


def _account(account_id, name, provider):
    return {"account_id": account_id, "account_name": name, "cloud_provider": provider}


def test_cross_provider_put_is_refused_and_raises_at_end(accounts_table):
    from src.services.dynamo import AccountIdCollision, get_account, sync_accounts

    accounts_table.put_item(Item=_account("111", "Owned", "aws"))
    with pytest.raises(AccountIdCollision) as error:
        sync_accounts(
            "aws-gov", [{"account_id": "111", "account_name": "Intruder"}, {"account_id": "222", "account_name": "New"}]
        )
    assert error.value.provider == "aws-gov"
    assert error.value.collisions == (("111", "put"),)
    assert str(error.value) == "aws-gov: 1 account id collision(s)"
    assert get_account("111")["cloud_provider"] == "aws"
    assert get_account("222")["cloud_provider"] == "aws-gov"


def test_cross_provider_update_is_refused(accounts_table, monkeypatch):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    accounts_table.put_item(Item=_account("111", "Old", "tencent"))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda provider: [_account("111", "Stale", provider)])
    with pytest.raises(dynamo.AccountIdCollision) as error:
        dynamo.sync_accounts("aws-gov", [{"account_id": "111", "account_name": "Changed"}])
    assert error.value.collisions == (("111", "update"),)
    assert accounts_table.get_item(Key={"account_id": "111"})["Item"]["account_name"] == "Old"


def test_cross_provider_stale_delete_is_refused(accounts_table, monkeypatch):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    accounts_table.put_item(Item=_account("111", "Owned", "tencent"))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda provider: [_account("111", "Stale", provider)])
    with pytest.raises(dynamo.AccountIdCollision) as error:
        dynamo.sync_accounts("aws-gov", [{"account_id": "222", "account_name": "New"}])
    assert error.value.collisions == (("111", "delete"),)
    assert accounts_table.get_item(Key={"account_id": "111"})["Item"]["cloud_provider"] == "tencent"


def test_same_provider_put_race_counts_as_existing(accounts_table, monkeypatch):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda provider: [])
    accounts_table.put_item(Item=_account("111", "Raced", "aws-gov"))
    calls = []
    original_get_item = accounts_table.get_item

    def spy_get_item(**kwargs):
        calls.append(kwargs)
        return original_get_item(**kwargs)

    monkeypatch.setattr(accounts_table, "get_item", spy_get_item)
    result = dynamo.sync_accounts("aws-gov", [{"account_id": "111", "account_name": "Fresh"}])
    assert result == {"added": 0, "updated": 0, "deleted": 0}
    assert calls and all(call.get("ConsistentRead") is True for call in calls)


@pytest.mark.parametrize("provider", ["tencent", "aws-gov"])
def test_overlapping_same_provider_deletes_are_noop(accounts_table, monkeypatch, provider):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    accounts_table.put_item(Item=_account("111", "Stale", provider))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda ignored: [_account("111", "Stale", provider)])
    # Both invocations share the same stale GSI snapshot; the second delete
    # sees the row already removed by the first invocation.
    assert dynamo.sync_accounts(provider, [{"account_id": "222", "account_name": "Keep"}]) == {
        "added": 1,
        "updated": 0,
        "deleted": 1,
    }
    assert dynamo.sync_accounts(provider, [{"account_id": "222", "account_name": "Keep"}]) == {
        "added": 0,
        "updated": 0,
        "deleted": 0,
    }


def test_update_racing_concurrent_delete_is_skipped(accounts_table, monkeypatch):
    import src.services.dynamo as dynamo

    accounts_table.put_item(Item=_account("111", "Old", "aws-gov"))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda provider: [_account("111", "Old", provider)])
    accounts_table.delete_item(Key={"account_id": "111"})
    assert dynamo.sync_accounts("aws-gov", [{"account_id": "111", "account_name": "Renamed"}]) == {
        "added": 0,
        "updated": 0,
        "deleted": 0,
    }


@pytest.mark.parametrize(
    ("operation", "provider", "fetched"),
    [
        ("put", "aws-gov", [{"account_id": "111", "account_name": "Intruder"}]),
        ("update", "aws-gov", [{"account_id": "111", "account_name": "Changed"}]),
        ("delete", "aws-gov", [{"account_id": "222", "account_name": "New"}]),
    ],
)
def test_cross_provider_rows_collide_after_consistent_reread(accounts_table, monkeypatch, operation, provider, fetched):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    accounts_table.put_item(Item=_account("111", "Original", "tencent"))
    read_calls = []
    original_get = accounts_table.get_item

    def spy_get_item(**kwargs):
        read_calls.append(kwargs)
        return original_get(**kwargs)

    monkeypatch.setattr(accounts_table, "get_item", spy_get_item)
    if operation != "put":
        monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda ignored: [_account("111", "Stale", provider)])
    method = {"put": "put_item", "update": "update_item", "delete": "delete_item"}[operation]
    from botocore.exceptions import ClientError

    def cause_foreign_race(**kwargs):
        raise ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "condition"}}, method)

    monkeypatch.setattr(accounts_table, method, cause_foreign_race)
    with pytest.raises(dynamo.AccountIdCollision) as error:
        dynamo.sync_accounts(provider, fetched)
    assert error.value.collisions == (("111", operation),)
    assert read_calls and all(call.get("ConsistentRead") is True for call in read_calls)


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_same_provider_rows_are_noop_after_consistent_reread(accounts_table, monkeypatch, caplog, operation):
    import src.services.dynamo as dynamo
    from botocore.exceptions import ClientError

    provider = "aws-gov"
    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    accounts_table.put_item(Item=_account("111", "Original", provider))
    monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda ignored: [_account("111", "Stale", provider)])
    read_calls = []
    original_get = accounts_table.get_item

    def spy_get_item(**kwargs):
        read_calls.append(kwargs)
        return original_get(**kwargs)

    monkeypatch.setattr(accounts_table, "get_item", spy_get_item)
    method = {"update": "update_item", "delete": "delete_item"}[operation]

    def cause_same_provider_race(**kwargs):
        raise ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "condition"}}, method)

    monkeypatch.setattr(accounts_table, method, cause_same_provider_race)
    fetched = (
        [{"account_id": "111", "account_name": "Changed"}]
        if operation == "update"
        else [{"account_id": "222", "account_name": "New"}]
    )
    result = dynamo.sync_accounts(provider, fetched)

    assert result["updated"] == 0
    assert result["deleted"] == 0
    assert "sync.account_id_collision" not in caplog.text
    assert read_calls and all(call.get("ConsistentRead") is True for call in read_calls)


@pytest.mark.parametrize("operation", ["put", "update", "delete"])
def test_nonconditional_client_error_propagates_unchanged(accounts_table, monkeypatch, caplog, operation):
    import src.services.dynamo as dynamo
    from botocore.exceptions import ClientError

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: SimpleNamespace(Table=lambda name: accounts_table))
    provider = "aws-gov"
    if operation != "put":
        accounts_table.put_item(Item=_account("111", "Original", provider))
        monkeypatch.setattr(dynamo, "get_accounts_by_provider", lambda ignored: [_account("111", "Original", provider)])
    method = {"put": "put_item", "update": "update_item", "delete": "delete_item"}[operation]
    failure = ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "throttled"}}, method)
    monkeypatch.setattr(accounts_table, method, lambda **kwargs: (_ for _ in ()).throw(failure))
    fetched = (
        [{"account_id": "111", "account_name": "Changed"}]
        if operation != "delete"
        else [{"account_id": "222", "account_name": "New"}]
    )
    with pytest.raises(ClientError) as error:
        dynamo.sync_accounts(provider, fetched)
    assert error.value is failure
    assert "sync.account_id_collision" not in caplog.text


def test_other_accounts_continue_after_a_collision(accounts_table):
    from src.services.dynamo import AccountIdCollision, get_account, sync_accounts

    accounts_table.put_item(Item=_account("111", "Owned", "aws"))
    with pytest.raises(AccountIdCollision):
        sync_accounts(
            "aws-gov",
            [
                {"account_id": "111", "account_name": "Collision"},
                {"account_id": "222", "account_name": "Added"},
            ],
        )
    assert get_account("222") is not None


def test_collision_log_is_class_and_code_only(accounts_table, caplog):
    from src.services.dynamo import AccountIdCollision, sync_accounts

    accounts_table.put_item(Item=_account("111", "Owned", "aws"))
    with pytest.raises(AccountIdCollision):
        sync_accounts("aws-gov", [{"account_id": "111", "account_name": "Collision"}])
    assert "sync.account_id_collision provider=aws-gov account_id=111 op=put" in caplog.text
    assert "ConditionalCheckFailedException" not in caplog.text
    assert "botocore" not in caplog.text


def test_tencent_and_alicloud_unchanged_without_collision(accounts_table):
    from src.services.dynamo import sync_accounts

    accounts_table.put_item(Item=_account("t1", "One", "tencent"))
    accounts_table.put_item(Item=_account("a1", "Ali", "alicloud"))
    result = sync_accounts(
        "tencent", [{"account_id": "t1", "account_name": "One"}, {"account_id": "t2", "account_name": "Two"}]
    )
    assert result == {"added": 1, "updated": 0, "deleted": 0}
    assert accounts_table.get_item(Key={"account_id": "a1"})["Item"]["cloud_provider"] == "alicloud"
