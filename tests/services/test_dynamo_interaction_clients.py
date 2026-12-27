import boto3
import pytest
from botocore.stub import Stubber

import src.services.dynamo as dynamo
from src.config import get_table_name
from src.core import kill_switches
from src.security.deadline import ack_client_config


@pytest.fixture(autouse=True)
def _fresh_clients():
    dynamo.reset_dynamodb()
    kill_switches.reset_cache()
    yield
    dynamo.reset_dynamodb()
    kill_switches.reset_cache()


@pytest.fixture
def resource_builds(monkeypatch):
    real_resource = boto3.resource
    builds = []

    def counting_resource(*args, **kwargs):
        builds.append(kwargs.get("config"))
        return real_resource(*args, **kwargs)

    monkeypatch.setattr(boto3, "resource", counting_resource)
    return builds


def _client_config(resource):
    return resource.meta.client.meta.config


def test_the_default_resource_keeps_botocore_defaults():
    config = _client_config(dynamo._get_dynamodb())

    assert config.connect_timeout == 60
    assert config.read_timeout == 60


def test_the_interaction_resource_is_bounded_by_the_ack_config():
    ack = ack_client_config()
    config = _client_config(dynamo.get_interaction_dynamodb())

    assert (config.connect_timeout, config.read_timeout) == (ack.connect_timeout, ack.read_timeout)
    assert config.retries["total_max_attempts"] == 1


def test_the_interaction_resource_is_separate_from_the_default_one():
    assert dynamo.get_interaction_dynamodb() is not dynamo._get_dynamodb()


def test_priming_builds_each_resource_once_and_later_calls_build_nothing(resource_builds):
    dynamo.prime_dynamodb()
    kill_switches.prime_dynamodb()

    assert len(resource_builds) == 3
    dynamo._get_dynamodb()
    dynamo.get_interaction_dynamodb()
    kill_switches._get_dynamodb()

    assert len(resource_builds) == 3


def test_reset_drops_both_dynamodb_resources():
    dynamo.prime_dynamodb()

    dynamo.reset_dynamodb()

    assert dynamo._dynamodb is None
    assert dynamo._interaction_dynamodb is None


def test_an_interactive_config_read_uses_the_bounded_resource_and_not_the_default(monkeypatch):
    default = dynamo._get_dynamodb()
    interaction = dynamo.get_interaction_dynamodb()
    key = {"config_key": "admin_users"}

    with Stubber(interaction.meta.client) as stub:
        stub.add_response(
            "get_item",
            {"Item": {"config_key": {"S": "admin_users"}, "config_value": {"S": "[]"}}},
            {"TableName": get_table_name("config"), "Key": key},
        )
        value = dynamo.get_config_value("admin_users", dynamodb_resource=interaction)
        stub.assert_no_pending_responses()

    assert value == []
    assert dynamo._get_dynamodb() is default
