import logging

import pytest

import src.config as config
from tests.support.fake_ssm import FakeSsm

ID_ENV, KEY_ENV, ZONE_ENV = "SSM_TENCENT_SECRET_ID", "SSM_TENCENT_SECRET_KEY", "SSM_TENCENT_ZONE_ID"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(config, "_monotonic", c)
    return c


@pytest.fixture
def ssm(monkeypatch):
    fake = FakeSsm({"/p/id": "v1", "/p/key": "k1", "/p/zone": "z1", "/p/jc": "j1", "/p/oci": "o1"})
    monkeypatch.setattr(config.boto3, "client", fake)
    monkeypatch.setenv(ID_ENV, "/p/id")
    monkeypatch.setenv(KEY_ENV, "/p/key")
    monkeypatch.setenv(ZONE_ENV, "/p/zone")
    monkeypatch.setenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", "/p/jc")
    monkeypatch.setenv("SSM_OCI_TENANCY_X", "/p/oci")
    return fake


def _id():
    return config._get_ssm_secret(ID_ENV, "TENCENTCLOUD_SECRET_ID")


def _key():
    return config._get_ssm_secret(KEY_ENV, "TENCENTCLOUD_SECRET_KEY")


def _zone():
    return config._get_ssm_secret(ZONE_ENV, "TENCENT_ZONE_ID")


def test_allowlisted_ssm_read_is_cached_within_the_ttl(ssm, clock):
    assert _id() == "v1"
    clock.advance(299)
    assert _id() == "v1"
    assert ssm.calls["/p/id"] == 1


def test_allowlisted_ssm_read_is_refetched_after_the_ttl(ssm, clock):
    assert _id() == "v1"
    ssm.values["/p/id"] = "v2"
    clock.advance(300)
    assert _id() == "v2"
    assert ssm.calls["/p/id"] == 2


def test_non_allowlisted_names_are_never_cached(ssm, clock):
    for env in ("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", "SSM_OCI_TENANCY_X"):
        config._get_ssm_secret(env, "UNUSED")
        config._get_ssm_secret(env, "UNUSED")
    assert ssm.calls["/p/jc"] == 2
    assert ssm.calls["/p/oci"] == 2


def test_direct_env_reads_are_never_cached(monkeypatch):
    monkeypatch.delenv(ID_ENV, raising=False)
    monkeypatch.setenv("TENCENTCLOUD_SECRET_ID", "a")
    assert _id() == "a"
    monkeypatch.setenv("TENCENTCLOUD_SECRET_ID", "b")
    assert _id() == "b"


def test_invalidate_drops_the_listed_names_and_the_next_read_hits_ssm(ssm, clock):
    _id(), _key(), _zone()
    assert config.invalidate_ssm_secrets("tencent", ID_ENV, KEY_ENV) is True
    _id(), _key(), _zone()
    assert ssm.calls["/p/id"] == 2
    assert ssm.calls["/p/key"] == 2
    assert ssm.calls["/p/zone"] == 1


def test_signature_failure_from_a_torn_pair_invalidates_both_halves(ssm, clock):
    ssm.values.update({"/p/id": "new", "/p/key": "old"})
    assert (_id(), _key()) == ("new", "old")
    ssm.values["/p/key"] = "new"
    assert config.invalidate_ssm_secrets("tencent", ID_ENV, KEY_ENV) is True
    assert (_id(), _key()) == ("new", "new")


def test_invalidate_is_gated_per_key(ssm, clock):
    assert config.invalidate_ssm_secrets("tencent", ID_ENV) is True
    clock.advance(59)
    assert config.invalidate_ssm_secrets("tencent", ID_ENV) is False
    assert config.invalidate_ssm_secrets("alicloud", "SSM_ALICLOUD_ACCESS_KEY_ID") is True
    clock.advance(1)
    assert config.invalidate_ssm_secrets("tencent", ID_ENV) is True


def test_gated_invalidate_drops_nothing(ssm, clock):
    config.invalidate_ssm_secrets("tencent", ID_ENV)
    _id()
    clock.advance(10)
    assert config.invalidate_ssm_secrets("tencent", ID_ENV) is False
    _id()
    assert ssm.calls["/p/id"] == 1


def test_invalidate_skips_unset_env_names_but_still_gates(ssm, clock, monkeypatch):
    monkeypatch.delenv("SSM_ALICLOUD_ACCESS_KEY_ID", raising=False)
    assert config.invalidate_ssm_secrets("alicloud", "SSM_ALICLOUD_ACCESS_KEY_ID") is True
    assert config.invalidate_ssm_secrets("alicloud", "SSM_ALICLOUD_ACCESS_KEY_ID") is False


def test_ssm_failure_on_a_cache_miss_still_propagates(ssm, clock):
    ssm.error = RuntimeError("ssm unavailable")
    with pytest.raises(RuntimeError, match="ssm unavailable"):
        _id()
    ssm.error = None
    assert _id() == "v1"
    assert ssm.calls["/p/id"] == 2


@pytest.fixture
def slack_direct(monkeypatch):
    monkeypatch.delenv("SSM_SLACK_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("SSM_SLACK_BOT_TOKEN", raising=False)
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "s1")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "t1")
    config.reset_config()
    config.get_slack_config()
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "s2")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "t2")


def test_refresh_slack_secret_replaces_only_that_value(slack_direct, clock):
    old = config.get_slack_config()
    assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is True
    assert config.get_slack_config() == {"SLACK_SIGNING_SECRET": "s2", "SLACK_BOT_TOKEN": "t1"}
    assert old["SLACK_SIGNING_SECRET"] == "s1"  # a NEW dict, not mutated in place


def test_refresh_slack_secret_is_gated(slack_direct, clock, monkeypatch):
    assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is True
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "s3")
    clock.advance(30)
    assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is False
    assert config.get_slack_config()["SLACK_SIGNING_SECRET"] == "s2"
    # gate is per key
    assert config.refresh_slack_secret("SLACK_BOT_TOKEN") is True


def test_refresh_slack_secret_gated_call_logs_rate_limited(slack_direct, clock, caplog):
    config.refresh_slack_secret("SLACK_BOT_TOKEN")
    with caplog.at_level(logging.WARNING, logger="src.config"):
        assert config.refresh_slack_secret("SLACK_BOT_TOKEN") is False
    assert "credential_refresh source=slack_bot_token outcome=rate_limited" in caplog.text


def test_refresh_slack_secret_keeps_old_value_when_the_read_fails(monkeypatch, clock, caplog):
    monkeypatch.setenv("SSM_SLACK_SIGNING_SECRET", "/p/sig")
    monkeypatch.setenv("SSM_SLACK_BOT_TOKEN", "/p/bot")
    fake = FakeSsm({"/p/sig": "sig-secret-value", "/p/bot": "bot-secret-value"})
    monkeypatch.setattr(config.boto3, "client", fake)
    config.reset_config()
    config.get_slack_config()
    fake.error = RuntimeError("boom sig-secret-value")
    with caplog.at_level(logging.WARNING, logger="src.config"):
        assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is False
    assert config.get_slack_config()["SLACK_SIGNING_SECRET"] == "sig-secret-value"
    assert (
        "credential_refresh source=slack_signing_secret outcome=read_failed exception_class=RuntimeError" in caplog.text
    )
    assert "sig-secret-value" not in caplog.text


def test_refresh_slack_secret_uses_the_bounded_client_config(monkeypatch, clock):
    monkeypatch.setenv("SSM_SLACK_SIGNING_SECRET", "/p/sig")
    monkeypatch.setenv("SSM_SLACK_BOT_TOKEN", "/p/bot")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    config.reset_config()
    config._slack_config_cache = {"SLACK_BOT_TOKEN": "t", "SLACK_SIGNING_SECRET": "s"}
    real_client = config.boto3.client
    built = {}

    def _building(service, region_name=None, config=None):
        client = real_client(service, region_name=region_name, config=config)
        client.get_parameter = lambda **kw: {"Parameter": {"Value": "new"}}
        built["client"] = client
        return client

    monkeypatch.setattr(config.boto3, "client", _building)
    assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is True
    cfg = built["client"].meta.config
    assert (cfg.connect_timeout, cfg.read_timeout, cfg.retries["total_max_attempts"]) == (0.5, 1.0, 1)


def test_refresh_slack_secret_rejects_an_unknown_key():
    with pytest.raises(ValueError):
        config.refresh_slack_secret("SLACK_APP_TOKEN")


def test_refresh_slack_secret_loads_the_cache_first_when_empty(slack_direct, clock):
    config._slack_config_cache = None
    assert config.refresh_slack_secret("SLACK_SIGNING_SECRET") is True
    assert config.get_slack_config() == {"SLACK_SIGNING_SECRET": "s2", "SLACK_BOT_TOKEN": "t2"}


def test_reset_config_clears_the_secret_caches(ssm, clock):
    _id()
    config.invalidate_ssm_secrets("tencent", ID_ENV)
    config.reset_config()
    _id()
    assert ssm.calls["/p/id"] == 2  # initial read + post-reset read
    assert config.invalidate_ssm_secrets("tencent", ID_ENV) is True
