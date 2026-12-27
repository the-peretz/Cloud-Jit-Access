"""Tests for src/api/oauth/config.py's broker-config resolvers:
get_broker_public_config() and get_broker_config().

Neither is exercised by test_oauth_discovery.py -- that file only drives the
two /.well-known routes, which call protected_resource_metadata() and
authorization_server_metadata(), never the broker functions. These are a
separate "Produces" deliverable (Tasks 5/6/7's /oauth/authorize and
/oauth/callback build on them), so they get their own coverage here.
"""

import pytest

from src.api.oauth import config

PUBLIC_CONFIG = {
    "jumpcloud_broker_client_id": "broker-client-id",
    "jumpcloud_issuer": "https://oauth.id.jumpcloud.com/",
    "jumpcloud_jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
    "jumpcloud_authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
    "jumpcloud_token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
}


class TestGetBrokerPublicConfig:
    def test_happy_path_returns_every_field(self, monkeypatch):
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        result = config.get_broker_public_config()
        assert result == {
            "issuer": "https://oauth.id.jumpcloud.com/",
            "client_id": "broker-client-id",
            "jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
            "authorization_endpoint": "https://oauth.id.jumpcloud.com/oauth2/auth",
            "token_endpoint": "https://oauth.id.jumpcloud.com/oauth2/token",
        }
        # No secret anywhere in the return value -- this is the NON-secret path.
        assert "client_secret" not in result

    def test_defaults_the_authorize_and_token_endpoints_from_the_issuer(self, monkeypatch):
        """When jumpcloud_authorization_endpoint / jumpcloud_token_endpoint are
        absent, they default to issuer + Ory Hydra's conventional suffixes."""
        bare = {
            "jumpcloud_broker_client_id": "broker-client-id",
            "jumpcloud_issuer": "https://oauth.id.jumpcloud.com/",
            "jumpcloud_jwks_url": "https://oauth.id.jumpcloud.com/.well-known/jwks.json",
        }
        monkeypatch.setattr("src.api.oauth.config.get_config_value", lambda key, **kwargs: bare.get(key))
        result = config.get_broker_public_config()
        assert result["authorization_endpoint"] == "https://oauth.id.jumpcloud.com/oauth2/auth"
        assert result["token_endpoint"] == "https://oauth.id.jumpcloud.com/oauth2/token"

    @pytest.mark.parametrize(
        "missing_key",
        [
            "jumpcloud_broker_client_id",
            "jumpcloud_issuer",
            "jumpcloud_jwks_url",
        ],
    )
    def test_incomplete_config_is_a_server_error(self, monkeypatch, missing_key):
        incomplete = {k: v for k, v in PUBLIC_CONFIG.items() if k != missing_key}
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: incomplete.get(key),
        )
        with pytest.raises(config.ApiError) as excinfo:
            config.get_broker_public_config()
        assert excinfo.value.code == "server_error"
        assert excinfo.value.status == 500


class TestGetBrokerConfig:
    def test_happy_path_includes_the_secret(self, monkeypatch):
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        monkeypatch.setenv("JUMPCLOUD_BROKER_CLIENT_SECRET", "s3cr3t-value")
        monkeypatch.delenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", raising=False)

        result = config.get_broker_config()

        assert result["client_secret"] == "s3cr3t-value"
        # Every public field is still present -- get_broker_config() is
        # get_broker_public_config() PLUS the secret, not a different shape.
        assert result["issuer"] == "https://oauth.id.jumpcloud.com/"
        assert result["client_id"] == "broker-client-id"
        assert result["jwks_url"] == "https://oauth.id.jumpcloud.com/.well-known/jwks.json"

    def test_reads_the_secret_via_ssm_when_the_ssm_param_env_var_is_set(self, monkeypatch):
        """`_get_ssm_secret`'s SSM branch, exercised the same way every other
        secret on this platform is: SSM_* env var set -> read via boto3 SSM
        rather than the direct env var."""
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        monkeypatch.setenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", "/cloud-access-bot/jumpcloud-broker-client-secret")

        class _FakeSsmClient:
            def get_parameter(self, Name, WithDecryption):
                assert Name == "/cloud-access-bot/jumpcloud-broker-client-secret"
                assert WithDecryption is True
                return {"Parameter": {"Value": "ssm-secret-value"}}

        monkeypatch.setattr("src.config.boto3.client", lambda *a, **k: _FakeSsmClient())

        result = config.get_broker_config()
        assert result["client_secret"] == "ssm-secret-value"

    def test_incomplete_public_config_is_a_server_error_before_touching_ssm(self, monkeypatch):
        """The public-field check runs first: an incomplete config must fail
        without ever attempting the (potentially costly, potentially failing)
        SSM round trip."""
        incomplete = {k: v for k, v in PUBLIC_CONFIG.items() if k != "jumpcloud_issuer"}
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: incomplete.get(key),
        )

        def _boom(*args, **kwargs):
            raise AssertionError("must not reach the SSM secret lookup")

        monkeypatch.setattr("src.config.boto3.client", _boom)

        with pytest.raises(config.ApiError) as excinfo:
            config.get_broker_config()
        assert excinfo.value.code == "server_error"
        assert excinfo.value.status == 500

    def test_missing_secret_env_var_is_a_server_error(self, monkeypatch):
        """No SSM_* env var and no direct env var either -- _get_ssm_secret
        raises KeyError, which must become the same server_error, not an
        unhandled 500 with a leaked traceback."""
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        monkeypatch.delenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", raising=False)
        monkeypatch.delenv("JUMPCLOUD_BROKER_CLIENT_SECRET", raising=False)

        with pytest.raises(config.ApiError) as excinfo:
            config.get_broker_config()
        assert excinfo.value.code == "server_error"
        assert excinfo.value.status == 500

    def test_empty_secret_value_is_a_server_error(self, monkeypatch):
        """A present-but-blank secret (e.g. an empty SSM parameter) must not
        be treated as a valid credential."""
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        monkeypatch.setenv("JUMPCLOUD_BROKER_CLIENT_SECRET", "   ")
        monkeypatch.delenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", raising=False)

        with pytest.raises(config.ApiError) as excinfo:
            config.get_broker_config()
        assert excinfo.value.code == "server_error"
        assert excinfo.value.status == 500

    def test_secret_lookup_failure_logs_the_exception_class_never_the_secret(self, monkeypatch, caplog):
        """The load-bearing security property: when the SSM lookup raises, the
        logged message may name the EXCEPTION CLASS but must never contain the
        raw exception text or the secret value itself -- an SSM error message
        can echo a parameter path or other sensitive detail."""
        monkeypatch.setattr(
            "src.api.oauth.config.get_config_value",
            lambda key, **kwargs: PUBLIC_CONFIG.get(key),
        )
        monkeypatch.setenv("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", "/some/sensitive/parameter/path")

        class _RaisingSsmClient:
            def get_parameter(self, Name, WithDecryption):
                raise RuntimeError("ParameterNotFound: /some/sensitive/parameter/path is missing")

        monkeypatch.setattr("src.config.boto3.client", lambda *a, **k: _RaisingSsmClient())

        with caplog.at_level("ERROR"):
            with pytest.raises(config.ApiError) as excinfo:
                config.get_broker_config()

        assert excinfo.value.code == "server_error"
        logged = "\n".join(record.getMessage() for record in caplog.records)
        assert "RuntimeError" in logged
        assert "ParameterNotFound" not in logged
        assert "/some/sensitive/parameter/path" not in logged
