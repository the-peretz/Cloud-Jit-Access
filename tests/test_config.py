import pytest


def test_get_config_from_env():
    """Config loads from environment variables in local/test mode."""
    from src.config import get_config, reset_config

    reset_config()
    config = get_config()
    assert config["TENCENTCLOUD_SECRET_ID"] == "test-secret-id"
    assert config["TENCENTCLOUD_SECRET_KEY"] == "test-secret-key"
    assert config["ACCOUNTS_TABLE"] == "test-accounts"
    assert config["ACCESS_REQUESTS_TABLE"] == "test-access-requests"
    assert config["CONFIG_TABLE"] == "test-config"


def test_get_config_does_not_carry_slack_credentials():
    """This test's MEANING INVERTED in Task 6, deliberately.

    test_get_config_from_env above used to assert get_config() returns
    SLACK_BOT_TOKEN and SLACK_SIGNING_SECRET -- correct while the general
    handlers were supposed to hold them. Design section 4 point 1 now
    requires the opposite: "Remove general-handler access to that secret;
    otherwise they can forge evidence." get_config() is called by every
    provider path in the general handlers, so a Slack secret returned here is
    a Slack secret they hold.

    Kept as an assertion of the NEW invariant rather than deleted, so a
    future edit reinstating the convenient eager read fails loudly.
    """
    from src.config import get_config, reset_config

    reset_config()
    try:
        config = get_config()
    finally:
        reset_config()

    assert "SLACK_BOT_TOKEN" not in config
    assert "SLACK_SIGNING_SECRET" not in config


def test_get_table_name():
    """get_table_name returns the correct table name from env."""
    from src.config import get_table_name

    assert get_table_name("accounts") == "test-accounts"
    assert get_table_name("access_requests") == "test-access-requests"
    assert get_table_name("config") == "test-config"


class TestAwsUsersTable:
    def test_aws_users_default(self, monkeypatch):
        monkeypatch.delenv("AWS_USERS_TABLE", raising=False)
        from src.config import get_table_name

        assert get_table_name("aws_users") == "CloudAccess-AwsUsers"

    def test_aws_users_env_override(self, monkeypatch):
        monkeypatch.setenv("AWS_USERS_TABLE", "Custom-AwsUsers")
        from src.config import get_table_name

        assert get_table_name("aws_users") == "Custom-AwsUsers"


class TestSlackUsersTable:
    def test_slack_users_default(self, monkeypatch):
        monkeypatch.delenv("SLACK_USERS_TABLE", raising=False)
        from src.config import get_table_name

        assert get_table_name("slack_users") == "CloudAccess-SlackUsers"

    def test_slack_users_env_override(self, monkeypatch):
        monkeypatch.setenv("SLACK_USERS_TABLE", "Custom-SlackUsers")
        from src.config import get_table_name

        assert get_table_name("slack_users") == "Custom-SlackUsers"


def test_audit_log_table_is_registered():
    from src.config import TABLE_MAP, TABLE_DEFAULTS

    assert TABLE_MAP["audit_log"] == "AUDIT_LOG_TABLE"
    assert TABLE_DEFAULTS["audit_log"] == "CloudAccess-AuditLog"


def test_get_table_name_resolves_audit_log(monkeypatch):
    from src.config import get_table_name

    monkeypatch.setenv("AUDIT_LOG_TABLE", "test-audit-log")
    assert get_table_name("audit_log") == "test-audit-log"


def test_api_keys_table_default():
    from src.config import get_table_name

    assert get_table_name("api_keys") == "CloudAccess-ApiKeys"


def test_scim_tokens_table_default():
    from src.config import get_table_name

    assert get_table_name("scim_tokens") == "CloudAccess-ScimTokens"


def test_scim_users_table_default():
    from src.config import get_table_name

    assert get_table_name("scim_users") == "CloudAccess-ScimUsers"


def test_scim_groups_table_default():
    from src.config import get_table_name

    assert get_table_name("scim_groups") == "CloudAccess-ScimGroups"


def test_role_policies_table_default():
    from src.config import get_table_name

    assert get_table_name("role_policies") == "CloudAccess-RolePolicies"


def test_role_policies_table_is_registered():
    from src.config import TABLE_MAP, TABLE_DEFAULTS

    assert TABLE_MAP["role_policies"] == "ROLE_POLICIES_TABLE"
    assert TABLE_DEFAULTS["role_policies"] == "CloudAccess-RolePolicies"


def test_role_policies_table_env_override(monkeypatch):
    from src.config import get_table_name

    monkeypatch.setenv("ROLE_POLICIES_TABLE", "Custom-RolePolicies")
    assert get_table_name("role_policies") == "Custom-RolePolicies"


def test_oauth_table_defaults():
    from src.config import get_table_name

    assert get_table_name("oauth_clients") == "CloudAccess-OauthClients"
    assert get_table_name("oauth_flows") == "CloudAccess-OauthFlows"
    assert get_table_name("oauth_tokens") == "CloudAccess-OauthTokens"


class TestGetSsmSecretClientTimeout:
    """`_get_ssm_secret` builds its `boto3.client("ssm", ...)` with explicit
    connect/read timeouts and a bounded, standard retry policy, rather than
    botocore's defaults (legacy retries up to 5 attempts, 60s connect + 60s
    read) -- otherwise a blackholed SSM parameter store makes PC init (or a
    lazy on-demand caller) hang far past any request budget, up to the 130s
    Lambda ceiling, instead of failing fast. Behaviour otherwise unchanged:
    same env vars, same fallback to the direct env var, same exception
    propagation (never swallowed).
    """

    def test_ssm_client_is_built_with_bounded_timeouts_and_retries(self, monkeypatch):
        """Asserted against a REAL boto3 client's RESOLVED config
        (`client.meta.config`), not the literal dict passed into the
        constructor. Fix round 1 (Opus review): botocore's client config
        treats a `retries={"max_attempts": N}` entry as MAX *RETRY* attempts,
        not total attempts -- `_compute_retry_max_attempts` (botocore/args.py)
        pops it and sets `total_max_attempts = N + 1`, so the previous
        `"max_attempts": 3` actually meant 4 TOTAL attempts, not 3. Only
        `total_max_attempts` gives an exact total. Reading the RESOLVED
        config (rather than trusting the constructor kwarg back) is what
        makes this test able to catch that class of bug at all -- it is
        proven below: temporarily reverting src/config.py to
        `"max_attempts": 3` makes this assertion fail (`total_max_attempts ==
        4`), confirmed by hand during this fix round and then reverted.

        boto3.client() itself never makes a network call -- only
        get_parameter would -- so a REAL client can be built here with no
        AWS credentials required; only its one method is stubbed.
        """
        import src.config as config_module

        monkeypatch.setenv("SSM_TENCENT_SECRET_ID", "/probe/param")
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        real_client = config_module.boto3.client
        built = {}

        def _building_client(service, region_name=None, config=None):
            assert service == "ssm"
            client = real_client(service, region_name=region_name, config=config)
            client.get_parameter = lambda **kwargs: {"Parameter": {"Value": "secret-value"}}
            built["client"] = client
            return client

        monkeypatch.setattr(config_module.boto3, "client", _building_client)

        result = config_module._get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")

        assert result == "secret-value"
        resolved = built["client"].meta.config
        assert resolved.connect_timeout == 2
        assert resolved.read_timeout == 5
        assert resolved.retries["mode"] == "standard"
        assert resolved.retries["total_max_attempts"] == 3

    def test_no_ssm_param_name_never_builds_a_client(self, monkeypatch):
        """The direct-env-var fallback path must not touch boto3 at all."""
        import src.config as config_module

        monkeypatch.delenv("SSM_TENCENT_SECRET_ID", raising=False)
        monkeypatch.setenv("TENCENTCLOUD_SECRET_ID", "direct-value")

        def _refuse(*args, **kwargs):
            raise AssertionError("boto3.client must not be called when the SSM_* env var is unset")

        monkeypatch.setattr(config_module.boto3, "client", _refuse)

        assert config_module._get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID") == "direct-value"

    def test_get_parameter_failure_propagates_unchanged(self, monkeypatch):
        """A failure from SSM (throttled, denied, blackholed-then-timed-out)
        must still propagate -- the timeout config makes it fail FASTER, not
        differently. No swallowing."""
        import src.config as config_module

        monkeypatch.setenv("SSM_TENCENT_SECRET_ID", "/probe/param")

        class _FailingSsmClient:
            def get_parameter(self, Name, WithDecryption):  # noqa: N803
                raise RuntimeError("ssm unavailable")

        monkeypatch.setattr(config_module.boto3, "client", lambda *a, **kw: _FailingSsmClient())

        with pytest.raises(RuntimeError, match="ssm unavailable"):
            config_module._get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")


def test_oauth_tables_are_env_overridable():
    import os

    from src.config import TABLE_MAP

    assert TABLE_MAP["oauth_clients"] == "OAUTH_CLIENTS_TABLE"
    assert TABLE_MAP["oauth_flows"] == "OAUTH_FLOWS_TABLE"
    assert TABLE_MAP["oauth_tokens"] == "OAUTH_TOKENS_TABLE"
    os.environ["OAUTH_TOKENS_TABLE"] = "override-tokens"
    try:
        from src.config import get_table_name

        assert get_table_name("oauth_tokens") == "override-tokens"
    finally:
        del os.environ["OAUTH_TOKENS_TABLE"]


def test_sandbox_leases_table_is_registered(monkeypatch):
    from src.config import TABLE_DEFAULTS, TABLE_MAP, get_table_name

    assert TABLE_MAP["sandbox_leases"] == "SANDBOX_LEASES_TABLE"
    assert TABLE_DEFAULTS["sandbox_leases"] == "CloudAccess-SandboxLeases"
    monkeypatch.delenv("SANDBOX_LEASES_TABLE", raising=False)
    assert get_table_name("sandbox_leases") == "CloudAccess-SandboxLeases"
    monkeypatch.setenv("SANDBOX_LEASES_TABLE", "Custom-SandboxLeases")
    assert get_table_name("sandbox_leases") == "Custom-SandboxLeases"
