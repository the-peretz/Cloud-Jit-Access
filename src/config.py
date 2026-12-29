import os
import logging
import threading
import time

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_config_cache = None
_slack_config_cache = None

TABLE_MAP = {
    "accounts": "ACCOUNTS_TABLE",
    "access_requests": "ACCESS_REQUESTS_TABLE",
    "config": "CONFIG_TABLE",
    "tencent_users": "TENCENT_USERS_TABLE",
    "alicloud_users": "ALICLOUD_USERS_TABLE",
    "aws_users": "AWS_USERS_TABLE",
    "aws_gov_users": "AWS_GOV_USERS_TABLE",
    "oci_users": "OCI_USERS_TABLE",
    "audit_log": "AUDIT_LOG_TABLE",
    "slack_users": "SLACK_USERS_TABLE",
    "api_keys": "API_KEYS_TABLE",
    "scim_tokens": "SCIM_TOKENS_TABLE",
    "scim_users": "SCIM_USERS_TABLE",
    "scim_groups": "SCIM_GROUPS_TABLE",
    "role_policies": "ROLE_POLICIES_TABLE",
    "workflows": "WORKFLOWS_TABLE",
    "oauth_clients": "OAUTH_CLIENTS_TABLE",
    "oauth_flows": "OAUTH_FLOWS_TABLE",
    "oauth_tokens": "OAUTH_TOKENS_TABLE",
    "grant_tombstones": "GRANT_TOMBSTONES_TABLE",
    "token_family_tombstones": "TOKEN_FAMILY_TOMBSTONES_TABLE",
    "agent_issuances": "AGENT_ISSUANCES_TABLE",
    # Release-engineering kill switches (infrastructure/terraform/kill_switches.tf).
    # Read-only from every Lambda: the exec roles hold dynamodb:Scan and
    # DescribeTable on it and nothing else. Writes come from scripts/kill_switch.py
    # under an operator's own credentials.
    "kill_switches": "KILL_SWITCHES_TABLE",
    # GitHub JIT protected storage (infrastructure/terraform/github_jit.tf).
    # These are NOT public-writable: only the private GitHub authority,
    # worker and sync roles hold write grants on them (design section 3).
    "github_authority": "GITHUB_AUTHORITY_TABLE",
    "github_authority_audit": "GITHUB_AUTHORITY_AUDIT_TABLE",
    "github_entitlements": "GITHUB_ENTITLEMENTS_TABLE",
    "github_catalog": "GITHUB_CATALOG_TABLE",
    "github_team_entitlements": "GITHUB_TEAM_ENTITLEMENTS_TABLE",
    # AWS sandbox lease lane (infrastructure/terraform/dynamodb.tf).
    "sandbox_leases": "SANDBOX_LEASES_TABLE",
    # Oracle Cloud de-provision markers (infrastructure/terraform/dynamodb.tf).
    "deprovision_markers": "DEPROVISION_MARKERS_TABLE",
    # Google Cloud access-list baselines for elevated grants (infrastructure/terraform/dynamodb.tf).
    "lane_baselines": "LANE_BASELINES_TABLE",
}

TABLE_DEFAULTS = {
    "accounts": "CloudAccess-Accounts",
    "access_requests": "CloudAccess-AccessRequests",
    "config": "CloudAccess-Config",
    "tencent_users": "CloudAccess-TencentUsers",
    "alicloud_users": "CloudAccess-AlicloudUsers",
    "aws_users": "CloudAccess-AwsUsers",
    "aws_gov_users": "CloudAccess-AwsGovUsers",
    "oci_users": "CloudAccess-OciUsers",
    "audit_log": "CloudAccess-AuditLog",
    "slack_users": "CloudAccess-SlackUsers",
    "api_keys": "CloudAccess-ApiKeys",
    "scim_tokens": "CloudAccess-ScimTokens",
    "scim_users": "CloudAccess-ScimUsers",
    "scim_groups": "CloudAccess-ScimGroups",
    "role_policies": "CloudAccess-RolePolicies",
    "workflows": "CloudAccess-Workflows",
    "oauth_clients": "CloudAccess-OauthClients",
    "oauth_flows": "CloudAccess-OauthFlows",
    "oauth_tokens": "CloudAccess-OauthTokens",
    "grant_tombstones": "CloudAccess-GrantTombstones",
    "token_family_tombstones": "CloudAccess-TokenFamilyTombstones",
    "agent_issuances": "CloudAccess-AgentIssuances",
    "kill_switches": "CloudAccess-KillSwitches",
    "github_authority": "CloudAccess-GitHubAuthority",
    "github_authority_audit": "CloudAccess-GitHubAuthorityAudit",
    "github_entitlements": "CloudAccess-GitHubEntitlements",
    "github_catalog": "CloudAccess-GitHubCatalog",
    "github_team_entitlements": "CloudAccess-GitHubTeamEntitlements",
    "sandbox_leases": "CloudAccess-SandboxLeases",
    "deprovision_markers": "CloudAccess-DeprovisionMarkers",
    "lane_baselines": "CloudAccess-LaneBaselines",
}


SSM_SECRET_TTL_SECONDS: int = 300
CREDENTIAL_REFRESH_MIN_INTERVAL_SECONDS: int = 60

# Only these parameters are cached: the Tencent/Alicloud API credentials and
# their companion ids. Everything else (OCI, JumpCloud, aws-gov, Slack) is read
# fresh, as before.
CACHED_SSM_PARAM_ENV_VARS: frozenset[str] = frozenset(
    {
        "SSM_TENCENT_SECRET_ID",
        "SSM_TENCENT_SECRET_KEY",
        "SSM_TENCENT_ZONE_ID",
        "SSM_ALICLOUD_ACCESS_KEY_ID",
        "SSM_ALICLOUD_ACCESS_KEY_SECRET",
        "SSM_ALICLOUD_DIRECTORY_ID",
    }
)

_SLACK_SECRET_PARAMS = {
    "SLACK_SIGNING_SECRET": ("SSM_SLACK_SIGNING_SECRET", "SLACK_SIGNING_SECRET"),
    "SLACK_BOT_TOKEN": ("SSM_SLACK_BOT_TOKEN", "SLACK_BOT_TOKEN"),
}
_SLACK_LOG_SOURCE = {"SLACK_SIGNING_SECRET": "slack_signing_secret", "SLACK_BOT_TOKEN": "slack_bot_token"}

# Injected as a module attribute so tests can patch the clock.
_monotonic = time.monotonic

# param path -> (value, expiry on _monotonic()); gate key -> last grant time.
# One lock guards both.
_ssm_cache: dict[str, tuple[str, float]] = {}
_gate_stamps: dict[str, float] = {}
_cache_lock = threading.Lock()


def _read_ssm_parameter(name: str, client_config: Config) -> str:
    client = boto3.client("ssm", region_name=os.environ.get("AWS_REGION", "us-east-1"), config=client_config)
    response = client.get_parameter(Name=name, WithDecryption=True)
    return response["Parameter"]["Value"]


def _get_ssm_secret(param_name_env_var: str, direct_env_var: str) -> str:
    """Read a secret: from SSM if SSM param name env var is set, else from direct env var.

    In Lambda: SSM_* env vars hold the SSM parameter path → read from SSM.
    In local/test: direct env vars (SLACK_BOT_TOKEN etc.) are set directly.

    The SSM client is built with EXPLICIT, bounded timeouts and retries rather
    than botocore's defaults (legacy retry mode, up to 5 attempts, 60s connect
    + 60s read each) -- a blackholed SSM would otherwise let this hang all the
    way to the 130s Lambda init ceiling instead of failing fast, and this
    helper runs both at PC init (src.app_identity_boundary._warm()) and on a
    lazy on-demand caller. Failure still propagates unchanged: no swallowing,
    just a faster failure.

    ``total_max_attempts``, NOT ``max_attempts``: botocore's client config
    treats ``retries={"max_attempts": N}`` as max *retry* attempts, not total
    -- ``_compute_retry_max_attempts`` (botocore/args.py) pops it and sets
    ``total_max_attempts = N + 1`` internally, so ``"max_attempts": 3`` would
    actually mean 4 TOTAL attempts, one more than intended. ``total_max_attempts``
    is the only key that sets an exact total.

    Names in CACHED_SSM_PARAM_ENV_VARS are cached for SSM_SECRET_TTL_SECONDS so
    a rotated credential heals without a redeploy; ``invalidate_ssm_secrets``
    drops them early. A failed read caches nothing.
    """
    ssm_param_name = os.environ.get(param_name_env_var)
    if not ssm_param_name:
        return os.environ[direct_env_var]

    cacheable = param_name_env_var in CACHED_SSM_PARAM_ENV_VARS
    if cacheable:
        with _cache_lock:
            hit = _ssm_cache.get(ssm_param_name)
            if hit is not None and _monotonic() < hit[1]:
                return hit[0]

    value = _read_ssm_parameter(
        ssm_param_name,
        Config(connect_timeout=2, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 3}),
    )
    if cacheable:
        with _cache_lock:
            _ssm_cache[ssm_param_name] = (value, _monotonic() + SSM_SECRET_TTL_SECONDS)
    return value


def _grant_gate(gate_key: str) -> bool:
    """Record a grant and return True unless ``gate_key`` was granted too recently. Caller holds the lock."""
    now = _monotonic()
    last = _gate_stamps.get(gate_key)
    if last is not None and now - last < CREDENTIAL_REFRESH_MIN_INTERVAL_SECONDS:
        return False
    _gate_stamps[gate_key] = now
    return True


def invalidate_ssm_secrets(gate_key: str, *param_env_vars: str) -> bool:
    """Drop the cached values of the listed SSM param env vars, at most once per gate window.

    Returns False (dropping nothing) if ``gate_key`` was granted less than
    CREDENTIAL_REFRESH_MIN_INTERVAL_SECONDS ago, bounding SSM reads under a
    burst of authentication failures. Names whose env var is unset (direct-env
    mode) are skipped; the gate still applies.
    """
    with _cache_lock:
        if not _grant_gate(gate_key):
            return False
        for env_var in param_env_vars:
            path = os.environ.get(env_var)
            if path:
                _ssm_cache.pop(path, None)
        return True


def refresh_slack_secret(key: str) -> bool:
    """Re-read ONE Slack secret and replace the process cache with a new dict.

    Returns True when the read succeeded (whether or not the value changed; the
    caller compares), False when gated or when the read failed (cache kept).
    """
    if key not in _SLACK_SECRET_PARAMS:
        raise ValueError(f"unsupported Slack secret: {key!r}")
    global _slack_config_cache
    source = _SLACK_LOG_SOURCE[key]
    with _cache_lock:
        allowed = _grant_gate("slack:" + key)
    if not allowed:
        logger.warning("credential_refresh source=%s outcome=rate_limited", source)
        return False
    if _slack_config_cache is None:
        get_slack_config()
    param_env_var, direct_env_var = _SLACK_SECRET_PARAMS[key]
    try:
        path = os.environ.get(param_env_var)
        if path:
            # Inlined bounded config: src.config must not import src.security.
            value = _read_ssm_parameter(
                path,
                Config(connect_timeout=0.5, read_timeout=1.0, retries={"mode": "standard", "total_max_attempts": 1}),
            )
        else:
            value = os.environ[direct_env_var]
    except Exception as exc:
        logger.warning(
            "credential_refresh source=%s outcome=read_failed exception_class=%s", source, type(exc).__name__
        )
        return False
    _slack_config_cache = {**_slack_config_cache, key: value}
    return True


def clear_secret_caches() -> None:
    """Drop the SSM TTL cache and all gate stamps. Used in tests."""
    with _cache_lock:
        _ssm_cache.clear()
        _gate_stamps.clear()


def get_config() -> dict:
    """Load configuration. In Lambda reads secrets from SSM; locally uses env vars directly."""
    global _config_cache
    if _config_cache is not None:
        return _config_cache

    # NO SLACK CREDENTIALS HERE. Design section 4 point 1: "Remove
    # general-handler access to that secret; otherwise they can forge
    # evidence." This function is called by every provider path in the
    # general handlers, so a Slack secret read here is a Slack secret the
    # general handlers hold. It is ALSO why the read had to LEAVE rather than
    # merely be denied in IAM: the read is eager, so a denied SSM parameter
    # would fail get_config() outright and 500 every unrelated Tencent and
    # Alicloud call at init.
    #
    # Slack credentials now come from the trusted boundary only
    # (get_slack_config below), and the bot token reaches general code as a
    # gateway adapter rather than as a token (src/services/slack_client.py).
    _config_cache = {
        "TENCENTCLOUD_SECRET_ID": _get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID"),
        "TENCENTCLOUD_SECRET_KEY": _get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY"),
        "TENCENT_ZONE_ID": _get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID"),
        "ACCOUNTS_TABLE": os.environ.get("ACCOUNTS_TABLE", "CloudAccess-Accounts"),
        "ACCESS_REQUESTS_TABLE": os.environ.get("ACCESS_REQUESTS_TABLE", "CloudAccess-AccessRequests"),
        "CONFIG_TABLE": os.environ.get("CONFIG_TABLE", "CloudAccess-Config"),
    }
    return _config_cache


def get_slack_config() -> dict:
    """Slack credentials -- FOR THE TRUSTED BOUNDARY ONLY.

    Every caller of this function holds the ability to forge a Slack request
    (the signing secret) and to edit any message the bot posted (the bot
    token). Design section 4 point 1 puts both outside the general handlers,
    so the only legitimate caller is src/app_identity_boundary.py.
    """
    global _slack_config_cache
    if _slack_config_cache is not None:
        return _slack_config_cache

    _slack_config_cache = {
        "SLACK_BOT_TOKEN": _get_ssm_secret("SSM_SLACK_BOT_TOKEN", "SLACK_BOT_TOKEN"),
        "SLACK_SIGNING_SECRET": _get_ssm_secret("SSM_SLACK_SIGNING_SECRET", "SLACK_SIGNING_SECRET"),
    }
    return _slack_config_cache


def get_table_name(table: str) -> str:
    """Get DynamoDB table name by logical name."""
    env_var = TABLE_MAP[table]
    return os.environ.get(env_var, TABLE_DEFAULTS[table])


def reset_config():
    """Reset cached config. Used in tests."""
    global _config_cache, _slack_config_cache
    _config_cache = None
    _slack_config_cache = None
    clear_secret_caches()
