"""Offline first-install checks for platform.tfvars.json and reviewed operator inputs."""

import argparse
import json
import math
import re
from pathlib import Path

from src.core.azure import AZURE_PROVIDERS, is_guid, role_definition_matches
from src.core.gcp import LEGACY_BASIC_ROLES

BASE = ("aws", "tencent", "alicloud")
SWITCHES = {
    **{lane: "flag_provider_" + lane.replace("-", "_") for lane in AZURE_PROVIDERS},
    "aws-gov": "flag_provider_aws_gov",
    "gcp": "flag_provider_gcp",
    "oci": "flag_provider_oci",
    "sandbox": "flag_sandbox_leases",
    "github": "flag_github_jit_workers_enabled",
}
SETTINGS = set(
    """
azure_primary_role_ids azure_primary_role_limits azure_dev_role_ids azure_dev_role_limits
azure_research_role_ids azure_research_role_limits
aws_identity_store_id aws_sso_instance_arn aws_region aws_gov_region aws_gov_identity_store_id
aws_gov_sso_instance_arn aws_gov_org_role_arn gcp_role_ids gcp_role_limits gcp_excluded_folder_ids
oci_group_ids sandbox_pool_root_ou_id sandbox_keep_permission_set_arns sandbox_pool_roles sandbox_idle_check_mode
role_config_ids alicloud_access_config_ids aws_permission_set_ids
aws_gov_permission_set_ids isb_hub_account_id isb_api_url isb_lease_template_id ops_channel
""".split()
)
DOMAIN = r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}"
EMAIL = r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]+"
OIDC = r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^?#@\s]*)?"
ROLE = r":iam::\d{12}:role/[\w+=,.@/-]+"
ID = r"[1-9]\d{0,19}"
UUID = r"[a-fA-F0-9]{8}(?:-?[a-fA-F0-9]{4}){3}-?[a-fA-F0-9]{12}"
DIGEST = "sha256:[a-f0-9]{64}"
FOLDER = r"(?:folders/)?[0-9]+"
PERMISSION_SET = r"arn:aws[a-z-]*:sso:::permissionSet/ssoins-[0-9a-f]+/ps-[0-9a-f]+"
PERMISSION_SET_NAME = r"[\w+=,.@-]{1,32}"


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII) is not None


def strings(values, pattern):
    return isinstance(values, list) and bool(values) and all(matches(v, pattern) for v in values)


def mapping(value):
    return value if isinstance(value, dict) else {}


def present(value):
    return isinstance(value, str) and bool(value.strip())


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def number(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError
    return value


def decode(text):
    if not isinstance(text, str):
        raise ValueError
    return json.loads(text, object_pairs_hook=unique, parse_constant=number, parse_float=number)


def gcp_roles(settings):
    roles = mapping(settings.get("gcp_role_ids"))
    limits = mapping(settings.get("gcp_role_limits"))
    for name, role in roles.items():
        hours = mapping(limits.get(name)).get("max_hours")
        if not present(name) or not matches(role, r"(?:(?:projects|organizations)/[\w.-]+/)?roles/[\w.]+"):
            return False
        if role in LEGACY_BASIC_ROLES or type(hours) not in (int, float) or hours <= 0:
            return False
    return bool(roles)


def oci_groups(value):
    groups = mapping(value)
    for name, slots in groups.items():
        if not present(name) or not mapping(slots) or not slots.keys() <= {"DEFAULT", "TEST"}:
            return False
        if not all(matches(group, UUID) for group in slots.values()):
            return False
    return bool(groups)


def keep_list(value):
    def entry(item):
        if not isinstance(item, dict):
            return matches(item, PERMISSION_SET)
        return (
            matches(item.get("permission_set_arn"), PERMISSION_SET)
            and item.get("principal_type") in ("USER", "GROUP")
            and present(item.get("principal_id"))
        )

    return isinstance(value, list) and bool(value) and all(entry(item) for item in value)


def sandbox_settings(settings):
    return (
        keep_list(settings.get("sandbox_keep_permission_set_arns"))
        and ("sandbox_pool_roles" not in settings or strings(settings["sandbox_pool_roles"], PERMISSION_SET_NAME))
        and settings.get("sandbox_idle_check_mode", "report") in ("report", "enforce")
    )


def github_bindings(config):
    organizations = config.get("github_organizations")
    if not isinstance(organizations, list) or not organizations:
        return False
    numeric = r"[1-9][0-9]{0,18}"
    for org in organizations:
        if not isinstance(org, dict) or set(org) != {
            "app_id",
            "organization_id",
            "installation_id",
            "login",
            "private_key_secret_arn",
        }:
            return False
        if not all(matches(org[k], numeric) for k in ("app_id", "organization_id", "installation_id")):
            return False
        if not matches(org["login"], r"(?=.{1,39}$)(?!\d+$)[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*"):
            return False
        if not matches(
            org["private_key_secret_arn"], r"arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w+=.@/-]+"
        ):
            return False
    for key in ("organization_id", "installation_id", "login"):
        if len({org[key].lower() for org in organizations}) != len(organizations):
            return False
    team_org = config.get("github_team_organization_id", "")
    blocked = config.get("github_blocked_team_ids", [])
    names = config.get("github_blocked_team_names", {})
    return (
        (team_org == "" or any(team_org == org["organization_id"] for org in organizations))
        and isinstance(blocked, list)
        and all(matches(item, numeric) for item in blocked)
        and isinstance(names, dict)
        and all(key in blocked and present(value) for key, value in names.items())
        and (not config.get("flag_github_jit_team_requests") or bool(team_org and blocked))
    )


def azure_bindings(config, settings, lane):
    tenants = mapping(config.get("azure_tenants"))
    domains = config.get("azure_source_domains")
    if lane not in tenants or not tenants.keys() <= AZURE_PROVIDERS or not isinstance(domains, list) or not domains:
        return False
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    for tenant in tenants.values():
        if not isinstance(tenant, dict) or set(tenant) != {"tenant_id", "client_id", "user_domain"}:
            return False
        if not all(
            is_guid(tenant[k]) and tenant[k] != "00000000-0000-0000-0000-000000000000"
            for k in ("tenant_id", "client_id")
        ):
            return False
    if len({tenant["tenant_id"] for tenant in tenants.values()}) != len(tenants):
        return False
    for domain in domains + [tenant["user_domain"] for tenant in tenants.values()]:
        if not matches(domain, rf"{label}(?:[.]{label})+") or len(domain) > 253:
            return False
    prefix = lane.replace("-", "_")
    roles = mapping(settings.get(prefix + "_role_ids"))
    limits = mapping(settings.get(prefix + "_role_limits"))
    for name, role in roles.items():
        hours = mapping(limits.get(name)).get("max_hours")
        if not role_definition_matches(name, role) or type(hours) is not int or hours <= 0:
            return False
    return bool(roles)


def diagnose(config):
    checks = []
    get = config.get

    def check(key, valid, action):
        state = "skipped" if valid is None else "pass" if valid else "fail"
        checks.append({"id": key, "state": state, "action": "" if valid else action})

    check(
        "terraform",
        matches(get("aws_account_id"), r"\d{12}")
        and get("aws_region", "us-east-1") == "us-east-1"
        and matches(get("site_domain"), DOMAIN)
        and matches(get("api_domain"), DOMAIN)
        and get("site_domain") != get("api_domain")
        and present(get("spa_bucket_name"))
        and matches(get("ops_email"), EMAIL)
        and (get("route53_zone_id") is None or matches(get("route53_zone_id"), "Z[A-Z0-9]+")),
        "Set aws_account_id, us-east-1, distinct site_domain and api_domain, spa_bucket_name, ops_email and optional route53_zone_id.",
    )
    identity = mapping(get("identity"))
    check(
        "oidc",
        identity.get("mode", "oidc") in ("oidc", "jumpcloud")
        and all(
            matches(identity.get(k), OIDC) for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
        )
        and present(identity.get("client_id"))
        and all(present(identity.get(k, k)) for k in ("email_claim", "email_verified_claim")),
        "Set identity mode oidc or jumpcloud, HTTPS issuer, authorization_endpoint, token_endpoint, jwks_uri, client_id and nonempty claim names.",
    )
    access = mapping(get("initial_access"))
    check(
        "slack",
        matches(get("slack_workspace_id"), "T[A-Z0-9]{7,}")
        and present(access.get("reviewed_by"))
        and strings(access.get("admin_emails"), EMAIL)
        and strings(access.get("admin_users"), "[UW][A-Z0-9]{7,}")
        and matches(access.get("approval_channel"), "C[A-Z0-9]{7,}"),
        "Set slack_workspace_id and initial_access with reviewed_by, admin_emails, admin_users and approval_channel.",
    )
    check(
        "runtime",
        matches(get("release_commit"), "[a-f0-9]{40}")
        and matches(get("image_digest"), DIGEST)
        and get("flag_provider_grant_via_worker") is True
        and get("flag_provider_revoke_via_worker") is True,
        "Supply release_commit (40 hex), image_digest (sha256) and enable flag_provider_grant_via_worker and flag_provider_revoke_via_worker.",
    )

    base = get("jit_providers", [])
    enabled = {k for k in BASE if isinstance(base, list) and k in base}
    enabled.update(k for k, flag in SWITCHES.items() if get(flag) is True)
    if any(get("flag_github_jit_" + flag) is True for flag in ("accept_requests", "grant_enabled", "team_requests")):
        enabled.add("github")
    check(
        "providers",
        bool(enabled or get("provision_azure_lane") is True)
        and isinstance(base, list)
        and all(k in BASE for k in base)
        and all(isinstance(v, bool) for k, v in config.items() if k.startswith(("flag_", "provision_"))),
        "Select at least one provider. Use jit_providers for aws, tencent and alicloud and boolean switches for other lanes.",
    )

    raw = get("provider_settings", {})
    settings = {}
    for name, text in mapping(raw).items():
        if name in SETTINGS:
            try:
                settings[name] = decode(text)
            except (ValueError, RecursionError):
                continue
    check(
        "settings",
        isinstance(raw, dict) and len(settings) == len(raw),
        "Use only provider_settings keys from infrastructure/terraform/runtime.tf. JSON-encode each value as a string.",
    )
    setting = settings.get

    for key, prefix, partition in (("aws", "aws_", "arn:aws"), ("aws-gov", "aws_gov_", "arn:aws-us-gov")):
        if key in enabled:
            role = get("aws_org_role_arn") if key == "aws" else setting("aws_gov_org_role_arn")
            check(
                key,
                matches(role, partition + ROLE)
                and matches(setting(prefix + "identity_store_id"), r"d-[a-f0-9]{10}|" + UUID)
                and matches(setting(prefix + "sso_instance_arn"), partition + r":sso:::instance/(?:sso)?ins-[\w-]{16}")
                and (key == "aws" or matches(setting("aws_gov_region"), "us-gov-(east|west)-1")),
                f"Verify partition and {prefix}org_role_arn, {prefix}identity_store_id, {prefix}sso_instance_arn."
                + (" Set aws_gov_region." if key == "aws-gov" else ""),
            )

    sync = get("flag_sync_provider_role_catalogs") is True
    for key, field, prefix in (
        ("tencent", "role_config_ids", "rc-"),
        ("alicloud", "alicloud_access_config_ids", "ac-"),
    ):
        if key in enabled or (sync and field in mapping(raw)):
            roles = mapping(setting(field))
            valid = bool(roles) and all(
                present(k) and matches(v, prefix + "[A-Za-z0-9]{1,48}") for k, v in roles.items()
            )
            check(
                key,
                field not in mapping(raw) if sync else valid,
                f"Supply {field} with {prefix} IDs or enable flag_sync_provider_role_catalogs and remove both manual catalogs.",
            )

    if "gcp" in enabled:
        check(
            "gcp",
            get("provision_gcp_lane") is True
            and matches(get("gcp_organization_id"), ID)
            and matches(
                get("gcp_wif_audience"),
                r"//iam\.googleapis\.com/projects/\d+/locations/global/workloadIdentityPools/[\w-]+/providers/[\w-]+",
            )
            and matches(get("gcp_service_account_email"), r"[a-z][a-z0-9-]+@[a-z][a-z0-9-]+\.iam\.gserviceaccount\.com")
            and strings(get("gcp_allowed_member_domains"), DOMAIN)
            and gcp_roles(settings)
            and strings(settings.get("gcp_excluded_folder_ids"), FOLDER),
            "Set provision_gcp_lane, gcp_organization_id, gcp_wif_audience, gcp_service_account_email, gcp_allowed_member_domains, gcp_excluded_folder_ids and gcp_role_ids with positive max_hours in gcp_role_limits. Exclude legacy basic roles.",
        )
    if "oci" in enabled:
        check(
            "oci",
            get("provision_oci_lane") is True and oci_groups(setting("oci_group_ids")),
            "Set provision_oci_lane and map roles in oci_group_ids to DEFAULT or TEST SCIM group IDs.",
        )
    azure_lanes = enabled & AZURE_PROVIDERS
    if get("provision_azure_lane") is True:
        azure_lanes.update(mapping(get("azure_tenants")).keys() & AZURE_PROVIDERS)
        if not azure_lanes:
            check("azure", False, "Supply at least one registered Azure tenant in azure_tenants.")
    for lane in sorted(azure_lanes):
        check(
            lane,
            get("provision_azure_lane") is True and azure_bindings(config, settings, lane),
            "Set provision_azure_lane, azure_tenants, azure_source_domains, and the tenant's "
            "approved role_ids and positive whole-hour role_limits.",
        )
        check(
            lane + ".live",
            None,
            f'Verify federation and membership. After deployment run python -m scripts.platform_admin check --target "{lane}:$DEPLOYMENT_ACCOUNT"',
        )
    if "github" in enabled:
        check(
            "github",
            get("flag_github_jit_workers_enabled") is True
            and github_bindings(config)
            and (get("github_jit_image_digest") is None or matches(get("github_jit_image_digest"), DIGEST)),
            "Verify workers, unique github_organizations bindings and secret ARNs, and the image digest if pinned. "
            "Team requests require github_team_organization_id and github_blocked_team_ids.",
        )
    if "sandbox" in enabled:
        check(
            "sandbox",
            "aws" in enabled
            and matches(get("isb_m2m_role_arn"), "arn:aws" + ROLE)
            and matches(setting("isb_hub_account_id"), r"\d{12}")
            and matches(setting("isb_lease_template_id"), UUID)
            and matches(setting("isb_api_url"), "https://" + DOMAIN + r"(?:/[\w-]*)*")
            and matches(setting("sandbox_pool_root_ou_id"), "ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}")
            and sandbox_settings(settings),
            "Enable AWS and set isb_m2m_role_arn, isb_hub_account_id, isb_lease_template_id, HTTPS isb_api_url, sandbox_pool_root_ou_id and sandbox_keep_permission_set_arns. Check sandbox_pool_roles and sandbox_idle_check_mode if set.",
        )

    check(
        "runtime.live",
        None,
        "Review private state, Terraform plan, image provenance, broker and Slack SecureStrings. Verify callbacks, admin login and worker health in a pilot.",
    )
    check("scim", None, "If using SCIM, configure Provisioning separately and test /scim/v2 push and deprovisioning.")
    for provider, guide in {
        "aws": "Verify permission sets and role assumption.",
        "aws-gov": "Verify separate partition credentials and permission sets.",
        "tencent": "Verify Tencent API credentials and zone ID in SSM.",
        "alicloud": "Verify Alibaba API credentials and directory ID in SSM.",
        "gcp": "Verify executor federation and token exchange.",
        "oci": "Verify tenancy credentials in SSM and SCIM removal.",
        "github": "Experimental. Verify app access and cleanup before intake or grants.",
    }.items():
        if provider in enabled:
            target = "github:$ORG_ID" if provider == "github" else provider + ":$DEPLOYMENT_ACCOUNT"
            check(
                provider + ".live",
                None,
                f'{guide} After deployment run python -m scripts.platform_admin check --target "{target}"',
            )
    if "sandbox" in enabled:
        check("sandbox.live", None, "Verify private ISB external ID, pool isolation, expiry and cleanup separately.")
    return checks


class DoctorParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse includes unrecognized input verbatim in its default diagnostics.
        self.exit(2, "Usage: python -m scripts.doctor --config FILE [--json]\n")


def main(argv=None):
    parser = DoctorParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = decode(args.config.read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ValueError
    except (ValueError, OSError, RecursionError):
        checks = [{"id": "input", "state": "fail", "action": "Supply a readable UTF-8 JSON object with unique keys."}]
        code = 2
    else:
        checks = diagnose(config)
        code = int(any(row["state"] == "fail" for row in checks))
    if args.json:
        print(json.dumps({"mode": "offline", "checks": checks}))
    else:
        print("Installation preflight (offline). Live health checks skipped.")
        for index, row in enumerate(checks, 1):
            print(f"{index}. {row['id']} [{row['state']}] {row['action']}".rstrip())
    return code


if __name__ == "__main__":
    raise SystemExit(main())
