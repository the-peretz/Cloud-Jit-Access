export type Profile = "conservative" | "recommended";
type Field = [key: string, label: string, pattern: RegExp, destination?: "setting" | "input" | "mapping"];
interface Provider {
  label: string;
  guide: string;
  fields: Field[];
}

const numeric = /^[1-9]\d{0,19}$/;
const role = /^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]+$/;
const store = /^(?:d-[a-f0-9]{10}|[a-f0-9-]{36})$/;
const identifier = /^[a-f\d-]{32,36}$/i;

export const providers = {
  aws: {
    label: "AWS",
    guide: "Verify Organizations role assumption and Identity Center permission sets.",
    fields: [
      ["aws_org_role_arn", "Organizations role ARN", role],
      ["aws_identity_store_id", "Identity store ID", store, "setting"],
      ["aws_sso_instance_arn", "SSO instance ARN", /^arn:aws:sso:::instance\/(?:sso)?ins-[\w-]{16}$/, "setting"],
    ],
  },
  "aws-gov": {
    label: "AWS GovCloud",
    guide: "Store separate partition credentials in SSM and verify the partition before enabling.",
    fields: [
      ["aws_gov_org_role_arn", "GovCloud role ARN", /^arn:aws-us-gov:iam::\d{12}:role\/[\w+=,.@/-]+$/, "setting"],
      ["aws_gov_identity_store_id", "GovCloud store ID", store, "setting"],
      ["aws_gov_sso_instance_arn", "GovCloud SSO ARN", /^arn:aws-us-gov:sso:::instance\/(?:sso)?ins-[\w-]{16}$/, "setting"],
      ["aws_gov_region", "GovCloud region", /^us-gov-(east|west)-1$/, "setting"],
    ],
  },
  tencent: {
    label: "Tencent Cloud",
    guide: "Provision the zone ID and API credentials in SSM. Review role_config_ids or opt into role sync.",
    fields: [["role_config_ids", "Optional Tencent ReadOnly configuration ID", /^rc-[A-Za-z0-9]{1,48}$/, "mapping"]],
  },
  alicloud: {
    label: "Alibaba Cloud",
    guide: "Provision the directory ID and API credentials in SSM. Verify alicloud_access_config_ids or opt into role sync.",
    fields: [["alicloud_access_config_ids", "Optional Alibaba ReadOnly configuration ID", /^ac-[A-Za-z0-9]{1,48}$/, "mapping"]],
  },
  gcp: {
    label: "Google Cloud",
    guide: "Provision the lane first. Verify federation and readiness before enabling. Merge reviewed gcp_role_ids and gcp_role_limits separately.",
    fields: [
      ["gcp_organization_id", "Organization ID", numeric],
      ["gcp_wif_audience", "Federation audience", /^\/\/iam\.googleapis\.com\/projects\/\d+\/locations\/global\/workloadIdentityPools\/[\w-]+\/providers\/[\w-]+$/],
      ["gcp_service_account_email", "Executor email", /^[a-z][a-z0-9-]+@[a-z][a-z0-9-]+\.iam\.gserviceaccount\.com$/],
      ["domain", "Allowed member domain", /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/, "input"],
    ],
  },
  oci: {
    label: "Oracle Cloud",
    guide: "Provision the lane and DEFAULT tenancy credentials in SSM. Verify SCIM group removal before enabling.",
    fields: [["oci_group", "DEFAULT ReadOnly SCIM group ID", identifier, "input"]],
  },
  sandbox: {
    label: "AWS sandbox",
    guide: "Select AWS and configure the ISB external ID privately. Verify pool isolation before accepting leases.",
    fields: [
      ["isb_m2m_role_arn", "ISB role ARN", role],
      ["isb_hub_account_id", "ISB hub account ID", /^\d{12}$/, "setting"],
      ["isb_api_url", "ISB HTTPS API URL", /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[\w-]*)*$/, "setting"],
      ["isb_lease_template_id", "Lease template ID", identifier, "setting"],
      ["sandbox_pool_root_ou_id", "Pool organizational unit", /^ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}$/, "setting"],
    ],
  },
  github: {
    label: "GitHub (experimental)",
    guide: "Workers only. Supply the app key reference and image digest separately. Review installation, intake and grants independently.",
    fields: [
      ["github_app_id", "App ID", numeric],
      ["github_organization_id", "GitHub organization ID", numeric],
      ["github_organization_login", "Organization login", /^(?=.{1,39}$)(?!\d+$)[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$/],
      ["github_installation_id", "Installation ID", numeric],
    ],
  },
} satisfies Record<string, Provider>;
export type Vendor = keyof typeof providers;
export const vendors = Object.keys(providers) as Vendor[];
export const features = {
  flag_requests_refuse_recent_identical_grant: "Block recent identical grants",
  flag_grants_refuse_permanent_roles: "Refuse permanent roles",
  flag_grants_keep_schedule_on_decline: "Keep revocation scheduled after decline",
};

export function buildDraft(profile: Profile, selected: Vendor[], inputs: Record<string, string>,
                           sync: boolean, overrides: Partial<Record<keyof typeof features, boolean>> = {}) {
  const values: Record<string, string | boolean | string[] | Record<string, string>> = {};
  const settings: Record<string, string> = {};
  const errors: string[] = [];
  for (const key of Object.keys(features) as (keyof typeof features)[]) {
    values[key] = overrides[key] ?? (profile === "recommended");
  }
  if (sync) values.flag_sync_provider_role_catalogs = true;
  const base = selected.filter(id => ["aws", "tencent", "alicloud"].includes(id));
  if (base.length) values.jit_providers = base;
  for (const id of selected) {
    const provider: Provider = providers[id];
    for (const [key, label, pattern, destination] of provider.fields) {
      const value = inputs[key] ?? "";
      if (destination === "mapping" && (sync || !value)) continue;
      if (!pattern.test(value) || /^(?:gh[pousr]_|github_pat_|AKIA|ASIA)/i.test(value)) {
        errors.push(label);
        continue;
      }
      if (destination === "mapping") {
        values.flag_sync_provider_role_catalogs = false;
        settings[key] = JSON.stringify({ ReadOnly: value });
      } else if (destination === "setting") settings[key] = JSON.stringify(value);
      else if (key === "domain") values.gcp_allowed_member_domains = [value];
      else if (key === "oci_group") settings.oci_group_ids = JSON.stringify({ ReadOnly: { DEFAULT: value } });
      else values[key] = value;
    }
    if (id === "gcp" || id === "oci") {
      values["provision_" + id + "_lane"] = true;
      values["flag_provider_" + id] = true;
    }
    if (id === "aws-gov") values.flag_provider_aws_gov = true;
    if (id === "sandbox") {
      if (!selected.includes("aws")) errors.push("AWS provider");
      values.flag_sandbox_leases = true;
    }
    if (id === "github") values.flag_github_jit_workers_enabled = true;
  }
  if (Object.keys(settings).length) values.provider_settings = settings;
  return { values, errors };
}
