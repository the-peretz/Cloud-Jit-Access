export type Profile = "conservative" | "recommended";
type Field = [key: string, label: string, pattern: RegExp, destination?: "setting" | "list" | "input" | "mapping"];
interface Provider {
  label: string;
  guide: string;
  fields: Field[];
}

const numeric = /^[1-9]\d{0,19}$/;
const role = /^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]+$/;
const store = /^(?:d-[a-f0-9]{10}|[a-f0-9-]{36})$/;
const identifier = /^[a-f\d-]{32,36}$/i;
const folderIds = /^\s*(?:folders\/)?\d+(?:\s*,\s*(?:folders\/)?\d+)*\s*$/;
const permissionSetArns =
  /^\s*arn:aws[a-z-]*:sso:::permissionSet\/ssoins-[0-9a-f]+\/ps-[0-9a-f]+(?:\s*,\s*arn:aws[a-z-]*:sso:::permissionSet\/ssoins-[0-9a-f]+\/ps-[0-9a-f]+)*\s*$/;
// Optional: empty leaves the setting out. A permission set name may itself contain a comma, so names that
// do are written directly in Terraform.
const permissionSetNames = /^(?:\s*[\w+=.@-]{1,32}\s*(?:,\s*[\w+=.@-]{1,32}\s*)*)?$/;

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
    guide: "Provision the zone ID and API credentials in SSM. Enter a ReadOnly configuration ID or enable role catalog sync.",
    fields: [["role_config_ids", "Tencent ReadOnly configuration ID", /^rc-[A-Za-z0-9]{1,48}$/, "mapping"]],
  },
  alicloud: {
    label: "Alibaba Cloud",
    guide: "Provision the directory ID and API credentials in SSM. Enter a ReadOnly configuration ID or enable role catalog sync.",
    fields: [["alicloud_access_config_ids", "Alibaba ReadOnly configuration ID", /^ac-[A-Za-z0-9]{1,48}$/, "mapping"]],
  },
  gcp: {
    label: "Google Cloud",
    guide: "Provision the lane first. Verify federation and readiness before enabling. Merge reviewed gcp_role_ids and gcp_role_limits separately.",
    fields: [
      ["gcp_organization_id", "Organization ID", numeric],
      ["gcp_wif_audience", "Federation audience", /^\/\/iam\.googleapis\.com\/projects\/\d+\/locations\/global\/workloadIdentityPools\/[\w-]+\/providers\/[\w-]+$/],
      ["gcp_service_account_email", "Executor email", /^[a-z][a-z0-9-]+@[a-z][a-z0-9-]+\.iam\.gserviceaccount\.com$/],
      ["domain", "Allowed member domain", /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/, "input"],
      ["gcp_excluded_folder_ids", "Folder IDs sync must never list, including the executor project's (comma-separated)", folderIds, "list"],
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
      ["sandbox_keep_permission_set_arns", "Permission set ARNs cleanup must keep (comma-separated)", permissionSetArns, "list"],
      ["sandbox_pool_roles", "Optional lease holder permission sets (comma-separated)", permissionSetNames, "list"],
      ["sandbox_idle_check_mode", "Optional idle check mode (report or enforce)", /^(?:report|enforce)?$/, "setting"],
    ],
  },
  github: {
    label: "GitHub (experimental)",
    guide: "Workers only. Supply a JSON array of objects with login, organization_id, installation_id, app_id and private_key_secret_arn strings. Use secret references only. For team access, review a team organization and blocked IDs together before opening intake.",
    fields: [
      ["github_organizations", "GitHub organizations (JSON)", /./, "input"],
      ["github_team_organization_id", "Optional team organization ID", /^([1-9][0-9]{0,18})?$/, "input"],
      ["github_blocked_team_ids", "Blocked team IDs (comma-separated)", /^[0-9, ]*$/, "input"],
      ["github_blocked_team_names", "Optional blocked team names (JSON)", /.*/, "input"],
    ],
  },
  azure: {
    label: "Microsoft Azure",
    guide: "Use a JSON object keyed by azure-primary, azure-dev or azure-research with tenant_id, client_id and user_domain strings. Review the one-hour Reader mapping and verify federation before opening intake.",
    fields: [
      ["azure_tenants", "Azure tenant bindings (JSON)", /./, "input"],
      ["azure_source_domains", "Trusted source domains (comma-separated)", /./, "input"],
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

function parseInput(raw: string): unknown {
  try { return JSON.parse(raw); } catch { return null; }
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function matchesFields(value: unknown, patterns: Record<string, RegExp>): value is Record<string, string> {
  return record(value) && Object.keys(value).length === Object.keys(patterns).length &&
    Object.entries(patterns).every(([key, pattern]) =>
      typeof value[key] === "string" && pattern.test(value[key]) && !credential.test(value[key]));
}

const credential = /^(?:gh[pousr]_|github_pat_|AKIA|ASIA)/i;
const githubId = /^[1-9][0-9]{0,18}$/;
const organizationFields = {
  organization_id: githubId, installation_id: githubId, app_id: githubId,
  login: /^(?=.{1,39}$)(?!\d+$)[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$/,
  private_key_secret_arn: /^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w+=.@/-]+$/,
};

function organizations(raw: string) {
  const rows = parseInput(raw);
  if (!Array.isArray(rows) || !rows.length || !rows.every(row => matchesFields(row, organizationFields))) return;
  for (const key of ["organization_id", "installation_id", "login"]) {
    if (new Set(rows.map(row => row[key].toLowerCase())).size !== rows.length) return;
  }
  return rows;
}

const guid = /^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const dns = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function azureTenants(raw: string) {
  const entries = parseInput(raw);
  if (!record(entries) || !Object.keys(entries).length) return;
  const ids = new Set<string>();
  for (const [key, tenant] of Object.entries(entries)) {
    if (!["azure-primary", "azure-dev", "azure-research"].includes(key) ||
        !matchesFields(tenant, { tenant_id: guid, client_id: guid, user_domain: dns }) ||
        ids.has(tenant.tenant_id)) return;
    ids.add(tenant.tenant_id);
  }
  return entries;
}

export function buildDraft(profile: Profile, selected: Vendor[], inputs: Record<string, string>,
                           sync: boolean, overrides: Partial<Record<keyof typeof features, boolean>> = {}) {
  const values: Record<string, unknown> = {};
  const settings: Record<string, string> = {};
  const errors: string[] = [];
  const azureTargets: string[] = [];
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
      if (destination === "mapping" && sync) continue;
      if (!pattern.test(value) || credential.test(value)) {
        errors.push(label);
        continue;
      }
      if (id === "github" || id === "azure" || !value) continue;
      if (destination === "mapping") {
        values.flag_sync_provider_role_catalogs = false;
        settings[key] = JSON.stringify({ ReadOnly: value });
      } else if (destination === "setting") settings[key] = JSON.stringify(value);
      else if (destination === "list") settings[key] = JSON.stringify(value.split(",").map(item => item.trim()));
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
    if (id === "github") {
      const orgs = organizations(inputs.github_organizations);
      if (!orgs) {
        errors.push("GitHub organizations (JSON)");
        continue;
      }
      values.github_organizations = orgs;
      values.flag_github_jit_workers_enabled = true;
      values.flag_github_jit_team_requests = false;
      const team = inputs.github_team_organization_id;
      if (team || inputs.github_blocked_team_ids || inputs.github_blocked_team_names) {
        const blocked = (inputs.github_blocked_team_ids ?? "").split(",").map(item => item.trim());
        if (!orgs.some(org => org.organization_id === team)) errors.push("Optional team organization ID");
        else if (!blocked.every(item => githubId.test(item))) errors.push("Blocked team IDs (comma-separated)");
        else {
          values.github_team_organization_id = team;
          values.github_blocked_team_ids = blocked;
          if (inputs.github_blocked_team_names) {
            const names = parseInput(inputs.github_blocked_team_names);
            if (record(names) && Object.entries(names).every(([id, name]) =>
              blocked.includes(id) && typeof name === "string" && name.trim() &&
              /^[\p{L}\p{N} _.()-]+$/u.test(name) && !credential.test(name.trim()))) {
              values.github_blocked_team_names = names;
            } else errors.push("Optional blocked team names (JSON)");
          }
        }
      }
    }
    if (id === "azure") {
      const tenants = azureTenants(inputs.azure_tenants);
      const domains = (inputs.azure_source_domains ?? "").split(",").map(domain => domain.trim());
      if (!tenants) errors.push("Azure tenant bindings (JSON)");
      else if (!domains.every(domain => dns.test(domain) && !credential.test(domain))) {
        errors.push("Trusted source domains (comma-separated)");
      } else {
        values.provision_azure_lane = true;
        values.azure_tenants = tenants;
        values.azure_source_domains = domains;
        for (const lane of Object.keys(tenants)) {
          azureTargets.push(lane);
          const prefix = lane.replace("-", "_");
          values["flag_provider_" + prefix] = false;
          settings[prefix + "_role_ids"] = JSON.stringify({ Reader: "acdd72a7-3385-48ef-bd42-f606fba81ae7" });
          settings[prefix + "_role_limits"] = JSON.stringify({ Reader: { max_hours: 1 } });
        }
      }
    }
  }
  if (Object.keys(settings).length) values.provider_settings = settings;
  return { values, errors: [...new Set(errors)], azureTargets };
}
