import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fireEvent, render, screen } from "@testing-library/react";
import { PlatformPage } from "./Platform";
import { buildDraft } from "../lib/platformConfig";

const identity = vi.hoisted(() => ({ is_admin: true, actor_type: "user" }));
vi.mock("../api/ApiProvider", () => ({ useMe: () => ({ data: identity }) }));
vi.mock("../hooks/useProviders", () => ({
  useProviders: () => ({ data: { items: [{ display_name: "Live AWS" }] } }),
}));
vi.mock("../components/settings/AccountSyncSection", () => ({ AccountSyncSection: () => null }));

function draft() {
  const link = screen.getByRole("link", { name: /Download/ });
  return JSON.parse(decodeURIComponent(link.getAttribute("href")!.split(",")[1]));
}

it("restricts drafts to administrators", () => {
  identity.is_admin = false;
  render(<PlatformPage />);
  expect(screen.queryByText(/Download/)).toBeNull();
  identity.is_admin = true;
});

it.each(["conservative", "recommended"] as const)("matches the %s Terraform example", profile => {
  const file = join(__dirname, "../../../infrastructure/terraform/profiles", profile + ".example.json");
  expect(buildDraft(profile, [], {}, false).values).toEqual(JSON.parse(readFileSync(file, "utf8")));
});

it("admits OAuth administrators", () => {
  identity.actor_type = "oauth_user";
  render(<PlatformPage />);
  expect(draft()).toBeDefined();
  identity.actor_type = "user";
});

it("switches profiles without opting into role sync or grants", () => {
  render(<PlatformPage />);
  expect(draft().flag_requests_refuse_recent_identical_grant).toBe(false);
  fireEvent.click(screen.getByText("Recommended"));
  expect(draft().flag_requests_refuse_recent_identical_grant).toBe(true);
  expect(draft().flag_sync_provider_role_catalogs).toBeFalsy();
  expect(draft().flag_github_jit_grant_enabled).toBeUndefined();
  fireEvent.click(screen.getByLabelText(/Sync role catalogs/));
  expect(draft().flag_sync_provider_role_catalogs).toBe(true);
  fireEvent.click(screen.getByText("Conservative"));
  expect(draft().flag_sync_provider_role_catalogs).toBeFalsy();
});

it("validates vendor fields before export and keeps deployed state separate", () => {
  render(<PlatformPage />);
  fireEvent.click(screen.getByLabelText("Tencent Cloud"));
  fireEvent.click(screen.getByLabelText("Alibaba Cloud"));
  expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
  fireEvent.click(screen.getByLabelText(/Sync role catalogs/));
  expect(draft().jit_providers).toEqual(["tencent", "alicloud"]);
  expect(screen.getByText(/Live AWS/)).toBeVisible();
  fireEvent.click(screen.getByLabelText("Google Cloud"));
  fireEvent.change(screen.getByLabelText("Organization ID"), { target: { value: "invalid" } });
  expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
  fireEvent.click(screen.getByLabelText("Google Cloud"));
  expect(draft().gcp_organization_id).toBeUndefined();
});

it("exports only reviewed fields and pairs lane flags with provisioning", () => {
  const result = buildDraft("recommended", ["oci"], {
    github_private_key: "never-emit", oci_password: "never-emit", oci_group: "a".repeat(32),
  }, true);
  expect(result.errors).toEqual([]);
  expect(JSON.stringify(result)).not.toContain("never-emit");
  expect(result.values).toMatchObject({ provision_oci_lane: true, flag_provider_oci: true });
});

it("keeps sandbox and experimental worker prerequisites explicit", () => {
  expect(buildDraft("conservative", ["sandbox"], {}, false).errors).toContain("AWS provider");
  const github = buildDraft("conservative", ["github"], {
    github_organizations: JSON.stringify([org, { ...org, login: "second", organization_id: "4", installation_id: "5" }]),
    github_team_organization_id: "2", github_blocked_team_ids: "10, 11",
    github_app_private_key_secret_arn: "excluded",
  }, false);
  expect(github.values.github_organizations).toHaveLength(2);
  expect(github.values.github_blocked_team_ids).toEqual(["10", "11"]);
  expect(github.values.github_team_organization_id).toBe("2");
  expect(github.values.flag_github_jit_team_requests).toBe(false);
  expect(github.errors).toEqual([]);
  expect(github.values.flag_github_jit_workers_enabled).toBe(true);
  expect(github.values.github_app_private_key_secret_arn).toBeUndefined();
  expect(github.values.flag_github_jit_grant_enabled).toBeUndefined();
  expect(github.values.flag_github_jit_accept_requests).toBeUndefined();
});

it("encodes provider mappings as JSON strings and rejects credentials in allowed fields", () => {
  const result = buildDraft("conservative", ["alicloud", "tencent"], {
    alicloud_access_config_ids: "ac-1", role_config_ids: "ghp_invalid",
  }, false);
  expect(result.errors).toHaveLength(1);
  expect(result.values.provider_settings).toEqual({ alicloud_access_config_ids: '{"ReadOnly":"ac-1"}' });
});

it.each([
  ["Tencent Cloud", "Tencent ReadOnly configuration ID", "role_config_ids", "rc-1"],
  ["Alibaba Cloud", "Alibaba ReadOnly configuration ID", "alicloud_access_config_ids", "ac-1"],
])("gives %s catalog ownership to one writer at a time", (vendor, label, key, value) => {
  render(<PlatformPage />);
  fireEvent.click(screen.getByLabelText(vendor));
  const input = screen.getByLabelText(label);
  expect(input).toHaveAttribute("aria-invalid", "true");
  expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
  fireEvent.change(input, { target: { value } });
  expect(draft().flag_sync_provider_role_catalogs).toBe(false);
  expect(draft().provider_settings[key]).toBe(JSON.stringify({ ReadOnly: value }));
  fireEvent.click(screen.getByLabelText(/Sync role catalogs/));
  expect(input).toBeDisabled();
  expect(screen.getByText(/existing Terraform-managed mappings/)).toBeVisible();
  expect(draft().flag_sync_provider_role_catalogs).toBe(true);
  expect(draft().provider_settings).toBeUndefined();
  fireEvent.click(screen.getByLabelText(/Sync role catalogs/));
  expect(draft().provider_settings[key]).toBe(JSON.stringify({ ReadOnly: value }));
});

it("drafts the settings Google Cloud and the sandbox require", () => {
  const arn = "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111";
  const gcp = buildDraft("conservative", ["gcp"], {}, false);
  expect(gcp.errors.join()).toContain("Folder IDs sync must never list");
  const result = buildDraft("conservative", ["gcp", "sandbox"], {
    gcp_excluded_folder_ids: "123, folders/456",
    sandbox_keep_permission_set_arns: arn,
    sandbox_pool_roles: "PowerUserAccess, ViewOnlyAccess",
    sandbox_idle_check_mode: "enforce",
  }, false);
  expect(result.values.provider_settings).toMatchObject({
    gcp_excluded_folder_ids: '["123","folders/456"]',
    sandbox_keep_permission_set_arns: JSON.stringify([arn]),
    sandbox_pool_roles: '["PowerUserAccess","ViewOnlyAccess"]',
    sandbox_idle_check_mode: '"enforce"',
  });
  const without = buildDraft("conservative", ["sandbox"], {}, false);
  expect(without.errors.join()).toContain("cleanup must keep");
  expect(without.errors.join()).not.toContain("Optional");
});

const org = {
  login: "example", app_id: "1", organization_id: "2", installation_id: "3",
  private_key_secret_arn: "arn:aws:secretsmanager:us-east-1:000000000000:secret:example",
};

it("rejects duplicate GitHub bindings, raw keys and unknown team organizations", () => {
  const cases: Record<string, string>[] = [
    { github_organizations: JSON.stringify([org, org]) },
    { github_organizations: JSON.stringify([{ ...org, private_key: "never-emit" }]) },
    { github_organizations: JSON.stringify([org]), github_team_organization_id: "4", github_blocked_team_ids: "10" },
    { github_organizations: JSON.stringify([org]), github_team_organization_id: "2", github_blocked_team_ids: "0" },
  ];
  for (const inputs of cases) {
    const result = buildDraft("conservative", ["github"], inputs, false);
    expect(result.errors.length).toBeGreaterThan(0);
    expect(JSON.stringify(result)).not.toContain("never-emit");
  }
});

const tenant = {
  tenant_id: "11111111-1111-1111-1111-111111111111",
  client_id: "22222222-2222-2222-2222-222222222222",
  user_domain: "tenant.example.com",
};

it.each(["primary", "dev", "research"])("prepares Azure %s with intake closed", lane => {
  const tenants = { ["azure-" + lane]: tenant };
  const result = buildDraft("conservative", ["azure"], {
    azure_source_domains: "users.example.com", azure_tenants: JSON.stringify(tenants),
  }, false);
  expect(result.errors).toEqual([]);
  expect(result.values).toMatchObject({
    provision_azure_lane: true, azure_tenants: tenants, azure_source_domains: ["users.example.com"],
    ["flag_provider_azure_" + lane]: false,
    provider_settings: {
      ["azure_" + lane + "_role_ids"]: '{"Reader":"acdd72a7-3385-48ef-bd42-f606fba81ae7"}',
      ["azure_" + lane + "_role_limits"]: '{"Reader":{"max_hours":1}}',
    },
  });
});

it("rejects duplicate or unsupported tenant bindings", () => {
  for (const tenants of [{ "azure-test": tenant }, { "azure-primary": tenant, "azure-dev": tenant }]) {
    expect(buildDraft("conservative", ["azure"], {
      azure_source_domains: "users.example.com", azure_tenants: JSON.stringify(tenants),
    }, false).errors.length).toBeGreaterThan(0);
  }
});

it("matches the reviewed offline example for GitHub and Azure bindings", () => {
  const path = join(__dirname, "../../../examples/doctor.json");
  const example = JSON.parse(readFileSync(path, "utf8"));
  render(<PlatformPage />);
  fireEvent.click(screen.getByLabelText("Microsoft Azure"));
  fireEvent.click(screen.getByLabelText("GitHub (experimental)"));
  for (const [label, value] of [
    ["GitHub organizations (JSON)", JSON.stringify(example.github_organizations)],
    ["Optional team organization ID", example.github_team_organization_id],
    ["Blocked team IDs (comma-separated)", example.github_blocked_team_ids.join(",")],
    ["Optional blocked team names (JSON)", JSON.stringify(example.github_blocked_team_names)],
    ["Azure tenant bindings (JSON)", JSON.stringify(example.azure_tenants)],
    ["Trusted source domains (comma-separated)", example.azure_source_domains.join(",")],
  ]) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
  }
  const values = draft();
  for (const name of ["azure_tenants", "azure_source_domains", "github_organizations",
    "github_team_organization_id", "github_blocked_team_ids", "github_blocked_team_names"]) {
    expect(values[name]).toEqual(example[name]);
  }
  expect(example.provider_settings).toMatchObject(values.provider_settings);
  fireEvent.change(screen.getByLabelText("Optional blocked team names (JSON)"), { target: { value: '{"12":"Unknown"}' } });
  expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
});
