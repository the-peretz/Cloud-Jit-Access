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
    github_organization_login: "example", github_app_id: "1", github_organization_id: "2",
    github_installation_id: "3", github_app_private_key_secret_arn: "excluded",
  }, false);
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
  ["Tencent Cloud", "Optional Tencent ReadOnly configuration ID", "role_config_ids", "rc-1"],
  ["Alibaba Cloud", "Optional Alibaba ReadOnly configuration ID", "alicloud_access_config_ids", "ac-1"],
])("gives %s catalog ownership to one writer at a time", (vendor, label, key, value) => {
  render(<PlatformPage />);
  fireEvent.click(screen.getByLabelText(vendor));
  const input = screen.getByLabelText(label);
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
