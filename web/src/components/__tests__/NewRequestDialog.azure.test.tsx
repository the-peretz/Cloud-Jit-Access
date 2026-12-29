import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { NewRequestDialog } from "../NewRequestDialog";

const dev = { id: "azure-dev", display_name: "Azure · Dev", family: "azure", group: "Azure", group_label: "Dev" };
const primary = { ...dev, id: "azure-primary", display_name: "Azure · Primary", group_label: "Primary" };
let items = [primary, dev];
let accounts = [{ provider: dev.id, account_id: "dev" }];
const mutate = vi.fn();
const roles = vi.fn();

vi.mock("../../api/ApiProvider", () => ({ useMe: () => ({}) }));
vi.mock("../../hooks/useProviders", () => ({ useProviders: () => ({ data: { items } }) }));
vi.mock("../../hooks/useAccounts", () => ({ useAccounts: () => ({ data: accounts }) }));
vi.mock("../../hooks/useRoles", () => ({ useRoles: (provider: unknown, account: unknown) => { roles(provider, account); return { data: [{ name: "Reader" }] }; } }));
vi.mock("../../hooks/useCreateRequest", () => ({ useCreateRequest: () => ({ mutate }) }));

beforeEach(() => {
  vi.clearAllMocks();
  items = [primary, dev];
  accounts = [{ provider: dev.id, account_id: "dev" }, { provider: primary.id, account_id: "main" }];
});

function openDialog(provider?: string) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <NewRequestDialog open onOpenChange={() => {}} defaults={{ provider }} />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

const field = (label: string) => screen.getByLabelText(label);
const submit = () => screen.getByRole("button", { name: /submit/i });

it("loads roles and submits with the tenant provider id", async () => {
  const user = openDialog();
  expect(screen.queryByLabelText("Tenant")).toBeNull();
  await user.selectOptions(field("Provider"), "group:azure");
  await user.selectOptions(field("Tenant"), dev.id);
  await user.selectOptions(field("Account"), "dev");
  expect(roles).toHaveBeenLastCalledWith(dev.id, "dev");
  await user.selectOptions(field("Role"), "Reader");
  await user.type(field("Justification"), "Check logs");
  await user.click(submit());
  expect(mutate.mock.calls[0][0]).toMatchObject({ provider: dev.id, accountId: "dev", role: "Reader" });
});

it("preselects the only tenant", async () => {
  items = [dev];
  const user = openDialog();
  await user.selectOptions(field("Provider"), "group:azure");
  expect(field("Tenant")).toHaveValue(dev.id);
  expect(field("Account")).toBeEnabled();
});

it("hides tenants without accounts", async () => {
  accounts = accounts.slice(0, 1);
  const user = openDialog();
  await user.selectOptions(field("Provider"), "group:azure");
  expect(within(field("Tenant")).queryByRole("option", { name: primary.group_label })).toBeNull();
  expect(field("Tenant")).toHaveValue(dev.id);
});

it("keeps the group out of role lookups and submissions", async () => {
  const user = openDialog();
  await user.selectOptions(field("Provider"), "group:azure");
  expect(roles).toHaveBeenLastCalledWith(null, undefined);
  expect(field("Account")).toBeDisabled();
  expect(submit()).toBeDisabled();
  expect(mutate).not.toHaveBeenCalled();
});

it("prefills group and tenant from defaults and resets dependent fields on change", async () => {
  const user = openDialog(dev.id);
  expect(field("Provider")).toHaveValue("group:azure");
  expect(field("Tenant")).toHaveValue(dev.id);
  await user.selectOptions(field("Account"), "dev");
  await user.selectOptions(field("Role"), "Reader");
  await user.selectOptions(field("Tenant"), primary.id);
  expect(field("Account")).toHaveValue("");
  expect(field("Role")).toHaveValue("");
  expect(roles).toHaveBeenLastCalledWith(primary.id, undefined);
});

it("discards account and role defaults for a group on open and after success", async () => {
  const user = userEvent.setup();
  mutate.mockImplementationOnce((_body, { onSuccess }) => onSuccess());
  render(
    <QueryClientProvider client={new QueryClient()}>
      <NewRequestDialog
        open
        onOpenChange={() => {}}
        defaults={{ provider: "group:azure", accountId: "dev", role: "Reader", justification: "Check logs" }}
      />
    </QueryClientProvider>,
  );

  function expectPendingTenant() {
    expect(roles).toHaveBeenLastCalledWith(null, undefined);
    expect(field("Provider")).toHaveValue("group:azure");
    expect(field("Tenant")).toHaveValue("");
    expect(field("Account")).toHaveValue("");
    expect(field("Role")).toHaveValue("");
    expect(submit()).toBeDisabled();
  }

  expectPendingTenant();
  await user.click(submit());
  expect(mutate).not.toHaveBeenCalled();
  await user.selectOptions(field("Tenant"), dev.id);
  await user.selectOptions(field("Account"), "dev");
  await user.selectOptions(field("Role"), "Reader");
  await user.click(submit());
  expect(mutate).toHaveBeenCalledTimes(1);
  expect(mutate.mock.calls[0][0].provider).toBe(dev.id);
  expectPendingTenant();
  expect(roles.mock.calls.map(([provider]) => provider)).not.toContain("group:azure");
});

vi.mock("../../api/github", () => ({
  useCreateGitHubRequest: () => ({}),
  useGitHubIdentity: () => ({
    data: {
      web_requests_enabled: true,
      organizations: [{ organization_id: "org", github_login: "test", github_user_id: "123" }],
    },
  }),
  useGitHubRepositories: () => ({
    data: { items: [{ organization_id: "org", repository_id: "42", name: "demo", writable: true, archived: false }] },
  }),
  useGitHubTeams: () => ({ data: undefined, isError: false, errorUpdateCount: 0 }),
}));

it("clears both request forms when switching between GitHub and an Azure tenant", async () => {
  const user = openDialog(dev.id);
  await user.selectOptions(field("Account"), "dev");
  await user.selectOptions(field("Role"), "Reader");
  await user.selectOptions(field("Provider"), "github");
  expect(screen.queryByLabelText("Tenant")).toBeNull();
  await user.selectOptions(field("Repository"), "42");
  await user.selectOptions(field("Role"), "read");
  await user.selectOptions(field("Provider"), "group:azure");
  expect(field("Tenant")).toHaveValue("");
  await user.selectOptions(field("Tenant"), dev.id);
  expect(field("Account")).toHaveValue("");
  expect(field("Role")).toHaveValue("");
  await user.selectOptions(field("Provider"), "github");
  expect(field("Repository")).toHaveValue("");
  expect(field("Role")).toHaveValue("");
  expect(submit()).toBeDisabled();
});
