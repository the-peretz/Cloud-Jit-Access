// web/src/components/__tests__/NewRequestDialog.duration.test.tsx
//
// Task 12 — the duration select slotted between Role and Justification.
// Mirrors NewRequestDialog.test.tsx's own hook-mocking idiom (not MSW): the
// hook-shaped `mutate` spy is what lets these tests inspect the exact
// `duration_hours` value passed to `useCreateRequest`, which an HTTP-level
// mock would only show indirectly.
//
// `Role.time_limited`/`Role.duration_hours` (types.ts:138-143) are already on
// the wire type Task 11 shipped -- no API change is needed here, only a UI
// consumer.
//
// Ruling 30 (this phase's ledger): the value this control sends is an
// INTEGER or NOTHING -- never a bool, float, or string. Task 9's review found
// the MCP door's identical bool guard is dead code (Pydantic lax coercion
// turns `true` into `1` before validation runs); this is a NEW door and must
// not inherit that assumption.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewRequestDialog } from "../NewRequestDialog";

const mutate = vi.fn();
let mutationState = { mutate, isPending: false, isError: false, error: null as Error | null };

const AWS_ACCOUNTS = [
  {
    account_id: "123456789012",
    account_name: "prod-payments",
    provider: "aws",
    label: "prod-payments (123456789012)",
  },
];
let accountsState: { data: typeof AWS_ACCOUNTS | undefined; isLoading: boolean; isError: boolean } = {
  data: AWS_ACCOUNTS,
  isLoading: false,
  isError: false,
};

/** ReadOnly is time-limited with an 8h max; AdminPermissions is permanent; ShortLived caps at 4h -- the shape the "resets on a lower max" test needs. */
const ROLES = [
  { name: "ReadOnly", provider: "aws", time_limited: true, duration_hours: 8 },
  { name: "AdminPermissions", provider: "aws", time_limited: false, duration_hours: null },
  { name: "ShortLived", provider: "aws", time_limited: true, duration_hours: 4 },
];
let rolesState: { data: typeof ROLES | undefined; isLoading: boolean } = {
  data: ROLES,
  isLoading: false,
};

vi.mock("../../hooks/useCreateRequest", () => ({
  useCreateRequest: () => mutationState,
}));
vi.mock("../../hooks/useAccounts", () => ({
  useAccounts: () => accountsState,
}));
vi.mock("../../hooks/useRoles", () => ({
  useRoles: () => rolesState,
}));
vi.mock("../../hooks/useProviders", () => ({
  useProviders: () => ({ data: { items: [{ id: "aws", display_name: "Amazon Web Services", family: "aws" }] } }),
}));
// Not under test here: the GitHub panel's hooks (the identity read fails, so the
// dialog never leaves its non-GitHub presentation). See NewRequestDialog.github.test.tsx.
vi.mock("../../api/github", () => ({
  useGitHubIdentity: () => ({ data: undefined, isLoading: false, isError: true }),
  useGitHubRepositories: () => ({ data: undefined, isLoading: false, isError: false }),
  useGitHubTeams: () => ({ data: undefined, isError: false, errorUpdateCount: 0 }),
  useCreateGitHubRequest: () => ({ mutate: vi.fn(), isPending: false, isError: false, error: null }),
}));
vi.mock("../../api/ApiProvider", () => ({
  useMe: () => ({ data: { is_admin: false }, isPending: false, isError: false }),
}));

function renderDialog() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <NewRequestDialog open onOpenChange={() => {}} />
    </QueryClientProvider>,
  );
}

async function selectProviderAccount(user: ReturnType<typeof userEvent.setup>) {
  await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
  await user.selectOptions(screen.getByLabelText(/^account$/i), "123456789012");
}

describe("NewRequestDialog duration select", () => {
  beforeEach(() => {
    mutate.mockReset();
    mutationState = { mutate, isPending: false, isError: false, error: null };
    accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };
    rolesState = { data: ROLES, isLoading: false };
  });

  it("shows no duration select before a role is chosen", async () => {
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    expect(screen.queryByLabelText(/duration/i)).not.toBeInTheDocument();
  });

  it("shows the duration select for a time-limited role", async () => {
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    expect(screen.getByLabelText(/duration/i)).toBeInTheDocument();
  });

  it("hides it for a role that is not time-limited", async () => {
    // Offering a duration for a permanent role would promise an expiry the
    // grant does not have; the server rejects it as duration_not_supported.
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "AdminPermissions");
    expect(screen.queryByLabelText(/duration/i)).not.toBeInTheDocument();
  });

  it("offers only hours at or below the role maximum", async () => {
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "ShortLived");
    const select = screen.getByLabelText(/duration/i);
    const optionValues = Array.from(select.querySelectorAll("option")).map((o) => o.textContent);
    expect(optionValues.some((text) => /12/.test(text ?? ""))).toBe(false);
    expect(optionValues.some((text) => /24/.test(text ?? ""))).toBe(false);
  });

  it("defaults to Role default and omits duration_hours from the body", async () => {
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    // Prove the control genuinely rendered (and is left at its default,
    // untouched) before submitting -- without this the assertion below would
    // pass vacuously whether or not the select exists at all, since a hook
    // that never sends `durationHours` in the first place would satisfy it
    // for the wrong reason.
    expect(screen.getByLabelText(/duration/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/justification/i), "need it");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const vars = mutate.mock.calls[0][0];
    expect(vars).not.toHaveProperty("durationHours");
    expect(vars.durationHours).toBeUndefined();
  });

  it("sends the chosen duration_hours on submit", async () => {
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    await user.selectOptions(screen.getByLabelText(/duration/i), "4");
    await user.type(screen.getByLabelText(/justification/i), "need it briefly");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const vars = mutate.mock.calls[0][0];
    expect(vars.durationHours).toBe(4);
    expect(typeof vars.durationHours).toBe("number");
  });

  it("resets the duration when the role changes to one with a lower maximum", async () => {
    // A stale 12 left selected after switching to a 4-hour role is a
    // guaranteed 400 the requester cannot see the cause of.
    const user = userEvent.setup();
    renderDialog();
    await selectProviderAccount(user);
    await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
    await user.selectOptions(screen.getByLabelText(/duration/i), "8");
    expect(screen.getByLabelText(/duration/i)).toHaveValue("8");

    await user.selectOptions(screen.getByLabelText(/role/i), "ShortLived");
    // Reset to "Role default" (the empty/default option), not left at a value
    // (8) the new role's own ceiling (4) cannot honor.
    expect(screen.getByLabelText(/duration/i)).toHaveValue("");
  });
});
