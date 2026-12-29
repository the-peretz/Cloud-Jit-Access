// web/src/components/__tests__/NewRequestDialog.accountRoleReset.test.tsx
//
// Bug fix: `useRoles(provider, accountId)` became account-scoped (the
// just-landed alice/malice fix — see useRoles.ts), so the Role <select>'s
// available <option>s now change out from under the Account <select> the
// instant the account changes. But the Account select's onChange only ever
// called `setAccountId` — it never cleared `role` — so a role valid ONLY on
// the previously-selected account survives a switch to a different account
// where that role does not even appear in the freshly-fetched list. The
// Role <select> then renders `value={role}` with no matching <option>
// (React silently falls back to nothing selected while `role` state itself
// stays stale and non-empty), and submit fails server-side with
// `policy_violation` instead of the dialog ever exposing the mismatch.
//
// This suite mocks `useRoles` as a SPY keyed on its actual (provider,
// account) arguments — unlike NewRequestDialog.test.tsx's constant mock —
// specifically so it can return two DIFFERENT role lists for two different
// accounts and prove the stale-survival bug for real, not just assert that
// some clearing function was called.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewRequestDialog } from "../NewRequestDialog";

const mutate = vi.fn();
let mutationState = { mutate, isPending: false, isError: false, error: null as Error | null };

const AWS_ACCOUNTS = [
  { account_id: "111111111111", account_name: "account-a", provider: "aws", label: "account-a (111111111111)" },
  { account_id: "222222222222", account_name: "account-b", provider: "aws", label: "account-b (222222222222)" },
];
const accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };

/**
 * Account A offers "OnlyOnA" (time-limited, 8h max); account B does not
 * offer it at all — only "OnlyOnB" (permanent). This is the account-scoped
 * eligibility split the real fix produces: the same role name can be
 * present on one account's list and simply absent from another's.
 */
const ROLES_FOR_A = [{ name: "OnlyOnA", provider: "aws", time_limited: true, duration_hours: 8 }];
const ROLES_FOR_B = [{ name: "OnlyOnB", provider: "aws", time_limited: false, duration_hours: null }];

function defaultRolesImpl(_provider: unknown, account: unknown) {
  if (account === "111111111111") return { data: ROLES_FOR_A, isLoading: false };
  if (account === "222222222222") return { data: ROLES_FOR_B, isLoading: false };
  return { data: [], isLoading: false };
}
const useRolesSpy = vi.fn(defaultRolesImpl);

vi.mock("../../hooks/useCreateRequest", () => ({
  useCreateRequest: () => mutationState,
}));
vi.mock("../../hooks/useAccounts", () => ({
  useAccounts: () => accountsState,
}));
vi.mock("../../hooks/useRoles", () => ({
  useRoles: (...args: unknown[]) => useRolesSpy(args[0], args[1]),
}));
// Master's dialog reads the provider catalog via useProviders(); stub it so the
// suite stays about account/role behaviour, not catalog plumbing.
vi.mock("../../hooks/useProviders", () => ({
  useProviders: () => ({
    data: { items: [{ id: "aws", display_name: "Amazon Web Services", family: "aws" }] },
    isLoading: false,
    isError: false,
  }),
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

function renderDialog(defaults?: {
  provider?: "aws";
  accountId?: string;
  role?: string;
  justification?: string;
}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <NewRequestDialog open onOpenChange={() => {}} defaults={defaults} />
    </QueryClientProvider>,
  );
}

describe("NewRequestDialog account change clears stale role", () => {
  beforeEach(() => {
    mutate.mockReset();
    mutationState = { mutate, isPending: false, isError: false, error: null };
    // `.mockReset()`, not `.mockClear()` — the SharedRole test below installs
    // a one-off `.mockImplementation` override, and reset (unlike clear)
    // drops that override too so it can't leak into later tests.
    useRolesSpy.mockReset();
    useRolesSpy.mockImplementation(defaultRolesImpl);
  });

  it("clears the selected role when switching to a different account", async () => {
    // NOTE on the assertion strategy: the Role <select> is a NATIVE select
    // (ui/select.tsx) with no <option value="OnlyOnA"> once account B's list
    // is in effect, so the DOM itself silently falls back to showing no
    // selection regardless of what React's `role` state variable still
    // holds — asserting `toHaveValue("")` on the <select> would therefore
    // pass even with the bug fully unfixed (a green test for the wrong
    // reason). The only thing that actually proves `role` state was
    // cleared is what gets SUBMITTED: `isValid` gates on `role !== ""`, so a
    // stale non-empty `role` re-enables Submit and sends the wrong role to
    // the server (`policy_violation`), which this drives all the way
    // through and inspects on the `mutate` spy.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "OnlyOnA");
    // Justification filled in BEFORE the account change, and left alone —
    // isolates `role` as the only variable the account switch could still
    // be affecting. Filling it only afterward would leave the button
    // disabled for the unrelated reason of a still-blank justification,
    // making the assertion below pass whether or not `role` was cleared.
    await user.type(screen.getByLabelText(/justification/i), "need it");

    await user.selectOptions(screen.getByLabelText(/^account$/i), "222222222222");

    // A stale role leaves the form looking "complete" with nothing
    // re-selected: Submit must be disabled until a role valid for the NEW
    // account is chosen.
    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();

    // Pick the role that's actually valid on account B and finish the
    // submission — proves the cleared state doesn't corrupt the rest of
    // the flow, and that the submitted role is B's, never A's stale one.
    await user.selectOptions(screen.getByLabelText(/role/i), "OnlyOnB");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const vars = mutate.mock.calls[0][0];
    expect(vars.role).toBe("OnlyOnB");
    expect(vars.accountId).toBe("222222222222");
  });

  it("sends no stale duration_hours after an account switch (end-state regression guard)", async () => {
    // HONEST LABEL: this test passes BOTH before and after the account-level
    // `setDurationChoice("")` reset is added, so it is NOT a red/green proof
    // of that specific line. Why: the fix clears `role` to "" on account
    // change, and the only UI-reachable way out of `role === ""` is to pick
    // a role again -- which fires the role <select>'s OWN onChange
    // (line ~427) and unconditionally resets `durationChoice` regardless of
    // whether the account-change handler also did. There is no reachable
    // state where `role === "" && durationChoice !== ""` is observable, so
    // no submit-based (or DOM-based, see the masking note on the role tests
    // above) assertion can turn red for that line alone. This test is kept
    // as an END-STATE regression guard (the ladder never leaks a
    // now-illegal value across an account switch), not as TDD evidence.
    // The account-level reset is still added per the bug report's
    // instruction to mirror the role-onChange idiom.
    useRolesSpy.mockImplementation((_provider: unknown, account: unknown) => {
      if (account === "111111111111") {
        return {
          data: [{ name: "SharedRole", provider: "aws", time_limited: true, duration_hours: 8 }],
          isLoading: false,
        };
      }
      if (account === "222222222222") {
        return {
          data: [{ name: "SharedRole", provider: "aws", time_limited: true, duration_hours: 2 }],
          isLoading: false,
        };
      }
      return { data: [], isLoading: false };
    });
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "SharedRole");
    await user.selectOptions(screen.getByLabelText(/duration/i), "8");
    expect(screen.getByLabelText(/duration/i)).toHaveValue("8");

    await user.selectOptions(screen.getByLabelText(/^account$/i), "222222222222");

    // B's ceiling is 2h -- "8" is not even an offered <option> here, so if
    // `durationChoice` state genuinely survived as "8" the select falls back
    // to showing nothing selected (the same native-select masking as the
    // role assertions above) while state stays stale. Drive it through
    // submit instead: re-pick the SAME role name (a legitimate re-select,
    // not a change, since it was already "SharedRole") and finish the
    // request without ever touching duration on B.
    await user.selectOptions(screen.getByLabelText(/role/i), "SharedRole");
    await user.type(screen.getByLabelText(/justification/i), "need it");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const vars = mutate.mock.calls[0][0];
    // Must be "Role default" (omitted) -- never the stale 8, which the
    // server would reject outright since it exceeds B's 2h ceiling.
    expect(vars.durationHours).toBeUndefined();
  });

  it("does not clear a valid role when re-selecting the SAME account (no-op change)", async () => {
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "OnlyOnA");

    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");

    expect(screen.getByLabelText(/role/i)).toHaveValue("OnlyOnA");
  });

  it("clears a stale role when the account is cleared back to blank", async () => {
    // With no account chosen, the Role <select> renders no <option>s at all
    // for the stale role name either way, so — same reasoning as above —
    // `toHaveValue("")` on the <select> would pass vacuously. Prove `role`
    // state itself was cleared via `isValid`: it requires accountId,
    // justification AND role all non-empty, so re-selecting account A and
    // typing a justification WITHOUT re-picking a role must leave Submit
    // disabled if role state is genuinely "" again.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.selectOptions(screen.getByLabelText(/role/i), "OnlyOnA");

    await user.selectOptions(screen.getByLabelText(/^account$/i), "");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "111111111111");
    await user.type(screen.getByLabelText(/justification/i), "need it");

    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();
  });

  it("does not disturb a defaults-prefilled account+role on initial render (Request again)", async () => {
    // The dialog can open PRE-FILLED via the "Request again" button --
    // defaults.accountId and defaults.role arrive together, already
    // consistent with each other. The account-change clearing logic must
    // only fire on a genuine CHANGE event, never on mount/initial state,
    // or this flow would open with an empty role every time.
    renderDialog({ provider: "aws", accountId: "111111111111", role: "OnlyOnA", justification: "again" });
    await waitFor(() => expect(screen.getByLabelText(/^account$/i)).toHaveValue("111111111111"));
    expect(screen.getByLabelText(/role/i)).toHaveValue("OnlyOnA");
  });
});
