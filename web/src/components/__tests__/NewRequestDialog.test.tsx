// web/src/components/__tests__/NewRequestDialog.test.tsx
//
// Task 9 — New Request dialog. Mirrors task-9-brief.md's Step 1 fixture,
// mocking the mutation and picker hooks directly rather than standing up
// MSW: the hook-shaped `mutate` spy is what lets the idempotency-key tests
// inspect the exact `idempotencyKey` value passed on each call, which an
// HTTP-level mock would only show indirectly via a header.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewRequestDialog } from "../NewRequestDialog";
import { formatDate } from "../../lib/time";

const mutate = vi.fn();
let mutationState = { mutate, isPending: false, isError: false, error: null as Error | null };

const AWS_ACCOUNTS = [
  { account_id: "123456789012", account_name: "prod-payments", provider: "aws", label: "prod-payments (123456789012)" },
  { account_id: "210987654321", account_name: "staging", provider: "aws", label: "staging (210987654321)" },
];
// Mutable, like `mutationState`/`meState` below — Task 2's degradation tests
// swap this to prove the provider `<select>` tracks whichever providers the
// fetched accounts actually contain, without ever needing a real ApiProvider
// or MSW in this hook-mocked suite. `isError` defaults false here (every
// pre-existing test in this file implicitly assumed a settled, successful
// fetch) — the loading/error-guard tests below override it explicitly,
// since a fixture that always hardcodes both false/true makes that
// regression invisible by construction.
let accountsState: { data: typeof AWS_ACCOUNTS | undefined; isLoading: boolean; isError: boolean } = {
  data: AWS_ACCOUNTS,
  isLoading: false,
  isError: false,
};
let providersState: { data: { items: { id: string; display_name: string; family: string }[] } | undefined; isLoading: boolean; isError: boolean } = { data: { items: [
  { id: "aws", display_name: "Amazon Web Services", family: "aws" },
  { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
  { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
  { id: "alicloud", display_name: "Alibaba Cloud", family: "alicloud" },
] }, isLoading: false, isError: false };

vi.mock("../../hooks/useCreateRequest", () => ({
  useCreateRequest: () => mutationState,
}));
// A spy, not a bare arrow function — Task 2's regression test asserts on the
// FILTER ARGUMENT itself: `useAccounts` must be called with `{}` (the whole
// set) and never `{ provider }`, or the provider `<select>`'s derivation
// from "which providers are present in the fetch" would collapse to
// whatever provider happens to be selected already.
const useAccountsSpy = vi.fn(() => accountsState);
vi.mock("../../hooks/useAccounts", () => ({
  useAccounts: (...args: unknown[]) => useAccountsSpy(...(args as [])),
}));
vi.mock("../../hooks/useRoles", () => ({
  useRoles: () => ({ data: [{ name: "ReadOnly" }, { name: "Admin" }], isLoading: false }),
}));
const useProvidersSpy = vi.fn(() => providersState);
vi.mock("../../hooks/useProviders", () => ({
  useProviders: (...args: unknown[]) => useProvidersSpy(...(args as [])),
}));
// NewRequestDialog reads useMe() to decide whether to offer the admin-only
// requester field. Mocked rather than wrapped in a real ApiProvider — this
// suite is about the form's own behavior, not identity plumbing, and the
// admin-visibility case is exercised by its own test with a targeted override.
let meState: { data?: { is_admin: boolean }; isPending: boolean; isError: boolean } = {
  data: { is_admin: false },
  isPending: false,
  isError: false,
};
// Not under test here: the GitHub panel's hooks (the identity read fails, so the
// dialog never leaves its non-GitHub presentation). See NewRequestDialog.github.test.tsx.
vi.mock("../../api/github", () => ({
  useGitHubIdentity: () => ({ data: undefined, isLoading: false, isError: true }),
  useGitHubRepositories: () => ({ data: undefined, isLoading: false, isError: false }),
  useGitHubTeams: () => ({ data: undefined, isError: false, errorUpdateCount: 0 }),
  useCreateGitHubRequest: () => ({ mutate: vi.fn(), isPending: false, isError: false, error: null }),
}));
vi.mock("../../api/ApiProvider", () => ({
  useMe: () => meState,
}));

function renderDialog(onOpenChange: (open: boolean) => void = () => {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <NewRequestDialog open onOpenChange={onOpenChange} />
    </QueryClientProvider>,
  );
}

async function fillValidForm(user: ReturnType<typeof userEvent.setup>) {
  await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
  // Anchored, not a bare /account/i: the dialog also has a "Search accounts"
  // text input (spec §6's searchable-by-name-and-id picker), and that label
  // legitimately contains the substring "account" too — a bare regex would be
  // ambiguous between the two controls, not a defect in the component.
  await user.selectOptions(screen.getByLabelText(/^account$/i), "123456789012");
  await user.selectOptions(screen.getByLabelText(/role/i), "ReadOnly");
  await user.type(screen.getByLabelText(/justification/i), "debugging a prod incident");
}

describe("NewRequestDialog", () => {
  it("uses the enabled provider catalog without requesting scope=all", async () => {
    renderDialog();
    await screen.findByRole("combobox", { name: /provider/i });
    expect(useProvidersSpy).toHaveBeenCalledWith();
    expect(useProvidersSpy).not.toHaveBeenCalledWith("all");
  });
  beforeEach(() => {
    mutate.mockReset();
    mutationState = { mutate, isPending: false, isError: false, error: null };
    meState = { data: { is_admin: false }, isPending: false, isError: false };
    accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };
    providersState = { data: { items: [
      { id: "aws", display_name: "Amazon Web Services", family: "aws" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alibaba Cloud", family: "alicloud" },
    ] }, isLoading: false, isError: false };
    useAccountsSpy.mockClear();
  });

  it("disables submit until every field is filled", async () => {
    const user = userEvent.setup();
    renderDialog();
    const submit = screen.getByRole("button", { name: /submit request/i });
    expect(submit).toBeDisabled();
    await fillValidForm(user);
    expect(submit).toBeEnabled();
  });

  it("submits the selected values with a generated idempotency key", async () => {
    const user = userEvent.setup();
    renderDialog();
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const vars = mutate.mock.calls[0][0];
    expect(vars).toMatchObject({
      provider: "aws",
      accountId: "123456789012",
      role: "ReadOnly",
      justification: "debugging a prod incident",
    });
    expect(vars.idempotencyKey).toBeTruthy();
  });

  it("filters accounts by name and by id", async () => {
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    const search = screen.getByLabelText(/search accounts/i);
    await user.type(search, "payments");
    expect(screen.getByText(/prod-payments/)).toBeInTheDocument();
    expect(screen.queryByText(/staging/)).not.toBeInTheDocument();
    await user.clear(search);
    await user.type(search, "2109");
    expect(screen.getByText(/staging/)).toBeInTheDocument();
    expect(screen.queryByText(/prod-payments/)).not.toBeInTheDocument();
  });

  describe("sandbox accounts in the picker", () => {
    const SANDBOX_EXPIRES = "2026-11-03T12:00:00+00:00";
    const withSandbox = (sandbox: { holder_email: string | null; expires_at: string } | null | undefined) => ({
      data: [
        ...AWS_ACCOUNTS,
        { account_id: "555500005555", account_name: "pool-007", provider: "aws", label: "pool-007 (555500005555)", sandbox },
      ],
      isLoading: false,
      isError: false,
    });
    const optionTexts = () =>
      within(screen.getByLabelText(/^account$/i)).getAllByRole("option").map((o) => o.textContent);

    it("leased sandbox account shows holder and end date in the picker", async () => {
      accountsState = withSandbox({ holder_email: "dana@example.org", expires_at: SANDBOX_EXPIRES });
      const user = userEvent.setup();
      renderDialog();
      await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
      expect(optionTexts()).toContain(
        `pool-007 \u00b7 Sandbox \u00b7 dana@example.org \u00b7 ends ${formatDate(SANDBOX_EXPIRES)}`,
      );
    });

    it("omits the holder segment when the holder is not disclosed", async () => {
      accountsState = withSandbox({ holder_email: null, expires_at: SANDBOX_EXPIRES });
      const user = userEvent.setup();
      renderDialog();
      await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
      expect(optionTexts()).toContain(`pool-007 \u00b7 Sandbox \u00b7 ends ${formatDate(SANDBOX_EXPIRES)}`);
    });

    it.each([null, undefined])("keeps the ordinary label when sandbox is %s", async (sandbox) => {
      accountsState = withSandbox(sandbox);
      const user = userEvent.setup();
      renderDialog();
      await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
      const texts = optionTexts();
      expect(texts).toContain("pool-007 (555500005555)");
      expect(texts).toContain("prod-payments (123456789012)");
      expect(texts.some((t) => t?.includes("Sandbox"))).toBe(false);
    });
  });

  it("reuses the idempotency key when retrying an unedited failed submit", async () => {
    const user = userEvent.setup();
    const { rerender } = renderDialog();
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;

    mutationState = {
      mutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("slack down"), { code: "transient" }),
    };
    rerender(
      <QueryClientProvider client={new QueryClient()}>
        <NewRequestDialog open onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole("button", { name: /retry|submit request/i }));
    expect(mutate.mock.calls[1][0].idempotencyKey).toBe(firstKey);
  });

  it("mints a fresh idempotency key after the user edits the form", async () => {
    const user = userEvent.setup();
    renderDialog();
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;

    // Editing a field after the failed attempt is a NEW submission attempt —
    // the payload changed, so reusing the old key would earn a legitimate 409.
    await user.type(screen.getByLabelText(/justification/i), " — more detail");
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(2));
    expect(mutate.mock.calls[1][0].idempotencyKey).not.toBe(firstKey);
  });

  it("closes and resets the form on a successful submit", async () => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    renderDialog(onOpenChange);
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));

    // The hook's real `useMutation` invokes the per-call `onSuccess` passed
    // as `mutate`'s second argument; the mocked hook here just holds `mutate`
    // itself, so the test drives that callback directly.
    const onSuccess = mutate.mock.calls[0][1].onSuccess as () => void;
    onSuccess();
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("mints a fresh idempotency key for the next attempt after a successful submit", async () => {
    const user = userEvent.setup();
    renderDialog();
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(1));
    const firstKey = mutate.mock.calls[0][0].idempotencyKey;

    // Simulate the success callback firing (resets the form, clears the key)
    // and then re-filling and submitting again — a genuinely NEW submission,
    // not a retry, so it must NOT inherit the landed attempt's key.
    (mutate.mock.calls[0][1].onSuccess as () => void)();
    await fillValidForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    await waitFor(() => expect(mutate).toHaveBeenCalledTimes(2));
    expect(mutate.mock.calls[1][0].idempotencyKey).not.toBe(firstKey);
  });

  it("renders a structured API error verbatim with its code", () => {
    mutationState = {
      mutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("requester has no Slack account"), {
        code: "policy_violation",
        requestId: "req-9",
      }),
    };
    renderDialog();
    expect(screen.getByText(/requester has no Slack account/)).toBeInTheDocument();
    expect(screen.getByText(/policy_violation/)).toBeInTheDocument();
  });

  it("surfaces a 409 as a friendly conflict message", () => {
    mutationState = {
      mutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("payload differs"), { code: "idempotency_conflict" }),
    };
    renderDialog();
    expect(screen.getByText(/already/i)).toBeInTheDocument();
  });

  it("disables submit and shows pending state while the mutation is in flight", async () => {
    mutationState = { mutate, isPending: true, isError: false, error: null };
    renderDialog();
    const submit = screen.getByRole("button", { name: /submitting/i });
    expect(submit).toBeDisabled();
  });

  it("offers no requester field to a non-admin", () => {
    renderDialog();
    expect(screen.queryByLabelText(/requester/i)).not.toBeInTheDocument();
  });

  it("offers a requester field to an admin", () => {
    meState = { data: { is_admin: true }, isPending: false, isError: false };
    renderDialog();
    expect(screen.getByLabelText(/requester/i)).toBeInTheDocument();
  });

  it("does not render when closed", () => {
    const client = new QueryClient();
    render(
      <QueryClientProvider client={client}>
        <NewRequestDialog open={false} onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  // --- modality (code review, round 2) --------------------------------------
  // `aria-modal="true"` is claimed on the dialog element, so both halves of
  // real modality are pinned directly rather than trusted to the markup alone.
  it("moves focus into the dialog when it opens", () => {
    renderDialog();
    // The close button is the first focusable element in DOM order.
    expect(screen.getByRole("button", { name: /close/i })).toHaveFocus();
  });

  it("closes on Escape", async () => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    renderDialog(onOpenChange);
    await user.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("restores focus to the trigger element when it closes", () => {
    const trigger = document.createElement("button");
    trigger.textContent = "New request";
    document.body.appendChild(trigger);
    trigger.focus();
    expect(trigger).toHaveFocus();

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { rerender } = render(
      <QueryClientProvider client={client}>
        <NewRequestDialog open onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    // Opening moved focus into the dialog, off the trigger.
    expect(trigger).not.toHaveFocus();

    rerender(
      <QueryClientProvider client={client}>
        <NewRequestDialog open={false} onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    expect(trigger).toHaveFocus();
    trigger.remove();
  });

  it("traps Tab within the dialog's own focusable controls", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = screen.getByRole("dialog");
    const focusable = Array.from(
      dialog.querySelectorAll<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])",
      ),
    );
    const last = focusable[focusable.length - 1] as HTMLElement;
    last.focus();
    // Tab from the LAST focusable control must wrap back to the FIRST,
    // never escape into whatever the test harness renders around the dialog.
    await user.tab();
    expect(focusable[0]).toHaveFocus();
  });

  /**
   * The backward direction, pinned separately. A forward-only trap is the
   * classic half-implementation: `handleKeyDown` branches on `e.shiftKey`
   * to decide which boundary (first vs. last) to guard, and only the
   * forward branch was exercised above — nothing shipped proved the
   * `e.shiftKey` branch actually wraps last, not first, before this test.
   */
  it("traps Shift+Tab within the dialog, wrapping first back to last", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = screen.getByRole("dialog");
    const focusable = Array.from(
      dialog.querySelectorAll<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])",
      ),
    );
    const first = focusable[0] as HTMLElement;
    first.focus();
    // Shift+Tab from the FIRST focusable control must wrap to the LAST,
    // never escape into whatever the test harness renders around the dialog.
    await user.tab({ shift: true });
    expect(focusable[focusable.length - 1]).toHaveFocus();
  });

  // --- error accessibility (code review, round 2) ---------------------------
  it("associates the submit error with the justification field", () => {
    mutationState = {
      mutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("requester has no Slack account"), {
        code: "policy_violation",
      }),
    };
    renderDialog();
    const textarea = screen.getByLabelText(/justification/i);
    expect(textarea).toHaveAttribute("aria-invalid", "true");
    const describedBy = textarea.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy as string)).toHaveTextContent(
      /requester has no Slack account/,
    );
  });

  // --- Task 2: graceful degradation for providers with zero configured
  // permissions --------------------------------------------------------
  //
  // Alicloud has no account anywhere with a usable `available_roles` (the
  // API already excludes such accounts from `GET /v1/accounts`), so the
  // provider `<select>` derives its options from the fetched accounts
  // rather than the static `PROVIDER_OPTIONS` list: a provider with zero
  // offerable accounts must not be pickable here, since picking it would
  // dead-end on the account/role pickers.
  describe("provider options degrade to accounts actually on offer", () => {
    it("omits a provider with no accounts in the fetched set", () => {
      // Only aws accounts are fetched (the default fixture) — tencent and
      // alicloud must not appear, exactly as if the API excluded every one
      // of their accounts for lacking a usable available_roles.
      renderDialog();
      const options = screen.getAllByRole("option", { name: /.+/ }) as HTMLOptionElement[];
      const providerSelect = screen.getByLabelText(/^provider$/i);
      const providerValues = Array.from(providerSelect.querySelectorAll("option")).map(
        (o) => o.value,
      );
      expect(providerValues).toContain("aws");
      expect(providerValues).not.toContain("tencent");
      expect(providerValues).not.toContain("alicloud");
      // Sanity: the assertion above is about THIS select, not some other
      // <option> collection incidentally matching the same query.
      expect(options.length).toBeGreaterThan(0);
    });

    it("offers a provider again the moment an account with roles exists for it", () => {
      accountsState = {
        data: [
          ...AWS_ACCOUNTS,
          { account_id: "ali-9001", account_name: "alicloud-dev", provider: "alicloud", label: "alicloud-dev (ali-9001)" },
        ],
        isLoading: false,
        isError: false,
      };
      renderDialog();
      const providerSelect = screen.getByLabelText(/^provider$/i);
      const providerValues = Array.from(providerSelect.querySelectorAll("option")).map(
        (o) => o.value,
      );
      expect(providerValues).toContain("alicloud");
      expect(providerValues).not.toContain("tencent");
    });

    it("shows only the chosen provider's accounts, not every fetched account", async () => {
      // Regression guard, both directions, for fetching the WHOLE set (`{}`)
      // rather than pre-filtered by provider:
      //  - if the fetch itself were narrowed to `{ provider }`, the account
      //    picker would show exactly the fixture count no matter how many
      //    OTHER providers' accounts exist in the full set (this suite's
      //    mock ignores its filter argument, so that half needs a mixed
      //    fixture to be observable at all — hence `alicloud-dev` here).
      //  - if the client-side filter by `a.provider === provider` were
      //    dropped instead, the alicloud account would leak into the aws
      //    picker.
      accountsState = {
        data: [
          ...AWS_ACCOUNTS,
          { account_id: "ali-9001", account_name: "alicloud-dev", provider: "alicloud", label: "alicloud-dev (ali-9001)" },
        ],
        isLoading: false,
        isError: false,
      };
      const user = userEvent.setup();
      renderDialog();
      await user.selectOptions(screen.getByLabelText(/^provider$/i), "aws");
      const accountSelect = screen.getByLabelText(/^account$/i);
      const accountOptions = Array.from(accountSelect.querySelectorAll("option"));
      // "Select an account…" placeholder + the two aws fixtures, and NOT the
      // alicloud one.
      expect(accountOptions).toHaveLength(1 + AWS_ACCOUNTS.length);
      expect(within(accountSelect).queryByText(/alicloud-dev/)).not.toBeInTheDocument();
    });

    it("fetches the whole unfiltered account set, never narrowed by the selected provider", async () => {
      // The trap: fetching `{ provider }` instead of `{}` would make the
      // provider `<select>`'s own derivation (which providers are present in
      // the fetch) collapse to one option the instant a provider is picked,
      // since the fetch itself would already be narrowed to it.
      const user = userEvent.setup();
      renderDialog();
      expect(useAccountsSpy).toHaveBeenCalledWith({});
      await user.selectOptions(screen.getByLabelText(/^provider$/i), "aws");
      expect(useAccountsSpy).toHaveBeenLastCalledWith({});
    });

    // --- Code review finding: loading/error must not present as
    // "no providers configured" -------------------------------------------
    //
    // `accounts.data` is `undefined` while the query is in flight AND after
    // a failed fetch — deriving `offerableProviders` from an empty/absent
    // set in either state would flash "no providers" on every single open
    // (loading) or claim no providers exist after any transient transport
    // failure (error), which is a false configuration claim rather than a
    // data or network state. Every OTHER test in this file hardcodes
    // `isLoading: false, isError: false`, which makes this regression
    // invisible by construction — these two exercise the states the rest of
    // the suite never turns on.
    it("shows the full static provider list while accounts are still loading, not an empty picker", () => {
      accountsState = { data: undefined, isLoading: true, isError: false };
      renderDialog();
      const providerSelect = screen.getByLabelText(/^provider$/i);
      const providerValues = Array.from(providerSelect.querySelectorAll("option")).map(
        (o) => o.value,
      );
      expect(providerValues).toContain("aws");
      expect(providerValues).toContain("tencent");
      expect(providerValues).toContain("alicloud");
    });

    it("shows the full static provider list when the accounts fetch fails, not a false 'no providers' claim", () => {
      accountsState = { data: undefined, isLoading: false, isError: true };
      renderDialog();
      const providerSelect = screen.getByLabelText(/^provider$/i);
      const providerValues = Array.from(providerSelect.querySelectorAll("option")).map(
        (o) => o.value,
      );
      expect(providerValues).toContain("aws");
      expect(providerValues).toContain("tencent");
      expect(providerValues).toContain("alicloud");
    });

    it.each([
      ["loading", { data: undefined, isLoading: true, isError: false }],
      ["failed", { data: undefined, isLoading: false, isError: true }],
    ])("shows the static provider list while the provider catalog is %s", (_state, state) => {
      providersState = state;
      accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };
      renderDialog();
      const values = Array.from(screen.getByLabelText(/^provider$/i).querySelectorAll("option"))
        .map((option) => option.value);
      expect(values).toEqual(expect.arrayContaining(["aws", "tencent", "alicloud"]));
      expect(values).not.toContain("aws-gov");
    });
  });
});
