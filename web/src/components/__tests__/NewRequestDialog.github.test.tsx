// web/src/components/__tests__/NewRequestDialog.github.test.tsx
//
// Task 23 — the web console's GitHub JIT presentation half.
//
// SCOPE, AND WHY IT IS THE SCOPE. The repository picker's data fetch and the
// submit call both need routes that do not exist yet: there is no boundary
// GitHub branch in `handle_web_request` (three outcomes only: oauth, scim,
// forward) and `POST /v1/requests` refuses `provider=github` PERMANENTLY at
// `src/core/requests.py:558` -- `src/core/github_requests.py` states in its
// own docstring that the refusal "must stay in place after GitHub is fully
// live". Those routes are Task 23b.
//
// So this file tests the part that is correct regardless of how 23b lands:
// the provider entry, the DISABLED repository control with its stated reason,
// the server-asserted principal, and the three preflight states. What it
// deliberately does NOT do is assert that a fetch or a submit works -- that
// would be the vacuity of testing a route that cannot be reached.
//
// FIXTURES ARE LEGITIMATE HERE and the server contract is already pinned
// server-side by Task 21 (`tests/api/test_github_jit_routes.py`). These are
// presentation units.
//
// THE FIXTURE RULE, carried verbatim from the coordinator and from Task 22's
// three self-inflicted failures: to prove the principal comes from the
// SERVER-ASSERTED identity rather than from a form value, the two must be
// DIFFERENT STRINGS in the fixture. If they matched, the assertion would pass
// with the guard deleted and the test could not see which source was used.
// `ASSERTED_EMAIL` and `TYPED_EMAIL` below exist for exactly that reason.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewRequestDialog } from "../NewRequestDialog";

/**
 * THE TWO EMAILS MUST DIFFER. See the file header. `ASSERTED_EMAIL` is what
 * `GET /v1/me` reports -- minted by the boundary from the verified OIDC
 * session (`WebAssertionSigner`, `src/security/web_ingress.py:429`), never
 * carried by the browser. `TYPED_EMAIL` is what an admin can type into the
 * existing "Requester (admin only)" input, which is the alice/malice
 * substitution vector this repo has shipped to production before.
 */
const ASSERTED_EMAIL = "alice@example.org";
const TYPED_EMAIL = "malice@example.org";

const mutate = vi.fn();
let mutationState = { mutate, isPending: false, isError: false, error: null as Error | null };

/**
 * The accounts fetch returns NO github rows, and that is the SHIPPED, CORRECT
 * server behaviour -- not a gap in this fixture. `GET /v1/accounts?provider=github`
 * returns 200 with an empty list (`src/api/routers/accounts.py:78-85`: "the
 * accounts table holds no github rows today"), and Task 21 asserts it. The
 * github provider entry therefore CANNOT come from this derivation, which is
 * the whole point of the union in `offerableProviders`.
 */
const AWS_ACCOUNTS = [
  { account_id: "123456789012", account_name: "prod-payments", provider: "aws", label: "prod-payments (123456789012)" },
  { account_id: "210987654321", account_name: "prod-data", provider: "tencent", label: "prod-data (210987654321)" },
  { account_id: "555555555555", account_name: "prod-eu", provider: "alicloud", label: "prod-eu (555555555555)" },
];
let accountsState: { data: typeof AWS_ACCOUNTS | undefined; isLoading: boolean; isError: boolean } = {
  data: AWS_ACCOUNTS,
  isLoading: false,
  isError: false,
};

const ROLES = [{ name: "ReadOnly", provider: "aws", time_limited: true, duration_hours: 8 }];
let rolesState: { data: typeof ROLES | undefined; isLoading: boolean } = { data: ROLES, isLoading: false };

let meState = { data: { email: ASSERTED_EMAIL, actor_type: "oauth_user", is_admin: false }, isPending: false, isError: false };

vi.mock("../../hooks/useCreateRequest", () => ({ useCreateRequest: () => mutationState }));
vi.mock("../../hooks/useAccounts", () => ({ useAccounts: () => accountsState }));
vi.mock("../../hooks/useRoles", () => ({ useRoles: () => rolesState }));
vi.mock("../../hooks/useProviders", () => ({
  useProviders: () => ({ data: { items: [
    { id: "aws", display_name: "Amazon Web Services", family: "aws" },
    { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
    { id: "alicloud", display_name: "Alibaba Cloud", family: "alicloud" },
  ] } }),
}));
vi.mock("../../api/ApiProvider", () => ({ useMe: () => meState }));

function renderDialog(defaults?: {
  provider?: "aws" | "tencent" | "alicloud" | "github";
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

beforeEach(() => {
  mutate.mockReset();
  mutationState = { mutate, isPending: false, isError: false, error: null };
  accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };
  rolesState = { data: ROLES, isLoading: false };
  meState = { data: { email: ASSERTED_EMAIL, actor_type: "oauth_user", is_admin: false }, isPending: false, isError: false };
});

describe("the github provider entry", () => {
  it("offers github even though the accounts fetch returns no github rows", async () => {
    // The load-bearing half: `offerableProviders` derives from `accounts.data`,
    // and there is no github row in it. Without the union, github is filtered
    // out and never appears. This is Ruling 3.
    renderDialog();
    const select = screen.getByLabelText(/provider/i);
    expect(Array.from(select.querySelectorAll("option")).map((o) => o.getAttribute("value"))).toContain("github");
  });

  it.each(["aws", "tencent", "alicloud"])(
    "still derives %s from the accounts fetch, exactly as before",
    (provider) => {
      // THE REGRESSION HALF, and Ruling 3's explicit constraint: this test
      // fails if any of the three shipped providers stops appearing. Without
      // it, a union implemented as "replace the derivation with a static
      // list" would pass the test above while silently breaking graceful
      // degradation for the providers actually in production today.
      renderDialog();
      const select = screen.getByLabelText(/provider/i);
      expect(Array.from(select.querySelectorAll("option")).map((o) => o.getAttribute("value"))).toContain(provider);
    },
  );

  it("still degrades a provider that has no accounts, proving the derivation is live", () => {
    // The CONTROL for the regression half above. Without this, a union
    // implemented as the full static list would pass every assertion so far
    // -- the three providers would appear because they are hardcoded, not
    // because they were derived. Dropping tencent+alicloud from the fetch
    // must drop them from the picker; github must survive, because it is
    // unioned rather than derived.
    accountsState = { data: [AWS_ACCOUNTS[0]], isLoading: false, isError: false };
    renderDialog();
    const values = Array.from(
      screen.getByLabelText(/provider/i).querySelectorAll("option"),
    ).map((o) => o.getAttribute("value"));
    expect(values).toContain("aws");
    expect(values).toContain("github");
    expect(values).not.toContain("tencent");
    expect(values).not.toContain("alicloud");
  });
});

describe("the repository control while Task 23b's routes do not exist", () => {
  it("disables the repository control and says why, rather than offering an empty picker", async () => {
    // Not an assertion that "nothing went wrong": it pins BOTH that the
    // control is disabled AND that a human-readable reason is rendered.
    // `queryByText(...).toBeNull()` alone would prove neither.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    expect(screen.getByLabelText(/repository/i)).toBeDisabled();
    expect(screen.getByText(/not yet available in the web console/i)).toBeInTheDocument();
  });

  it("cannot submit a github request even when every other field is already filled", async () => {
    // MUTATION-DRIVEN REWRITE. The first version of this test selected
    // github on a BLANK form and asserted the submit did not fire -- which
    // it would not have anyway, because `accountId` and `role` were empty.
    // Removing the `!isGitHub` guard left it GREEN: vacuity mechanism #1,
    // "a test asserting a value that would be correct anyway without the
    // guard", the same shape that hit Task 22 three times.
    //
    // The fix is to seed a form that WOULD otherwise be valid, via
    // `defaults`, so `!isGitHub` is the ONLY thing standing between this
    // click and a submitted request. The mutant is now killed.
    const user = userEvent.setup();
    renderDialog({
      provider: "github",
      accountId: "R_kgDOAbCdEf",
      role: "write",
      justification: "need to ship a fix",
    });

    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    expect(mutate).not.toHaveBeenCalled();
  });

  it("DOES submit when the identical form is aws, proving the block is github-only", async () => {
    // The one-variable control for the test above: same seeded fields, only
    // `provider` differs. Without it, a dialog that refused every submission
    // would pass. This is also what proves the seeded `defaults` genuinely
    // produce a submittable form -- otherwise the test above would be
    // asserting against a form that was invalid for some unrelated reason.
    const user = userEvent.setup();
    renderDialog({
      provider: "aws",
      accountId: "123456789012",
      role: "ReadOnly",
      justification: "need to ship a fix",
    });

    expect(screen.getByRole("button", { name: /submit request/i })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    expect(mutate).toHaveBeenCalledTimes(1);
    expect(mutate.mock.calls[0][0]).toMatchObject({ provider: "aws" });
  });

  it("still submits an aws request normally, proving the block is github-only", async () => {
    // The CONTROL. Without it, a dialog that refused EVERY submission would
    // pass the test above. This is the "vary one variable" discipline: only
    // the provider differs between this test and the last.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "aws");
    await user.selectOptions(screen.getByLabelText(/^account$/i), "123456789012");
    await user.selectOptions(screen.getByLabelText(/^role$/i), "ReadOnly");
    await user.type(screen.getByLabelText(/justification/i), "need to ship a fix");
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    expect(mutate).toHaveBeenCalledTimes(1);
    expect(mutate.mock.calls[0][0]).toMatchObject({ provider: "aws", accountId: "123456789012" });
  });
});

describe("the principal is the server-asserted identity, never a form value", () => {
  it("displays the asserted email as the principal and offers no way to edit it", async () => {
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    // Rendered as TEXT, not as the value of an input: not reading a
    // principal from the form is strictly stronger than validating one.
    const principal = screen.getByTestId("github-principal");
    expect(principal).toHaveTextContent(ASSERTED_EMAIL);
    expect(principal.querySelector("input")).toBeNull();
  });

  it("keeps the asserted identity even when an admin has typed a DIFFERENT email", async () => {
    // THE FIXTURE RULE MADE CONCRETE. The admin requester input exists and is
    // rendered for admins; it is the alice/malice vector. The two emails
    // DIFFER, so this assertion can actually see which source was used --
    // had they matched, it would pass with the guard deleted.
    meState = { data: { email: ASSERTED_EMAIL, actor_type: "oauth_user", is_admin: true }, isPending: false, isError: false };
    const user = userEvent.setup();
    renderDialog();
    await user.type(screen.getByLabelText(/requester/i), TYPED_EMAIL);
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    const principal = screen.getByTestId("github-principal");
    expect(principal).toHaveTextContent(ASSERTED_EMAIL);
    expect(principal).not.toHaveTextContent(TYPED_EMAIL);
  });

  it("tells an admin that the substitution does not apply to github", async () => {
    // Surfacing the DECISION, not the reason code: the user learns the rule,
    // never `github_self_only`. Self-only is enforced server-side at
    // `write_requests.py::_require_github_self` regardless of what this
    // client renders -- the client is not the only thing enforcing it.
    meState = { data: { email: ASSERTED_EMAIL, actor_type: "oauth_user", is_admin: true }, isPending: false, isError: false };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    expect(screen.getByText(/only for yourself/i)).toBeInTheDocument();
    expect(screen.queryByText(/github_self_only/i)).toBeNull();
  });
});

describe("the Admin scope limit is stated where Admin is offered", () => {
  it("warns that a pre-existing permanent role survives expiry", async () => {
    // Design section 6 / spec: expiry restores the VERIFIED DIRECT BASELINE.
    // A permanent baseline role the user already held is NOT removed when the
    // temporary grant expires, and a user choosing Admin must be told that
    // where they choose it. Asserting the caveat does NOT claim expiry is a
    // rollback -- the second assertion pins that wording out.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    const note = screen.getByTestId("github-admin-scope-note");
    expect(note).toHaveTextContent(/expiry does not remove/i);
    expect(note).not.toHaveTextContent(/revert all/i);
  });
});
