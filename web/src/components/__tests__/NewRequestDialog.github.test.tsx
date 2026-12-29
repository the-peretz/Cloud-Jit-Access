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

/**
 * The live GitHub surface (Task 13). The default state is the FALLBACK: identity
 * failed, so the dialog must show exactly today's presentation-only panel. Each
 * live test replaces `identityState`/`reposState` explicitly.
 */
const ghMutate = vi.fn();
let ghMutationState = { mutate: ghMutate, isPending: false, isError: false, error: null as Error | null };
type IdentityOrg = {
  organization_id: string;
  organization_login: string;
  github_login: string | null;
  github_user_id: string | null;
  unresolved_reason: string | null;
};
let identityState: {
  data: { web_requests_enabled: boolean; organizations: IdentityOrg[] } | undefined;
  isLoading: boolean;
  isError: boolean;
} = { data: undefined, isLoading: false, isError: true };
let reposState: { data: { items: Array<Record<string, unknown>> } | undefined; isLoading: boolean; isError: boolean } = {
  data: undefined,
  isLoading: false,
  isError: false,
};
vi.mock("../../api/github", () => ({
  GITHUB_IDENTITY_QUERY_KEY: ["github-identity"],
  GITHUB_REQUESTS_QUERY_KEY: ["github-requests"],
  GITHUB_TEAMS_QUERY_KEY: ["github-teams"],
  useGitHubIdentity: () => identityState,
  useGitHubRepositories: () => reposState,
  useGitHubTeams: () => ({ data: undefined, isError: false, errorUpdateCount: 0 }),
  useCreateGitHubRequest: () => ghMutationState,
}));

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

function renderDialog(
  defaults?: {
    provider?: "aws" | "tencent" | "alicloud" | "github";
    accountId?: string;
    role?: string;
    justification?: string;
  },
  handlers: { onOpenChange?: (open: boolean) => void; onGitHubCreated?: (created: unknown) => void } = {},
) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <NewRequestDialog
        open
        onOpenChange={handlers.onOpenChange ?? (() => {})}
        onGitHubCreated={handlers.onGitHubCreated}
        defaults={defaults}
      />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mutate.mockReset();
  mutationState = { mutate, isPending: false, isError: false, error: null };
  accountsState = { data: AWS_ACCOUNTS, isLoading: false, isError: false };
  rolesState = { data: ROLES, isLoading: false };
  meState = { data: { email: ASSERTED_EMAIL, actor_type: "oauth_user", is_admin: false }, isPending: false, isError: false };
  ghMutate.mockReset();
  ghMutationState = { mutate: ghMutate, isPending: false, isError: false, error: null };
  identityState = { data: undefined, isLoading: false, isError: true };
  reposState = { data: undefined, isLoading: false, isError: false };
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

// ---------------------------------------------------------------------------
// Task 13: the live panel (dark behind the server-side web flag).
// ---------------------------------------------------------------------------

const ORG_A: IdentityOrg = {
  organization_id: "org-a",
  organization_login: "acme",
  github_login: "alice-gh",
  github_user_id: "9001",
  unresolved_reason: null,
};
const ORG_B: IdentityOrg = {
  organization_id: "org-b",
  organization_login: "globex",
  github_login: "alice-globex",
  github_user_id: "9002",
  unresolved_reason: null,
};
const REPO = (id: string, name: string, org: string, extra: Record<string, unknown> = {}) => ({
  repository_id: id,
  node_id: `N_${id}`,
  name,
  organization_id: org,
  organization_login: org === "org-a" ? "acme" : "globex",
  private: true,
  archived: false,
  writable: true,
  ...extra,
});

function enableLive(orgs: IdentityOrg[] = [ORG_A], items = [REPO("R_1", "acme/api", "org-a")]) {
  identityState = { data: { web_requests_enabled: true, organizations: orgs }, isLoading: false, isError: false };
  reposState = { data: { items }, isLoading: false, isError: false };
}

async function fillLiveForm(user: ReturnType<typeof userEvent.setup>, repoName = "acme/api") {
  await user.selectOptions(screen.getByLabelText(/provider/i), "github");
  await user.selectOptions(screen.getByLabelText(/^repository$/i), repoName);
  await user.selectOptions(screen.getByLabelText(/^role$/i), "write");
  await user.type(screen.getByLabelText(/justification/i), "need to ship a fix");
}

describe("the live GitHub panel", () => {
  it("keeps today's presentation-only panel when web_requests_enabled is false", async () => {
    identityState = {
      data: { web_requests_enabled: false, organizations: [ORG_A] },
      isLoading: false,
      isError: false,
    };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    expect(screen.getByLabelText(/repository/i)).toBeDisabled();
    expect(screen.getByText(/not yet available in the web console/i)).toBeInTheDocument();
    expect(screen.getByText(/\/request-access/)).toBeInTheDocument();
    expect(screen.getByTestId("github-principal")).toHaveTextContent(ASSERTED_EMAIL);
    expect(screen.queryByTestId("github-login")).toBeNull();
    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();
  });

  it("falls back to the presentation-only panel when identity fails (409 or network error)", async () => {
    // The default `identityState` is a failed query; the error object itself is irrelevant to the dialog.
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    expect(screen.getByLabelText(/repository/i)).toBeDisabled();
    expect(screen.getByText(/not yet available in the web console/i)).toBeInTheDocument();
    expect(screen.getByTestId("github-principal")).toBeInTheDocument();
    expect(screen.getByTestId("github-admin-scope-note")).toBeInTheDocument();
  });

  it("falls back while identity is still loading, never a blank panel", async () => {
    identityState = { data: undefined, isLoading: true, isError: false };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    expect(screen.getByTestId("github-principal")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();
  });

  it("offers org, repository, role, duration and justification when enabled", async () => {
    enableLive(
      [ORG_A, ORG_B],
      [
        REPO("R_1", "acme/api", "org-a"),
        REPO("R_2", "acme/frozen", "org-a", { archived: true }),
        REPO("R_3", "acme/readonly", "org-a", { writable: false }),
        REPO("R_4", "globex/web", "org-b"),
      ],
    );
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    const org = screen.getByLabelText(/^organization$/i);
    await user.selectOptions(org, "org-a");
    const repoOptions = Array.from(screen.getByLabelText(/^repository$/i).querySelectorAll("option")).map(
      (o) => o.textContent,
    );
    expect(repoOptions).toContain("acme/api");
    expect(repoOptions).not.toContain("acme/frozen");
    expect(repoOptions).not.toContain("acme/readonly");
    expect(repoOptions).not.toContain("globex/web");

    await user.selectOptions(org, "org-b");
    const second = Array.from(screen.getByLabelText(/^repository$/i).querySelectorAll("option")).map(
      (o) => o.textContent,
    );
    expect(second).toContain("globex/web");
    expect(second).not.toContain("acme/api");

    expect(screen.getByLabelText(/^role$/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/justification/i)).toBeInTheDocument();
    // Duration: "Role default" plus hours.
    const durations = Array.from(screen.getByLabelText(/^duration$/i).querySelectorAll("option")).map(
      (o) => o.textContent,
    );
    expect(durations[0]).toBe("Role default");
    expect(durations).toContain("4 hours");
    expect(screen.getByTestId("github-admin-scope-note")).toBeInTheDocument();
  });

  it("shows no organization select with a single organization", async () => {
    enableLive();
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");
    expect(screen.queryByLabelText(/^organization$/i)).toBeNull();
    expect(screen.getByLabelText(/^repository$/i)).toBeEnabled();
  });

  it("narrows the repository list with the search box", async () => {
    enableLive([ORG_A], [REPO("R_1", "acme/api", "org-a"), REPO("R_5", "acme/billing", "org-a")]);
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");
    await user.type(screen.getByLabelText(/search repositories/i), "bill");
    const options = Array.from(screen.getByLabelText(/^repository$/i).querySelectorAll("option")).map(
      (o) => o.textContent,
    );
    expect(options).toContain("acme/billing");
    expect(options).not.toContain("acme/api");
  });

  it("shows the resolved GitHub login before submit", async () => {
    enableLive();
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");
    expect(screen.getByTestId("github-login")).toHaveTextContent("alice-gh");
  });

  it("disables submit and explains when the identity is unresolved for the chosen org", async () => {
    enableLive([
      ORG_A,
      { ...ORG_B, github_login: null, github_user_id: null, unresolved_reason: "no_saml_identity" },
    ]);
    reposState = {
      data: { items: [REPO("R_1", "acme/api", "org-a"), REPO("R_4", "globex/web", "org-b")] },
      isLoading: false,
      isError: false,
    };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");
    await user.selectOptions(screen.getByLabelText(/^organization$/i), "org-b");
    await user.selectOptions(screen.getByLabelText(/^repository$/i), "globex/web");
    await user.selectOptions(screen.getByLabelText(/^role$/i), "write");
    await user.type(screen.getByLabelText(/justification/i), "need to ship a fix");

    expect(screen.queryByTestId("github-login")).toBeNull();
    expect(screen.getByTestId("github-identity-unresolved")).toHaveTextContent(/no_saml_identity/);
    expect(screen.getByRole("button", { name: /submit request/i })).toBeDisabled();
  });

  it("submits the shown subject and reuses one idempotency key across retries", async () => {
    enableLive();
    const user = userEvent.setup();
    renderDialog();
    await fillLiveForm(user);

    const submit = screen.getByRole("button", { name: /submit request/i });
    await user.click(submit);
    expect(ghMutate).toHaveBeenCalledTimes(1);
    const first = ghMutate.mock.calls[0][0];
    expect(first.body).toEqual({
      organization_id: "org-a",
      repository_id: "R_1",
      role: "write",
      justification: "need to ship a fix",
      shown_github_user_id: "9001",
      shown_github_login: "alice-gh",
    });
    expect(first.body).not.toHaveProperty("requested_duration_hours");
    expect(first.idempotencyKey).toMatch(/^[A-Za-z0-9_-]{16,128}$/);

    // A 503 left the form untouched: retrying is the same submission.
    ghMutationState = { ...ghMutationState, isError: true, error: Object.assign(new Error("busy"), { code: "github_busy", status: 503 }) };
    await user.click(await screen.findByRole("button", { name: /submit request|retry/i }));
    expect(ghMutate).toHaveBeenCalledTimes(2);
    expect(ghMutate.mock.calls[1][0].idempotencyKey).toBe(first.idempotencyKey);
  });

  it("mints a new idempotency key after any field edit, and sends the chosen duration", async () => {
    enableLive();
    const user = userEvent.setup();
    renderDialog();
    await fillLiveForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    const firstKey = ghMutate.mock.calls[0][0].idempotencyKey;

    await user.selectOptions(screen.getByLabelText(/^duration$/i), "4");
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    const second = ghMutate.mock.calls[1][0];
    expect(second.idempotencyKey).not.toBe(firstKey);
    expect(second.body.requested_duration_hours).toBe(4);
  });

  it("closes and hands back the created request on success", async () => {
    enableLive();
    const onOpenChange = vi.fn();
    const onGitHubCreated = vi.fn();
    const user = userEvent.setup();
    renderDialog(undefined, { onOpenChange, onGitHubCreated });
    await fillLiveForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));

    const created = { request_id: "r-1", status: "pending", repository_name: "acme/api" };
    ghMutate.mock.calls[0][1].onSuccess(created);
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(onGitHubCreated).toHaveBeenCalledWith(created);
  });

  it("invalidates the cached identity when the server reports github_subject_mismatch", async () => {
    enableLive();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={client}>
        <NewRequestDialog open onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    await fillLiveForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    ghMutate.mock.calls[0][1].onError(
      Object.assign(new Error("Your GitHub account changed."), { code: "github_subject_mismatch", status: 409 }),
    );
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["github-identity"] });
  });

  it("does not invalidate the identity for other errors", async () => {
    enableLive();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={client}>
        <NewRequestDialog open onOpenChange={() => {}} />
      </QueryClientProvider>,
    );
    await fillLiveForm(user);
    await user.click(screen.getByRole("button", { name: /submit request/i }));
    ghMutate.mock.calls[0][1].onError(
      Object.assign(new Error("too long"), { code: "duration_above_maximum", status: 409 }),
    );
    expect(invalidate).not.toHaveBeenCalledWith({ queryKey: ["github-identity"] });
  });

  it("renders duration_above_maximum with the server message", async () => {
    enableLive();
    ghMutationState = {
      mutate: ghMutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("Duration is above the maximum for this role."), {
        code: "duration_above_maximum",
        status: 409,
      }),
    };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("duration_above_maximum");
    expect(alert).toHaveTextContent("Duration is above the maximum for this role.");
  });

  it("renders the server message for github_subject_mismatch and asks to reopen", async () => {
    enableLive();
    ghMutationState = {
      mutate: ghMutate,
      isPending: false,
      isError: true,
      error: Object.assign(new Error("Your GitHub account changed."), { code: "github_subject_mismatch", status: 409 }),
    };
    const user = userEvent.setup();
    renderDialog();
    await user.selectOptions(screen.getByLabelText(/provider/i), "github");

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("github_subject_mismatch");
    expect(alert).toHaveTextContent("Your GitHub account changed.");
    expect(alert).toHaveTextContent(/close this dialog and reopen it/i);
  });
});
