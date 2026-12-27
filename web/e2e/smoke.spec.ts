// web/e2e/smoke.spec.ts
//
// SIX flows against the real built bundle (Task 10 added the fifth and
// sixth). The SPA never contacts an identity provider directly at all — our
// own API is the authorization server, and the JumpCloud leg (if any) happens
// server-side, entirely outside the browser.
//
// The assertions here are taken from the SHIPPED page source, not from the
// original brief, whose spec code predates the pages. Where the two disagree the
// implementation wins: an E2E test that fails is a signal to fix the assertion,
// never a licence to edit a page.
import { expect, routeConfig, seedTestToken, test } from "./fixtures";

/**
 * FLOW 1 — the NEGATIVE CONTROL for the test-token bypass.
 *
 * The bypass requires TWO independent conditions: the injected global AND
 * `allowTestTokenInjection: true` in the fetched config. This flow deliberately
 * satisfies ONE of them — the token global IS seeded — while serving the
 * PRODUCTION config shape, which omits the flag entirely (`loadConfig` defaults
 * it to false).
 *
 * That asymmetry is the whole point, and it is a deliberate strengthening of the
 * brief's version. The brief seeded neither condition, which passes just as
 * happily against a guard weakened to flag-only OR to global-only — it only
 * discriminates an UNCONDITIONALLY-open bypass. By seeding the global, this test
 * fails the moment anyone drops the config condition, which is precisely the
 * condition production relies on: `make web-deploy` never uploads a config.json,
 * so the deployed object is hand-written without the key.
 *
 * (The complementary half — flag true, global absent — is pinned at unit level
 * in `src/auth/testToken.test.ts`. Between the two, neither condition can be
 * removed without a red test.)
 *
 * With the bypass inert and no stored refresh token, AuthProvider's boot
 * restore has nothing to restore from — it lands on "unauthenticated" WITHOUT
 * ever calling the network — and the app must present its OWN sign-in surface
 * rather than navigating away or rendering the shell.
 */
test("unauthenticated visitor lands on the sign-in screen", async ({ page }) => {
  await routeConfig(page, false); // production shape: no allowTestTokenInjection key
  await seedTestToken(page); // one condition satisfied — and it must not be enough

  await page.goto("/");

  await expect(page.getByRole("button", { name: /sign in with jumpcloud/i })).toBeVisible();
  // The shell never renders: no primary nav, and no page <h1> behind it.
  await expect(page.getByRole("navigation", { name: "Primary" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Your access" })).toHaveCount(0);
});

/**
 * FLOW 2 — Home.
 *
 * The brief asserted an `<h1>` of /home/i. The real heading is "Your access"
 * (HomePage's PageHeader title); "Home" is the SIDEBAR link label, not the page
 * title. Asserting the real string here.
 */
test("signed-in user sees their active access on Home", async ({ signedIn: page }) => {
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Your access" })).toBeVisible();

  // The active-access table is driven by /v1/grants filtered to the /v1/me
  // email. Scoped to the section so the account name — which also appears in
  // the "Recently ended" table below — resolves to a single match.
  const active = page.getByRole("table", { name: "My active access" });
  await expect(active).toBeVisible();
  await expect(active.getByText("demo-prod")).toBeVisible();
  await expect(active.getByText("AdministratorAccess")).toBeVisible();

  // "Request again" lives in the "Recently ended" section, which exists here
  // because the requests fixture carries an expired row belonging to this
  // user. Task 9 made it a REAL, enabled action (it always was — this
  // assertion pre-dates Task 9's implementation and was stale even before
  // Task 10; corrected here rather than left red for an unrelated task).
  const again = page.getByRole("button", { name: "Request again" });
  await expect(again).toHaveCount(1);
  await expect(again).toBeEnabled();
});

/**
 * FLOW 3 — Requests: filter, expand, open the detail view.
 *
 * Selector corrections against the brief, all read off the implementation:
 *  - the table's accessible name is its `<caption>`, "Access requests";
 *  - the expander's accessible name is its sr-only span, which reads
 *    "Show details for r-2001" — it names the row, so a bare /show details/
 *    match is fine but the id-qualified form pins the ROW being expanded;
 *  - the detail page's <h1> is the bare request id (PageHeader title), and its
 *    timeline comes from `audit_timeline`.
 */
test("Requests page filters, expands a row, and opens the detail view", async ({
  signedIn: page,
}) => {
  await page.goto("/requests");

  const table = page.getByRole("table", { name: "Access requests" });
  await expect(table).toBeVisible();
  await expect(table.getByText("ReadOnlyAccess")).toBeVisible();
  // The two non-pending rows are on screen BEFORE the filter — without this,
  // their absence afterwards would prove nothing.
  await expect(table.getByText("BillingReadAccess")).toBeVisible();
  await expect(table.getByText("AdminPermissions")).toBeVisible();

  // Filtering writes the URL, which is the source of truth for the query key.
  // The Status control is a native <select> labelled "Status"; its option
  // labels are humanised ("Grant pending"), but the VALUES are the wire
  // vocabulary, and selectOption matches on value.
  await page.getByLabel("Status").selectOption("pending");
  await expect(page).toHaveURL(/status=pending/);
  // The pending row survives and the other two are gone — the query actually
  // narrowed, rather than the URL merely having changed underneath an
  // unchanged table.
  await expect(table.getByText("ReadOnlyAccess")).toBeVisible();
  await expect(table.getByText("BillingReadAccess")).toHaveCount(0);
  await expect(table.getByText("AdminPermissions")).toHaveCount(0);

  // The expander is aria-expanded and reveals the detail block for THIS row.
  //
  // `toPass` wraps the click deliberately. `setFilter` clears the expansion map
  // (`setExpanded({})`) because row identity is page-relative once the result
  // set changes — so a click that lands while the post-filter refetch is still
  // settling is legitimately discarded by the app, and the row stays collapsed.
  // That is correct product behaviour, not a bug to assert around, but it makes
  // a single bare click racy: observed failing once under parallel load.
  // Retrying the click until the state sticks tests the affordance rather than
  // the timing of one render.
  const toggle = page.getByRole("button", { name: "Show details for r-2001" });
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(async () => {
    await toggle.click();
    // The accessible name flips with the state — re-query rather than reusing a
    // locator whose name no longer matches.
    await expect(page.getByRole("button", { name: "Hide details for r-2001" })).toHaveAttribute(
      "aria-expanded",
      "true",
      { timeout: 2_000 },
    );
  }).toPass({ timeout: 15_000 });
  await expect(page.getByText("Smoke test justification")).toBeVisible();

  // The row link navigates to the detail route and its audit timeline.
  await page.getByRole("link", { name: "r-2001" }).click();
  await expect(page).toHaveURL(/\/requests\/r-2001$/);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("r-2001");
  await expect(page.getByRole("list", { name: "Audit timeline" })).toBeVisible();
  // `humanizeAction("request.created")` → "Request created".
  await expect(page.getByText("Request created")).toBeVisible();
});

/**
 * FLOW 4 — sidebar navigation, and admin-gated write controls end to end.
 *
 * SUCCESSOR to the Phase-3b flow "...with no write controls" (see
 * step0-reconciliation.md: Phase 4's entire purpose is to make the app
 * writable, so that invariant is retired, not merely left to pass by
 * accident). The ORIGINAL assertion used an ANCHORED pattern
 * (`/^approve$/i`) against a bare button name — Task 10's controls are named
 * "Approve request r-2001" etc. for accessibility (the row they act on must
 * be in the accessible name), so the anchored pattern would now pass
 * trivially without proving anything. This version uses an UNANCHORED
 * pattern (`/approve/i`) so it cannot silently stop discriminating again,
 * and asserts BOTH directions: present for an admin on the estate-wide list
 * pages, absent everywhere for a non-admin.
 *
 * Uses `signedInAdmin` for the admin half: `/v1/audit` is admin-only and the
 * Sidebar omits its "Audit log" item unless `me.data?.is_admin === true`, so
 * a non-admin fixture would leave part of this flow clicking a link that is
 * deliberately not rendered.
 */
test("sidebar navigation reaches Explorer and Audit log; admin actions are admin-gated", async ({
  signedInAdmin: page,
}) => {
  await page.goto("/");

  const nav = page.getByRole("navigation", { name: "Primary" });

  await nav.getByRole("link", { name: "Explorer" }).click();
  await expect(page).toHaveURL(/\/explorer$/);
  await expect(page.getByRole("table", { name: "Active grants" })).toBeVisible();

  await nav.getByRole("link", { name: "Audit log" }).click();
  await expect(page).toHaveURL(/\/audit/);
  await expect(page.getByRole("table", { name: "Audit log" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "Request created" })).toBeVisible();

  // The positive assertion first is LOAD-BEARING, not decoration. `page.goto`
  // resolves on `load`, but each iteration is a full reload — config fetch,
  // auth adopt, /v1/me, the list query and the render all happen AFTER that.
  // A `toHaveCount(0)` fired against a document that has not rendered yet
  // passes trivially, which would make the assertion carrying this whole
  // guarantee vacuous.
  //
  // The anchor is each page's OWN <h1>, not a bare level-1 heading — the
  // sign-in screen also renders an <h1> ("Cloud Access"), so a bare
  // level-1-heading query would resolve on a page where the shell never
  // mounted at all.
  await page.goto("/requests");
  await expect(page.getByRole("heading", { level: 1, name: "Requests" })).toBeVisible();
  await expect(page.getByRole("button", { name: /approve/i }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /deny/i }).first()).toBeVisible();

  await page.goto("/explorer");
  await expect(page.getByRole("heading", { level: 1, name: "Explorer" })).toBeVisible();
  await expect(page.getByRole("button", { name: /revoke/i }).first()).toBeVisible();

  // Absent on pages that are not the estate-wide admin lists — Home is
  // scoped to "my own access" and Audit has no admin actions of its own.
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Your access" })).toBeVisible();
  for (const name of [/approve/i, /deny/i, /revoke/i]) {
    await expect(page.getByRole("button", { name })).toHaveCount(0);
  }
  await page.goto("/audit");
  await expect(page.getByRole("heading", { level: 1, name: "Audit log" })).toBeVisible();
  for (const name of [/approve/i, /deny/i, /revoke/i]) {
    await expect(page.getByRole("button", { name })).toHaveCount(0);
  }
});

/**
 * FLOW 5 — the NEGATIVE half of flow 4: a non-admin never sees the controls,
 * even on the pages where an admin does.
 */
test("a non-admin sees no admin actions on Requests or Explorer", async ({ signedIn: page }) => {
  await page.goto("/requests");
  await expect(page.getByRole("heading", { level: 1, name: "Requests" })).toBeVisible();
  for (const name of [/approve/i, /deny/i]) {
    await expect(page.getByRole("button", { name })).toHaveCount(0);
  }

  await page.goto("/explorer");
  await expect(page.getByRole("heading", { level: 1, name: "Explorer" })).toBeVisible();
  await expect(page.getByRole("button", { name: /revoke/i })).toHaveCount(0);
});
