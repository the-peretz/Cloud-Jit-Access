// web/e2e/rules-reorder.spec.ts
//
// Task 11, end to end against the real built bundle: an admin reorders the
// access-rules console with the Up button and saves, and the PUT body's
// `rules` array reflects the new order verbatim (not merely that the UI
// LOOKS reordered) — then a mocked 409 conflict renders the alert with its
// Reload button, per RulesSection.tsx's own contract for that path. Auth and
// the v1 API are mocked at the network layer (fixtures.ts), per spec §8.
//
// fixtures.ts's shared catch-all serves the REST of Settings (`/v1/api-keys`,
// `/v1/scim/health`, `/v1/scim-tokens`, `/v1/config/auto-approve`, and a
// GET-only `/v1/rules`) — this spec overrides ONLY `/v1/rules` with its own
// `page.route`, registered before navigation. Playwright resolves
// overlapping routes most-recently-registered-first, so this handler runs
// before the fixture's `${API}/v1/**` catch-all; it needs its own version
// here because it must answer PUT too, and with document-specific,
// per-test-mutable content the shared fixture (deliberately GET-only, no
// spec mutates it) does not provide.
//
// THREE-RULE DOCUMENT, `version: 3` — same non-zero/non-one choice
// `mocks/data.ts`'s RULESET documents: a test asserting "the PUT body's
// version equals the loaded version" cannot pass by coincidence against a
// hardcoded `1`. Actions are deliberately MIXED (allow/require_approval/deny)
// so the rendered badges differ per row, and `rule_id`s/descriptions are
// distinct so `getByRole("row", { name: ... })` and the reorder assertions
// are unambiguous.
import { expect, test } from "./fixtures";

const RULES_VERSION = 3;

interface RuleFixture {
  rule_id: string;
  description: string;
  providers: string[];
  accounts: string[];
  permissions: string[];
  principal: { everyone: boolean; groups: []; users: string[] };
  action: "allow" | "require_approval" | "deny";
  enabled: boolean;
  created_at: string;
  updated_at: string;
  updated_by: string;
}

const RULES: RuleFixture[] = [
  {
    rule_id: "rule-first",
    description: "Allow read-only for everyone",
    providers: ["aws"],
    accounts: ["*"],
    permissions: ["ReadOnlyAccess"],
    principal: { everyone: true, groups: [], users: [] },
    action: "allow",
    enabled: true,
    created_at: "2026-08-15T09:00:00+00:00",
    updated_at: "2026-08-15T09:00:00+00:00",
    updated_by: "admin@example.org",
  },
  {
    rule_id: "rule-second",
    description: "Require approval for tencent Billing",
    providers: ["tencent"],
    accounts: ["200000000001"],
    permissions: ["Billing"],
    principal: { everyone: true, groups: [], users: [] },
    action: "require_approval",
    enabled: true,
    created_at: "2026-08-16T09:00:00+00:00",
    updated_at: "2026-08-16T09:00:00+00:00",
    updated_by: "admin@example.org",
  },
  {
    rule_id: "rule-third",
    description: "Deny a named user",
    providers: ["aws"],
    accounts: ["*"],
    permissions: ["AdministratorAccess"],
    principal: { everyone: false, groups: [], users: ["blocked@example.org"] },
    action: "deny",
    enabled: true,
    created_at: "2026-08-17T09:00:00+00:00",
    updated_at: "2026-08-17T09:00:00+00:00",
    updated_by: "admin@example.org",
  },
];

function ruleset(rules: RuleFixture[], version: number) {
  return {
    version,
    default_action: "deny" as const,
    rules,
    updated_at: "2026-08-18T09:00:00+00:00",
    updated_by: "admin@example.org",
  };
}

test("an admin reorders rules with Up, saves the new order, then sees the conflict alert on a stale save", async ({
  signedInAdmin: page,
}) => {
  // `/v1/api-keys`, `/v1/scim/health`, `/v1/scim-tokens`, and
  // `/v1/config/auto-approve` (SettingsPage's OTHER admin fetches) are served
  // by fixtures.ts's shared catch-all — only `/v1/rules` needs a spec-local
  // override here (see the file header for why).

  // --- Step 1/2: stub GET /v1/rules; load Settings; assert document order.
  //
  // ONE route registration for the whole test, with mutable "stored server
  // state" (`storedRules`/`storedVersion`) that PUT updates and GET reads —
  // the same shape fixtures.ts's own `installApiMocks` uses for `workflows`.
  // Registering a SECOND `page.route("**/v1/rules", ...)` later to change PUT's
  // behavior would also shadow GET (Playwright tries the most-recently-added
  // matching handler first, and a handler that answers without calling
  // `route.fallback()` never lets an older one run) — so GET would silently
  // start answering from whatever the newest handler hardcodes, which is
  // exactly the bug this comment exists to head off: a naive rewrite here
  // once made the post-save refetch always re-serve the ORIGINAL, pre-reorder
  // document, and the save-order assertion below would have caught that had
  // it been checked against the table rather than only the captured PUT body.
  let storedRules = RULES;
  let storedVersion = RULES_VERSION;
  let nextPutResult: { status: number; body: unknown } | null = null;
  let capturedPutBody: { version: number; default_action: string; rules: Array<{ rule_id: string | null }> } | undefined;

  await page.route("**/v1/rules", async (route) => {
    const method = route.request().method();
    if (method === "GET") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(ruleset(storedRules, storedVersion)),
      });
    }
    if (method === "PUT") {
      capturedPutBody = route.request().postDataJSON();
      if (nextPutResult) {
        const { status, body } = nextPutResult;
        nextPutResult = null;
        return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
      }
      // Re-derive the ordered rule fixtures from the captured id order, so
      // the post-save GET refetch reflects the reorder that really "saved" —
      // and bump the version the same way `core.policies.save_ruleset` does
      // on every successful write (`(expected_version or 0) + 1`); echoing
      // back the SAME version would be a fixture lying about the one field a
      // real save is guaranteed to change.
      storedRules = RULES.slice().sort(
        (a, b) =>
          capturedPutBody!.rules.findIndex((r) => r.rule_id === a.rule_id) -
          capturedPutBody!.rules.findIndex((r) => r.rule_id === b.rule_id),
      );
      storedVersion += 1;
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(ruleset(storedRules, storedVersion)),
      });
    }
    return route.fallback();
  });

  await page.goto("/settings");
  await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();

  // Settings has another "Save" (console roles), so this one is looked up in its own section.
  const saveRules = page.getByRole("region", { name: "Access rules" }).getByRole("button", { name: /^save$/i });

  const table = page.getByRole("table", { name: /access rules/i });
  await expect(table).toBeVisible();

  function bodyRows() {
    return table.locator("tbody tr");
  }

  // Three rule rows plus the pinned default_action row.
  await expect(bodyRows()).toHaveCount(RULES.length + 1);

  // Document order: row 1 = rule-first, row 2 = rule-second, row 3 = rule-third.
  await expect(bodyRows().nth(0)).toContainText("Allow read-only for everyone");
  await expect(bodyRows().nth(1)).toContainText("Require approval for tencent Billing");
  await expect(bodyRows().nth(2)).toContainText("Deny a named user");
  // Position numbers rendered in the first cell of each row.
  await expect(bodyRows().nth(0).locator("td").first()).toHaveText("1");
  await expect(bodyRows().nth(1).locator("td").first()).toHaveText("2");
  await expect(bodyRows().nth(2).locator("td").first()).toHaveText("3");

  // No unsaved-changes indicator yet — the draft has not diverged from the
  // loaded document.
  await expect(page.getByText("Unsaved changes")).not.toBeVisible();

  // --- Step 3: click row 3's Up button twice; assert new visual order AND
  // the unsaved indicator.
  //
  // Re-querying the THIRD row by position (not by a fixed locator captured
  // before the move) each time: after the first Up click, "rule-third" is now
  // physically row 2, so a second click on that SAME row element (rather than
  // "whatever is now in position 3") is what actually proves each click moves
  // the row bound to the button, not just decrements some fixed index.
  await bodyRows().nth(2).getByRole("button", { name: /move up/i }).click();
  await expect(bodyRows().nth(1)).toContainText("Deny a named user");
  await bodyRows().nth(1).getByRole("button", { name: /move up/i }).click();

  // New order: rule-third, rule-first, rule-second.
  await expect(bodyRows().nth(0)).toContainText("Deny a named user");
  await expect(bodyRows().nth(1)).toContainText("Allow read-only for everyone");
  await expect(bodyRows().nth(2)).toContainText("Require approval for tencent Billing");

  await expect(page.getByText("Unsaved changes")).toBeVisible();

  // --- Step 4: click Save; assert the captured PUT body's rule_id sequence
  // matches the new order and version === 3 (the version this test's GET
  // handed the page — see `RULES_VERSION` above).
  await saveRules.click();
  // Save disables itself once the draft is no longer dirty (`disabled={!dirty
  // || saveRuleset.isPending}`) — a successful save clears the draft back to
  // the (now identical) loaded document, so Save going BACK to disabled is
  // itself part of the proof the save round-tripped, not a leftover pending
  // state.
  await expect(saveRules).toBeDisabled();
  await expect(page.getByText("Unsaved changes")).not.toBeVisible();

  expect(capturedPutBody).toBeDefined();
  expect(capturedPutBody!.version).toBe(RULES_VERSION);
  expect(capturedPutBody!.rules.map((r) => r.rule_id)).toEqual(["rule-third", "rule-first", "rule-second"]);

  // The table itself reflects the saved order after the post-save refetch —
  // proof the reorder was actually PERSISTED (`storedRules`, mutated by the
  // PUT branch above), not merely that the in-flight draft looked reordered.
  await expect(bodyRows().nth(0)).toContainText("Deny a named user");
  await expect(bodyRows().nth(1)).toContainText("Allow read-only for everyone");
  await expect(bodyRows().nth(2)).toContainText("Require approval for tencent Billing");

  // --- Step 5: arm the NEXT PUT to answer 409 "conflict"; make another edit;
  // Save; assert the conflict alert renders with its Reload button.
  //
  // The server's real envelope (`errors.py` / `ApiErrorBody`): exactly
  // `{code, message, request_id}` — nothing else. `routers/rules.py` raises
  // this precise code/status pair (`ApiError("conflict", ..., 409)`) from
  // `RulesetVersionConflict`.
  nextPutResult = {
    status: 409,
    body: {
      code: "conflict",
      message: "The ruleset changed since you loaded it; reload and re-apply your edits",
      request_id: "e2e-rules-conflict",
    },
  };

  // Toggle a rule's enabled switch to dirty the draft again.
  await bodyRows().nth(0).getByRole("switch").click();
  await expect(page.getByText("Unsaved changes")).toBeVisible();

  await saveRules.click();

  // Scoped to the rules section (the `<section aria-labelledby=
  // "access-rules-heading">` landmark RulesSection renders as), not a bare
  // page-wide `getByRole("alert")` — hardens against a future sibling alert
  // (e.g. ScimProvisioningSection's own error banner) elsewhere on this same
  // Settings page turning this into a strict-mode violation.
  const rulesSection = page.getByRole("region", { name: /access rules/i });
  const conflictAlert = rulesSection.getByRole("alert");
  await expect(conflictAlert).toBeVisible();
  await expect(conflictAlert).toContainText(/someone else saved a newer version/i);
  await expect(conflictAlert.getByRole("button", { name: /reload/i })).toBeVisible();
});
