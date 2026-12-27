// web/e2e/workflows.spec.ts
//
// Task 12, end to end against the real built bundle: an admin authors a
// workflow through the builder dialog and the new row's condition chips
// render in the list; a signed-in non-admin never sees the Workflows sidebar
// entry at all. Follows admin-approve.spec.ts's idiom exactly:
// `import { expect, test } from "./fixtures"`, the `signedInAdmin` fixture,
// role-based selectors. Auth and the v1 API are mocked at the network layer
// (fixtures.ts), per spec §8.
import { expect, test } from "./fixtures";

test("an admin authors a workflow and its condition chips render", async ({
  signedInAdmin: page,
}) => {
  await page.goto("/workflows");
  await expect(page.getByRole("heading", { level: 1, name: "Workflows" })).toBeVisible();

  // The seeded row from fixtures.ts is visible first, proving the list itself
  // loaded before the authoring flow begins.
  await expect(page.getByText("Auto-approve read-only")).toBeVisible();

  await page.getByRole("button", { name: "New workflow" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  // --- Details -------------------------------------------------------
  await dialog.getByLabel("Name").fill("Auto-approve short AWS requests");

  // --- Conditions ------------------------------------------------------
  await dialog.getByRole("button", { name: "Add condition" }).click();
  await dialog.getByLabel("Condition type").selectOption("providers_in");
  await dialog.getByLabel("Providers").selectOption(["aws"]);

  await dialog.getByRole("button", { name: "Add condition" }).click();
  const conditionTypeSelects = dialog.getByLabel("Condition type");
  await conditionTypeSelects.nth(1).selectOption("requested_duration_lte");
  await dialog.getByLabel(/maximum requested duration/i).fill("4");

  // --- Action ------------------------------------------------------
  // "Original duration" is the default -- no further input needed.

  await dialog.getByRole("button", { name: "Save workflow" }).click();

  // The dialog closes on a successful submit, and the list's post-mutation
  // refetch shows the authored row with its condition chips rendered --
  // the property this spec exists to prove (spec's own framing: "the new
  // row's condition chips render").
  await expect(dialog).not.toBeVisible();
  const newRow = page.locator("tr", { hasText: "Auto-approve short AWS requests" });
  await expect(newRow).toBeVisible();
  await expect(newRow.getByText(/providers: aws/i)).toBeVisible();
  await expect(newRow.getByText(/duration ≤ 4h/i)).toBeVisible();
  await expect(newRow.getByText("Approve · original duration")).toBeVisible();
});

test("a signed-in non-admin does not see the Workflows sidebar entry", async ({ signedIn: page }) => {
  await page.goto("/");
  await expect(page.getByRole("navigation")).toBeVisible();
  await expect(page.getByRole("link", { name: "Workflows" })).not.toBeVisible();
});
