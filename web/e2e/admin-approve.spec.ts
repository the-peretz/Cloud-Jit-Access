// web/e2e/admin-approve.spec.ts
//
// Task 10, end to end against the real built bundle: an admin-flagged
// session clicks Approve on a pending row and the row becomes approved after
// refetch; a mocked 409 shows the server's conflict message verbatim and the
// row corrects itself to whatever the server says actually happened. Auth
// and the v1 API are mocked at the network layer (fixtures.ts), per spec §8.
import { expect, test } from "./fixtures";

test("admin approves a pending request; a mocked 409 shows the conflict message and the row refetches", async ({
  signedInAdmin: page,
  adminWriteState,
}) => {
  await page.goto("/requests");
  await expect(page.getByRole("heading", { level: 1, name: "Requests" })).toBeVisible();

  const table = page.getByRole("table", { name: "Access requests" });
  await expect(table).toBeVisible();

  // --- Case 1: a mocked 409 — the conflict is a NORMAL, handled outcome ---
  //
  // Simulates Slack having denied r-2001 in the moment between the admin's
  // click and the server's answer: the override fires exactly once AND
  // mutates the stored row, so the row the admin sees after this really did
  // change server-side — an unfakeable proof that the onError invalidation
  // fired for real, not merely that an error banner appeared.
  adminWriteState.nextApproveResult = {
    status: 409,
    code: "invalid_state",
    message: "Request r-2001 is no longer pending (currently denied)",
    simulatedStatus: "denied",
  };
  const firstRow = table.locator("tr", { has: page.getByRole("link", { name: "r-2001" }) });
  await firstRow.getByRole("button", { name: "Approve request r-2001" }).click();

  await expect(page.getByText("Request r-2001 is no longer pending (currently denied)")).toBeVisible();
  await expect(page.getByText("invalid_state")).toBeVisible();

  // The row corrects itself: the true current state (denied, per the
  // simulated Slack race) replaces whatever the admin saw before clicking —
  // never a stale "pending" row sitting under an error banner. Scoped to the
  // StatusChip's own `role="status"` — a bare text match also hits the
  // Approve/Deny buttons' combined text node ("ApproveDeny").
  const correctedRow = table.locator("tr", { has: page.getByRole("link", { name: "r-2001" }) });
  await expect(correctedRow.getByRole("status")).toHaveText("Denied");

  // --- Case 2: a normal 200 approve on a DIFFERENT pending row ---
  const secondRow = table.locator("tr", { has: page.getByRole("link", { name: "r-2004" }) });
  let approveRequestSeen = false;
  await page.route("**/v1/requests/r-2004/approve", async (route) => {
    approveRequestSeen = route.request().method() === "POST";
    await route.fallback();
  });
  await secondRow.getByRole("button", { name: "Approve request r-2004" }).click();
  await expect(
    page.locator("tr", { has: page.getByRole("link", { name: "r-2004" }) }).getByRole("status"),
  ).toHaveText("Approved");
  expect(approveRequestSeen).toBe(true);
});
