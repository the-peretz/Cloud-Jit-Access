// A console role holder with Edit on Workflows and on Requests and grants: not
// an admin, yet can act in those two areas, except on approving their own
// request.
import { expect, test } from "./fixtures";

test("an editor approves someone else's request but not their own, and can revoke", async ({
  signedInEditor: page,
}) => {
  await page.goto("/requests");
  // r-2001 is the editor's own: Deny only. r-2004 is someone else's.
  await expect(page.getByRole("button", { name: "Deny request r-2001" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve request r-2001" })).toHaveCount(0);

  const approved = page.waitForRequest(
    (request) => request.method() === "POST" && request.url().endsWith("/v1/requests/r-2004/approve"),
  );
  await page.getByRole("button", { name: "Approve request r-2004" }).click();
  await approved;

  await page.getByRole("navigation", { name: "Primary" }).getByRole("link", { name: "Explorer" }).click();
  await expect(page.getByRole("button", { name: "Revoke access for request r-2000" })).toBeVisible();
});

test("an editor changes workflows", async ({ signedInEditor: page }) => {
  await page.goto("/workflows");
  await expect(page.getByRole("button", { name: "New workflow" })).toBeEnabled();
  const toggle = page.getByRole("switch", { name: "Enabled" });
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "false");
});
