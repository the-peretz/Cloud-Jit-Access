// A console role holder at Read on Audit log and Workflows: the menu offers
// those two admin pages and nothing else, and Workflows cannot be changed.
import { expect, test } from "./fixtures";

test("a view-only person sees Audit log and Workflows, with nothing to act on", async ({
  signedInViewer: page,
}) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Primary" });
  await expect(nav.getByRole("link", { name: "Audit log" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Settings" })).toHaveCount(0);

  await nav.getByRole("link", { name: "Workflows" }).click();
  await expect(page.getByRole("cell", { name: "Auto-approve read-only" })).toBeVisible();
  const main = page.getByRole("main");
  await expect(main.getByRole("button")).toHaveCount(0);
  await expect(main.getByRole("switch")).toHaveCount(0);
});
