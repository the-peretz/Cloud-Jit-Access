import { expect } from "@playwright/test";
import { test } from "./fixtures";

for (const theme of ["dark", "light"]) {
  test(`console name and system fonts — ${theme}`, async ({ signedInAdmin: page }) => {
    await page.addInitScript((value) => {
      window.localStorage.setItem("cloud-access-theme", value);
    }, theme);
    await page.goto("/");
    await expect(page.getByText("Cloud JIT Access", { exact: true }).first()).toBeVisible();
    await expect(page.locator("body")).toHaveCSS("font-family", /system-ui/);
    await expect(page.locator("h1")).toHaveCSS("font-family", /system-ui/);
  });
}
