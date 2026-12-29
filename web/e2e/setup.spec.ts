import { test, expect } from "./fixtures";

test("first install requires prerequisites, a valid provider and operator verification", async ({ signedInAdmin: page }) => {
  await page.goto("/platform");
  const guide = page.getByRole("region", { name: "First install" });
  await expect(guide).toBeVisible({ timeout: 2000 });
  const checklist = guide.getByRole("checkbox");
  await expect(checklist).toHaveCount(5);
  await expect(checklist.nth(1)).toBeDisabled();
  await checklist.first().check();
  await checklist.nth(1).check();
  await expect(checklist.nth(2)).toBeDisabled();
  await page.getByLabel("Google Cloud", { exact: true }).check();
  await expect(checklist.nth(2)).toBeDisabled();
  await expect(page.getByText(/Complete or correct Organization ID/)).toBeVisible();
  await page.getByLabel("Google Cloud", { exact: true }).uncheck();
  await page.getByLabel("Tencent Cloud").check();
  await expect(checklist.nth(2)).toBeDisabled();
  await expect(page.getByText(/Complete or correct Tencent ReadOnly configuration ID/)).toBeVisible();
  await page.getByLabel("Tencent ReadOnly configuration ID").fill("rc-example");
  await expect(checklist.nth(2)).toBeEnabled();
  await checklist.nth(2).check();
  await checklist.nth(3).check();
  await checklist.nth(4).check();
  await expect(guide).toContainText("5 of 5");
  await page.getByText("Recommended", { exact: true }).click();
  await expect(guide).toContainText("2 of 5");
  await page.reload();
  await expect(guide).toContainText("0 of 5");
});

test.describe("offline", () => {
  test.use({ offline: true, serviceWorkers: "block" });

  test("local synthetic demo blocks external traffic", async ({ signedInAdmin: page }, info) => {
    const origin = "http://127.0.0.1:4173";
    await page.context().route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin || route.request().method() !== "GET") return route.abort();
      if (/^\/assets\/[a-zA-Z0-9_.-]+\.(js|css|ttf|woff2|svg|png)$/.test(url.pathname)) {
        return route.fulfill({ path: "dist" + url.pathname });
      }
      return route.request().isNavigationRequest()
        ? route.fulfill({ path: "dist/index.html" })
        : route.abort();
    });
    await page.route("https://api.e2e.test/v1/providers", route =>
      route.fulfill({ json: { items: [{ id: "aws", family: "aws", display_name: "AWS" }] } }));
    await page.route("https://api.e2e.test/v1/admin/account-sync", route =>
      route.request().method() === "GET"
        ? route.fulfill({ json: { last_requested: null, cooldown_until: null, providers: [] } })
        : route.fulfill({ status: 403, json: { message: "Sync unavailable in the local demo" } }));
    await page.addInitScript(() => {
      document.addEventListener("DOMContentLoaded", () => {
        const banner = document.createElement("div");
        banner.textContent = "Local demo · Synthetic data only";
        banner.style.cssText = "position:fixed;top:0;right:0;background:#104c43;color:white;padding:3px 12px;font:600 12px system-ui;z-index:9999;pointer-events:none";
        document.body.append(banner);
      });
    });
    await page.goto(origin + "/platform");
    await expect(page.getByText("Local demo · Synthetic data only")).toBeVisible();
    const guide = page.getByRole("region", { name: "First install" });
    await expect(guide).toBeVisible();
    expect(await page.evaluate(() => fetch("https://outside.invalid/").then(() => false, () => true))).toBe(true);
    if (info.project.name === "interactive") {
      await page.waitForEvent("close", { timeout: 0 });
      return;
    }
    await expect(page.getByText("Requestable providers · AWS")).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    if (process.env.CAPTURE_SCREENSHOTS === "1") {
      await page.screenshot({ path: "../docs/images/first-install.png", animations: "disabled" });
    }
    await page.getByLabel("Tencent Cloud").check();
    await page.getByLabel("Alibaba Cloud").check();
    if (process.env.CAPTURE_SCREENSHOTS === "1") {
      await page.locator("#draft-providers").screenshot({ path: "../docs/images/provider-draft.png", animations: "disabled" });
    }
    await page.setViewportSize({ width: 375, height: 812 });
    const menu = page.getByRole("button", { name: "Menu", exact: true });
    await menu.click();
    await expect(page.getByRole("link", { name: "Platform", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Close menu" }).click();
    await guide.getByRole("checkbox").first().check();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  });
});
