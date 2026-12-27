import { expect, test } from "@playwright/test";

const site = "https://demo.invalid/Cloud-Jit-Access/";
const assets = ["index.html", "style.css", "app.js", "mark.svg", "inter.woff2"];
const issues = new WeakMap<object, string[]>();
test.beforeEach(async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(msg.text());
  });
  await page.route("**/*", (route) => {
    const url = route.request().url();
    const asset = url.slice(site.length) || "index.html";
    if (!url.startsWith(site) || !assets.includes(asset)) {
      errors.push(url);
      return route.abort();
    }
    return route.fulfill({ path: "../demo/" + asset });
  });
  await page.goto(site);
  await expect(
    page.getByRole("heading", { name: "Access overview" }),
  ).toBeVisible();
  issues.set(page, errors);
});

test.afterEach(async ({ page }) => {
  expect(issues.get(page)).toEqual([]);
});

test("walkthrough records two actors and timer, then resets", async ({
  page,
}) => {
  await page.getByText("Walkthrough", { exact: false }).click();
  await page.getByLabel("Provider and role").selectOption({ index: 6 });
  await page.getByText("Submit request", { exact: false }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Requested · Alex Morgan");
  await dialog.getByText("Approve", { exact: true }).click();
  await expect(dialog).toContainText("Approved · Jordan Lee");
  await dialog.getByText("Simulate expiry").click();
  await expect(dialog).toContainText("Expired · Timer");
  await dialog.getByText("View audit log", { exact: false }).click();
  await expect(page.locator("button.row").first()).toContainText("GitHub");
  await expect(page.locator("button.row").first()).toContainText("Expired");
  await page.getByText("Reset demo", { exact: false }).click();
  await expect(page.locator(".ring b")).toHaveText("707");
});

test("mobile provider drilldown, search and access decisions", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await page.getByLabel("Toggle color theme").click();
  await page.getByText("7 days", { exact: true }).click();
  await expect(page.locator(".ring b")).toHaveText("190");
  await page.locator(".legend button").last().click();
  await expect(page.getByLabel("Provider", { exact: true })).toHaveValue("6");
  await page.getByRole("searchbox").fill("missing");
  await expect(page.getByText(/No records match/)).toBeVisible();
  await page.getByRole("searchbox").fill("pending");
  await page.getByLabel("Provider", { exact: true }).selectOption("");
  await page.locator("button.row").first().click();
  await page.getByText("Deny", { exact: true }).click();
  await expect(page.locator("dialog h2")).toHaveText("Denied");
  await page.keyboard.press("Escape");
  await page.locator("nav").getByText("Active grants").click();
  await page.locator("button.row").first().click();
  await page.getByText("Revoke", { exact: true }).click();
  await expect(page.locator("dialog h2")).toHaveText("Revoked");
  await page.getByLabel("Close", { exact: true }).click();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(360);
});
