import { readFile } from "node:fs/promises";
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
  await page.routeWebSocket("**/*", (socket) => {
    errors.push(socket.url());
    return socket.close();
  });
  await page.route("**/*", (route) => {
    const url = route.request().url();
    const asset = url.slice(site.length) || "index.html";
    if (
      route.request().method() !== "GET" ||
      !url.startsWith(site) ||
      !assets.includes(asset)
    ) {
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
  await expect(dialog.getByText("Certify")).toHaveCount(0);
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
  await page.locator(".legend button").filter({ hasText: "GitHub" }).click();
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

test("filtered aggregates export only matching metrics and valid pairs", async ({
  page,
}) => {
  await page.getByRole("button", { name: "Requests", exact: true }).click();
  const summary = page.getByRole("region", { name: "Filtered metrics" });
  await expect(summary).toContainText("707 requests");
  const search = page.getByRole("searchbox");
  await search.fill("pending");
  await expect(summary).toContainText("0 granted hours");
  await expect(summary).toContainText("No approval pairs");
  await search.fill("=HYPERLINK()");
  const download = page.waitForEvent("download");
  await summary.getByText("Download CSV").click();
  const csv = await readFile(await (await download).path(), "utf8");
  expect(csv).toBe(
    "metric,value\r\ncoverage,filtered\r\nunique_requests,0\r\ngranted_hours,0\r\nmedian_seconds,\r\nvalid_pairs,0\r\n",
  );
  await page.getByText(/Request access/).click();
  await page.getByText(/Submit request/).click();
  await page.getByText("Approve", { exact: true }).click();
  await page.keyboard.press("Escape");
  await page.locator("nav").getByText("Requests").click();
  await search.fill("708");
  await expect(summary).toContainText("0.5 granted hours");
  await expect(summary).toContainText("90 s median approval");
  const filtered = page.waitForEvent("download");
  await summary.getByText("Download CSV").click();
  expect(await readFile(await (await filtered).path(), "utf8")).toBe(
    "metric,value\r\ncoverage,filtered\r\nunique_requests,1\r\ngranted_hours,0.5\r\nmedian_seconds,90\r\nvalid_pairs,1\r\n",
  );
  await page.getByLabel("Provider", { exact: true }).selectOption("1");
  await expect(summary).toContainText("0 requests");
});

test("sensitive grant requires a human and an independent review preserves duration", async ({
  page,
}) => {
  await page.getByText(/Request access/).click();
  await page.getByLabel("Duration").selectOption("240 min");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Human approval required");
  await page.getByText(/Submit request/).click();
  await expect(dialog).toContainText("Human approval required");
  await expect(dialog.getByText("Certify")).toHaveCount(0);
  await dialog.getByText("Approve", { exact: true }).click();
  await dialog.getByText("Certify", { exact: true }).click();
  await expect(dialog).toContainText("Certified · Casey Kim");
  await expect(dialog).toContainText("240 min");
  await expect(dialog.getByText("Flag for revocation")).toHaveCount(0);
  await dialog.getByText("Simulate expiry").click();
  await expect(dialog).toContainText("Certified · Casey Kim");
  await expect(dialog.getByText("Certify")).toHaveCount(0);
});

for (const [millis, fraction] of [
  ["000", ""],
  ["012", ".012000"],
]) {
  test(`mobile flag needs manual revocation and audit previews only SIEM fields (${millis} ms)`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 360, height: 780 });
    await page.clock.setFixedTime(new Date(`2026-01-01T12:00:00.${millis}Z`));
    await page.reload();
    await page.getByText(/Request access/).click();
    await page.getByText(/Submit request/).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Approve", { exact: true }).click();
    await expect(dialog.getByText("Flag for revocation")).toBeVisible();
    await dialog.getByText("Flag for revocation").click();
    await expect(dialog).toContainText("Active grant");
    await expect(dialog).toContainText("Administrator follow-up required");
    await dialog.getByText("Revoke", { exact: true }).click();
    await expect(dialog).not.toContainText("Administrator follow-up required");
    await dialog.getByText(/View audit log/).click();
    await page.locator("button.row").first().click();
    await dialog.getByText("SIEM preview").click();
    const payload = JSON.parse(await dialog.locator("pre").innerText());
    expect(payload).toEqual({
      event_id: expect.stringMatching(/^[\da-f-]{36}$/),
      event_time: `2026-01-01T12:03:00${fraction}+00:00`,
      action: "grant.revoked",
      provider: "aws",
    });
    expect(
      await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth),
    ).toBe(true);
  });
}

test("mobile install guide keeps stable publication blocked after rehearsal", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 780 });
  const guide = page.getByText("Install & release");
  await expect(guide).toBeVisible();
  await guide.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("Run demo doctor").click();
  await expect(dialog).toContainText("Missing administrator");
  await dialog.getByLabel("Add sample administrator").check();
  await dialog.getByText("Run demo doctor").click();
  await expect(dialog).toContainText("Offline checks passed");
  await dialog.getByText("Release evidence").click();
  for (const item of await dialog.getByRole("checkbox").all())
    await item.check();
  await expect(dialog).toContainText("4 of 4");
  await expect(dialog).toContainText("Stable publication blocked");
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
    true,
  );
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(360);
});

test("Azure roles follow the subscription and stay bound through expiry", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await page.getByText(/Request access/).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Provider and role").selectOption("Azure");
  await dialog.getByLabel("Tenant").selectOption("azure-dev");
  await dialog.getByLabel("Subscription").selectOption("Integration");
  await dialog.getByLabel("Azure role").selectOption("Contributor");
  await expect(dialog.getByLabel("Duration").locator("option")).toHaveText(["60 min"]);
  await expect(dialog).toContainText("Human approval required");
  expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await dialog.getByText(/Submit request/).click();
  await dialog.getByText("Approve", { exact: true }).click();
  await dialog.getByText("Simulate expiry").click();
  for (const value of ["azure-dev", "Integration", "Contributor", "Expired · Timer"])
    await expect(dialog).toContainText(value);
  await dialog.getByText(/View audit log/).click();
  await page.getByRole("searchbox").fill("Integration");
  await page.locator("button.row").first().click();
  await dialog.getByText("SIEM preview").click();
  expect(JSON.parse(await dialog.locator("pre").innerText()).provider).toBe("azure-dev");
});

test("GitHub approval retains the second organization and repository", async ({
  page,
}) => {
  await page.getByText(/Request access/).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Provider and role").selectOption("GitHub · Repository or team");
  await dialog.getByLabel("Organization").selectOption("sample-labs");
  await dialog.getByLabel("Repository", { exact: true }).selectOption("notebooks");
  await dialog.getByLabel("Permission", { exact: true }).selectOption("triage");
  await dialog.getByText(/Submit request/).click();
  await expect(dialog).toContainText("sample-labs");
  await expect(dialog).toContainText("notebooks");
  await dialog.getByText("Approve", { exact: true }).click();
  for (const value of ["Active grant", "sample-labs", "notebooks", "triage"])
    await expect(dialog).toContainText(value);
});

test("GitHub scopes repositories by organization and teams by eligibility", async ({ page }) => {
  await page.getByText(/Request access/).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Provider and role").selectOption({ index: 6 });
  const org = dialog.getByLabel("Organization");
  await org.selectOption("sample-labs");
  await expect(dialog.getByLabel("Repository", { exact: true }).locator("option")).toHaveText(["models", "notebooks"]);
  await expect(dialog.getByLabel("Access type").locator("option")).toHaveText(["Repository"]);
  await org.selectOption("sample-platform");
  await dialog.getByLabel("Access type").selectOption("Team");
  await expect(dialog.getByLabel("Eligible team").locator("option")).toHaveText(["incident-response", "build-support"]);
  await dialog.getByLabel("Eligible team").selectOption("build-support");
  await dialog.getByText(/Submit request/).click();
  await dialog.getByText("Approve", { exact: true }).click();
  await expect(dialog).toContainText("sample-platform");
  await expect(dialog).toContainText("build-support");
  await expect(dialog).toContainText("member");
  await dialog.getByText("Simulate expiry").click();
  await expect(dialog).toContainText("Expired · Timer");
});

test("delegated API key editing and expiry are separate from audit read", async ({ page }) => {
  await page.getByText("Console permissions").click();
  const dialog = page.getByRole("dialog");
  const issue = dialog.getByText("Issue sample key");
  await expect(dialog.getByLabel("Permission", { exact: true })).toHaveValue("read");
  await expect(issue).toBeDisabled();
  await dialog.getByLabel("Console area").selectOption("API keys");
  await expect(dialog.getByLabel("Permission", { exact: true })).toHaveValue("none");
  await dialog.getByLabel("Permission", { exact: true }).selectOption("read");
  await expect(issue).toBeDisabled();
  await dialog.getByLabel("Permission", { exact: true }).selectOption("edit");
  await issue.click();
  await expect(dialog).toContainText("Active · requests:read");
  await dialog.getByText("Advance 90 days").click();
  await expect(dialog).toContainText("Expired · Access denied");
  await dialog.getByLabel("Console area").selectOption("Audit");
  await expect(dialog.getByLabel("Permission", { exact: true })).toHaveValue("read");
});
