// web/e2e/create-request.spec.ts
//
// Task 9's New Request flow, end to end against the real built bundle. Auth
// and the v1 API are mocked at the network layer (fixtures.ts), per spec §8.
//
// Asserts the two things a unit test cannot: the REAL POST carries the
// Idempotency-Key header (a unit test mocks the ApiClient, which never
// serializes headers at all), and the new row appears in the Requests table
// after the mutation's invalidate-and-refetch — not merely that `mutate` was
// called with the right arguments.
import { expect, test } from "./fixtures";

test("New request: submit carries an Idempotency-Key and the new row appears after refetch", async ({
  signedIn: page,
}) => {
  let capturedIdempotencyKey: string | undefined;
  await page.route("**/v1/requests", async (route, request) => {
    if (request.method() === "POST") {
      capturedIdempotencyKey = request.headers()["idempotency-key"];
    }
    await route.fallback();
  });

  await page.goto("/requests");
  await expect(page.getByRole("heading", { level: 1, name: "Requests" })).toBeVisible();

  await page.getByRole("button", { name: "New request" }).click();
  const dialog = page.getByRole("dialog", { name: "New request" });
  await expect(dialog).toBeVisible();

  await dialog.getByLabel("Provider").selectOption("aws");
  await dialog.getByLabel("Account", { exact: true }).selectOption({ index: 1 });
  await dialog.getByLabel("Role").selectOption({ index: 1 });
  await dialog.getByLabel("Justification").fill("E2E create-request justification");

  await dialog.getByRole("button", { name: "Submit request" }).click();
  await expect(dialog).toHaveCount(0);

  // The header the readonly-guard's static rule can only prove is present in
  // client.ts's SOURCE — this proves it is present on the WIRE.
  expect(capturedIdempotencyKey).toBeTruthy();

  // Invalidate-and-refetch, not an optimistic insert: the new row is visible
  // in the table after the dialog closes, sourced from a real GET that ran
  // again post-mutation. The request id assigned by the (mocked) server —
  // not knowable before the POST resolved — is what proves this came from a
  // real refetch rather than a client-guessed row.
  const table = page.getByRole("table", { name: "Access requests" });
  await expect(table.getByRole("link", { name: /^r-e2e-new-/ })).toBeVisible();

});

// A layout check no unit test can make: jsdom has no heights, and the GitHub form is the tallest one.
test.describe("on a short screen", () => {
  test.use({ viewport: { width: 1280, height: 720 } });

  test("New request with the GitHub form stays inside the viewport and can be submitted", async ({
    signedIn: page,
  }) => {
    const organization = { organization_id: "10000001", organization_login: "example-org" };
    await page.route("**/v1/github/identity", (route) =>
      route.fulfill({
        json: {
          web_requests_enabled: true,
          organizations: [{ ...organization, github_login: "e2e", github_user_id: "42", unresolved_reason: null }],
        },
      }),
    );
    await page.route("**/v1/github/repositories", (route) =>
      route.fulfill({
        json: {
          items: [{ ...organization, repository_id: "1", node_id: "n", name: "example-org/e2e", private: true, archived: false, writable: true }],
          organization_id: organization.organization_id,
          generation: 1,
          published_at: "2026-08-20T00:00:00+00:00",
        },
      }),
    );
    let submitted = false;
    await page.route("**/v1/github/requests*", (route, request) => {
      if (request.method() !== "POST") return route.fulfill({ json: { requests: [] } });
      submitted = true;
      return route.fulfill({
        status: 201,
        json: {
          ...organization,
          request_id: "gh_e2e",
          status: "awaiting_approval",
          route: "approval",
          repository_id: "1",
          repository_name: "example-org/e2e",
          role: "read",
          github_login: "e2e",
          requested_duration_hours: null,
          approved_duration_hours: 8,
          replayed: false,
        },
      });
    });

    await page.goto("/requests");
    await page.getByRole("button", { name: "New request" }).click();
    const dialog = page.getByRole("dialog", { name: "New request" });
    await dialog.getByLabel("Provider").selectOption("github");
    await dialog.getByLabel("Repository", { exact: true }).selectOption("1");
    await dialog.getByLabel("Role").selectOption("read");
    await dialog.getByLabel("Justification").fill("E2E short screen");

    const card = dialog.locator("> div");
    const box = (await card.boundingBox())!;
    expect(box.y).toBeGreaterThanOrEqual(0);
    expect(box.y + box.height).toBeLessThanOrEqual(720);
    // The form is taller than the card, so the button is reachable only by scrolling.
    expect(await card.evaluate((node) => node.scrollHeight > node.clientHeight)).toBe(true);

    // Scrolled with the wheel, as a person would: `click` alone can also move clipped containers.
    await card.evaluate((node) => node.scrollTo(0, 0));
    await card.hover();
    await page.mouse.wheel(0, 2000);
    const submit = dialog.getByRole("button", { name: "Submit request" });
    await expect(submit).toBeInViewport({ ratio: 1 });
    await submit.click();
    await expect.poll(() => submitted).toBe(true);
  });
});
