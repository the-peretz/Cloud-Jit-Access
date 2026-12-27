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
