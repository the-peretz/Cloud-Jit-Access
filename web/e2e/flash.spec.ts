// web/e2e/flash.spec.ts
//
// Guards against a FLASH OF THE WRONG THEME.
//
// The console defaults to dark, so a user whose stored preference is LIGHT is
// the one at risk: if `data-theme` is only applied once React mounts, the
// document paints the dark canvas first and repaints light afterwards. That
// window is not one frame — main.tsx awaits `loadConfig()` before it renders
// anything, so it lasts as long as that network fetch.
//
// The screenshot suite structurally cannot catch this: it seeds localStorage
// and then waits for fonts plus the entrance animation before capturing, by
// which time the correct theme has long since been applied.
//
// The check samples the attribute at first paint, which is the moment the user
// would actually see the wrong colour.
import { expect } from "@playwright/test";
import { test } from "./fixtures";

test("applies the stored theme before first paint (no dark flash)", async ({
  signedInAdmin: page,
}) => {
  await page.addInitScript(() => {
    window.localStorage.setItem("cloud-access-theme", "light");
  });

  // Sampling at first paint rather than at DOMContentLoaded: requestAnimationFrame
  // inside the initial script runs before the browser paints, so this reads the
  // state the user's first painted frame is drawn from.
  const samples: Array<string | null> = [];
  await page.exposeFunction("__recordTheme", (value: string | null) => {
    samples.push(value);
  });
  await page.addInitScript(() => {
    requestAnimationFrame(() => {
      const fn = (window as unknown as Record<string, unknown>).__recordTheme as
        | ((v: string | null) => void)
        | undefined;
      fn?.(document.documentElement.getAttribute("data-theme"));
    });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.documentElement.hasAttribute("data-theme"));

  const settled = await page.evaluate(() => ({
    theme: document.documentElement.getAttribute("data-theme"),
    bg: getComputedStyle(document.body).backgroundColor,
  }));

  console.log(`FLASH firstPaint=${JSON.stringify(samples)} settled=${JSON.stringify(settled)}`);

  expect(samples.length, "never sampled the first painted frame").toBeGreaterThan(0);
  expect(
    samples[0],
    "the document painted its first frame with no data-theme — a light-preferring user sees a dark flash",
  ).toBe("light");
  expect(settled.theme).toBe("light");
});

test("the sidebar toggle actually repaints the document", async ({ signedInAdmin: page }) => {
  // The theme captures all seed localStorage, so toggleTheme -> setTheme ->
  // effect -> setAttribute is otherwise never exercised at runtime. Asserting
  // the ATTRIBUTE alone would still pass if the token wiring broke, so this
  // also asserts a real computed colour changed.
  await page.goto("/");
  await page.waitForFunction(() => document.documentElement.hasAttribute("data-theme"));

  const before = await page.evaluate(() => ({
    theme: document.documentElement.getAttribute("data-theme"),
    bg: getComputedStyle(document.body).backgroundColor,
  }));

  await page.getByRole("button", { name: /light mode|dark mode/i }).click();

  await expect
    .poll(() => page.evaluate(() => document.documentElement.getAttribute("data-theme")))
    .not.toBe(before.theme);

  const after = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(after, "theme attribute flipped but the canvas colour did not").not.toBe(before.bg);

  // And it survives a reload — the preference is persisted, not just in state.
  await page.reload();
  await page.waitForFunction(() => document.documentElement.hasAttribute("data-theme"));
  expect(
    await page.evaluate(() => document.documentElement.getAttribute("data-theme")),
  ).not.toBe(before.theme);
});
