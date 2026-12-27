// web/e2e/screenshots.spec.ts
//
// A VISUAL CAPTURE PASS, not an assertion suite.
//
// The unit tests prove behaviour survived the console restyle; they say nothing
// about whether it LOOKS right, because jsdom computes no layout and no colour.
// This spec drives the real built bundle in a real browser and writes a PNG per
// route per theme, so the restyle can actually be looked at.
//
// It is deliberately assertion-light: a screenshot run that fails on a stale
// pixel baseline would block the deploy over a legitimate design change. The
// only thing asserted is that the page rendered its heading at all — i.e. the
// shot is of a real screen and not a white void or an error boundary.
//
// Skipped unless CAPTURE_SCREENSHOTS=1, so `make web-e2e` stays a behaviour
// gate and does not pay for image encoding on every run.
import { expect, type Page } from "@playwright/test";
import { test } from "./fixtures";

const CAPTURE = process.env.CAPTURE_SCREENSHOTS === "1";

/** Every route the console ships, with the heading that proves it mounted. */
const ROUTES: Array<{ path: string; name: string; heading: RegExp }> = [
  { path: "/", name: "home", heading: /your access/i },
  { path: "/requests", name: "requests", heading: /^requests$/i },
  { path: "/explorer", name: "explorer", heading: /explorer/i },
  { path: "/audit", name: "audit", heading: /audit log/i },
  { path: "/settings", name: "settings", heading: /settings/i },
  // The only route here with NO data behind it, which makes it the one route
  // whose look is entirely a layout question — long prose, a wide tools table,
  // and two copyable code rows. Nothing in jsdom can tell whether that reads.
  { path: "/mcp", name: "mcp", heading: /use cloud access/i },
];

const THEMES = ["dark", "light"] as const;

test.describe("visual capture", () => {
  test.skip(!CAPTURE, "set CAPTURE_SCREENSHOTS=1 to capture");

  for (const theme of THEMES) {
    for (const route of ROUTES) {
      test(`${route.name} — ${theme}`, async ({ signedInAdmin: page }) => {
        // The theme is persisted under this key by ThemeProvider and read
        // during its first render. Seeding it as an init script means the very
        // first paint is already in the target theme — navigating and then
        // toggling would capture a flash of the other one.
        await page.addInitScript((value) => {
          window.localStorage.setItem("cloud-access-theme", value);
        }, theme);

        await page.goto(route.path);
        // Proves the shot is of a real rendered screen, not a blank canvas or
        // an error boundary that would silently produce a plausible-looking
        // (and useless) PNG.
        await expect(page.getByRole("heading", { name: route.heading }).first()).toBeVisible();
        // Fonts are self-hosted TTFs; capturing before they load produces a
        // fallback-metric shot that misrepresents the type.
        await page.evaluate(() => document.fonts.ready);
        // Wait out the 0.3s riseIn entrance. Without this the capture races it
        // and lands mid-fade — the first dark run caught the whole page header
        // at partial opacity, which reads as a contrast bug in the screenshot
        // when the CSS is in fact correct. `animations: "disabled"` below
        // freezes CSS animations at their END state for the shot itself; this
        // wait covers the layout settling before that.
        await page.waitForTimeout(400);

        await page.screenshot({
          animations: "disabled",
          path: `screenshots/${theme}/${route.name}.png`,
          fullPage: true,
        });
      });
    }

    const DIALOGS: Array<{ name: string; open: (p: Page) => Promise<void> }> = [
      {
        name: "dialog-new-request",
        open: async (p) => {
          await p.goto("/requests");
          await p.getByRole("button", { name: /new request/i }).click();
        },
      },
      {
        name: "dialog-deny",
        open: async (p) => {
          await p.goto("/requests");
          // Matched on the aria-label ("Deny request r-2001"), not the visible
          // "Deny" text: the accessible name is what identifies WHICH row's
          // control this is, and an exact-text match finds nothing.
          await p.getByRole("button", { name: /^deny request/i }).first().click();
        },
      },
    ];

    for (const dialog of DIALOGS) {
      test(`${dialog.name} — ${theme}`, async ({ signedInAdmin: page }) => {
        await page.addInitScript((value) => {
          window.localStorage.setItem("cloud-access-theme", value);
        }, theme);

        await dialog.open(page);
        // The dialog must actually be open, or the shot is of the page behind it.
        await expect(page.getByRole("dialog")).toBeVisible();
        await page.evaluate(() => document.fonts.ready);
        await page.waitForTimeout(400);

        await page.screenshot({
          animations: "disabled",
          path: `screenshots/${theme}/${dialog.name}.png`,
          fullPage: true,
        });
      });
    }
  }
});
