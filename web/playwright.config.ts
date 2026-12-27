import { defineConfig, devices } from "@playwright/test";

/**
 * Playwright drives the REAL built app: `webServer` runs a production `vite
 * build` and serves the output, so these four flows exercise the same bundle a
 * deploy would ship — not a dev-server transform of it.
 *
 * `--host 127.0.0.1` is NOT decoration. `vite preview` binds `localhost` only,
 * which on macOS resolves to `::1`; a `baseURL` of `http://127.0.0.1:4173`
 * against that server never connects and every test fails at `webServer`
 * startup with an unrelated-looking timeout. Verified empirically: without the
 * flag, curl to 127.0.0.1 returns exit 7 while `[::1]` returns 200. Binding the
 * v4 loopback explicitly makes the URL the config declares the URL the server
 * actually answers on.
 *
 * The build inside `webServer` also regenerates `dist/config.json` from
 * `public/`, so it does not matter whether a previous `make web-dist-sanitize`
 * deleted it — and it matters even less because every spec intercepts
 * `**\/config.json` before the app's boot fetch (see e2e/fixtures.ts).
 */
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "line" : "list",
  timeout: 30_000,
  use: {
    // Use the complete Chromium bundle on macOS so GPU subprocesses can load ICU.
    channel: process.platform === "darwin" ? "chromium" : undefined,
    baseURL: "http://127.0.0.1:4173",
    trace: "retain-on-failure",
    timezoneId: "UTC",
    locale: "en-US",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "npm run build && npm run preview -- --port 4173 --strictPort --host 127.0.0.1",
    url: "http://127.0.0.1:4173",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
});
