import { defineConfig } from "@playwright/test";

// No web server. The browser receives only local build files and synthetic fixtures.
export default defineConfig({
  testDir: "./e2e",
  testMatch: "setup.spec.ts",
  grep: /local synthetic demo/,
  workers: 1,
  timeout: 0,
  use: { headless: false },
  projects: [{ name: "interactive" }],
});
