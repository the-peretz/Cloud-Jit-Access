import type { AppConfig } from "../config/runtime";

const KEY = "__CLOUD_ACCESS_TEST_TOKEN__";

/**
 * E2E-only bypass. Playwright seeds `window.__CLOUD_ACCESS_TEST_TOKEN__` via
 * `page.addInitScript`, and this function honors it ONLY when the runtime config
 * sets `allowTestTokenInjection: true`. The production config.json uploaded by
 * `make web-deploy` does not contain that key, so the bypass is inert in prod
 * even though the code ships. Two independent conditions must both hold.
 */
export function readInjectedTestToken(config: AppConfig): string | null {
  if (!config.allowTestTokenInjection) return null;
  const value = (globalThis as Record<string, unknown>)[KEY];
  return typeof value === "string" && value.length > 0 ? value : null;
}

export const TEST_TOKEN_KEY = KEY;
