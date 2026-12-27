import { readInjectedTestToken, TEST_TOKEN_KEY } from "./testToken";
import type { AppConfig } from "../config/runtime";

function config(overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    apiBaseUrl: "https://api.test",
    oauth: { clientId: "cid" },
    environment: "test",
    allowTestTokenInjection: false,
    ...overrides,
  };
}

function setInjectedToken(value: unknown) {
  (globalThis as Record<string, unknown>)[TEST_TOKEN_KEY] = value;
}

afterEach(() => {
  delete (globalThis as Record<string, unknown>)[TEST_TOKEN_KEY];
});

describe("readInjectedTestToken", () => {
  it("returns the token only when BOTH conditions hold", () => {
    setInjectedToken("e2e-token");
    expect(readInjectedTestToken(config({ allowTestTokenInjection: true }))).toBe("e2e-token");
  });

  it("is inert when the runtime config does not opt in, even with the global set", () => {
    setInjectedToken("e2e-token");
    // This is the production shape: config.json omits allowTestTokenInjection,
    // so the loader defaults it to false and the bypass cannot activate.
    expect(readInjectedTestToken(config({ allowTestTokenInjection: false }))).toBeNull();
  });

  it("is inert when the config opts in but no global was injected", () => {
    expect(readInjectedTestToken(config({ allowTestTokenInjection: true }))).toBeNull();
  });

  it("ignores a non-string or empty injected value", () => {
    const opted = config({ allowTestTokenInjection: true });
    setInjectedToken("");
    expect(readInjectedTestToken(opted)).toBeNull();
    setInjectedToken(42);
    expect(readInjectedTestToken(opted)).toBeNull();
    setInjectedToken({ token: "nope" });
    expect(readInjectedTestToken(opted)).toBeNull();
  });
});
