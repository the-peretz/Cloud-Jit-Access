import { loadConfig } from "./runtime";

function fetchReturning(status: number, body: unknown): typeof fetch {
  return (async () =>
    new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    })) as unknown as typeof fetch;
}

describe("loadConfig", () => {
  const valid = {
    apiBaseUrl: "https://api.example.com",
    oauth: { clientId: "abc" },
    environment: "prod",
  };

  it("fetches /config.json with cache disabled and returns the parsed config", async () => {
    const calls: Array<[string, RequestInit | undefined]> = [];
    const spy = (async (url: string, init?: RequestInit) => {
      calls.push([url, init]);
      return new Response(JSON.stringify(valid), { status: 200 });
    }) as unknown as typeof fetch;

    const cfg = await loadConfig(spy);
    expect(cfg.apiBaseUrl).toBe("https://api.example.com");
    expect(cfg.oauth.clientId).toBe("abc");
    expect(calls[0][0]).toBe("/config.json");
    expect(calls[0][1]?.cache).toBe("no-store");
  });

  it("strips a trailing slash from apiBaseUrl so path joins never double up", async () => {
    const cfg = await loadConfig(fetchReturning(200, { ...valid, apiBaseUrl: "https://api.example.com/" }));
    expect(cfg.apiBaseUrl).toBe("https://api.example.com");
  });

  it("defaults allowTestTokenInjection to false when absent", async () => {
    const cfg = await loadConfig(fetchReturning(200, valid));
    expect(cfg.allowTestTokenInjection).toBe(false);
  });

  it("throws a descriptive error on non-200", async () => {
    await expect(loadConfig(fetchReturning(404, ""))).rejects.toThrow(/config\.json.*404/i);
  });

  it("throws when a required field is missing rather than booting half-configured", async () => {
    await expect(
      loadConfig(fetchReturning(200, { apiBaseUrl: "https://api.example.com" })),
    ).rejects.toThrow(/oauth\.clientId/);
  });

  it("requires oauth.clientId and treats apiBaseUrl as the authority", async () => {
    const cfg = await loadConfig(fetchReturning(200, {
      apiBaseUrl: "https://api.test/",
      oauth: { clientId: "spa-console" },
      environment: "prod",
    }));

    expect(cfg.apiBaseUrl).toBe("https://api.test");
    expect(cfg.oauth.clientId).toBe("spa-console");
    // There is no second host any more: our own API IS the authorization server,
    // which is the entire point of the migration.
    expect(cfg).not.toHaveProperty("oidc");
  });

  it("throws when oauth.clientId is missing", async () => {
    await expect(
      loadConfig(fetchReturning(200, { apiBaseUrl: "https://api.test", oauth: {} })),
    ).rejects.toThrow(/oauth\.clientId/);
  });
});
