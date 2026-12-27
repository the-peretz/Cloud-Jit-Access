export interface OAuthConfig {
  /**
   * Our own authorization server's client id — the terraform-seeded
   * `spa-console` row in CloudAccess-OauthClients.
   *
   * There is no `authority`: the AS is our own API, so the authority IS
   * `apiBaseUrl`. There is no `scope`: our AS computes an OAuth principal's
   * scopes live per request from the admin allowlist and ignores a requested
   * scope entirely. There is no `audience`: that existed only to make
   * JumpCloud mint an `aud` claim into a JWT the SPA no longer receives.
   */
  clientId: string;
}

export interface AppConfig {
  apiBaseUrl: string;
  oauth: OAuthConfig;
  environment: string;
  /** Test-only escape hatch. MUST be absent/false in production config.json. */
  allowTestTokenInjection: boolean;
}

function require_(value: unknown, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`config.json is missing required field: ${path}`);
  }
  return value;
}

/**
 * Load runtime configuration. This is fetched at boot — never baked into the
 * bundle — so one build artifact is promoted across environments unchanged.
 * `cache: "no-store"` plus a no-cache header on the object (see spa.tf) keeps
 * a stale config from pinning the app to the wrong environment.
 */
export async function loadConfig(fetchImpl: typeof fetch = fetch): Promise<AppConfig> {
  const response = await fetchImpl("/config.json", { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Failed to load /config.json: ${response.status}`);
  }
  const raw = (await response.json()) as Record<string, unknown>;
  const oauth = (raw.oauth ?? {}) as Record<string, unknown>;

  return {
    apiBaseUrl: require_(raw.apiBaseUrl, "apiBaseUrl").replace(/\/+$/, ""),
    oauth: { clientId: require_(oauth.clientId, "oauth.clientId") },
    environment: typeof raw.environment === "string" ? raw.environment : "unknown",
    allowTestTokenInjection: raw.allowTestTokenInjection === true,
  };
}
