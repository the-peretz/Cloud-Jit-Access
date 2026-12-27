/**
 * A hand-rolled OAuth 2.1 public client for our OWN authorization server.
 *
 * Not a general OIDC client and deliberately not the third-party library the
 * console used before this migration: our AS speaks exactly one flow
 * (authorization code + PKCE S256), issues opaque
 * `mat_`/`mrt_` tokens rather than JWTs, and identity comes from
 * `GET /v1/me` — so there is no ID token to validate, no JWKS to fetch and no
 * discovery document to consume. Roughly 150 lines replace a library whose
 * every remaining feature (silent-renew iframes, session monitoring, userinfo,
 * JWT claim extraction) this design has no use for.
 *
 * ALL HTTP goes through the injected `FormTransport` (in practice
 * `ApiClient.postForm`). Nothing here calls `fetch` — see
 * `src/__tests__/readonly-guard.test.ts`.
 *
 * Nothing here logs. A verifier, a code or a token must never reach the
 * console, where a browser extension or a screen-share can read it.
 */

import type { RequestOptions } from "../api/client";
import { ApiError } from "../api/ApiError";

/** The subset of `ApiClient` this module needs. Structural, so tests inject a double. */
export interface FormTransport {
  postForm<T>(path: string, fields: Record<string, string>, options?: RequestOptions): Promise<T>;
}

/** RFC 6749 section 5.1, as `src/api/routers/oauth.py::_token_response` emits it. */
export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

const VERIFIER_BYTES = 32; // -> 43 base64url chars, the RFC 7636 minimum length

/** Unpadded base64url, the only spelling RFC 7636 accepts. */
function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomBase64url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64url(bytes);
}

/**
 * A fresh PKCE verifier and its S256 challenge.
 *
 * S256 only. `plain` is not implemented and cannot be reached: the challenge
 * is always the SHA-256 digest, so it can never equal its verifier. Our AS
 * rejects `code_challenge_method != "S256"` independently
 * (`routers/oauth.py::authorize`) — two barriers for one guarantee.
 */
export async function createPkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomBase64url(VERIFIER_BYTES);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: base64url(new Uint8Array(digest)) };
}

/** Anti-CSRF state for the redirect leg. Same entropy budget as the verifier. */
export function createState(): string {
  return randomBase64url(VERIFIER_BYTES);
}

/**
 * The URL to send the browser to.
 *
 * Built against OUR `apiBaseUrl`, never against JumpCloud: the broker performs
 * the identity-provider leg server-side with a confidential client, which is
 * the whole point of the AS existing. The verifier is deliberately absent —
 * only its digest travels on a URL the browser follows.
 */
export function buildAuthorizeUrl(opts: {
  apiBaseUrl: string;
  clientId: string;
  redirectUri: string;
  state: string;
  challenge: string;
}): string {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    state: opts.state,
    code_challenge: opts.challenge,
    code_challenge_method: "S256",
  });
  return `${opts.apiBaseUrl.replace(/\/+$/, "")}/oauth/authorize?${query.toString()}`;
}

export function exchangeCode(
  transport: FormTransport,
  opts: { clientId: string; code: string; verifier: string; redirectUri: string },
): Promise<TokenResponse> {
  return transport.postForm<TokenResponse>("/oauth/token", {
    grant_type: "authorization_code",
    client_id: opts.clientId,
    code: opts.code,
    code_verifier: opts.verifier,
    redirect_uri: opts.redirectUri,
  });
}

export function refreshTokens(
  transport: FormTransport,
  opts: { clientId: string; refreshToken: string },
  options?: RequestOptions,
): Promise<TokenResponse> {
  return transport.postForm<TokenResponse>(
    "/oauth/token",
    {
      grant_type: "refresh_token",
      client_id: opts.clientId,
      refresh_token: opts.refreshToken,
    },
    options,
  );
}

/**
 * True only for the definitive refresh rejection: a 400 `invalid_grant` from
 * the token endpoint, meaning the server has no live family behind this token.
 * Everything else (a timeout, a network failure, a 5xx, a 429) says nothing
 * about whether the family still exists.
 */
export function isInvalidGrant(error: unknown): boolean {
  return error instanceof ApiError && error.status === 400 && error.oauthError === "invalid_grant";
}

/**
 * End the session server-side. Resolves even on failure.
 *
 * Logout must ALWAYS clear the local session: a 429, an offline laptop or a
 * gateway blip cannot be allowed to strand a user on a console they believe
 * they have signed out of. The server-side family revocation is the important
 * half and is retried implicitly by the token's own 12-hour ceiling; the
 * local half must be unconditional. The caller clears storage regardless.
 */
export async function revokeTokens(
  transport: FormTransport,
  opts: { clientId: string; token: string },
): Promise<void> {
  try {
    await transport.postForm("/oauth/revoke", { client_id: opts.clientId, token: opts.token });
  } catch {
    // Swallowed by design -- see the docstring. Deliberately not logged: the
    // token is in scope here and must never reach the console.
  }
}
