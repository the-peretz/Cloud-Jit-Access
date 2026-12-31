import { createContext, useContext } from "react";

export type AuthStatus = "initializing" | "authenticated" | "unauthenticated" | "error";

export interface AuthContextValue {
  status: AuthStatus;
  accessToken: string | null;
  error: Error | null;
  signIn(): Promise<void>;
  signOut(): Promise<void>;
  /**
   * Call before using `accessToken`. True when the stored session this page was
   * running on is gone (idle cap, or signed out elsewhere): the in-memory token
   * has then been dropped, must not be sent, and a new sign-in is asked for.
   */
  endIfSessionGone(): boolean;
  /**
   * Finish an authorization-code redirect, given the callback URL's query
   * string. Called only by CallbackPage. Resolves with the outcome — never
   * rejects — so the caller branches on the returned value rather than on
   * state that has not re-rendered yet.
   *
   * `email` is deliberately absent from this context: identity comes from
   * `GET /v1/me`, and the SPA never inspects a token (2026-08-14 spec
   * section 5).
   */
  completeSignIn(search: string): Promise<CompleteSignInResult>;
}

/**
 * Outcome of an authorization-code exchange.
 *
 * The result travels on the promise rather than being inferred from React state:
 * `setStatus` outside an event handler schedules the re-render as a macrotask,
 * while the caller's `.then()` runs as a microtask, so any status read there —
 * from context OR from a ref — is still the pre-exchange value.
 */
export type CompleteSignInResult =
  | { ok: true; returnTo: string }
  | { ok: false; error: Error };

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used within AuthProvider");
  return value;
}
