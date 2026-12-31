import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AppConfig } from "../config/runtime";
import { ApiClient } from "../api/client";
import {
  AuthContext, type AuthContextValue, type AuthStatus, type CompleteSignInResult,
} from "./useAuth";
import { readInjectedTestToken } from "./testToken";
import { RETURN_TO_KEY, safeReturnTo } from "./returnTo";
import {
  type AttemptRef, beginAttempt, clearSession as clearStoredSession, commitAttempt, loadSession,
  ownsAttempt, readSession, saveSession, withRefreshLock,
} from "./sessionStore";
import {
  buildAuthorizeUrl, createPkcePair, createState, exchangeCode, isInvalidGrant,
  type FormTransport, refreshTokens, revokeTokens, type TokenResponse,
} from "./oauthClient";

/**
 * The refresh token lives in `sessionStore` (localStorage + a 1-hour idle
 * stamp), NOT here: a per-tab session meant a full JumpCloud bounce on every
 * tab open, which is the complaint this replaced. See sessionStore.ts for why
 * the stamp, not plain localStorage, is the design.
 *
 * The PKCE entry stays in sessionStorage and MUST NOT move. It belongs to one
 * in-flight redirect in one tab; sharing a verifier across tabs would let a
 * second tab consume the first's authorization code.
 */
const PKCE_KEY = "cloud-access:pkce";

/**
 * Refresh this many seconds BEFORE the access token expires. Large enough that
 * a slow round trip cannot land after expiry, small enough that a scheduled
 * refresh is rare against a 12h token.
 */
const REFRESH_MARGIN_SECONDS = 120;

interface PendingPkce {
  verifier: string;
  state: string;
  returnTo: string;
}

function readPending(): PendingPkce | null {
  const raw = window.sessionStorage.getItem(PKCE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PendingPkce>;
    if (!parsed.verifier || !parsed.state) return null;
    return { verifier: parsed.verifier, state: parsed.state, returnTo: parsed.returnTo ?? "/" };
  } catch {
    return null;
  }
}

/**
 * The one message for every outcome where the server could not confirm the
 * session: a timeout, a network failure, a 5xx, a refused marker, or a storage
 * failure. The stored session is kept (or quarantined), so the only way forward
 * is a fresh sign-in.
 */
const SESSION_RECOVERY_MESSAGE =
  "Your session could not be confirmed with the server, so it cannot be renewed. Sign in again to continue.";

/** What one pass of the renew path did, for the caller's state handling. */
type RenewOutcome = "renewed" | "none" | "ended" | "recovery" | "superseded";

interface AuthProviderProps {
  config: AppConfig;
  children: React.ReactNode;
  /** Injected in tests. Production passes nothing. */
  transport?: FormTransport;
}

export function AuthProvider({ config, children, transport }: AuthProviderProps) {
  /**
   * The login transport is a SECOND ApiClient, separate from the one
   * ApiProvider builds.
   *
   * It has to be: ApiProvider lives inside RequireAuth, BELOW this component,
   * so `useApi()` is unreachable from here. Giving this one
   * `getAccessToken: () => null` makes "the login handshake never sends a
   * bearer" structural rather than a convention — and `postForm` ignores the
   * supplier anyway, so the two facts agree.
   */
  const clientRef = useRef<FormTransport | null>(null);
  if (!clientRef.current) {
    clientRef.current =
      transport ?? new ApiClient({ baseUrl: config.apiBaseUrl, getAccessToken: () => null });
  }
  const client = clientRef.current;
  const clientId = config.oauth.clientId;

  const injectedToken = useMemo(() => readInjectedTestToken(config), [config]);

  const [status, setStatusState] = useState<AuthStatus>(injectedToken ? "authenticated" : "initializing");
  const [accessToken, setAccessToken] = useState<string | null>(injectedToken);
  const [error, setError] = useState<Error | null>(null);
  // Mirrors `status` for the transitions below, which must decide from the
  // CURRENT state, not the render that scheduled them.
  const statusRef = useRef<AuthStatus>(status);
  const renewTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const accessTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const accessExpiresAt = useRef(0);
  // Bumped by sign-in and sign-out. An attempt started under an older value
  // must not touch in-memory state, even if its storage commit still matches.
  const epochRef = useRef(0);
  // Whether the session behind the in-memory token was ever in storage. Where
  // storage is unusable it never is, and its absence then means nothing.
  const storedRef = useRef(false);
  // The attempt whose request is out, so a lock hold that expires can tell
  // whether the abandoned attempt still owns the session.
  const inflightRef = useRef<AttemptRef | null>(null);

  const transition = useCallback((next: AuthStatus, nextError: Error | null) => {
    statusRef.current = next;
    setStatusState(next);
    setError(nextError);
  }, []);

  const cancelTimers = useCallback(() => {
    if (renewTimer.current) clearTimeout(renewTimer.current);
    if (accessTimer.current) clearTimeout(accessTimer.current);
    renewTimer.current = null;
    accessTimer.current = null;
  }, []);

  const renewRef = useRef<() => Promise<RenewOutcome>>(async () => "none");
  const renew = useCallback(() => renewRef.current(), []);

  /**
   * Holds an access token in memory and schedules the next renewal. Storage is
   * the caller's job: this runs only AFTER the rotated pair is committed, or on
   * a commit that could not be written (see renewUnderLock).
   */
  const adoptInMemory = useCallback((tokens: TokenResponse) => {
    storedRef.current = readSession() !== null;
    setAccessToken(tokens.access_token);
    accessExpiresAt.current = Date.now() + tokens.expires_in * 1000;
    transition("authenticated", null);
    cancelTimers();
    const delaySeconds = Math.max(30, tokens.expires_in - REFRESH_MARGIN_SECONDS);
    renewTimer.current = setTimeout(() => {
      void renew();
    }, delaySeconds * 1000);
  }, [cancelTimers, renew, transition]);

  /**
   * Ends renewal without a verdict on the session. The stored session is left
   * as it is, so its marker keeps the presented token from being sent again.
   * The in-memory access token survives until its own expiry and is then
   * dropped. Only a live or booting status is overwritten: a settled error or
   * a sign-out is left alone.
   */
  const recover = useCallback((): RenewOutcome => {
    if (renewTimer.current) clearTimeout(renewTimer.current);
    renewTimer.current = null;
    if (statusRef.current === "initializing" || statusRef.current === "authenticated") {
      transition("error", new Error(SESSION_RECOVERY_MESSAGE));
    }
    if (accessTimer.current) clearTimeout(accessTimer.current);
    accessTimer.current = setTimeout(() => {
      accessTimer.current = null;
      setAccessToken(null);
    }, Math.max(0, accessExpiresAt.current - Date.now()));
    return "recovery";
  }, [transition]);

  /**
   * One renewal, run under the cross-tab lock. Each outcome is decided here
   * and nothing is left to a later read of state.
   *
   * Presenting the stored token is the only step with a server side effect, so
   * the order is fixed. Read the session. Refuse if it already carries a marker.
   * Persist this attempt's marker. Only then send. The rotated pair is
   * committed only if this attempt still owns the session.
   */
  const renewUnderLock = async (): Promise<RenewOutcome> => {
    const record = readSession();
    if (record === null) return "none";
    // A marker means an earlier attempt on this exact token never settled.
    if (record.attemptId !== null) return recover();

    const attemptId = beginAttempt(record);
    if (attemptId === null) return recover();

    const attempt: AttemptRef = { gen: record.gen, id: attemptId };
    const epoch = epochRef.current;
    inflightRef.current = attempt;
    try {
      let tokens: TokenResponse;
      try {
        tokens = await refreshTokens(client, { clientId, refreshToken: record.token });
      } catch (caught) {
        if (epoch !== epochRef.current || !ownsAttempt(attempt)) return "superseded";
        if (isInvalidGrant(caught)) {
          // The definitive verdict: the family is gone, so the session ends.
          clearStoredSession();
          cancelTimers();
          setAccessToken(null);
          transition("unauthenticated", null);
          return "ended";
        }
        // Timeout, network failure, 5xx, 429: the family may still be alive.
        return recover();
      }

      if (epoch !== epochRef.current || !ownsAttempt(attempt)) return "superseded";
      try {
        commitAttempt(attempt, tokens.refresh_token);
      } catch {
        // The server rotated, but the new token could not be stored. The old
        // record keeps its marker, so it is never presented again. The access
        // token in memory is still valid, so it stays until its expiry.
        adoptInMemory(tokens);
        return recover();
      }
      adoptInMemory(tokens);
      return "renewed";
    } finally {
      inflightRef.current = null;
    }
  };

  const renewGuarded = async (): Promise<RenewOutcome> => {
    try {
      return await withRefreshLock(renewUnderLock);
    } catch {
      // The hold bound fired, so this attempt's fate is unknown. If it has
      // since been superseded, leave the newer state alone. Otherwise its
      // marker blocks reuse and the user is offered a fresh sign-in.
      const pending = inflightRef.current;
      if (pending !== null && !ownsAttempt(pending)) return "superseded";
      return recover();
    }
  };

  renewRef.current = async () => {
    const epoch = epochRef.current;
    const outcome = await renewGuarded();
    if (statusRef.current === "authenticated" && (outcome === "none" || outcome === "superseded")) {
      const record = readSession();
      // An authenticated tab whose stored session has gone (another tab signed
      // out, or the idle cap ran out) must not keep running on timers with no
      // session behind it. Drop the in-memory token and ask for a fresh sign-in.
      if (record === null) {
        setAccessToken(null);
        recover();
      } else if (outcome === "superseded" && epochRef.current === epoch) {
        // Another tab committed a newer generation during this renew. Renew
        // from that record, the only one a fresh attempt may present. A marked
        // record is never presented, so this tab recovers instead. A sign-in
        // or sign-out in this tab already set the state, so it is left alone.
        if (record.attemptId === null) void renew();
        else recover();
      }
    }
    return outcome;
  };

  const endIfSessionGone = useCallback((): boolean => {
    // `storedRef` stays set until the next sign-in, so every caller that still
    // holds the old token, before the re-render, is told the same.
    if (!storedRef.current || readSession() !== null) return false;
    cancelTimers();
    setAccessToken(null);
    if (statusRef.current === "authenticated") transition("unauthenticated", null);
    return true;
  }, [cancelTimers, transition]);

  // Boot: restore from the stored refresh token, or show sign-in.
  useEffect(() => {
    if (injectedToken) return; // E2E bypass: no handshake at all.
    let cancelled = false;

    void (async () => {
      // A missing or idle-expired session is a clean sign-in, with no round trip.
      if (readSession() === null) {
        if (!cancelled && statusRef.current === "initializing") transition("unauthenticated", null);
        return;
      }
      const outcome = await renewRef.current();
      if (cancelled || statusRef.current !== "initializing") return;
      // "none" and "superseded" both leave boot without a verdict. Another tab
      // may have signed out (no record) or signed in (a record under a newer
      // generation). Either way this tab must not stay on "initializing".
      if (outcome === "none" || outcome === "superseded") {
        if (readSession() !== null) recover();
        else transition("unauthenticated", null);
      }
    })();

    return () => {
      cancelled = true;
      if (renewTimer.current) clearTimeout(renewTimer.current);
    };
  }, [injectedToken, transition, recover]);

  const signIn = useCallback(async () => {
    setError(null);
    const { verifier, challenge } = await createPkcePair();
    const state = createState();
    const returnTo = `${window.location.pathname}${window.location.search}`;
    // The verifier and state are written BEFORE navigating and read after we
    // come back. sessionStorage is the only store that survives the redirect;
    // the verifier never travels on a URL, only its digest does.
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier, state, returnTo }));
    window.location.assign(
      buildAuthorizeUrl({
        apiBaseUrl: config.apiBaseUrl,
        clientId,
        redirectUri: `${window.location.origin}/auth/callback`,
        state,
        challenge,
      }),
    );
  }, [config.apiBaseUrl, clientId]);

  const completeSignIn = useCallback(
    async (search: string): Promise<CompleteSignInResult> => {
      const pending = readPending();
      // Consume the PKCE entry unconditionally: a second exchange of a
      // single-use code fails anyway, and leaving a spent verifier in storage
      // would let a later attempt pick up a stale value.
      window.sessionStorage.removeItem(PKCE_KEY);
      const params = new URLSearchParams(search);
      const code = params.get("code");
      const state = params.get("state");

      const fail = (message: string): CompleteSignInResult => {
        const failure = new Error(message);
        transition("error", failure);
        return { ok: false, error: failure };
      };

      if (!pending) return fail("Sign-in could not be completed: no pending request");
      // The anti-CSRF check. Without it, an attacker can plant their OWN
      // authorization code in a victim's browser and log the victim into the
      // attacker's account.
      if (!state || state !== pending.state) return fail("Sign-in could not be verified");
      if (!code) return fail(params.get("error") ?? "Sign-in was not completed");

      try {
        const tokens = await exchangeCode(client, {
          clientId,
          code,
          verifier: pending.verifier,
          redirectUri: `${window.location.origin}/auth/callback`,
        });
        // A new generation fences any refresh still in flight against the
        // previous session, and its late result is then never adopted.
        epochRef.current += 1;
        saveSession(tokens.refresh_token);
        adoptInMemory(tokens);
        // Validated here AND again at the navigate call in CallbackPage — a
        // future producer must not be able to skip the guard. See returnTo.ts.
        const returnTo = safeReturnTo(pending.returnTo);
        if (returnTo !== "/") window.sessionStorage.setItem(RETURN_TO_KEY, returnTo);
        return { ok: true, returnTo };
      } catch (caught) {
        return fail((caught as Error).message);
      }
    },
    [client, clientId, adoptInMemory, transition],
  );

  const signOut = useCallback(async () => {
    // The refresh token when it is still live, ELSE the in-memory access
    // token. Falling back matters now that the stored token expires on an idle
    // cap the access token outlives: `loadSession` returns null past the cap,
    // and revoking nothing would leave the family alive server-side for up to
    // its 30-day ceiling while the user believes they signed out.
    // /oauth/revoke accepts either kind and revokes the whole family for both
    // (see `_resolve_revocable`, which exists for exactly this multi-tab
    // case).
    const revocable = loadSession() ?? accessToken;

    // Local teardown comes FIRST and never waits on the network or the lock:
    // a user who clicks sign out is signed out of this browser whatever a
    // stalled refresh is doing. The cleared generation fences that refresh.
    epochRef.current += 1;
    clearStoredSession();
    window.sessionStorage.removeItem(PKCE_KEY);
    cancelTimers();
    setAccessToken(null);
    transition("unauthenticated", null);

    if (revocable) {
      // Kills the whole session family server-side. revokeTokens never
      // rejects. The JumpCloud SSO session survives (it is not ours to end);
      // the next sign-in is a fast passwordless bounce.
      await revokeTokens(client, { clientId, token: revocable });
    }
  }, [client, clientId, accessToken, cancelTimers, transition]);

  const value: AuthContextValue = useMemo(
    () => ({ status, accessToken, error, signIn, signOut, completeSignIn, endIfSessionGone }),
    [status, accessToken, error, signIn, signOut, completeSignIn, endIfSessionGone],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
