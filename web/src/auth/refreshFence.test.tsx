// Cross-tab refresh fencing (F6). Two AuthProvider instances stand in for two
// tabs: they share one localStorage double and one Web Locks double, and each
// has its own transport so every presentation of a refresh token is visible.
//
// The Web Locks double really serializes: a queued request starts only after
// the previous callback settles, and a rejected callback releases the lock.
// Time is driven by fake timers over setTimeout/clearTimeout only, so the 30 s
// transport deadline and the 35 s hold bound are advanced, never slept.

import { act, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "./AuthProvider";
import { useAuth, type AuthContextValue } from "./useAuth";
import { readSession, saveSession, touchSession } from "./sessionStore";
import type { AppConfig } from "../config/runtime";
import type { FormTransport } from "./oauthClient";
import { ApiError } from "../api/ApiError";

const CONFIG: AppConfig = {
  apiBaseUrl: "https://api.test",
  oauth: { clientId: "spa-console" },
  environment: "test",
  allowTestTokenInjection: false,
};

const REFRESH_KEY = "cloud-access:rt";
const PKCE_KEY = "cloud-access:pkce";
const ORIGINAL = "rt-original";
const RECOVERY = /Sign in again to continue/;

function installLocalStorage(): Map<string, string> {
  const store = new Map<string, string>();
  Object.defineProperty(window, "localStorage", {
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
      clear: () => store.clear(),
    },
    configurable: true,
    writable: true,
  });
  return store;
}

/** Serializing Web Locks double: queues, and releases on callback rejection. */
function installSerializingLocks(): void {
  let chain: Promise<unknown> = Promise.resolve();
  Object.defineProperty(navigator, "locks", {
    value: {
      request: (_name: string, work: () => Promise<unknown>) => {
        const run = chain.then(() => work());
        chain = run.catch(() => undefined);
        return run;
      },
    },
    configurable: true,
    writable: true,
  });
}

function removeLocks(): void {
  Object.defineProperty(navigator, "locks", { value: undefined, configurable: true, writable: true });
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function tokenResponse(overrides: Partial<{
  access_token: string; refresh_token: string; token_type: string; expires_in: number;
}> = {}) {
  return {
    access_token: "ACCESS-SENTINEL",
    refresh_token: "REFRESH-SENTINEL",
    token_type: "Bearer",
    expires_in: 3600,
    ...overrides,
  };
}

interface RecordedCall {
  path: string;
  fields: Record<string, string>;
}

type RecordingTransport = FormTransport & { calls: RecordedCall[] };

/** A transport double that records every call. */
function transportWith(
  onCall: (path: string, fields: Record<string, string>) => unknown,
): RecordingTransport {
  const calls: RecordedCall[] = [];
  return {
    calls,
    postForm: vi.fn(async (path: string, fields: Record<string, string>) => {
      calls.push({ path, fields });
      return onCall(path, fields);
    }) as unknown as FormTransport["postForm"],
  };
}

/** Presentations of a refresh token on the refresh grant, across every tab. */
function presentations(transports: RecordingTransport[], token: string): number {
  return transports.reduce(
    (sum, t) => sum + t.calls.filter((c) => c.fields.grant_type === "refresh_token" && c.fields.refresh_token === token).length,
    0,
  );
}

interface Tab {
  api: { current: AuthContextValue | null };
  unmount: () => void;
}

function renderTab(transport: FormTransport): Tab {
  const api: { current: AuthContextValue | null } = { current: null };
  function Capture() {
    api.current = useAuth();
    return <span data-testid="status">{api.current.status}</span>;
  }
  const { unmount } = render(
    <AuthProvider config={CONFIG} transport={transport}>
      <Capture />
    </AuthProvider>,
  );
  return { api, unmount };
}

/** Lets pending promise continuations and React updates run under fake timers. */
async function settle(): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
}

async function advance(ms: number): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

function seedStoredSession(token: string): void {
  window.localStorage.setItem(
    REFRESH_KEY,
    JSON.stringify({ token, expiresAt: Date.now() + 60 * 60 * 1000 }),
  );
}

function storedToken(): string | null {
  const raw = window.localStorage.getItem(REFRESH_KEY);
  return raw === null ? null : (JSON.parse(raw) as { token: string }).token;
}

function oauthFailure(status: number, oauthError: string): ApiError {
  return new ApiError({
    code: `http_${status}`,
    message: oauthError,
    requestId: null,
    status,
    oauthError,
  });
}

const timeoutFailure = () =>
  new ApiError({ code: "request_timeout", message: "timed out", requestId: null, status: 0 });

const unhandled = vi.fn();
const onUnhandled = (reason: unknown) => unhandled(reason);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  installLocalStorage();
  window.sessionStorage.clear();
  installSerializingLocks();
  unhandled.mockClear();
  process.on("unhandledRejection", onUnhandled);
});

afterEach(() => {
  process.off("unhandledRejection", onUnhandled);
  vi.useRealTimers();
  removeLocks();
  vi.restoreAllMocks();
});

describe("refresh fencing across tabs", () => {
  it("never presents the original token twice when a held refresh overruns and a waiting tab queues behind it", async () => {
    seedStoredSession(ORIGINAL);
    const pendingA = deferred<unknown>();
    const transportA = transportWith((_path, fields) => {
      if (fields.grant_type === "refresh_token") return pendingA.promise;
      throw new Error("unexpected");
    });
    const transportB = transportWith(() => new Promise(() => {}));

    const tabA = renderTab(transportA);
    await settle();
    const tabB = renderTab(transportB);
    await settle();

    // A holds the lock with the request in flight; B waits behind it.
    expect(presentations([transportA, transportB], ORIGINAL)).toBe(1);

    // A's hold bound (35 s) releases the lock while A's request is still out.
    await advance(35_000);
    await settle();

    expect(tabA.api.current?.status).toBe("error");
    expect(tabB.api.current?.status).toBe("error");
    expect(tabB.api.current?.error?.message).toMatch(RECOVERY);
    expect(presentations([transportA, transportB], ORIGINAL)).toBe(1);

    // A's request finally fails. It must not spawn a retry or a second send.
    pendingA.reject(timeoutFailure());
    await settle();
    expect(presentations([transportA, transportB], ORIGINAL)).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("adopts a late success from the overrunning attempt, because its server rotation is now the only valid token", async () => {
    seedStoredSession(ORIGINAL);
    const pendingA = deferred<unknown>();
    const transportA = transportWith(() => pendingA.promise);
    const transportB = transportWith(() => new Promise(() => {}));

    renderTab(transportA);
    await settle();
    const tabB = renderTab(transportB);
    await settle();
    await advance(35_000);
    await settle();

    pendingA.resolve(tokenResponse({ refresh_token: "rt-late" }));
    await settle();

    expect(storedToken()).toBe("rt-late");
    expect(readSession()?.attemptId).toBeNull();
    expect(tabB.api.current?.status).toBe("error");
    expect(presentations([transportA, transportB], ORIGINAL)).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("keeps the session and shows recovery when a boot refresh rejects with request_timeout", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith(() => Promise.reject(timeoutFailure()));

    const tab = renderTab(transport);
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.error?.message).toMatch(RECOVERY);
    // Nothing is cleared: the store still holds the attempted generation,
    // quarantined by its marker, so no later boot can send ORIGINAL again.
    expect(storedToken()).toBe(ORIGINAL);
    expect(readSession()?.attemptId).not.toBeNull();
    expect(transport.calls).toHaveLength(1);
    expect(transport.calls.some((c) => c.path === "/oauth/revoke")).toBe(false);
  });

  it.each([
    ["a network TypeError", () => Promise.reject(new TypeError("Failed to fetch"))],
    ["a 503", () => Promise.reject(new ApiError({ code: "http_503", message: "down", requestId: null, status: 503 }))],
    ["a 429 temporarily_unavailable", () => Promise.reject(oauthFailure(429, "temporarily_unavailable"))],
  ])("treats %s as non-definitive: session kept, recovery shown", async (_label, reject) => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith(reject);

    const tab = renderTab(transport);
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(storedToken()).toBe(ORIGINAL);
    expect(readSession()?.attemptId).not.toBeNull();
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("ends the unchanged session on a definitive invalid_grant", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith(() => Promise.reject(oauthFailure(400, "invalid_grant")));

    const tab = renderTab(transport);
    await settle();

    expect(tab.api.current?.status).toBe("unauthenticated");
    expect(window.localStorage.getItem(REFRESH_KEY)).toBeNull();
  });

  it("settles boot to a handled recovery state when the lock hold bound fires, not an unhandled rejection", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith(() => new Promise(() => {}));

    const tab = renderTab(transport);
    await settle();
    expect(tab.api.current?.status).toBe("initializing");

    await advance(35_000);
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.error?.message).toMatch(RECOVERY);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("settles a scheduled renew to a handled recovery state when its lock hold bound fires", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith((_path, fields) => {
      if (fields.refresh_token === ORIGINAL) return tokenResponse({ refresh_token: "rt-2", expires_in: 3600 });
      return new Promise(() => {});
    });

    const tab = renderTab(transport);
    await settle();
    expect(tab.api.current?.status).toBe("authenticated");

    // Scheduled renew fires at expires_in minus the 120 s margin.
    await advance(3480 * 1000);
    await advance(35_000);
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.error?.message).toMatch(RECOVERY);
    expect(storedToken()).toBe("rt-2");
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("does not adopt a late success after sign-out", async () => {
    seedStoredSession(ORIGINAL);
    const pending = deferred<unknown>();
    const transport = transportWith((path, fields) => {
      if (path === "/oauth/revoke") return Promise.resolve({});
      if (fields.grant_type === "refresh_token") return pending.promise;
      throw new Error("unexpected");
    });

    const tab = renderTab(transport);
    await settle();
    await act(async () => {
      await tab.api.current!.signOut();
    });
    expect(tab.api.current?.status).toBe("unauthenticated");

    pending.resolve(tokenResponse({ refresh_token: "rt-late" }));
    await settle();

    expect(tab.api.current?.status).toBe("unauthenticated");
    expect(tab.api.current?.accessToken).toBeNull();
    expect(window.localStorage.getItem(REFRESH_KEY)).toBeNull();
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("does not adopt a late success after a newer sign-in", async () => {
    seedStoredSession(ORIGINAL);
    window.sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier: "v", state: "s", returnTo: "/" }));
    const pending = deferred<unknown>();
    const transport = transportWith((_path, fields) => {
      if (fields.grant_type === "refresh_token") return pending.promise;
      if (fields.grant_type === "authorization_code") {
        return tokenResponse({ access_token: "ACCESS-SIGNIN", refresh_token: "rt-signin" });
      }
      throw new Error("unexpected");
    });

    const tab = renderTab(transport);
    await settle();
    await act(async () => {
      await tab.api.current!.completeSignIn("?code=abc&state=s");
    });
    expect(tab.api.current?.accessToken).toBe("ACCESS-SIGNIN");

    pending.resolve(tokenResponse({ access_token: "ACCESS-STALE", refresh_token: "rt-late" }));
    await settle();

    expect(storedToken()).toBe("rt-signin");
    expect(tab.api.current?.accessToken).toBe("ACCESS-SIGNIN");
    expect(presentations([transport], ORIGINAL)).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("keeps the marker and the rotated token through a concurrent idle touch", async () => {
    seedStoredSession(ORIGINAL);
    const pending = deferred<unknown>();
    const transport = transportWith(() => pending.promise);

    renderTab(transport);
    await settle();

    // The activity handler in ApiProvider touches the session mid-refresh.
    touchSession();
    expect(readSession()).toMatchObject({ token: ORIGINAL });
    expect(readSession()?.attemptId).not.toBeNull();

    pending.resolve(tokenResponse({ refresh_token: "rt-2" }));
    await settle();

    expect(storedToken()).toBe("rt-2");
    expect(readSession()?.attemptId).toBeNull();
  });

  it("leaves boot initializing for unauthenticated when another tab clears the session mid-refresh", async () => {
    seedStoredSession(ORIGINAL);
    const pending = deferred<unknown>();
    const tab = renderTab(transportWith(() => pending.promise));
    await settle();
    expect(tab.api.current?.status).toBe("initializing");

    // Another tab signs out while this tab's boot refresh is out.
    window.localStorage.removeItem(REFRESH_KEY);
    pending.resolve(tokenResponse({ refresh_token: "rt-late" }));
    await settle();

    expect(tab.api.current?.status).toBe("unauthenticated");
    expect(window.localStorage.getItem(REFRESH_KEY)).toBeNull();
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("leaves boot initializing for a handled error when another tab signs in mid-refresh", async () => {
    seedStoredSession(ORIGINAL);
    const pending = deferred<unknown>();
    const tab = renderTab(transportWith(() => pending.promise));
    await settle();

    // Another tab completes a sign-in, installing a newer generation.
    saveSession("rt-other-tab");
    pending.resolve(tokenResponse({ refresh_token: "rt-late" }));
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.error?.message).toMatch(RECOVERY);
    expect(storedToken()).toBe("rt-other-tab");
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("drops an authenticated tab to recovery when a scheduled renew finds the session gone", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith((_path, fields) => {
      if (fields.refresh_token === ORIGINAL) return tokenResponse({ refresh_token: "rt-2", expires_in: 3600 });
      return new Promise(() => {});
    });

    const tab = renderTab(transport);
    await settle();
    expect(tab.api.current?.status).toBe("authenticated");

    // Another tab signs out, or the idle cap runs out, before the scheduled renew.
    window.localStorage.removeItem(REFRESH_KEY);
    await advance(3480 * 1000);
    await settle();

    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.accessToken).toBeNull();
    expect(transport.calls.filter((c) => c.fields.refresh_token === "rt-2")).toHaveLength(0);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("re-arms from the newer generation when another tab signs in during a scheduled renew, never re-sending the old token", async () => {
    seedStoredSession(ORIGINAL);
    const scheduled = deferred<unknown>();
    const transport = transportWith((_path, fields) => {
      if (fields.refresh_token === ORIGINAL) {
        return tokenResponse({ access_token: "ACCESS-2", refresh_token: "rt-2", expires_in: 3600 });
      }
      if (fields.refresh_token === "rt-2") return scheduled.promise;
      if (fields.refresh_token === "rt-other") {
        return tokenResponse({ access_token: "ACCESS-OTHER", refresh_token: "rt-new", expires_in: 3600 });
      }
      if (fields.refresh_token === "rt-new") return new Promise(() => {});
      throw new Error(`unexpected token ${fields.refresh_token}`);
    });

    const tab = renderTab(transport);
    await settle();
    expect(tab.api.current?.accessToken).toBe("ACCESS-2");

    // The scheduled renew presents rt-2 and waits.
    await advance(3480 * 1000);
    await settle();
    expect(presentations([transport], "rt-2")).toBe(1);

    // Another tab commits a newer generation while that renew is out.
    saveSession("rt-other");
    scheduled.resolve(tokenResponse({ access_token: "ACCESS-LATE", refresh_token: "rt-late" }));
    await settle();

    expect(tab.api.current?.status).toBe("authenticated");
    expect(tab.api.current?.accessToken).toBe("ACCESS-OTHER");
    expect(storedToken()).toBe("rt-new");
    expect(presentations([transport], "rt-2")).toBe(1);
    expect(presentations([transport], "rt-other")).toBe(1);

    // The timers are re-armed on the new token: the next scheduled renew presents it.
    await advance(3480 * 1000);
    await settle();
    expect(presentations([transport], "rt-new")).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("never sends the token when the attempt marker cannot be persisted", async () => {
    seedStoredSession(ORIGINAL);
    const realSetItem = window.localStorage.setItem.bind(window.localStorage);
    window.localStorage.setItem = () => {
      throw new Error("quota exceeded");
    };
    const transport = transportWith(() => tokenResponse());

    const tab = renderTab(transport);
    await settle();
    window.localStorage.setItem = realSetItem;

    expect(transport.calls.filter((c) => c.fields.grant_type === "refresh_token")).toHaveLength(0);
    expect(tab.api.current?.status).toBe("error");
    expect(tab.api.current?.error?.message).toMatch(RECOVERY);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("still fences without Web Locks: the persisted marker stops a second tab from sending the same token", async () => {
    removeLocks();
    seedStoredSession(ORIGINAL);
    const pending = deferred<unknown>();
    const transportA = transportWith(() => pending.promise);
    const transportB = transportWith(() => new Promise(() => {}));

    renderTab(transportA);
    await settle();
    const tabB = renderTab(transportB);
    await settle();

    expect(presentations([transportA, transportB], ORIGINAL)).toBe(1);
    expect(tabB.api.current?.status).toBe("error");
    expect(tabB.api.current?.error?.message).toMatch(RECOVERY);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("rotates through two consecutive successful generations, presenting each replacement once", async () => {
    seedStoredSession(ORIGINAL);
    const transport = transportWith((_path, fields) => {
      if (fields.refresh_token === ORIGINAL) {
        return tokenResponse({ access_token: "ACCESS-2", refresh_token: "rt-2", expires_in: 3600 });
      }
      if (fields.refresh_token === "rt-2") {
        return tokenResponse({ access_token: "ACCESS-3", refresh_token: "rt-3", expires_in: 3600 });
      }
      throw new Error(`unexpected token ${fields.refresh_token}`);
    });

    const tab = renderTab(transport);
    await settle();
    expect(tab.api.current?.accessToken).toBe("ACCESS-2");

    await advance(3480 * 1000);
    await settle();

    expect(tab.api.current?.status).toBe("authenticated");
    expect(tab.api.current?.accessToken).toBe("ACCESS-3");
    expect(storedToken()).toBe("rt-3");
    expect(readSession()?.attemptId).toBeNull();
    expect(presentations([transport], ORIGINAL)).toBe(1);
    expect(presentations([transport], "rt-2")).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });
});
