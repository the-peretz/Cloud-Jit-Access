// web/src/auth/sessionStore.test.ts
//
// The 1-hour idle cap lives here, so this is where it is proven. The provider
// tests cover the wiring; these cover the rules.
//
// `window.localStorage` is UNDEFINED in this jsdom environment (not merely
// throwing — see the probe recorded in sessionStore.ts's docstring), so every
// test installs its own double. That is not a workaround: production must
// survive the same condition (Safari private browsing, enterprise policy), and
// the "storage unavailable" tests below assert exactly that.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  IDLE_TIMEOUT_MS, LOCK_TIMEOUT_MS, beginAttempt, clearSession, commitAttempt, loadSession,
  readSession, saveSession, touchSession, withRefreshLock,
} from "./sessionStore";
import { DEFAULT_REQUEST_TIMEOUT_MS } from "../api/client";

const KEY = "cloud-access:rt";

/** A minimal in-memory Storage double. */
function installStorage(): { store: Map<string, string> } {
  const store = new Map<string, string>();
  const fake = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  };
  Object.defineProperty(window, "localStorage", { value: fake, configurable: true, writable: true });
  return { store };
}

/** Makes `localStorage` access throw, the Safari-private-browsing shape. */
function installHostileStorage() {
  Object.defineProperty(window, "localStorage", {
    get() {
      throw new Error("storage disabled");
    },
    configurable: true,
  });
}

/** Removes `localStorage` entirely, this jsdom env's actual shape. */
function installAbsentStorage() {
  Object.defineProperty(window, "localStorage", { value: undefined, configurable: true, writable: true });
}

beforeEach(() => {
  vi.useRealTimers();
});

afterEach(() => {
  // A test that installs fake timers must not leak them into the next one.
  vi.useRealTimers();
});

describe("sessionStore", () => {
  it("round-trips a token saved and immediately loaded", () => {
    installStorage();
    saveSession("mrt_abc");
    expect(loadSession()).toBe("mrt_abc");
  });

  it("stamps a future expiry one idle-timeout away", () => {
    const { store } = installStorage();
    const before = Date.now();
    saveSession("mrt_abc");
    const parsed = JSON.parse(store.get(KEY) as string) as { token: string; expiresAt: number };

    expect(parsed.token).toBe("mrt_abc");
    // The stamp is the security property: without a future expiresAt there is
    // no cap at all and this becomes a 30-day silent session.
    expect(parsed.expiresAt).toBeGreaterThanOrEqual(before + IDLE_TIMEOUT_MS);
    expect(parsed.expiresAt).toBeLessThanOrEqual(Date.now() + IDLE_TIMEOUT_MS);
  });

  it("is a ONE HOUR idle timeout, not some other window", () => {
    // Pinned deliberately. This is the number the user asked for; a silent
    // drift to 12h or 30d would be a security regression that no other test
    // in this file would catch.
    expect(IDLE_TIMEOUT_MS).toBe(60 * 60 * 1000);
  });

  it("drops a token whose expiry has passed and returns null", () => {
    const { store } = installStorage();
    store.set(KEY, JSON.stringify({ token: "mrt_stale", expiresAt: Date.now() - 1 }));

    expect(loadSession()).toBeNull();
    // Dropped, not merely ignored: a rejected token must not linger for a
    // later read to pick up.
    expect(store.has(KEY)).toBe(false);
  });

  it("drops a token that expires exactly now (boundary, not off-by-one)", () => {
    const { store } = installStorage();
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now);
    store.set(KEY, JSON.stringify({ token: "mrt_edge", expiresAt: now }));

    expect(loadSession()).toBeNull();
    vi.restoreAllMocks();
  });

  it("touch extends the expiry of a live session", () => {
    const { store } = installStorage();
    const now = Date.now();
    store.set(KEY, JSON.stringify({ token: "mrt_live", expiresAt: now + 1000 }));

    touchSession();

    // The token is untouched: a touch writes only the idle deadline.
    const parsed = JSON.parse(store.get(KEY) as string) as { token: string; expiresAt: number };
    expect(parsed.token).toBe("mrt_live");
    expect(parsed.expiresAt).toBe(now + 1000);
    // The idle reset: activity pushes the live deadline out a fresh hour.
    expect(readSession()?.expiresAt).toBeGreaterThan(now + IDLE_TIMEOUT_MS - 1000);
  });

  it("touch does NOT resurrect an already-expired session", () => {
    const { store } = installStorage();
    store.set(KEY, JSON.stringify({ token: "mrt_stale", expiresAt: Date.now() - 1 }));

    touchSession();

    // Touching a dead session must not extend it — otherwise a background
    // timer firing after the cap would keep a session alive forever, which is
    // precisely the failure the cap exists to prevent.
    expect(store.has(KEY)).toBe(false);
    expect(loadSession()).toBeNull();
  });

  it("clear removes the token", () => {
    const { store } = installStorage();
    saveSession("mrt_abc");
    clearSession();
    expect(store.has(KEY)).toBe(false);
    expect(loadSession()).toBeNull();
  });

  describe("malformed payloads are rejected, never adopted", () => {
    // A legacy bare-string entry from the pre-cap sessionStorage design is the
    // realistic case: it has NO expiry, so honouring it would mean an
    // uncapped session. Every unparseable shape must fail closed.
    const cases: Array<[string, string]> = [
      ["a legacy bare token string", "mrt_legacy_bare"],
      ["invalid JSON", "{not json"],
      ["a JSON array", "[]"],
      ["null", "null"],
      ["an object with no expiresAt", JSON.stringify({ token: "mrt_abc" })],
      ["an object with no token", JSON.stringify({ expiresAt: Date.now() + 60_000 })],
      ["a non-numeric expiresAt", JSON.stringify({ token: "mrt_abc", expiresAt: "later" })],
      ["a non-string token", JSON.stringify({ token: 42, expiresAt: Date.now() + 60_000 })],
      ["an empty-string token", JSON.stringify({ token: "", expiresAt: Date.now() + 60_000 })],
    ];

    it.each(cases)("rejects and clears %s", (_label, raw) => {
      const { store } = installStorage();
      store.set(KEY, raw);

      expect(loadSession()).toBeNull();
      expect(store.has(KEY)).toBe(false);
    });
  });

  it("returns null when nothing is stored", () => {
    installStorage();
    expect(loadSession()).toBeNull();
  });

  describe("storage unavailable", () => {
    it("loads as null instead of throwing when localStorage throws", () => {
      installHostileStorage();
      // Same doctrine as ThemeProvider.readStoredTheme: unreadable storage is
      // not worth crashing the console over. The user just signs in again.
      expect(() => loadSession()).not.toThrow();
      expect(loadSession()).toBeNull();
    });

    it("loads as null instead of throwing when localStorage is absent", () => {
      installAbsentStorage();
      expect(() => loadSession()).not.toThrow();
      expect(loadSession()).toBeNull();
    });

    it("save, touch and clear are no-ops rather than throws", () => {
      installHostileStorage();
      expect(() => saveSession("mrt_abc")).not.toThrow();
      expect(() => touchSession()).not.toThrow();
      expect(() => clearSession()).not.toThrow();
    });
  });
});

describe("withRefreshLock", () => {
  /** A minimal Web Locks double that actually serializes. */
  function installLocks(): void {
    let chain: Promise<unknown> = Promise.resolve();
    Object.defineProperty(navigator, "locks", {
      value: {
        request: (_name: string, work: () => Promise<unknown>) => {
          const run = chain.then(() => work());
          // Keep the chain alive even if one holder rejects.
          chain = run.catch(() => undefined);
          return run;
        },
      },
      configurable: true,
      writable: true,
    });
  }

  function removeLocks() {
    Object.defineProperty(navigator, "locks", { value: undefined, configurable: true, writable: true });
  }

  it("serializes concurrent holders instead of interleaving them", async () => {
    installStorage();
    installLocks();
    const order: string[] = [];

    const holder = (id: string) => async () => {
      order.push(`${id}:start`);
      await new Promise((r) => setTimeout(r, 5));
      order.push(`${id}:end`);
    };

    await Promise.all([withRefreshLock(holder("a")), withRefreshLock(holder("b"))]);

    // The whole point: one holder finishes before the next begins. Interleaved
    // starts would mean two tabs presenting the same single-use refresh token,
    // which the server reads as replay and answers by killing the family.
    expect(order).toEqual(["a:start", "a:end", "b:start", "b:end"]);
  });

  it("lets the waiter observe what the first holder stored", async () => {
    installStorage();
    installLocks();
    saveSession("mrt_1");

    // Models the real rotation: the first holder swaps the token, the second
    // must then read the NEW one rather than the value it saw before waiting.
    const seen: Array<string | null> = [];
    await Promise.all([
      withRefreshLock(async () => {
        seen.push(loadSession());
        saveSession("mrt_2");
      }),
      withRefreshLock(async () => {
        seen.push(loadSession());
      }),
    ]);

    expect(seen).toEqual(["mrt_1", "mrt_2"]);
  });

  it("releases the lock when a holder hangs, instead of stranding other tabs", async () => {
    installStorage();
    // A PASS-THROUGH double, not the serializing one: `installLocks` chains
    // each request onto a shared promise, and this test's holder never
    // settles, so that chain would deadlock the follow-up call below. What is
    // under test here is the hold bound itself.
    Object.defineProperty(navigator, "locks", {
      value: { request: (_n: string, work: () => Promise<unknown>) => work() },
      configurable: true,
      writable: true,
    });

    // A refresh that never settles: ApiClient.postForm has no timeout and no
    // AbortController, so without the hold bound this would keep the lock
    // forever and every other tab would sit at "initializing". A short REAL
    // bound is used rather than a fake clock: the module binds `setTimeout` at
    // import time, so a clock installed afterwards never drives it.
    await expect(
      withRefreshLock(() => new Promise<string>(() => {}), 20),
    ).rejects.toThrow("refresh lock timeout");

    // The next tab's turn proceeds — the point of bounding the hold.
    await expect(withRefreshLock(async () => "next tab", 1000)).resolves.toBe("next tab");
  });

  it("does not time out work that completes inside the bound", async () => {
    installStorage();
    installLocks();
    // A merely slow network must still complete under the lock, staying
    // serialized rather than being abandoned.
    await expect(withRefreshLock(async () => {
      await new Promise((r) => setTimeout(r, 5));
      return "done";
    }, 1000)).resolves.toBe("done");
  });

  it("does NOT re-run the work when the work itself rejects", async () => {
    installStorage();
    installLocks();
    let runs = 0;
    const work = async () => {
      runs += 1;
      throw new Error("refresh failed");
    };

    await expect(withRefreshLock(work, 1000)).rejects.toThrow("refresh failed");
    // Exactly once. Re-running would present the same single-use refresh token
    // a second time — the double-presentation this lock exists to prevent —
    // and would hang forever on work that never settles.
    expect(runs).toBe(1);
  });

  it("still runs the work when the Web Locks API is unavailable", async () => {
    installStorage();
    removeLocks();
    // Safari < 15.4 and non-secure contexts. Unserialized is today's
    // behaviour; refusing to run would break sign-in outright.
    await expect(withRefreshLock(async () => "ran")).resolves.toBe("ran");
  });

  it("falls back to running the work when the lock request rejects", async () => {
    installStorage();
    Object.defineProperty(navigator, "locks", {
      value: { request: () => Promise.reject(new Error("denied")) },
      configurable: true,
      writable: true,
    });
    await expect(withRefreshLock(async () => "ran")).resolves.toBe("ran");
  });

  it("propagates the work's own rejection rather than swallowing it", async () => {
    installStorage();
    installLocks();
    // The caller's catch is what settles auth status; swallowing here would
    // strand the provider on "initializing".
    await expect(withRefreshLock(async () => {
      throw new Error("refresh failed");
    })).rejects.toThrow("refresh failed");
  });
});

describe("attempt markers and generations", () => {
  // Exercises the primitives AuthProvider builds the fence from. A marker is
  // written under the lock BEFORE the request is sent; a commit is accepted
  // only while the same generation still carries that marker.
  it("exposes the lock hold bound at 35 s, above the 30 s transport deadline", () => {
    expect(LOCK_TIMEOUT_MS).toBe(35_000);
    expect(LOCK_TIMEOUT_MS).toBeGreaterThan(DEFAULT_REQUEST_TIMEOUT_MS);
  });

  it("persists a marker for the stored generation and refuses a second attempt on it", () => {
    const { store } = installStorage();
    saveSession("mrt_1");
    const first = readSession()!;

    const attemptId = beginAttempt(first);
    expect(attemptId).toEqual(expect.any(String));
    expect(readSession()).toMatchObject({ token: "mrt_1", gen: first.gen, attemptId });
    // The marker carries identity only: the raw token appears once, not twice.
    expect(store.get(KEY)).not.toMatch(/mrt_1[\s\S]*mrt_1/);

    // A waiting tab reading the same generation must not send the token again.
    expect(beginAttempt(readSession()!)).toBeNull();
  });

  it("refuses to begin an attempt when the marker cannot be persisted", () => {
    const { store } = installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const realSetItem = window.localStorage.setItem;
    window.localStorage.setItem = () => {
      throw new Error("quota exceeded");
    };
    try {
      expect(beginAttempt(record)).toBeNull();
    } finally {
      window.localStorage.setItem = realSetItem;
    }
    expect(JSON.parse(store.get(KEY)!).attempt).toBeNull();
  });

  it("commits a successful rotation into a new generation and clears the marker", () => {
    installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;

    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);

    const after = readSession()!;
    expect(after.token).toBe("mrt_2");
    expect(after.attemptId).toBeNull();
    expect(after.gen).not.toBe(record.gen);
  });

  it("leaves the idle deadline where it was when it commits a rotation", () => {
    installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;

    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 30 * 60 * 1000);
    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);
    vi.useRealTimers();

    expect(readSession()!.expiresAt).toBe(record.expiresAt);
  });

  it("refuses a commit once a newer sign-in has replaced the generation", () => {
    const { store } = installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;

    saveSession("mrt_fresh_sign_in");

    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_late")).toBe(false);
    expect(JSON.parse(store.get(KEY)!).token).toBe("mrt_fresh_sign_in");
  });

  it("refuses a commit after sign-out removed the session", () => {
    const { store } = installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;

    clearSession();

    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_late")).toBe(false);
    expect(store.has(KEY)).toBe(false);
  });

  it("keeps a live marker and generation across an idle touch", () => {
    installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;

    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 30 * 60 * 1000);
    touchSession();
    vi.useRealTimers();

    const touched = readSession()!;
    expect(touched).toMatchObject({ token: "mrt_1", gen: record.gen, attemptId });
    expect(touched.expiresAt).toBeGreaterThan(record.expiresAt);
    // The owning attempt still commits after the touch.
    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);
  });

  it("accepts a legacy record with no generation and gives it one when a marker is written", () => {
    const { store } = installStorage();
    store.set(KEY, JSON.stringify({ token: "mrt_legacy", expiresAt: Date.now() + 60_000 }));

    const record = readSession()!;
    expect(record.token).toBe("mrt_legacy");
    expect(record.gen).toEqual(expect.any(String));

    const attemptId = beginAttempt(record);
    expect(attemptId).not.toBeNull();
    expect(readSession()!.gen).toBe(record.gen);
  });

  it("rejects a payload whose attempt marker is malformed", () => {
    const { store } = installStorage();
    store.set(KEY, JSON.stringify({ token: "mrt_1", expiresAt: Date.now() + 60_000, attempt: 7 }));
    expect(readSession()).toBeNull();
    expect(store.has(KEY)).toBe(false);
  });
});

describe("idle touches never rewrite the session record", () => {
  it("(a) a touch between a marker write and its commit keeps the marker, token and generation", () => {
    installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;
    const markedRaw = window.localStorage.getItem(KEY);

    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 60_000);
    touchSession();
    vi.useRealTimers();

    // The touch changed nothing but the idle deadline: the record bytes are untouched.
    expect(window.localStorage.getItem(KEY)).toBe(markedRaw);
    expect(readSession()).toMatchObject({ token: "mrt_1", gen: record.gen, attemptId });
    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);
    expect(readSession()).toMatchObject({ token: "mrt_2", attemptId: null });
  });

  it("(b) a touch can never write a previously read token back over a committed rotation", () => {
    installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;
    // A touch in this tab that read the record before the rotation below.
    const staleRead = readSession()!;
    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);
    const committedRaw = window.localStorage.getItem(KEY);

    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 60_000);
    touchSession();
    vi.useRealTimers();

    expect(staleRead.token).toBe("mrt_1");
    expect(window.localStorage.getItem(KEY)).toBe(committedRaw);
    expect(readSession()?.token).toBe("mrt_2");
  });

  it("(c) the one-hour idle ceiling still expires a session that was only touched", () => {
    installStorage();
    saveSession("mrt_1");
    vi.useFakeTimers();
    const start = Date.now();
    vi.setSystemTime(start + IDLE_TIMEOUT_MS / 2);
    touchSession();
    vi.setSystemTime(start + IDLE_TIMEOUT_MS / 2 + IDLE_TIMEOUT_MS - 1000);
    expect(loadSession()).toBe("mrt_1");
    vi.setSystemTime(start + IDLE_TIMEOUT_MS / 2 + IDLE_TIMEOUT_MS + 1);
    expect(loadSession()).toBeNull();
    vi.useRealTimers();
  });

  it("a commit is still owned when the marker was removed under the same generation", () => {
    const { store } = installStorage();
    saveSession("mrt_1");
    const record = readSession()!;
    const attemptId = beginAttempt(record)!;
    // An overwrite that drops the marker but keeps the generation is treated as
    // still owned, so the only valid rotation is adopted rather than discarded.
    const current = JSON.parse(store.get(KEY)!);
    store.set(KEY, JSON.stringify({ ...current, attempt: null }));

    expect(commitAttempt({ gen: record.gen, id: attemptId }, "mrt_2")).toBe(true);
    expect(readSession()?.token).toBe("mrt_2");
  });
});
