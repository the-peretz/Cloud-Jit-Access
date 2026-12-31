/**
 * The console's persistent session store: the refresh token plus its idle cap.
 *
 * WHY THIS EXISTS. The provider previously kept the refresh token in
 * `sessionStorage`, which is scoped to ONE TAB. Closing the tab — or merely
 * opening a second one — meant a full JumpCloud round trip even though the
 * server-side tokens were still valid for hours (access 12h, refresh family
 * 30d; see src/api/oauth/tokens.py). Live logs over three days showed 29 new
 * sessions against 22 silent refreshes, with 17 sessions never refreshing even
 * once: they died long before their first refresh was due. That is a storage
 * problem, not an expiry problem.
 *
 * WHY NOT JUST `localStorage`. Moving the token to `localStorage` unchanged
 * would hand this console a 30-DAY silent session — the refresh family's full
 * ceiling — on a surface that grants cloud admin. So the token is stored
 * WRAPPED IN AN EXPIRY STAMP and every read enforces it. The stamp is the
 * whole security property of this module: without it there is no cap.
 *
 * The cap is an IDLE timeout. `saveSession` (sign-in) and `touchSession` (user
 * activity) push the deadline out a fresh hour, so someone actively working is
 * never interrupted, while a session left alone for an hour is gone. A token
 * rotation and an API request leave the deadline where it is.
 *
 * READ-TIME ENFORCEMENT, not timer-time. `loadSession` refuses and deletes an
 * expired entry itself, so a timer that never fired (laptop asleep, tab
 * discarded, clock changed) cannot result in a stale token being adopted.
 *
 * FAIL CLOSED on anything unexpected. An unparseable entry, a missing stamp, a
 * wrong-typed field, or a legacy bare-string token from the pre-cap design is
 * DROPPED rather than honoured — a payload with no expiry is exactly the
 * uncapped session this module exists to prevent.
 *
 * Every access is wrapped in try/catch, following
 * `theme/ThemeProvider.readStoredTheme`: `localStorage` throws rather than
 * returning null when storage is disabled (Safari private browsing, some
 * enterprise policies), and in this repo's jsdom test environment
 * `window.localStorage` is `undefined` outright. An unusable store degrades to
 * "no session" — the user signs in again — and never crashes the console.
 *
 * Nothing here logs. The refresh token is in scope in every function and must
 * never reach the console, where an extension or a screen-share can read it.
 */

/**
 * The storage key. Unchanged from the `sessionStorage` era deliberately: the
 * two stores are separate namespaces, so there is no collision, and a stale
 * per-tab entry left over from the previous build is simply never read.
 */
const STORAGE_KEY = "cloud-access:rt";

/**
 * The idle deadline, under its OWN key. Activity touches rewrite only this
 * value, so a touch can never write a stale token, generation or marker back
 * over a rotation that landed in another tab. Absent in records written before
 * this key existed; `readSession` then falls back to the record's `expiresAt`.
 */
const IDLE_KEY = "cloud-access:rt-idle";

/**
 * How long a session survives without activity.
 *
 * One hour, matching the rest of the internal estate. This is a deliberate
 * CEILING, not a default to be tuned upward casually: it is the only thing
 * standing between this store and the refresh family's 30-day lifetime.
 */
export const IDLE_TIMEOUT_MS = 60 * 60 * 1000;

/** The cross-tab lock name serializing refreshes. See `withRefreshLock`. */
const LOCK_NAME = "cloud-access:refresh";

/**
 * How long one tab may hold the refresh lock.
 *
 * Must exceed the transport's 30 s request deadline (`DEFAULT_REQUEST_TIMEOUT_MS`),
 * so an ordinary timeout is classified by the request itself and this bound
 * only backstops a holder that never settles. Past it the holder gives up its
 * turn; the attempt marker it left keeps the next tab from re-presenting the
 * same token.
 */
export const LOCK_TIMEOUT_MS = 35_000;

/**
 * One stored session. `gen` names the refresh token it holds: every sign-in
 * and every committed rotation mints a new one. `attemptId` is set while a
 * refresh that presents this exact token is in flight or uncertain. The
 * marker records identity only, never a second copy of the token.
 */
export interface SessionRecord {
  token: string;
  gen: string;
  /** Epoch ms. The session is dead once `Date.now()` reaches this. */
  expiresAt: number;
  attemptId: string | null;
}

/** Names one refresh attempt: the generation it presents and its own id. */
export interface AttemptRef {
  gen: string;
  id: string;
}

interface StoredPayload {
  token: string;
  expiresAt: number;
  gen?: unknown;
  attempt?: unknown;
}

function newId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Parses a stored payload, returning null for anything that is not a valid,
 * unexpired session. The single choke point for the fail-closed rule.
 *
 * A payload with no `gen` predates generations. It is accepted (the session
 * is not lost on deploy) and given a fresh generation, which is persisted by
 * the next write. A malformed `attempt` fails closed like any other field.
 */
function parse(raw: string): SessionRecord | null {
  let candidate: unknown;
  try {
    candidate = JSON.parse(raw);
  } catch {
    // Not JSON at all — including a legacy bare `mrt_...` string, which has no
    // expiry and therefore cannot be capped.
    return null;
  }

  if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) return null;

  const { token, expiresAt, gen, attempt } = candidate as StoredPayload;
  if (typeof token !== "string" || token === "") return null;
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) return null;
  if (gen !== undefined && (typeof gen !== "string" || gen === "")) return null;
  if (attempt !== undefined && attempt !== null && (typeof attempt !== "string" || attempt === "")) return null;

  return {
    token,
    gen: typeof gen === "string" ? gen : newId(),
    expiresAt,
    attemptId: typeof attempt === "string" ? attempt : null,
  };
}

/** The idle deadline written by `touchSession`, or null if absent or malformed. */
function readIdleDeadline(): number | null {
  const raw = window.localStorage.getItem(IDLE_KEY);
  if (raw === null) return null;
  try {
    const value: unknown = JSON.parse(raw);
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  } catch {
    return null;
  }
}

/** Removes the session and its idle deadline together. */
function removeEverything(): void {
  window.localStorage.removeItem(STORAGE_KEY);
  window.localStorage.removeItem(IDLE_KEY);
}

/**
 * The stored session, or null if there is none, it has expired, or the store
 * is unusable. An invalid or expired entry is DELETED as a side effect.
 */
export function readSession(): SessionRecord | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === null) return null;

    const parsed = parse(raw);
    if (parsed === null) {
      removeEverything();
      return null;
    }
    // The touched idle deadline, when present, is the live one.
    const expiresAt = readIdleDeadline() ?? parsed.expiresAt;
    // `>=`, not `>`: a session expiring exactly now is expired.
    if (Date.now() >= expiresAt) {
      removeEverything();
      return null;
    }
    return { ...parsed, expiresAt };
  } catch {
    return null;
  }
}

/** The stored refresh token, or null. See `readSession` for the rules. */
export function loadSession(): string | null {
  return readSession()?.token ?? null;
}

/**
 * Writes a whole record and its idle deadline. THROWS on storage failure:
 * callers that must know whether the write landed (`beginAttempt`,
 * `commitAttempt`) depend on that.
 */
function writeRecord(record: SessionRecord): void {
  const payload: StoredPayload & { attempt: string | null } = {
    token: record.token,
    gen: record.gen,
    expiresAt: record.expiresAt,
    attempt: record.attemptId,
  };
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  window.localStorage.setItem(IDLE_KEY, JSON.stringify(record.expiresAt));
}

/**
 * Starts a NEW generation for `token` with a fresh idle deadline and no
 * marker. Sign-in uses this, and the generation change is what fences out any
 * refresh still in flight against the previous one.
 */
export function saveSession(token: string): void {
  try {
    writeRecord({ token, gen: newId(), expiresAt: Date.now() + IDLE_TIMEOUT_MS, attemptId: null });
  } catch {
    // Storage unavailable. The session lives on in memory for this page's
    // lifetime; the next reload signs in again.
  }
}

/**
 * Extends a LIVE session's deadline by a full idle timeout — the idle reset.
 *
 * Writes ONLY the idle key. The token, generation and marker are never
 * rewritten here, so a touch cannot erase another tab's marker or put a stale
 * token back. A no-op when there is no live session, so an expired token can
 * never be revived.
 */
export function touchSession(): void {
  if (readSession() === null) return;
  try {
    window.localStorage.setItem(IDLE_KEY, JSON.stringify(Date.now() + IDLE_TIMEOUT_MS));
  } catch {
    // Storage unavailable. Same tolerance as saveSession.
  }
}

/**
 * Records that a refresh presenting the CURRENT token is about to be sent.
 *
 * Returns the attempt id, or null when the caller must not send: the session
 * already carries a marker (a prior attempt is in flight or uncertain), or the
 * write threw.
 *
 * The read-back after the write does NOT make this atomic. Another tab can
 * write between our write and our read. It only catches the case where our own
 * marker is not the stored one, and it is a guard only on the unlocked (no
 * Web Locks) path. Under Web Locks the lock serializes the callers, and this
 * check is defence in depth.
 */
export function beginAttempt(record: SessionRecord): string | null {
  if (record.attemptId !== null) return null;
  const id = newId();
  try {
    writeRecord({ ...record, attemptId: id });
    const readBack = readSession();
    if (readBack?.gen === record.gen && readBack.attemptId === id) return id;
  } catch {
    // Storage unavailable: fall through to null.
  }
  return null;
}

/**
 * True while `attempt`'s generation is still the stored session and its marker
 * is still in place. A generation that is still current with its marker gone
 * is also owned: that rotation is the only valid token, so discarding it would
 * leave the family replaying a spent token.
 */
export function ownsAttempt(attempt: AttemptRef): boolean {
  const current = readSession();
  return current !== null
    && current.gen === attempt.gen
    && (current.attemptId === attempt.id || current.attemptId === null);
}

/**
 * Adopts the rotated token for an attempt that still owns the session, as a
 * new generation with no marker and the same idle deadline. Returns false when the attempt no longer owns
 * it (sign-in or sign-out intervened), and then writes nothing. THROWS when
 * the write itself fails.
 */
export function commitAttempt(attempt: AttemptRef, token: string): boolean {
  const current = readSession();
  if (current === null || !ownsAttempt(attempt)) return false;
  writeRecord({ token, gen: newId(), expiresAt: current.expiresAt, attemptId: null });
  return true;
}

/** Removes the stored session. Used on sign-out and on refresh failure. */
export function clearSession(): void {
  try {
    removeEverything();
  } catch {
    // Nothing to clear if the store was never reachable.
  }
  try {
    // MIGRATION SWEEP. Users signed in before this change still have a bare
    // token under the same key in sessionStorage. It is never read (that store
    // is no longer consulted), but leaving a live refresh token in a browser
    // store nothing will ever clear is not something sign-out should do.
    window.sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Same tolerance as above.
  }
}

/**
 * Runs `work` while holding a cross-tab exclusive lock.
 *
 * WHY THIS EXISTS. The refresh token is single-use, rotating and
 * replay-detected: `src/api/routers/oauth.py`'s refresh branch treats a
 * presented-but-already-revoked token as THEFT and revokes the entire session
 * family ("either by the legitimate client racing itself or by a thief, and we
 * cannot tell which"). There is NO grace window.
 *
 * Under the old per-tab `sessionStorage` each tab had its own family, so tabs
 * could not race. Now they share one token, which makes the sequential race
 * routine rather than rare: tab A rotates `mrt_1` -> `mrt_2`, then tab B —
 * which read `mrt_1` moments earlier — presents it, and the family dies. Both
 * tabs get bounced to JumpCloud, i.e. a WORSE outcome than the per-tab
 * re-login this change set out to remove. Live logs show tabs opening within
 * the same minute, so this is the common path, not a corner.
 *
 * Serializing refreshes means the second tab waits, then re-reads storage and
 * finds the token its sibling already rotated in — so it never presents a
 * spent one. Prevention is the only option: by the time the server reports
 * reuse the family is already gone, so no client-side retry can recover it.
 *
 * `navigator.locks` is unavailable on Safari < 15.4 and in non-secure
 * contexts. There the work runs unserialized, and nothing else stops two tabs
 * presenting the same token. The attempt marker that `beginAttempt` persists
 * before sending is the only guard on that path (see R7).
 */
export async function withRefreshLock<T>(
  work: () => Promise<T>,
  /** The hold bound. A parameter only so tests can use a short, real one. */
  holdTimeoutMs: number = LOCK_TIMEOUT_MS,
): Promise<T> {
  const locks = navigator?.locks;
  if (!locks?.request) return work();

  // `started` distinguishes "the lock could not be acquired" from "the work
  // itself failed". A blanket catch here conflates them and is actively
  // harmful: it would re-run `work` after its own rejection — running a
  // refresh TWICE, the exact double-presentation this lock exists to prevent,
  // and hanging forever on work that never settles.
  let started = false;
  try {
    return await locks.request(LOCK_NAME, () => {
      started = true;
      return withHoldTimeout(work, holdTimeoutMs);
    });
  } catch (error) {
    if (started) throw error; // The work's own failure (or the hold bound). Caller decides.
    // The lock itself was unavailable — never block signing in over that.
    return work();
  }
}

/**
 * Releases the lock if `work` outlives `holdTimeoutMs`.
 *
 * The abandoned work keeps running — it is a refresh already in flight, and
 * cancelling it is neither possible (no AbortController on the transport) nor
 * desirable (it may still succeed and store a fresh token). What this bounds
 * is how long OTHER tabs wait, which is the failure being prevented.
 */
async function withHoldTimeout<T>(work: () => Promise<T>, holdTimeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("refresh lock timeout")), holdTimeoutMs);
      }),
    ]);
  } finally {
    // Always cleared: a pending timer would keep the event loop (and, in
    // tests, the runner) alive past the work it was guarding.
    if (timer !== undefined) clearTimeout(timer);
  }
}
