import { useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import { useAuth } from "./useAuth";
import { RETURN_TO_KEY, safeReturnTo } from "./returnTo";

/**
 * Handles /auth/callback. The authorization code is exchanged exactly once —
 * React 18 StrictMode double-invokes effects in development, and a second
 * exchange of a consumed code fails, so the ref guards it.
 */
export function CallbackPage() {
  const { completeSignIn, status, error } = useAuth();
  const navigate = useNavigate();
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void completeSignIn(window.location.search).then((result) => {
      const stored = window.sessionStorage.getItem(RETURN_TO_KEY);
      window.sessionStorage.removeItem(RETURN_TO_KEY);
      // Branch on the RETURNED value, never on `status` or a ref mirroring it:
      // completeSignIn's setStatus schedules a re-render as a macrotask while
      // this .then() runs as a microtask, so any state read here is stale.
      if (!result.ok) return; // leave the error surface below on screen
      // The result is the stronger source: it comes from THIS exchange, whereas
      // storage could still hold a value from an earlier attempt. Storage is
      // only a fallback so a returnTo survives a reload of the callback URL.
      // Validated again at the point of use, so a value planted in storage by
      // any future producer still cannot redirect off-origin. See returnTo.ts.
      const preferred = result.returnTo !== "/" ? result.returnTo : stored;
      navigate(safeReturnTo(preferred), { replace: true });
    });
  }, [completeSignIn, navigate]);

  if (status === "error") {
    return (
      <main className="p-8">
        <h1 className="text-lg font-semibold">Sign-in failed</h1>
        <p role="alert" className="mt-2 text-sm text-status-failed">{error?.message}</p>
      </main>
    );
  }
  return (
    <main className="p-8">
      <p role="status" aria-live="polite">Completing sign-in…</p>
    </main>
  );
}
