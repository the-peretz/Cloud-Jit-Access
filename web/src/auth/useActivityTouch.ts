import { useEffect } from "react";
import { touchSession } from "./sessionStore";

/** What counts as the user being there. `popstate` covers back and forward; links are clicks or key presses. */
const ACTIVITY_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel", "popstate"] as const;

/** At most one storage write per this long, however many events arrive. */
export const ACTIVITY_THROTTLE_MS = 30_000;

/**
 * Resets the session's idle cap on real user activity, and on nothing else.
 *
 * It has to be an activity signal rather than a timer or API traffic: without
 * a reset the cap would be an absolute hour, and a page that polls would never
 * go idle. `touchSession` extends a live session only; it never revives an
 * expired one.
 */
export function useActivityTouch(): void {
  useEffect(() => {
    let touchedAt = 0;
    const onActivity = () => {
      const now = Date.now();
      if (Math.abs(now - touchedAt) < ACTIVITY_THROTTLE_MS) return;
      touchedAt = now;
      touchSession();
    };
    const options = { capture: true, passive: true };
    for (const type of ACTIVITY_EVENTS) window.addEventListener(type, onActivity, options);
    return () => {
      for (const type of ACTIVITY_EVENTS) window.removeEventListener(type, onActivity, options);
    };
  }, []);
}
