import type { ConsoleArea, ConsoleLevel, Me } from "../api/types";

const AREAS: ConsoleArea[] = ["api_keys", "rules", "scim_tokens", "account_sync"];

/**
 * The caller's level for a Settings area. An admin is `edit` everywhere; anyone
 * else gets what `/v1/me` reported, `none` when the field is absent (older
 * server). `undefined` (identity loading or failed) is `none`: a pending or
 * failed identity must never read as having permission.
 */
export function levelFor(me: Me | undefined, area: ConsoleArea): ConsoleLevel {
  if (!me) return "none";
  if (me.is_admin) return "edit";
  return me.permissions?.[area] ?? "none";
}

/** True for an admin or anyone holding at least one area. */
export function canSeeSettings(me: Me | undefined): boolean {
  if (!me) return false;
  return me.is_admin || AREAS.some((a) => levelFor(me, a) !== "none");
}
