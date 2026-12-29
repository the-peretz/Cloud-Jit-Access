import type { ConsoleArea, ConsoleLevel, Me, SettingsArea } from "../api/types";

/** The areas of the Settings page; the other areas are admin pages of their own. */
export const SETTINGS_AREAS: readonly SettingsArea[] = [
  "api_keys",
  "rules",
  "scim_tokens",
  "account_sync",
];

/**
 * The caller's level for an area. An admin is `edit` everywhere; anyone
 * else gets what `/v1/me` reported, `none` when the field is absent (older
 * server). `undefined` (identity loading or failed) is `none`: a pending or
 * failed identity must never read as having permission.
 */
export function levelFor(me: Me | undefined, area: ConsoleArea): ConsoleLevel {
  if (!me) return "none";
  if (me.is_admin) return "edit";
  return me.permissions?.[area] ?? "none";
}

/**
 * True when the caller may see the area: an admin, or a role holder at `read` or
 * above. Never use it to decide whether an action button renders — use `canEdit`.
 */
export function canView(me: Me | undefined, area: ConsoleArea): boolean {
  return levelFor(me, area) !== "none";
}

/** True when the caller may act in the area: an admin, or a role holder at `edit`. */
export function canEdit(me: Me | undefined, area: ConsoleArea): boolean {
  return levelFor(me, area) === "edit";
}

/** True for an admin or anyone holding at least one Settings area. */
export function canSeeSettings(me: Me | undefined): boolean {
  if (!me) return false;
  return me.is_admin || SETTINGS_AREAS.some((a) => canView(me, a));
}
