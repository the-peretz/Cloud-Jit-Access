// web/src/components/settings/ruleDraft.ts
//
// Task 10 — the `DraftRule` shape shared between `RulesSection` (which owns
// the draft state) and `RuleDialog` (which produces/edits one row of it).
// Extracted into its own module rather than defined in `RulesSection.tsx` and
// imported by `RuleDialog.tsx`: `RulesSection` imports `RuleDialog`, so a
// `RuleDialog -> RulesSection` import for the type alone would be a circular
// module dependency.
import type { GitHubCatalogTeam, Rule } from "../../api/types";

/**
 * `Rule` widened for the DRAFT only: `rule_id` may be `null` for a row added
 * in this session but not yet saved (the server has not assigned one), and
 * `draftKey` is a STABLE local identity that survives across that null id.
 *
 * `draftKey`, NOT `rule_id`, is what row identity (React `key`, the
 * find-to-replace in `RulesSection.upsertRule`, and the delete lookup) is
 * keyed on. Using `rule_id` for any of those would break the moment two
 * draft rows share the same `null` — every brand-new, unsaved row does — so
 * editing a just-added rule would find `rule_id === null` on the FIRST such
 * row (usually itself, coincidentally) or fail to find itself at all once a
 * second new row exists, either APPENDING a duplicate instead of replacing,
 * or silently editing the wrong row. `draftKey` is seeded from the real
 * `rule_id` for a loaded row (stable across reorders and edits) and from a
 * monotonic counter for a freshly added one.
 */
export type DraftRule = Omit<Rule, "rule_id"> & { rule_id: string | null; draftKey: string };

let nextDraftKeySeq = 0;

/** A fresh, unique local key for a brand-new draft row (`rule_id` is not yet assigned). */
export function nextDraftKey(): string {
  nextDraftKeySeq += 1;
  return `draft-${nextDraftKeySeq}`;
}

/** Lift a server-loaded `Rule` into a `DraftRule`, seeding `draftKey` from its (always non-null) `rule_id`. */
export function toDraftRule(rule: Rule): DraftRule {
  return { ...rule, draftKey: rule.rule_id };
}

/**
 * How a team id on a saved rule reads: the team's name, or the id with a note when the team cannot
 * be requested or is not in the list. Without a list (read-only, loading, failed) only the id.
 */
export function teamIdLabel(teamId: string, teams: GitHubCatalogTeam[] | undefined): string {
  if (!teams) return teamId;
  const team = teams.find((t) => t.team_id === teamId);
  if (!team) return `${teamId} (not in the team list)`;
  return team.blocked ? `${teamId} (cannot be requested)` : team.name;
}
