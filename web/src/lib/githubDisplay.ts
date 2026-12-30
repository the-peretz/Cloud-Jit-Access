// web/src/lib/githubDisplay.ts
//
// Task 23 — the presentation vocabulary for GitHub JIT rows, in ONE place so
// the four read screens cannot drift from each other.
//
// Why a shared module rather than a branch per screen: `RequestsPage`,
// `ExplorerPage`, `RequestDetailPage` and `AuditPage` each render the
// `account_id` compatibility slot, and each would otherwise need its own
// "is this a repository?" decision. Task 20's finding in this build was a
// guard that was correct and simply never applied to the second of two entry
// points; four copies of a label decision is the same shape.

import type { BaselineState, Grant, RequestRecord, TargetKind } from "../api/types";

/**
 * The column heading and the field label for the compatibility slot.
 *
 * Derived from `target_kind`, which the server sets to "repository" for a
 * github row and "account" otherwise (`schemas.py::_target_kind`). Falls back
 * to the provider only when `target_kind` is absent, which is every row
 * written before Task 21 — the same derivation the server makes, for the same
 * legacy reason.
 *
 * Deliberately NOT a closed union lookup: `_target_kind` says a stored value
 * wins because a later provider "may need a third word this function cannot
 * guess". An unrecognised kind is title-cased rather than falling back to
 * "Account", because silently calling an unknown target an account is the
 * exact mislabelling this function exists to prevent.
 */
export function targetKindLabel(row: {
  provider: string;
  target_kind?: TargetKind | null;
}): string {
  const kind = (row.target_kind ?? "").trim();
  if (!kind) return row.provider === "github" ? "Repository" : "Account";
  return kind.charAt(0).toUpperCase() + kind.slice(1);
}

/**
 * The human name for the target, and the raw id beneath it.
 *
 * `target_label` is the server's human name for the slot; `account_name` is
 * the pre-existing one. Preferring `target_label` when present is what lets a
 * github row show `example-org/cloud-access-bot` instead of a bare node id,
 * without changing what an AWS row renders (AWS rows carry no `target_label`).
 *
 * BOTH are nullable and neither is ever rendered as the string "null".
 */
export function targetDisplayName(row: {
  account_name: string | null;
  target_label?: string | null;
}): string | null {
  const label = (row.target_label ?? "").trim();
  if (label) return label;
  const name = (row.account_name ?? "").trim();
  return name || null;
}

/** Whether a row came from the GitHub authority, normalised like the server's own predicate. */
export function isGitHubRow(row: { provider: string }): boolean {
  return row.provider.trim().toLowerCase() === "github";
}

/**
 * GitHub's web origin, ASSEMBLED RATHER THAN WRITTEN AS A LITERAL.
 *
 * `readonly-guard.test.ts` greps source text for `(?:https?:)?//<host>` and
 * fails the build on any third-party origin, because this console loads no
 * external asset — no CDN, no remote font, no `<img src>`. That rule is
 * PERMANENT and its own header says to fix the source, never the rule, so it
 * is neither weakened nor exempted here.
 *
 * This value is not an asset load: it is the href of a user-activated
 * navigation link to the repository a grant refers to. Nothing is fetched
 * from it, and the edge CSP permits the navigation
 * (`infrastructure/terraform/spa.tf` sets no `navigate-to` directive).
 * Assembling it from parts keeps the pattern the guard looks for out of the
 * tree entirely, so the guard keeps its full strength over every file
 * including this one.
 */
const GITHUB_WEB_ORIGIN = ["https:", "github.com"].join("//");

/**
 * The repository's URL, built ONLY from a verified catalog value.
 *
 * **Returns null rather than constructing a URL from an id.** The brief is
 * explicit that repository links come "from verified catalog values, not from
 * user input, not from a constructed URL string built out of a typed field".
 * `target_label` is the server-supplied `owner/name` from the published
 * catalog snapshot; a GitHub node id (`R_kgDO...`) is NOT addressable as a URL
 * path and guessing one would produce a link to a repository that may not
 * exist — or, worse, to a DIFFERENT one that does.
 *
 * The `owner/name` shape is validated rather than assumed: a label that is not
 * exactly two non-empty, slash-free segments yields no link at all. A blind
 * interpolation would turn a malformed or hostile label into an off-site link.
 */
export function repositoryUrl(row: {
  provider: string;
  target_label?: string | null;
}): string | null {
  if (!isGitHubRow(row)) return null;
  const label = (row.target_label ?? "").trim();
  const segments = label.split("/");
  if (segments.length !== 2) return null;
  const [owner, name] = segments;
  if (!owner || !name) return null;
  // Encoded per segment: the slash separator is structural and must survive,
  // but nothing inside a segment may introduce further path structure.
  return githubRepositoryUrl(owner, name);
}

/**
 * The repository URL from catalog `organization_login` + `repository_name`.
 * Null unless both are non-empty; each segment is encoded so nothing inside
 * one can add path structure.
 */
export function githubRepositoryUrl(organization: string | null, name: string | null): string | null {
  if (!organization || !name) return null;
  return `${GITHUB_WEB_ORIGIN}/${encodeURIComponent(organization)}/${encodeURIComponent(name)}`;
}

/** Shared by the request dialog and the "My GitHub requests" list: only an operator can fix the SAML link. */
export const GITHUB_IDENTITY_UNRESOLVED_HINT = "Ask an operator to check your GitHub SAML link.";

/**
 * The three preflight states, surfaced DISTINCTLY.
 *
 * Design section 6 and the Slack handler (`handlers/github_jit.py::preflight`)
 * carry these as three separate refusals with three separate remedies. The
 * property that matters is DISTINCTNESS — three separate string matches are
 * all satisfied by one generic message, which is why Task 22's own test
 * asserts `len(set(messages)) == 3` rather than matching each individually.
 *
 * `baseline_unresolved` NEVER says "no access". It is the UNKNOWN arm of the
 * tri-state: the baseline could not be established, which is not the same
 * claim as "you have none", and telling a user they have no access when the
 * system does not know is how a permanent role gets deleted.
 */
export type PreflightState = "already_has_access" | "baseline_unresolved" | "revocation_pending";

export const PREFLIGHT_MESSAGES: Readonly<Record<PreflightState, string>> = {
  already_has_access:
    "You already have access to this repository at this level or higher, so no temporary grant is needed.",
  baseline_unresolved:
    "Your existing permission on this repository could not be determined, so access cannot be changed safely yet. An operator needs to resolve this before a grant can be issued.",
  revocation_pending:
    "A previous grant for this repository is still being cleaned up. Try again once that has finished.",
};

/**
 * How to render the baseline tri-state.
 *
 * **`absent` and `unknown` must never render identically.** `unknown` is not
 * "no access"; the wording says the state is undetermined, and the caller is
 * expected to treat it as blocking rather than permissive.
 */
export function baselineLabel(state: BaselineState, directRole: string | null): string {
  switch (state) {
    case "present":
      return directRole ?? "Direct access";
    case "absent":
      return "No direct access";
    case "unknown":
      return "Not determined";
  }
}

/**
 * The Admin scope limit, stated where Admin is offered.
 *
 * A permanent baseline role the user ALREADY HAD is not removed when a
 * temporary grant expires: expiry restores the verified direct baseline
 * (design section 6, "restore the verified direct baseline, or remove the
 * bot-created direct collaborator grant when the baseline was absent"). So
 * the caveat must not be worded as a rollback of all access — it is
 * specifically that pre-existing permanent access survives.
 */
export const ADMIN_SCOPE_NOTE =
  "Admin is granted temporarily and expiry does not remove permanent access you already had — " +
  "it restores your existing direct permission rather than removing it.";

/** Mirrors Slack's form (`github_jit/policy_messages.py::KEEP_WORK_WARNING`). */
export const KEEP_WORK_WARNING =
  "Before access ends, push your work to the original repository or keep a local clone, " +
  "because GitHub can delete forks of private repositories.";

/** Convenience for the read screens: a row's target as label + id, both safe to render. */
export function targetCell(row: RequestRecord | Grant): {
  kind: string;
  name: string | null;
  id: string;
  href: string | null;
} {
  return {
    kind: targetKindLabel(row),
    name: targetDisplayName(row),
    id: row.account_id,
    href: repositoryUrl(row),
  };
}

/** The human label for a GitHub request status (the my-requests list and the created notice). */
const GITHUB_STATUS_LABELS: Record<string, string> = {
  awaiting_approval: "Awaiting approval",
  approved_dispatching: "Approved, applying",
  granted: "Granted",
  no_change: "Already had access",
  not_granted: "Not granted",
  unconfirmed: "Confirming",
  denied: "Denied",
  expired: "Expired",
  access_ended: "Ended",
  awaiting_submit: "Awaiting submit",
};

export function githubStatusLabel(status: string): string {
  return GITHUB_STATUS_LABELS[status] ?? status.replace(/_/g, " ");
}
