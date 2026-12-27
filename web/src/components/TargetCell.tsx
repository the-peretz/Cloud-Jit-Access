// web/src/components/TargetCell.tsx
//
// Task 23 — the ONE rendering of the `account_id` compatibility slot, shared
// by `RequestsPage` and `ExplorerPage` (and the detail page's own Field).
//
// One component rather than a branch per screen, for the reason Task 20's
// finding gave this build: a guard that is correct and simply never applied
// to the second of two entry points reads as complete when reviewed alone.
// Two copies of "is this a repository?" is that shape.
//
// The slot reuse is what keeps every existing list rendering working
// unchanged. This component is what stops the reuse being a lie.

import { repositoryUrl, targetDisplayName } from "../lib/githubDisplay";
import type { Grant, RequestRecord } from "../api/types";

const DASH = "—";

export function TargetCell({
  row,
  fallbackName,
  idClassName = "text-xs",
}: {
  row: RequestRecord | Grant;
  /**
   * What the screen already computed for `account_name ?? DASH`. Passed in
   * rather than recomputed so this component cannot disagree with the
   * null-handling the two pages already had.
   */
  fallbackName: string;
  idClassName?: string;
}) {
  const name = targetDisplayName(row) ?? fallbackName;
  const href = repositoryUrl(row);

  return (
    <span>
      {href ? (
        // A verified catalog label, so the link target is a real repository
        // path rather than a string built from an id. `repositoryUrl` returns
        // null for anything it cannot vouch for, which is why this is a
        // conditional and not a bare interpolation.
        //
        // `rel="noreferrer"` alongside `noopener`: this is an off-site link,
        // and the console's own URL carries request ids in its query string.
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className="underline decoration-dotted underline-offset-2 hover:text-ink"
        >
          {name}
        </a>
      ) : (
        name
      )}
      <span className={`ml-1 font-mono ${idClassName} text-ink-muted`}>{row.account_id}</span>
    </span>
  );
}

export { DASH as TARGET_CELL_DASH };
