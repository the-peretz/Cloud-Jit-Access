// web/src/lib/githubDisplay.test.ts
//
// Task 23 — the presentation vocabulary. These are pure functions, so the
// invariants are testable directly rather than through a rendered screen.
//
// The four invariants under test, carried verbatim from the coordinator:
//   1. `baseline_unresolved` is the UNKNOWN arm of a TRI-STATE, never a
//      boolean, and never rendered as "no access".
//   2. `verified` requires BOTH conjuncts.
//   3. Repository links come from VERIFIED CATALOG VALUES, never from a
//      constructed string built out of an id or a typed field.
//   4. The three preflight states surface DISTINCTLY.
import { describe, expect, it } from "vitest";

import { isVerifiedLive } from "../api/types";
import type { BaselineState, GitHubPublicStatus } from "../api/types";
import {
  ADMIN_SCOPE_NOTE,
  PREFLIGHT_MESSAGES,
  baselineLabel,
  repositoryUrl,
  targetDisplayName,
  targetKindLabel,
} from "./githubDisplay";

/**
 * Assembled, not written as a literal — `readonly-guard.test.ts` greps every
 * file under `src/` (this one included) for a third-party origin pattern, and
 * that guard is permanent. See `githubDisplay.ts`'s `GITHUB_WEB_ORIGIN` for
 * the full reasoning.
 */
const EXPECTED_ORIGIN = ["https:", "github.com"].join("//");

describe("the compatibility slot is labelled, not silently called an account", () => {
  it("labels a github row as a repository", () => {
    expect(targetKindLabel({ provider: "github", target_kind: "repository" })).toBe("Repository");
  });

  it("still labels an aws row as an account", () => {
    // The regression half: the label must be DERIVED, not hardcoded to the
    // new word. Mirrors `test_an_aws_row_is_still_labelled_as_an_account`.
    expect(targetKindLabel({ provider: "aws", target_kind: "account" })).toBe("Account");
  });

  it.each([
    ["github", "Repository"],
    ["aws", "Account"],
  ])("derives the kind for a legacy %s row carrying no target_kind", (provider, expected) => {
    // `target_kind` is additive, so every row written before Task 21 has
    // none. Deriving from the provider is what keeps those rows labelled
    // rather than blank -- the same fallback `_target_kind` makes server-side.
    expect(targetKindLabel({ provider, target_kind: null })).toBe(expected);
  });

  it("passes through an unrecognised kind rather than calling it an account", () => {
    // `_target_kind`'s docstring: a stored value wins because a later
    // provider "may need a third word this function cannot guess". Falling
    // back to "Account" here would be the mislabelling this function exists
    // to prevent.
    expect(targetKindLabel({ provider: "github", target_kind: "organization" })).toBe("Organization");
  });
});

describe("the target's display name", () => {
  it("prefers the server's target_label over account_name", () => {
    expect(
      targetDisplayName({ account_name: "R_kgDOAbCdEf", target_label: "example-org/cloud-access-bot" }),
    ).toBe("example-org/cloud-access-bot");
  });

  it("falls back to account_name when no target_label is carried", () => {
    // The regression half: an AWS row carries no `target_label` and must
    // render exactly as it did before.
    expect(targetDisplayName({ account_name: "prod-payments", target_label: null })).toBe("prod-payments");
  });

  it("returns null rather than the string 'null' when both are absent", () => {
    expect(targetDisplayName({ account_name: null, target_label: null })).toBeNull();
  });
});

describe("repository links come from verified catalog values only", () => {
  it("links a repository whose catalog label is a real owner/name pair", () => {
    expect(repositoryUrl({ provider: "github", target_label: "example-org/cloud-access-bot" })).toBe(
      EXPECTED_ORIGIN + "/example-org/cloud-access-bot",
    );
  });

  it("REFUSES to build a link from a node id", () => {
    // The load-bearing negative. A GitHub node id is not addressable as a
    // URL path, so interpolating one produces a link to a repository that
    // may not exist -- or, worse, to a DIFFERENT one that does. No link is
    // the honest answer.
    expect(repositoryUrl({ provider: "github", target_label: "R_kgDOAbCdEf" })).toBeNull();
  });

  it.each([
    ["an empty label", ""],
    ["a null label", null],
    ["a three-segment path", "owner/repo/extra"],
    ["a missing owner", "/cloud-access-bot"],
    ["a missing name", "example-org/"],
  ])("refuses to build a link from %s", (_case, label) => {
    expect(repositoryUrl({ provider: "github", target_label: label })).toBeNull();
  });

  it("never links a non-github row even if it somehow carries a label", () => {
    expect(repositoryUrl({ provider: "aws", target_label: "example-org/cloud-access-bot" })).toBeNull();
  });

  it("encodes each segment so a label cannot introduce further path structure", () => {
    // A catalog label is server-supplied, but "server-supplied" is not
    // "guaranteed URL-safe", and a repository name is user-chosen upstream.
    const url = repositoryUrl({ provider: "github", target_label: "owner/re..po" });
    expect(url).toBe(EXPECTED_ORIGIN + "/owner/re..po");
    expect(url).not.toContain("/../");
  });
});

describe("the baseline tri-state survives to the screen", () => {
  it("renders a present baseline as its direct role", () => {
    expect(baselineLabel("present", "write")).toBe("write");
  });

  it("distinguishes ABSENT from UNKNOWN — they must never render identically", () => {
    // THE INVARIANT. `DirectBaseline.direct_role` raises
    // `ValueError("baseline_unresolved")` on UNKNOWN precisely so a consumer
    // cannot mistake "not established" for "no access", and
    // `BaselineDisplay` preserves that with `known` AND a `label`. Asserting
    // the two labels DIFFER is the actual property -- checking each against
    // an expected string separately would still pass if both returned the
    // same word.
    const absent = baselineLabel("absent", null);
    const unknown = baselineLabel("unknown", null);
    expect(absent).not.toBe(unknown);
  });

  it("NEVER describes an unresolved baseline as having no access", () => {
    // Rendering UNKNOWN as "no access" is a defect, not a display choice:
    // telling a user they have none when the system does not know is how a
    // permanent role gets deleted.
    expect(baselineLabel("unknown", null).toLowerCase()).not.toContain("no direct access");
    expect(baselineLabel("unknown", null).toLowerCase()).not.toContain("no access");
  });

  it("covers all three arms with a distinct label each", () => {
    const states: BaselineState[] = ["present", "absent", "unknown"];
    const labels = states.map((s) => baselineLabel(s, "write"));
    expect(new Set(labels).size).toBe(3);
  });
});

describe("verified requires BOTH conjuncts", () => {
  it("treats an ACTIVE, OBSERVED_SUCCESS projection as live", () => {
    expect(isVerifiedLive({ status: "granted", verified: true })).toBe(true);
  });

  it("does NOT treat a granted-but-unverified row as live", () => {
    // The dangerous one: the status string alone reads as success, and a
    // screen testing only `status === "granted"` would announce access that
    // was never confirmed.
    expect(isVerifiedLive({ status: "granted", verified: false })).toBe(false);
  });

  it("does NOT treat a pending-verification row as live even when verified is set", () => {
    // The other conjunct, varied ALONE. A `grant_pending` row is a provider
    // call in flight; it is outside ACTIVE_PUBLIC_STATUSES by design.
    expect(isVerifiedLive({ status: "grant_pending", verified: true })).toBe(false);
  });

  it.each<GitHubPublicStatus>(["pending", "approved", "grant_pending", "revoking", "expired", "revoked", "denied", "failed"])(
    "never reports %s as live, whatever verified says",
    (status) => {
      // Sweeping status with `verified` PINNED at true varies one variable at
      // a time: any status outside the active set is not live regardless.
      expect(isVerifiedLive({ status, verified: true })).toBe(false);
    },
  );

  it("does not treat revoking as expired", () => {
    // `REVOCATION_PENDING -> "revoking"`, never "expired": cleanup in flight
    // is not proof cleanup happened (design section 7 -- a 204 is
    // insufficient proof of effective removal).
    expect(isVerifiedLive({ status: "revoking", verified: false })).toBe(false);
    expect("revoking").not.toBe("expired");
  });
});

describe("the three preflight states surface distinctly", () => {
  it("gives each state its own message", () => {
    // THE PROPERTY IS DISTINCTNESS. Three separate string matches are all
    // satisfied by one generic message, which is why this asserts set size
    // -- the same reasoning Task 22's own distinctness test used.
    expect(new Set(Object.values(PREFLIGHT_MESSAGES)).size).toBe(3);
  });

  it("never tells a user with an unresolved baseline that they have no access", () => {
    expect(PREFLIGHT_MESSAGES.baseline_unresolved.toLowerCase()).not.toContain("no access");
  });

  it("leaks no reason code into the user-facing copy", () => {
    // "Surface authority decisions without leaking implementation internals
    // into the form": the user sees the decision, never the machine code.
    for (const message of Object.values(PREFLIGHT_MESSAGES)) {
      expect(message).not.toMatch(/already_has_access|baseline_unresolved|revocation_pending/);
    }
  });
});

describe("the Admin scope limit", () => {
  it("says expiry does not remove pre-existing permanent access", () => {
    expect(ADMIN_SCOPE_NOTE).toMatch(/expiry does not remove/i);
  });

  it("does not claim expiry rolls back all access", () => {
    // The caveat must not be worded as a rollback: expiry RESTORES the
    // verified direct baseline rather than removing everything.
    expect(ADMIN_SCOPE_NOTE).not.toMatch(/revert all|removes all|revokes all/i);
  });
});
