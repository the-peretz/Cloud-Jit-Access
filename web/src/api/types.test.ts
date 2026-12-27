// web/src/api/types.test.ts
//
// NON_TERMINAL_STATUSES is the single source of truth for "this request is
// still in flight" — see its docblock in types.ts for the granted/approved
// distinction. This pins the two counter-intuitive members directly so a
// future edit that gets the direction backwards fails loudly here rather
// than as a silent over- or under-poll on RequestsPage/RequestDetailPage.
import { NON_TERMINAL_STATUSES, type RequestStatus } from "./types";

describe("NON_TERMINAL_STATUSES", () => {
  it("includes granted — provider-reported, not yet reconcile-confirmed", () => {
    expect(NON_TERMINAL_STATUSES.has("granted")).toBe(true);
  });

  it("excludes approved — the TERMINAL success state, despite StatusChip grouping it with granted", () => {
    expect(NON_TERMINAL_STATUSES.has("approved")).toBe(false);
  });

  it("contains exactly the six documented non-terminal statuses", () => {
    const expected: RequestStatus[] = [
      "pending",
      "initializing",
      "processing",
      "grant_pending",
      "finalizing",
      "granted",
    ];
    expect([...NON_TERMINAL_STATUSES].sort()).toEqual([...expected].sort());
  });

  it("excludes every terminal status", () => {
    const terminal: RequestStatus[] = ["approved", "denied", "expired", "revoked", "failed"];
    for (const status of terminal) {
      expect(NON_TERMINAL_STATUSES.has(status)).toBe(false);
    }
  });
});
