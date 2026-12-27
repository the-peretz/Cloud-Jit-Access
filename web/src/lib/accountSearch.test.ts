import { describe, expect, it } from "vitest";
import { matchesAccountSearch, visibleAccountOptions } from "./accountSearch";

describe("matchesAccountSearch", () => {
  const acct = { account_id: "200000000002", account_name: "Security Prod", label: "Security Prod (200000000002)" };

  it("matches everything when the needle is empty or whitespace", () => {
    expect(matchesAccountSearch(acct, "")).toBe(true);
    expect(matchesAccountSearch(acct, "   ")).toBe(true);
  });

  it("matches on name, case-insensitively", () => {
    expect(matchesAccountSearch(acct, "security")).toBe(true);
    expect(matchesAccountSearch(acct, "SECURITY")).toBe(true);
    expect(matchesAccountSearch(acct, "billing")).toBe(false);
  });

  it("matches on a partial account id", () => {
    expect(matchesAccountSearch(acct, "2000000")).toBe(true);
    expect(matchesAccountSearch(acct, "999")).toBe(false);
  });

  it("ignores surrounding whitespace in the needle", () => {
    expect(matchesAccountSearch(acct, "  security  ")).toBe(true);
  });

  it("falls back to `label` when the option carries no separate account_name", () => {
    // RuleDialog/WorkflowDialog options are {account_id, label} only.
    const option = { account_id: "200000000002", label: "Security Prod (200000000002)" };
    expect(matchesAccountSearch(option, "security")).toBe(true);
    expect(matchesAccountSearch(option, "billing")).toBe(false);
  });

  it("does not match on the provider name, only on name/label and id", () => {
    // `label` is matched so the {account_id, label} pickers can search by name
    // at all. That only stays a SUPERSET of name+id because
    // services/notifications.format_account_label emits "name (id)" and never
    // the provider -- cloud_provider merely gates whether the id is appended.
    // If that ever changes, typing "aws" here would return every AWS account
    // instead of narrowing, so this pins the assumption at the boundary.
    const acct = { account_id: "200000000002", account_name: "Security Prod", label: "Security Prod (200000000002)" };
    expect(matchesAccountSearch(acct, "aws")).toBe(false);
    expect(matchesAccountSearch(acct, "tencent")).toBe(false);
  });

  it("tolerates a null account_name without throwing", () => {
    const option = { account_id: "200000000002", account_name: null, label: "" };
    expect(matchesAccountSearch(option, "2000")).toBe(true);
    expect(matchesAccountSearch(option, "security")).toBe(false);
  });
});

describe("visibleAccountOptions", () => {
  const a = { account_id: "1", label: "Security Prod" };
  const b = { account_id: "2", label: "Billing Dev" };
  const c = { account_id: "3", label: "Security Staging" };
  const all = [a, b, c];

  it("narrows to the matching options when nothing is selected", () => {
    expect(visibleAccountOptions(all, "security", []).map((o) => o.account_id)).toEqual(["1", "3"]);
  });

  it("KEEPS a selected option that the search would exclude", () => {
    // Otherwise a controlled <select multiple> silently drops it on the next change.
    expect(visibleAccountOptions(all, "security", ["2"]).map((o) => o.account_id)).toEqual(["1", "2", "3"]);
  });

  it("does not duplicate an option that is both selected and matching", () => {
    expect(visibleAccountOptions(all, "security", ["1"]).map((o) => o.account_id)).toEqual(["1", "3"]);
  });

  it("preserves the original ordering rather than floating selections to the top", () => {
    expect(visibleAccountOptions(all, "staging", ["2"]).map((o) => o.account_id)).toEqual(["2", "3"]);
  });

  it("returns every option when the search is empty", () => {
    expect(visibleAccountOptions(all, "", []).map((o) => o.account_id)).toEqual(["1", "2", "3"]);
  });
});
