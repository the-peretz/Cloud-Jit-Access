import {
  PROVIDER_OPTIONS,
  STATUS_OPTIONS,
  filtersFromSearchParams,
  grantFiltersFromSearchParams,
  providerOptions,
  groupedProviderOptions,
  auditFiltersFromSearchParams,
  searchParamsFromFilters,
} from "./searchParams";

describe("filtersFromSearchParams", () => {
  it("accepts aws-gov only when the viewer provider allowlist includes it", () => {
    const params = new URLSearchParams("provider=aws-gov");
    expect(filtersFromSearchParams(params)).toEqual({});
    expect(filtersFromSearchParams(params, { providers: ["aws", "aws-gov"] })).toEqual({
      provider: "aws-gov",
    });
    expect(grantFiltersFromSearchParams(params, { providers: ["aws-gov"] })).toEqual({
      active: true,
      provider: "aws-gov",
    });
    expect(auditFiltersFromSearchParams(params, { from_date: "2026-09-01", to_date: "2026-09-02" }, ["aws-gov"]).provider).toBe("aws-gov");
  });

  it("accepts oci only when the viewer provider allowlist includes it", () => {
    const params = new URLSearchParams("provider=oci");
    expect(filtersFromSearchParams(params)).toEqual({});
    expect(filtersFromSearchParams(params, { providers: ["aws", "oci"] })).toEqual({ provider: "oci" });
    expect(grantFiltersFromSearchParams(params, { providers: ["oci"] })).toEqual({ active: true, provider: "oci" });
    expect(auditFiltersFromSearchParams(params, { from_date: "2026-09-01", to_date: "2026-09-02" }, ["oci"]).provider).toBe("oci");
    expect(PROVIDER_OPTIONS.map((o) => o.value)).not.toContain("oci");
  });

  it("accepts gcp only when the viewer provider allowlist includes it", () => {
    const params = new URLSearchParams("provider=gcp");
    expect(filtersFromSearchParams(params)).toEqual({});
    expect(filtersFromSearchParams(params, { providers: ["aws", "gcp"] })).toEqual({ provider: "gcp" });
    expect(grantFiltersFromSearchParams(params, { providers: ["gcp"] })).toEqual({ active: true, provider: "gcp" });
    expect(auditFiltersFromSearchParams(params, { from_date: "2026-09-01", to_date: "2026-09-02" }, ["gcp"]).provider).toBe("gcp");
    expect(PROVIDER_OPTIONS.map((o) => o.value)).not.toContain("gcp");
  });

  it("uses legacy labels for known providers and endpoint names for new ones", () => {
    expect(providerOptions([
      { id: "aws", display_name: "AWS", family: "aws" },
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
    ])).toEqual([
      { value: "aws", label: "AWS" },
      { value: "tencent", label: "Tencent" },
      { value: "alicloud", label: "Alibaba Cloud" },
      { value: "aws-gov", label: "AWS GovCloud" },
    ]);
  });

  it("keeps legacy provider order, appends new providers in server order, and deduplicates ids", () => {
    expect(providerOptions([
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws", display_name: "AWS", family: "aws" },
      { id: "github", display_name: "GitHub", family: "github" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      { id: "github", display_name: "GitHub", family: "github" },
    ]).map(({ value }) => value)).toEqual(["aws", "tencent", "alicloud", "github", "aws-gov"]);
  });
  it("reads every supported filter from the URL", () => {
    // The URL keys are the SHIPPED API param names verbatim — `from_date` /
    // `to_date` day strings, not the plan's `from`/`to` ISO instants.
    const params = new URLSearchParams(
      "status=pending&provider=aws&requester=alex&account=1234&from_date=2026-08-01&to_date=2026-08-07",
    );
    // As one who sees all rows: `requester` is only parsed for them (see the
    // dedicated describe below). `isAdmin` became `seesAll` because console
    // `requests` viewers see all rows too.
    expect(filtersFromSearchParams(params, { seesAll: true })).toEqual({
      status: "pending",
      provider: "aws",
      requester: "alex",
      account: "1234",
      from_date: "2026-08-01",
      to_date: "2026-08-07",
    });
  });

  it("returns an empty filter set for an empty URL", () => {
    expect(filtersFromSearchParams(new URLSearchParams())).toEqual({});
  });

  it("ignores a status or provider value outside the known set", () => {
    const params = new URLSearchParams("status=bogus&provider=il");
    expect(filtersFromSearchParams(params)).toEqual({});
  });

  it.each([
    "pending",
    "initializing",
    "processing",
    "approved",
    "grant_pending",
    "finalizing",
    "granted",
    "denied",
    "expired",
    "revoked",
    "failed",
  ])("accepts the shipped status %s", (status) => {
    expect(filtersFromSearchParams(new URLSearchParams(`status=${status}`))).toEqual({ status });
  });

  it.each(["aws", "tencent", "alicloud"])("accepts the shipped provider %s", (provider) => {
    expect(filtersFromSearchParams(new URLSearchParams(`provider=${provider}`))).toEqual({
      provider,
    });
  });

  // The two date bounds are INDEPENDENTLY optional on the shipped API
  // (routers/requests.py declares each `str | None`), so a lone bound is a
  // valid one-sided query — not something to discard.
  it("passes a lone from_date straight through", () => {
    expect(filtersFromSearchParams(new URLSearchParams("from_date=2026-08-01"))).toEqual({
      from_date: "2026-08-01",
    });
  });

  it("passes a lone to_date straight through", () => {
    expect(filtersFromSearchParams(new URLSearchParams("to_date=2026-08-07"))).toEqual({
      to_date: "2026-08-07",
    });
  });

  // No conversion helper: `to_date` is INCLUSIVE server-side, so the chosen day
  // must reach the API verbatim. Adding a day (the deleted `isoDayRange`
  // behaviour) would silently widen every range by 24h.
  it("does not shift or expand the day strings it forwards", () => {
    const filters = filtersFromSearchParams(
      new URLSearchParams("from_date=2026-08-01&to_date=2026-08-01"),
    );
    expect(filters.from_date).toBe("2026-08-01");
    expect(filters.to_date).toBe("2026-08-01");
  });

  it("rejects a malformed day string rather than forwarding it", () => {
    expect(filtersFromSearchParams(new URLSearchParams("from_date=08/01/2026"))).toEqual({});
    expect(filtersFromSearchParams(new URLSearchParams("to_date=2026-8-1"))).toEqual({});
  });
});

describe("searchParamsFromFilters", () => {
  it("round-trips through the URL without empty keys", () => {
    const params = searchParamsFromFilters({
      status: "pending",
      provider: "",
      requester: "alex",
    });
    expect(params.toString()).toBe("status=pending&requester=alex");
  });

  it("round-trips a full filter set back through filtersFromSearchParams", () => {
    const filters = {
      status: "granted" as const,
      provider: "aws" as const,
      requester: "alex",
      account: "1234",
      from_date: "2026-08-01",
      to_date: "2026-08-07",
    };
    expect(filtersFromSearchParams(searchParamsFromFilters(filters), { seesAll: true })).toEqual(
      filters,
    );
  });
});

describe("grantFiltersFromSearchParams", () => {
  // `/v1/grants` takes active, provider, requester, account, limit, next_token
  // — and NOTHING else. There is no `q` and no free-text search across roles.
  it("reads only the three shipped grant filters", () => {
    const params = new URLSearchParams({
      provider: "tencent",
      requester: "alex",
      account: "demo-prod",
    });
    expect(grantFiltersFromSearchParams(params, { seesAll: true })).toEqual({
      active: true,
      provider: "tencent",
      requester: "alex",
      account: "demo-prod",
    });
  });

  // `active=false` is 422 `unsupported_filter` — the flag is never negotiable.
  it("always asserts active: true, even on an empty URL", () => {
    expect(grantFiltersFromSearchParams(new URLSearchParams())).toEqual({ active: true });
  });

  it("cannot be talked out of active: true by the URL", () => {
    expect(grantFiltersFromSearchParams(new URLSearchParams({ active: "false" }))).toEqual({
      active: true,
    });
  });

  it("ignores a provider outside the shipped vocabulary", () => {
    expect(grantFiltersFromSearchParams(new URLSearchParams({ provider: "gcp" }))).toEqual({
      active: true,
    });
  });

  // Requests-only keys must not leak onto a grants query: FastAPI rejects an
  // unknown param's value, and there is no date or status filter here at all.
  it("ignores request-only filters that share the URL", () => {
    const params = new URLSearchParams({
      status: "granted",
      from_date: "2026-08-01",
      to_date: "2026-08-07",
    });
    expect(grantFiltersFromSearchParams(params)).toEqual({ active: true });
  });
});

describe("filter options", () => {
  it("offers all eleven shipped statuses", () => {
    expect(STATUS_OPTIONS).toHaveLength(11);
    expect(STATUS_OPTIONS.map((o) => o.value)).toEqual([
      "pending",
      "initializing",
      "processing",
      "approved",
      "grant_pending",
      "finalizing",
      "granted",
      "denied",
      "expired",
      "revoked",
      "failed",
    ]);
  });

  // "Grant_pending" reads as a bug; the underscore must be unescaped before
  // capitalising, exactly as StatusChip does it.
  it("humanises a snake_case status into a readable label", () => {
    const labels = Object.fromEntries(STATUS_OPTIONS.map((o) => [o.value, o.label]));
    expect(labels.grant_pending).toBe("Grant pending");
    expect(labels.pending).toBe("Pending");
    expect(Object.values(labels)).not.toContain("Grant_pending");
  });

  it("offers the three shipped providers with display labels", () => {
    expect(PROVIDER_OPTIONS).toEqual([
      { value: "aws", label: "AWS" },
      { value: "tencent", label: "Tencent" },
      { value: "alicloud", label: "Alibaba Cloud" },
    ]);
  });
});

/**
 * `requester=` is honored only for callers who see all rows (admins and
 * `requests` viewers, `Viewer.seesAll`): the API DISCARDS it for everyone else, forcing a non-admin's scope to their own
 * address (routers/requests.py, routers/grants.py). The filter INPUT is
 * hidden from non-admins (pages/__tests__/requesterFilter.test.tsx), but a
 * URL is shareable — a non-admin opening an admin's link would otherwise
 * carry a `requester=` they cannot see and cannot clear, which changes their
 * query key (and so the filter set a next_token is bound to, §7b) for a param
 * that does nothing. Dropping it at the parse layer keeps the URL, the query
 * key and the visible controls telling the same story.
 */
describe("requester needs seesAll", () => {
  it("keeps requester for an admin", () => {
    const params = new URLSearchParams("requester=alice@example.org");
    expect(filtersFromSearchParams(params, { seesAll: true }).requester).toBe("alice@example.org");
    expect(grantFiltersFromSearchParams(params, { seesAll: true }).requester).toBe(
      "alice@example.org",
    );
  });

  it("drops requester for a non-admin", () => {
    const params = new URLSearchParams("requester=alice@example.org&provider=aws");
    expect(filtersFromSearchParams(params, { seesAll: false }).requester).toBeUndefined();
    expect(grantFiltersFromSearchParams(params, { seesAll: false }).requester).toBeUndefined();
    // Every OTHER filter survives — this drops one param, not the filter set.
    expect(filtersFromSearchParams(params, { seesAll: false }).provider).toBe("aws");
  });

  it("drops requester when admin status is unknown (fails closed)", () => {
    const params = new URLSearchParams("requester=alice@example.org");
    expect(filtersFromSearchParams(params).requester).toBeUndefined();
    expect(grantFiltersFromSearchParams(params).requester).toBeUndefined();
  });
});

it("groups tenants in provider order and keeps full labels in filters", () => {
  const items = [
    { id: "azure-dev", display_name: "Azure · Dev", family: "azure", group: "Azure", group_label: "Dev" },
    { id: "tencent", display_name: "Tencent", family: "tencent" },
    { id: "aws", display_name: "AWS", family: "aws" },
    { id: "azure-primary", display_name: "Azure · Primary", family: "azure", group: "Azure", group_label: "Primary" },
  ];
  expect(groupedProviderOptions(items)).toEqual([
    { value: "aws", label: "AWS" },
    { value: "tencent", label: "Tencent" },
    { value: "group:azure", label: "Azure", members: [
      { value: "azure-dev", label: "Dev" },
      { value: "azure-primary", label: "Primary" },
    ] },
  ]);
  expect(providerOptions(items)[2].label).toBe("Azure · Dev");
});
