import { approvalSummary, requestSummary, summaryCsv } from "./requestAnalytics";
import { REQUESTS } from "../mocks/data";

const grant = {
  ...REQUESTS[1], provider: "aws", approved_duration_hours: 3,
  granted_at: "2026-01-02T00:00:00Z", expires_at: "2026-01-02T02:30:00Z",
};

it("counts unique filtered requests and only hours on actual grants", () => {
  const summary = requestSummary([
    grant, grant,
    { ...grant, request_id: "two", provider: "github", status: "grant_pending", granted_at: null },
    { ...grant, request_id: "three", status: "expired", expires_at: null },
    { ...grant, request_id: "four", expires_at: "2025-05-01T01:00:00Z" },
    { ...grant, request_id: "five", granted_at: "invalid" },
  ]);
  expect(summary).toEqual({
    requests: 5, providers: [["aws", 4], ["github", 1]],
    grantedHours: 5.5, missingDuration: 2,
  });
  expect(requestSummary([grant]).requests).toBe(1);
});

it.each(["finalizing", "approved"] as const)("counts confirmed grants in %s in the summary and CSV", (status) => {
  const summary = requestSummary([{ ...grant, status }]);
  expect(summary.grantedHours).toBe(2.5);
  expect(summaryCsv(summary, false)).toContain("granted_hours,2.5\r\n");
});

it("excludes provisional timestamps and approvals without evidence of a grant", () => {
  const summary = requestSummary([
    { ...grant, request_id: "one", status: "processing" },
    { ...grant, request_id: "two", status: "grant_pending" },
    { ...grant, request_id: "three", status: "approved", granted_at: null, expires_at: null },
    { ...grant, request_id: "four", status: "finalizing", granted_at: "invalid" },
  ]);
  expect(summary).toMatchObject({ grantedHours: 0, missingDuration: 0 });
});

it("reports empty results without inventing a latency or grant", () => {
  expect(requestSummary([])).toEqual({ requests: 0, providers: [], grantedHours: 0, missingDuration: 0 });
  expect(approvalSummary([])).toEqual({ medianSeconds: null, samples: 0, unmatched: 0 });
});

function event(request_id: string | null, action: string, minute: string) {
  return { request_id, action: "request." + action, timestamp: "2026-01-02T00:" + minute + ":00Z" };
}

it("pairs the first valid approval per request regardless of page order", () => {
  const events = [
    event("a", "approved", "11"), event("a", "approved", "01"),
    event("b", "auto_approved", "07"), event("a", "approved", "05"),
    event("a", "created", "02"), event("a", "created", "02"),
    event("b", "created", "02"), event("b", "auto_approved", "07"),
    event("c", "approved", "02"), event("c", "created", "03"),
    event("d", "created", "04"), event("d", "denied", "08"),
    event("e", "approved", "invalid"), event("e", "created", "03"),
    event("f", "approved", "03"), event(null, "created", "00"),
  ];
  const expected = { medianSeconds: 240, samples: 2, unmatched: 4 };
  expect(approvalSummary(events)).toEqual(expected);
  expect(approvalSummary(events.reverse())).toEqual(expected);
  expect(approvalSummary([...events, event("f", "created", "03")])).toEqual({
    medianSeconds: 180, samples: 3, unmatched: 3,
  });
});

it("exports aggregate coverage and metrics without raw fields or spreadsheet formulas", () => {
  const unsafe = ["=1+1", " +2", "-1", "@SUM(A1)", "x,=1", 'x"\n=1', "user@example.org"];
  const csv = summaryCsv(requestSummary([grant, ...unsafe.map((provider) => ({
    ...grant, provider, request_id: provider,
  }))]), true);
  expect(csv).toContain("coverage,partial");
  expect(csv).toContain("provider_aws,1");
  for (const secret of [...unsafe, grant.requester, grant.role, grant.justification, grant.request_id]) {
    expect(csv).not.toContain(secret);
  }
  expect(summaryCsv(approvalSummary([]), false)).toContain("median_seconds,\r\n");
});
