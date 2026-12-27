import { formatDateTime, formatDate, formatRelative, lastNDays } from "./time";

describe("formatDateTime", () => {
  it("renders an ISO-8601 UTC instant in the viewer's locale (TZ pinned to UTC in tests)", () => {
    const out = formatDateTime("2026-08-08T14:30:00Z");
    expect(out).toMatch(/2026/);
    expect(out).toMatch(/14:30|2:30/);
  });

  it("accepts an instant without an explicit Z by treating it as UTC", () => {
    expect(formatDateTime("2026-08-08T14:30:00")).toBe(formatDateTime("2026-08-08T14:30:00Z"));
  });

  it("renders an em dash for null, undefined, and empty input", () => {
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime(undefined)).toBe("—");
    expect(formatDateTime("")).toBe("—");
  });

  it("renders an em dash rather than 'Invalid Date' for garbage", () => {
    expect(formatDateTime("not-a-date")).toBe("—");
  });
});

describe("formatDate", () => {
  it("renders date only, no time component", () => {
    const out = formatDate("2026-08-08T14:30:00Z");
    expect(out).toMatch(/2026/);
    expect(out).not.toMatch(/:/);
  });
});

describe("formatRelative", () => {
  const now = new Date("2026-08-08T12:00:00Z");

  it("describes past instants with 'ago'", () => {
    expect(formatRelative("2026-08-08T09:00:00Z", now)).toMatch(/3 hours ago/);
  });

  it("describes future instants with 'in'", () => {
    expect(formatRelative("2026-08-08T21:00:00Z", now)).toMatch(/in 9 hours/);
  });

  it("uses minutes under an hour and days over 24 hours", () => {
    expect(formatRelative("2026-08-08T11:45:00Z", now)).toMatch(/15 minutes ago/);
    expect(formatRelative("2026-08-05T12:00:00Z", now)).toMatch(/3 days ago/);
  });

  it("returns an em dash for missing input", () => {
    expect(formatRelative(null, now)).toBe("—");
  });
});

describe("lastNDays", () => {
  it("produces the exact expected from_date/to_date pair for a known now", () => {
    const now = new Date("2026-08-08T14:30:00Z");
    expect(lastNDays(7, now)).toEqual({ from_date: "2026-08-02", to_date: "2026-08-08" });
  });

  it("spans exactly 7 inclusive days for lastNDays(7)", () => {
    const now = new Date("2026-08-08T00:00:00Z");
    const { from_date, to_date } = lastNDays(7, now);
    const dayCount =
      (new Date(`${to_date}T00:00:00.000Z`).getTime() - new Date(`${from_date}T00:00:00.000Z`).getTime()) /
        (24 * 3600_000) +
      1;
    expect(dayCount).toBe(7);
  });

  it("yields from_date === to_date for lastNDays(1)", () => {
    const now = new Date("2026-08-08T23:59:59Z");
    const { from_date, to_date } = lastNDays(1, now);
    expect(from_date).toBe(to_date);
    expect(from_date).toBe("2026-08-08");
  });

  it("crosses a month boundary correctly", () => {
    const now = new Date("2026-03-03T00:00:00Z");
    expect(lastNDays(7, now)).toEqual({ from_date: "2026-02-25", to_date: "2026-03-03" });
  });

  it("always zero-pads output as YYYY-MM-DD", () => {
    const now = new Date("2026-01-05T00:00:00Z");
    const { from_date, to_date } = lastNDays(1, now);
    expect(from_date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(to_date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(to_date).toBe("2026-01-05");
  });

  it("defaults now to the current time when omitted", () => {
    const { to_date } = lastNDays(1);
    expect(to_date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });
});
