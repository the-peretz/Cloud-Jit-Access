import { formatUsd } from "./money";

describe("formatUsd", () => {
  it("rounds to whole dollars", () => {
    expect(formatUsd(136.4)).toBe("$136");
    expect(formatUsd(136.6)).toBe("$137");
  });

  it("formats zero as $0, not the missing marker", () => {
    expect(formatUsd(0)).toBe("$0");
  });

  it("groups thousands", () => {
    expect(formatUsd(1500)).toBe("$1,500");
  });

  it("returns an em dash for null and undefined", () => {
    expect(formatUsd(null)).toBe("—");
    expect(formatUsd(undefined)).toBe("—");
  });
});
