import { describe, expect, it } from "vitest";
import { ME_ADMIN, ME_USER, meWithPermissions } from "../mocks/data";
import { canSeeSettings, levelFor } from "./consolePermissions";

describe("levelFor", () => {
  it("gives admins edit everywhere and others their reported level", () => {
    expect(levelFor(ME_ADMIN, "rules")).toBe("edit");
    expect(levelFor(meWithPermissions({ rules: "read" }), "rules")).toBe("read");
    expect(levelFor(ME_USER, "api_keys")).toBe("none"); // no permissions field
  });

  it("is none for an area the permissions map omits", () => {
    expect(levelFor(meWithPermissions({ rules: "edit" }), "api_keys")).toBe("none");
  });

  it("is none while the identity is undefined (loading or failed)", () => {
    expect(levelFor(undefined, "rules")).toBe("none");
  });
});

describe("canSeeSettings", () => {
  it("is false for a user with no area", () => {
    expect(canSeeSettings(ME_USER)).toBe(false);
    expect(canSeeSettings(meWithPermissions({ rules: "none" }))).toBe(false);
  });

  it("is true for an admin or a user with any area", () => {
    expect(canSeeSettings(ME_ADMIN)).toBe(true);
    expect(canSeeSettings(meWithPermissions({ account_sync: "read" }))).toBe(true);
  });

  it("is false while the identity is undefined", () => {
    expect(canSeeSettings(undefined)).toBe(false);
  });
});
