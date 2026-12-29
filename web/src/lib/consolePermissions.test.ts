import { describe, expect, it } from "vitest";
import { ME_ADMIN, ME_USER, meWithPermissions } from "../mocks/data";
import { canEdit, canSeeSettings, canView, levelFor, SETTINGS_AREAS } from "./consolePermissions";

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

describe("canView", () => {
  it("is true for an admin and for a granted view area only", () => {
    expect(canView(ME_ADMIN, "audit")).toBe(true);
    const me = meWithPermissions({ audit: "read" });
    expect(canView(me, "audit")).toBe(true);
    expect(canView(me, "workflows")).toBe(false);
  });

  it("is false for a pending identity and for an older server that omits the area", () => {
    expect(canView(undefined, "audit")).toBe(false);
    expect(canView(ME_USER, "audit")).toBe(false);
    const older = { ...ME_USER, permissions: { rules: "read" as const } };
    expect(canView(older, "audit")).toBe(false);
  });

  it("does not let a view area open the Settings page", () => {
    expect(SETTINGS_AREAS).toEqual(["api_keys", "rules", "scim_tokens", "account_sync"]);
    const viewer = meWithPermissions({
      audit: "read",
      workflows: "read",
      requests: "read",
      sandboxes: "read",
    });
    expect(canSeeSettings(viewer)).toBe(false);
  });
});

describe("canEdit", () => {
  it("is true for an admin or a holder of edit, never for read or a pending identity", () => {
    expect(canEdit(ME_ADMIN, "requests")).toBe(true);
    expect(canEdit(meWithPermissions({ requests: "edit" }), "requests")).toBe(true);
    expect(canEdit(meWithPermissions({ requests: "read" }), "requests")).toBe(false);
    expect(canEdit(meWithPermissions({ requests: "edit" }), "workflows")).toBe(false);
    expect(canEdit(ME_USER, "requests")).toBe(false);
    expect(canEdit(undefined, "requests")).toBe(false);
  });
});
