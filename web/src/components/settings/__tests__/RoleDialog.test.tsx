// web/src/components/settings/__tests__/RoleDialog.test.tsx
//
// The role editor is presentational: the areas and the other roles arrive as
// props, and `onSubmit` receives one `ConsoleRole`.
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { RoleDialog } from "../RoleDialog";
import { CONSOLE_ROLES_DOC } from "../../../mocks/data";
import type { ConsoleRole } from "../../../api/types";

const AREAS = CONSOLE_ROLES_DOC.areas;
const EXISTING: ConsoleRole = {
  id: "role-key-admins",
  name: "Key admins",
  description: "Manage API keys",
  permissions: { api_keys: "edit", rules: "read" },
  members: ["keys@example.com"],
};

function setup(props: Partial<React.ComponentProps<typeof RoleDialog>> = {}) {
  const onSubmit = vi.fn();
  const onClose = vi.fn();
  render(
    <RoleDialog
      areas={AREAS}
      otherRoles={[]}
      onSubmit={onSubmit}
      onClose={onClose}
      {...props}
    />,
  );
  return { onSubmit, onClose };
}

describe("RoleDialog", () => {
  it("warns that rules edit and SCIM edit equal full admin, and nothing else", () => {
    setup();
    expect(screen.getAllByText(/edit is equal to full admin/i)).toHaveLength(2);
    const rules = screen.getByRole("group", { name: /access rules/i });
    const scim = screen.getByRole("group", { name: /scim tokens/i });
    const keys = screen.getByRole("group", { name: /api keys/i });
    const sync = screen.getByRole("group", { name: /sync/i });
    expect(rules.textContent).toMatch(/equal to full admin/i);
    expect(scim.textContent).toMatch(/equal to full admin/i);
    expect(keys.textContent).not.toMatch(/full admin/i);
    expect(sync.textContent).not.toMatch(/full admin/i);
  });

  it("lowercases and de-duplicates people", async () => {
    const user = userEvent.setup();
    setup();
    const input = screen.getByLabelText(/add email/i);
    await user.type(input, "Dana@Example.com");
    await user.click(screen.getByRole("button", { name: /^add$/i }));
    await user.type(input, "dana@example.COM{Enter}");
    expect(screen.getAllByText("dana@example.com")).toHaveLength(1);
  });

  it("rejects an invalid email inline", async () => {
    const user = userEvent.setup();
    setup();
    await user.type(screen.getByLabelText(/add email/i), "not-an-email{Enter}");
    expect(screen.getByRole("alert").textContent).toMatch(/valid email/i);
  });

  it("enforces the 60/300 character limits in the inputs", () => {
    setup();
    expect(screen.getByLabelText(/^name/i)).toHaveAttribute("maxlength", "60");
    expect(screen.getByLabelText(/^description/i)).toHaveAttribute("maxlength", "300");
  });

  it("creates a new role with a slug id, made unique with a numeric suffix", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup({ otherRoles: [{ ...EXISTING, id: "key-managers", name: "Other" }] });
    await user.type(screen.getByLabelText(/^name/i), "Key Managers!");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    const role = onSubmit.mock.calls[0]![0] as ConsoleRole;
    expect(role.id).toBe("key-managers-2");
    expect(role.name).toBe("Key Managers!");
  });

  it("falls back to a valid id when the name has no slug-able characters", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup();
    await user.type(screen.getByLabelText(/^name/i), "!!!");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    expect((onSubmit.mock.calls[0]![0] as ConsoleRole).id).toBe("role");
  });

  it("never lets an existing id change, and omits none from permissions", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup({ role: EXISTING });
    const name = screen.getByLabelText(/^name/i);
    await user.clear(name);
    await user.type(name, "Renamed");
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    const role = onSubmit.mock.calls[0]![0] as ConsoleRole;
    expect(role.id).toBe("role-key-admins");
    expect(role.name).toBe("Renamed");
    expect(role.permissions).toEqual({ api_keys: "edit", rules: "read" });
    expect(screen.queryByLabelText(/^id$/i)).toBeNull();
  });

  it("rejects a duplicate role name, case-insensitively, and an empty name", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup({ otherRoles: [EXISTING] });
    const save = screen.getByRole("button", { name: /^save role$/i });
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText(/^name/i), "  KEY admins ");
    expect(screen.getByText(/already (exists|used)/i)).toBeInTheDocument();
    expect(save).toBeDisabled();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("closes on Escape", async () => {
    const user = userEvent.setup();
    const { onClose } = setup();
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalled();
  });
});
