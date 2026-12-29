// web/src/components/settings/__tests__/RoleDialog.test.tsx
//
// The role editor is presentational: the areas and the other roles arrive as
// props, and `onSubmit` receives one `ConsoleRole`.
import { render, screen, within } from "@testing-library/react";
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
  it("warns on exactly the areas the server marks as equal to full admin", () => {
    setup();
    expect(screen.getAllByText(/edit is equal to full admin/i)).toHaveLength(4);
    for (const name of ["Access rules", "SCIM tokens", "Workflows", "Requests and grants"]) {
      expect(screen.getByRole("group", { name }).textContent).toMatch(/equal to full admin/i);
    }
    for (const name of ["API keys", "Account sync", "Audit log", "All sandboxes"]) {
      expect(screen.getByRole("group", { name }).textContent).not.toMatch(/full admin/i);
    }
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

describe("RoleDialog admin pages", () => {
  const PAGE_LABELS = ["Audit log", "Workflows", "Requests and grants", "All sandboxes"];
  const HINT = "Nothing to edit on this page yet. Edit works the same as Read only.";
  const radio = (area: string, name: string) =>
    within(screen.getByRole("group", { name: area })).getByRole("radio", { name });

  it("lists them in their own group, each with the levels the server sends", () => {
    setup();
    const settings = screen.getByRole("group", { name: "Settings" });
    const pages = screen.getByRole("group", { name: "Admin pages" });
    expect(within(settings).getByRole("group", { name: "API keys" })).toBeInTheDocument();
    expect(within(settings).queryByRole("group", { name: "Audit log" })).not.toBeInTheDocument();
    for (const label of PAGE_LABELS) {
      const area = within(pages).getByRole("group", { name: label });
      expect(within(area).getAllByRole("radio")).toHaveLength(3);
      expect(within(area).getByRole("radio", { name: "None" })).toBeChecked();
    }
  });

  it("offers only two levels when the server lists two", () => {
    setup({ areas: AREAS.map((a) => ({ ...a, levels: ["none", "read"] })) });
    expect(screen.queryByRole("radio", { name: "Edit" })).not.toBeInTheDocument();
  });

  it.each(["Audit log", "All sandboxes"])("says %s has nothing to edit once Edit is selected", async (label) => {
    const user = userEvent.setup();
    setup();
    expect(screen.queryByText(HINT)).not.toBeInTheDocument();
    await user.click(radio(label, "Read only"));
    expect(screen.queryByText(HINT)).not.toBeInTheDocument();
    await user.click(radio(label, "Edit"));
    expect(radio(label, "Edit")).toHaveAccessibleDescription(HINT);
  });

  it("shows no such hint on an area that has something to edit", async () => {
    const user = userEvent.setup();
    setup();
    await user.click(radio("Workflows", "Edit"));
    await user.click(radio("Requests and grants", "Edit"));
    expect(screen.queryByText(HINT)).not.toBeInTheDocument();
  });

  it("saves edit on an admin page", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup();
    await user.type(screen.getByLabelText(/^name/i), "IT");
    await user.click(radio("Requests and grants", "Edit"));
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    expect((onSubmit.mock.calls[0]![0] as ConsoleRole).permissions).toEqual({ requests: "edit" });
  });

  it("saves the chosen admin pages at Read", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup();
    await user.type(screen.getByLabelText(/^name/i), "Security");
    for (const label of ["Audit log", "Workflows"]) {
      const area = screen.getByRole("group", { name: label });
      await user.click(within(area).getByRole("radio", { name: "Read only" }));
    }
    await user.click(screen.getByRole("button", { name: /^save role$/i }));
    expect((onSubmit.mock.calls[0]![0] as ConsoleRole).permissions).toEqual({
      audit: "read",
      workflows: "read",
    });
  });

  it("shows them selected when the role is reopened", () => {
    setup({ role: { ...EXISTING, permissions: { audit: "read", workflows: "read" } } });
    for (const label of ["Audit log", "Workflows"]) {
      const area = screen.getByRole("group", { name: label });
      expect(within(area).getByRole("radio", { name: "Read only" })).toBeChecked();
    }
    const sandboxes = screen.getByRole("group", { name: "All sandboxes" });
    expect(within(sandboxes).getByRole("radio", { name: "None" })).toBeChecked();
  });

  it("omits the group when an older server sends no page areas", () => {
    setup({ areas: AREAS.slice(0, 4) });
    expect(screen.queryByRole("group", { name: "Admin pages" })).not.toBeInTheDocument();
  });
});
