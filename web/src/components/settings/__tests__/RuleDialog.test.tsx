// web/src/components/settings/__tests__/RuleDialog.test.tsx
//
// Task 10 — author or edit one ordered access rule. Presentational, same
// idiom as the deleted per-permission policy dialog and WorkflowDialog:
// options and `onSubmit` arrive as
// props, so these assertions are about THIS component's own logic, not
// transport. RulesSection owns the fetching, the draft state and the mutation.
//
// THREE THINGS THIS FILE PINS:
//
//  1. Field rendering changes with the chosen action and principal mode —
//     description, action, providers, accounts, permissions, principal,
//     enabled are all present, and the principal sub-fields (groups
//     multi-select, users email input) only render in "Specific" mode.
//  2. Client-side email-shape validation (`x@y.z`) on the users input, so a
//     malformed address never reaches the draft.
//  3. The submit payload is a `DraftRule`-shaped object (not a `RuleWrite`
//     wire body — RulesSection's own `draftToWrite` does that lowering), with
//     `rule_id: null` for a brand-new rule and the row's own id preserved on
//     an edit.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { render } from "@testing-library/react";
import { RuleDialog } from "../RuleDialog";
import type { DraftRule } from "../ruleDraft";

const PROVIDERS = ["aws", "tencent", "alicloud"];
const PERMISSIONS_BY_PROVIDER: Record<string, string[]> = {
  aws: ["AdministratorAccess", "ReadOnlyAccess"],
  tencent: ["AdminPermissions", "Billing", "ReadOnly"],
  alicloud: ["AliyunOSSFullAccess"],
};
const ACCOUNTS = [
  { account_id: "123456789012", label: "demo-prod (123456789012)", provider: "aws" },
  { account_id: "200000000001", label: "tencent-staging (200000000001)", provider: "tencent" },
];
const GROUPS = [
  { scim_id: "11111111-1111-4111-8111-111111111111", display_name: "data-team" },
  { scim_id: "22222222-2222-4222-8222-222222222222", display_name: "sre" },
];

const EXISTING_RULE: DraftRule = {
  draftKey: "rule-1",
  rule_id: "rule-1",
  description: "Allow read-only for SRE",
  providers: ["aws"],
  accounts: ["*"],
  permissions: ["ReadOnlyAccess"],
  principal: {
    everyone: false,
    groups: [{ scim_id: "22222222-2222-4222-8222-222222222222", display_name: "sre", exists: true }],
    users: [],
  },
  action: "allow",
  enabled: true,
  created_at: "2026-08-20T00:00:00Z",
  updated_at: "2026-08-21T00:00:00Z",
  updated_by: "admin@example.org",
};

function renderDialog(props: Partial<React.ComponentProps<typeof RuleDialog>> = {}) {
  const onSubmit = vi.fn().mockResolvedValue(undefined);
  const onClose = vi.fn();
  const utils = render(
    <RuleDialog
      open
      providers={PROVIDERS}
      permissionsByProvider={PERMISSIONS_BY_PROVIDER}
      accounts={ACCOUNTS}
      groups={GROUPS}
      onSubmit={onSubmit}
      onClose={onClose}
      {...props}
    />,
  );
  return { ...utils, onSubmit, onClose };
}

/** Open a multi-select combobox and pick one option from its listbox. */
async function pick(
  user: ReturnType<typeof userEvent.setup>,
  dialog: HTMLElement,
  field: "Permissions" | "Groups",
  option: string,
) {
  await user.click(within(dialog).getByRole("combobox", { name: field }));
  await user.click(within(dialog).getByRole("option", { name: option }));
}

/** The labels a combobox currently offers (opens it; Escape closes it again). */
async function offered(
  user: ReturnType<typeof userEvent.setup>,
  dialog: HTMLElement,
  field: "Permissions" | "Groups",
) {
  await user.click(within(dialog).getByRole("combobox", { name: field }));
  const labels = within(dialog)
    .queryAllByRole("option")
    .map((o) => o.textContent);
  await user.keyboard("{Escape}");
  return labels;
}

describe("RuleDialog", () => {
  it("renders description, action, providers, permissions, principal and enabled fields", async () => {
    renderDialog();
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText(/description/i)).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /^allow$/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /require approval/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /^deny$/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("checkbox", { name: "aws" })).toBeInTheDocument();
    expect(within(dialog).getByRole("checkbox", { name: "tencent" })).toBeInTheDocument();
    expect(within(dialog).getByRole("checkbox", { name: "alicloud" })).toBeInTheDocument();
    expect(within(dialog).getByRole("checkbox", { name: /all providers/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /^everyone$/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /specific/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("switch", { name: /enabled/i })).toBeInTheDocument();
  });

  // Behavior: permissions offered are scoped to the CHOSEN provider(s), same
  // "never pool across providers" discipline the deleted per-permission
  // policy dialog pinned.
  it("offers permissions from permissionsByProvider for the checked provider, plus 'All permissions'", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));

    expect(await offered(user, dialog, "Permissions")).toEqual([
      "AdminPermissions",
      "Billing",
      "ReadOnly",
    ]);
    expect(within(dialog).getByRole("checkbox", { name: /all permissions/i })).toBeInTheDocument();
    // Never pooled: an aws-only permission must not appear once aws is unchecked.
    expect(await offered(user, dialog, "Permissions")).not.toContain("AdministratorAccess");
  });

  it("hides the permissions dropdown while 'All permissions' is on, and submits ['*']", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await pick(user, dialog, "Permissions", "ReadOnlyAccess");

    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    expect(within(dialog).queryByRole("combobox", { name: "Permissions" })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    expect((onSubmit.mock.calls[0]![0] as DraftRule).permissions).toEqual(["*"]);
  });

  it("shows an edited rule's saved permissions as chips and removes one through its x", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog({
      rule: { ...EXISTING_RULE, permissions: ["AdministratorAccess", "ReadOnlyAccess"] },
    });
    const dialog = await screen.findByRole("dialog");

    expect(
      within(dialog).getByRole("button", { name: "Remove AdministratorAccess" }),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Remove ReadOnlyAccess" }));
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    expect((onSubmit.mock.calls[0]![0] as DraftRule).permissions).toEqual(["AdministratorAccess"]);
  });

  it("offers a permission only once: picking it moves it from the list to a chip", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));

    await pick(user, dialog, "Permissions", "AdministratorAccess");
    await pick(user, dialog, "Permissions", "ReadOnlyAccess");

    expect(await offered(user, dialog, "Permissions")).toEqual([]);
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    expect((onSubmit.mock.calls[0]![0] as DraftRule).permissions).toEqual([
      "AdministratorAccess",
      "ReadOnlyAccess",
    ]);
  });

  it("shows the caller's own empty text when no provider or no SCIM group is available", async () => {
    const user = userEvent.setup();
    renderDialog({ groups: [] });
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("combobox", { name: "Permissions" }));
    expect(within(dialog).getByText("Choose a provider to see its permissions.")).toBeInTheDocument();
    await user.keyboard("{Escape}");

    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));
    await user.click(within(dialog).getByRole("combobox", { name: "Groups" }));
    expect(within(dialog).getByText("No SCIM groups are available yet.")).toBeInTheDocument();
  });

  it("does not claim nothing exists when a provider is chosen and the list is merely exhausted or unmatched", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await pick(user, dialog, "Permissions", "AdministratorAccess");
    await pick(user, dialog, "Permissions", "ReadOnlyAccess");

    await user.click(within(dialog).getByRole("combobox", { name: "Permissions" }));
    expect(within(dialog).getByText("All options selected")).toBeInTheDocument();
    expect(
      within(dialog).queryByText("Choose a provider to see its permissions."),
    ).not.toBeInTheDocument();
    await user.keyboard("{Escape}");

    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));
    await user.type(within(dialog).getByRole("combobox", { name: "Groups" }), "zzz");
    expect(within(dialog).getByText("No matches")).toBeInTheDocument();
    expect(within(dialog).queryByText("No SCIM groups are available yet.")).not.toBeInTheDocument();
  });

  it("shows the validation message when no permission is chosen", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "Choose at least one permission, or All permissions.",
    );
    expect(onSubmit).not.toHaveBeenCalled();
  });

  describe("aws-sandbox provider", () => {
    const WARNING =
      "Sandbox requests that need approval aren't supported yet. People matching this rule will be refused.";
    const SANDBOX = "AWS sandbox (lease)";

    it("labels the provider 'AWS sandbox (lease)'", async () => {
      renderDialog({ providers: [...PROVIDERS, "aws-sandbox"] });
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByRole("checkbox", { name: SANDBOX })).toBeInTheDocument();
    });

    it("warns for require_approval, not for allow or deny", async () => {
      const user = userEvent.setup();
      renderDialog({ providers: [...PROVIDERS, "aws-sandbox"] });
      const dialog = await screen.findByRole("dialog");
      await user.click(within(dialog).getByRole("checkbox", { name: SANDBOX }));
      expect(within(dialog).queryByText(WARNING)).not.toBeInTheDocument();
      await user.click(within(dialog).getByRole("radio", { name: /require approval/i }));
      expect(within(dialog).getByText(WARNING)).toBeInTheDocument();
      await user.click(within(dialog).getByRole("radio", { name: /^deny$/i }));
      expect(within(dialog).queryByText(WARNING)).not.toBeInTheDocument();
      await user.click(within(dialog).getByRole("radio", { name: /^allow$/i }));
      expect(within(dialog).queryByText(WARNING)).not.toBeInTheDocument();
    });

    it("does not warn for require_approval on an ordinary provider", async () => {
      const user = userEvent.setup();
      renderDialog({ providers: [...PROVIDERS, "aws-sandbox"] });
      const dialog = await screen.findByRole("dialog");
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("radio", { name: /require approval/i }));
      expect(within(dialog).queryByText(WARNING)).not.toBeInTheDocument();
    });

    it("warns when an existing require_approval rule names aws-sandbox", async () => {
      renderDialog({
        providers: [...PROVIDERS, "aws-sandbox"],
        rule: { ...EXISTING_RULE, providers: ["aws", "aws-sandbox"], action: "require_approval" },
      });
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText(WARNING)).toBeInTheDocument();
    });

    it("suggests lease and * only when aws-sandbox is the sole provider", async () => {
      const user = userEvent.setup();
      renderDialog({ providers: [...PROVIDERS, "aws-sandbox"] });
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).queryByTestId("sandbox-permission-suggestion")).not.toBeInTheDocument();
      expect(within(dialog).queryByTestId("sandbox-accounts-suggestion")).not.toBeInTheDocument();

      await user.click(within(dialog).getByRole("checkbox", { name: SANDBOX }));
      expect(within(dialog).getByTestId("sandbox-permission-suggestion")).toHaveTextContent("lease");
      expect(within(dialog).getByTestId("sandbox-accounts-suggestion")).toHaveTextContent("*");

      // A second provider ends the suggestion: the vocabularies no longer line up.
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      expect(within(dialog).queryByTestId("sandbox-permission-suggestion")).not.toBeInTheDocument();
      expect(within(dialog).queryByTestId("sandbox-accounts-suggestion")).not.toBeInTheDocument();
    });

    it("submits the suggested lease permission and all accounts", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog({ providers: [...PROVIDERS, "aws-sandbox"] });
      const dialog = await screen.findByRole("dialog");
      await user.click(within(dialog).getByRole("checkbox", { name: SANDBOX }));
      await pick(user, dialog, "Permissions", "lease");
      await user.click(within(dialog).getByRole("button", { name: /^save/i }));
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(onSubmit.mock.calls[0][0]).toMatchObject({
        providers: ["aws-sandbox"],
        permissions: ["lease"],
        accounts: ["*"],
      });
    });
  });

  // Field rendering per PRINCIPAL MODE (behavior contract item 1 of this file).
  it("shows the groups multi-select and users input only in Specific principal mode", async () => {
    const user = userEvent.setup();
    renderDialog();
    const dialog = await screen.findByRole("dialog");

    // Everyone is the default; neither sub-field shows yet.
    expect(within(dialog).queryByText(/^groups$/i)).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/users?\s*\(email/i)).not.toBeInTheDocument();

    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));

    expect(within(dialog).getByText(/^groups$/i)).toBeInTheDocument();
    expect(within(dialog).getByRole("combobox", { name: "Groups" })).toBeInTheDocument();
    expect(within(dialog).getByLabelText(/users?\s*\(email/i)).toBeInTheDocument();
  });

  // Field rendering per ACTION MODE: the three-way action choice always
  // renders as a radio group regardless of which is picked, but this asserts
  // exactly one is checked for an edit target, proving the mode is READ from
  // the row rather than always defaulting.
  it("preselects the row's own action when editing", async () => {
    renderDialog({ rule: EXISTING_RULE });
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: /^allow$/i })).toBeChecked();
    expect(within(dialog).getByRole("radio", { name: /require approval/i })).not.toBeChecked();
    expect(within(dialog).getByRole("radio", { name: /^deny$/i })).not.toBeChecked();
  });

  it("preselects Specific principal mode and prefills groups when editing a group-scoped rule", async () => {
    const user = userEvent.setup();
    renderDialog({ rule: EXISTING_RULE });
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: /specific/i })).toBeChecked();
    expect(within(dialog).getByRole("button", { name: "Remove sre" })).toBeInTheDocument();
    // The chosen group is a chip, so it is no longer offered in the list.
    expect(await offered(user, dialog, "Groups")).toEqual(["data-team"]);
  });

  // VALIDATION (behavior contract item 2): client-side email-shape check.
  it("rejects a malformed users entry with an x@y.z shape validation message", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));
    await user.type(within(dialog).getByLabelText(/users?\s*\(email/i), "not-an-email");
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent(/valid email/i);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("accepts comma- or space-separated valid emails", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));
    await user.type(
      within(dialog).getByLabelText(/users?\s*\(email/i),
      "a@b.com, c@d.com d@e.com",
    );
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.principal.users).toEqual(["a@b.com", "c@d.com", "d@e.com"]);
  });

  // SUBMIT PAYLOAD SHAPE (behavior contract item 3): a Rule-shaped draft, not
  // a wire RuleWrite — RulesSection does the RuleWrite lowering itself.
  it("submits a Rule-shaped draft with rule_id: null for a brand-new rule", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    await user.type(within(dialog).getByLabelText(/description/i), "New rule");
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.rule_id).toBeNull();
    expect(submitted.description).toBe("New rule");
    expect(submitted.providers).toEqual(["aws"]);
    expect(submitted.permissions).toEqual(["*"]);
    expect(submitted.action).toBe("allow");
    expect(submitted.enabled).toBe(true);
    expect(submitted.principal).toEqual({ everyone: true, groups: [], users: [] });
  });

  it("preserves the row's own rule_id on an edit submit", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog({ rule: EXISTING_RULE });
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.rule_id).toBe("rule-1");
  });

  it("submits groups as {scim_id, display_name, exists: true} entries derived from the checked options", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("radio", { name: /specific/i }));
    await pick(user, dialog, "Groups", "data-team");
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.principal.groups).toEqual([
      { scim_id: "11111111-1111-4111-8111-111111111111", display_name: "data-team", exists: true },
    ]);
  });

  it("defaults enabled to on for a new rule", async () => {
    renderDialog();
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("switch", { name: /enabled/i })).toHaveAttribute(
      "aria-checked",
      "true",
    );
  });

  it("preselects 'All accounts' when the rule's accounts is ['*']", async () => {
    renderDialog({ rule: EXISTING_RULE });
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("checkbox", { name: /all accounts/i })).toBeChecked();
  });

  it("submits accounts: ['*'] when 'All accounts' is on (the default)", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    expect(within(dialog).getByRole("checkbox", { name: /all accounts/i })).toBeChecked();
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.accounts).toEqual(["*"]);
  });

  it("submits the searched, checked account ids when 'All accounts' is off", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    // "All accounts" defaults ON; switch it off to reveal the search + list.
    await user.click(within(dialog).getByRole("checkbox", { name: /all accounts/i }));
    await user.click(
      within(dialog).getByRole("checkbox", { name: /demo-prod \(123456789012\)/i }),
    );
    await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
    expect(submitted.accounts).toEqual(["123456789012"]);
  });

  it("requires at least one provider before submitting", async () => {
    const user = userEvent.setup();
    const { onSubmit } = renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent(/provider/i);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("closes without submitting on Cancel", async () => {
    const user = userEvent.setup();
    const { onSubmit, onClose } = renderDialog();
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /cancel/i }));
    expect(onClose).toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  // Post-review fix: "All providers" must submit the LITERAL wildcard
  // `["*"]`, the same way "All accounts"/"All permissions" do — the wire
  // contract has a real `providers: ["*"]` segment (RuleWrite._known_providers,
  // src/api/routers/rules.py), so freezing to every provider known TODAY
  // would silently stop covering a future fifth provider.
  describe("'All providers' wildcard (post-review fix)", () => {
    it("submits providers: ['*'] when 'All providers' is checked", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog();
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("checkbox", { name: /all providers/i }));
      await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.providers).toEqual(["*"]);
    });

    it("checks 'All providers' when editing a rule whose providers is ['*']", async () => {
      const wildcardRule: DraftRule = { ...EXISTING_RULE, providers: ["*"] };
      renderDialog({ rule: wildcardRule });
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByRole("checkbox", { name: /all providers/i })).toBeChecked();
      // The individual provider checkboxes are hidden while the wildcard is
      // checked (mirrors the accounts/permissions "All X hides the list"
      // idiom elsewhere in this file).
      expect(within(dialog).queryByRole("checkbox", { name: "aws" })).not.toBeInTheDocument();
    });

    it("checking all three providers individually still submits the three real names, not the wildcard", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog();
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
      await user.click(within(dialog).getByRole("checkbox", { name: "alicloud" }));
      await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.providers).toEqual(["aws", "tencent", "alicloud"]);
    });

    it("offers permissions from every provider once 'All providers' is checked", async () => {
      const user = userEvent.setup();
      renderDialog();
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("checkbox", { name: /all providers/i }));

      const labels = await offered(user, dialog, "Permissions");
      expect(labels).toContain("AdministratorAccess");
      expect(labels).toContain("Billing");
      expect(labels).toContain("AliyunOSSFullAccess");
    });
  });

  // Post-review fix (finding 4): unchecking a provider must drop a selected
  // permission that is no longer offered by any STILL-checked provider —
  // the deleted per-permission policy dialog's "clear what the new scope no
  // longer allows" discipline, generalized to the checkbox-set version here.
  describe("pruning stale permissions on provider narrowing (post-review fix)", () => {
    it("drops a selected permission from the submit payload once its only provider is unchecked", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog();
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
      await pick(user, dialog, "Permissions", "Billing");
      // aws offers no "Billing" permission, so checking it and unchecking
      // tencent should prune the now-unreachable selection.
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));

      await pick(user, dialog, "Permissions", "AdministratorAccess");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.permissions).toEqual(["AdministratorAccess"]);
    });

    it("keeps a selected permission still offered by a remaining checked provider", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog();
      const dialog = await screen.findByRole("dialog");

      // aws and tencent both exist as separate checkboxes; pick a permission
      // that only tencent offers, then toggle aws on and back off — tencent
      // stays checked throughout, so the selection must survive.
      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
      await pick(user, dialog, "Permissions", "Billing");
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));

      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.permissions).toEqual(["Billing"]);
    });

    it("leaves 'All permissions' checked when a provider is unchecked", async () => {
      const user = userEvent.setup();
      renderDialog();
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
      await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));

      expect(within(dialog).getByRole("checkbox", { name: /all permissions/i })).toBeChecked();
    });
  });

  // Post-review fix (finding 2): a dangling group referenced by the rule
  // being edited must stay OFFERED (and pre-checked), not vanish from the
  // form the moment the directory no longer knows about it.
  describe("dangling group retention on edit (post-review fix)", () => {
    const DANGLING_RULE: DraftRule = {
      ...EXISTING_RULE,
      principal: {
        everyone: false,
        groups: [
          { scim_id: "22222222-2222-4222-8222-222222222222", display_name: "sre", exists: true },
          { scim_id: "99999999-9999-4999-8999-999999999999", display_name: null, exists: false },
        ],
        users: [],
      },
    };

    it("shows a dangling group the rule references as a chip marked no-longer-existing", async () => {
      renderDialog({ rule: DANGLING_RULE });
      const dialog = await screen.findByRole("dialog");

      expect(
        within(dialog).getByRole("button", { name: "Remove 99999999-9999-4999-8999-999999999999" }),
      ).toBeInTheDocument();
      expect(within(dialog).getByText(/no longer exists/i)).toBeInTheDocument();
    });

    it("lets the admin drop a dangling group through its chip, and only then loses it", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog({ rule: DANGLING_RULE });
      const dialog = await screen.findByRole("dialog");

      await user.click(
        within(dialog).getByRole("button", { name: "Remove 99999999-9999-4999-8999-999999999999" }),
      );
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.principal.groups.map((g) => g.scim_id)).toEqual([
        "22222222-2222-4222-8222-222222222222",
      ]);
    });

    it("keeps a dangling group when the admin adds a live group alongside it", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog({ rule: DANGLING_RULE });
      const dialog = await screen.findByRole("dialog");

      await pick(user, dialog, "Groups", "data-team");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      expect(submitted.principal.groups.map((g) => [g.scim_id, g.exists]).sort()).toEqual(
        [
          ["11111111-1111-4111-8111-111111111111", true],
          ["22222222-2222-4222-8222-222222222222", true],
          ["99999999-9999-4999-8999-999999999999", false],
        ].sort(),
      );
    });

    it("keeps BOTH the live and dangling group ids in the payload when saved unchanged", async () => {
      const user = userEvent.setup();
      const { onSubmit } = renderDialog({ rule: DANGLING_RULE });
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      const ids = submitted.principal.groups.map((g) => g.scim_id).sort();
      expect(ids).toEqual(
        [
          "22222222-2222-4222-8222-222222222222",
          "99999999-9999-4999-8999-999999999999",
        ].sort(),
      );
      // The dangling entry's `exists` reflects CURRENT liveness, never a
      // hardcoded `true` — otherwise a no-op save would resurrect the
      // failed badge's own precondition.
      const stale = submitted.principal.groups.find(
        (g) => g.scim_id === "99999999-9999-4999-8999-999999999999",
      );
      expect(stale?.exists).toBe(false);
    });

    it("round-trips a rule scoped to ONLY a dangling group without producing an empty principal", async () => {
      const onlyDangling: DraftRule = {
        ...EXISTING_RULE,
        principal: {
          everyone: false,
          groups: [
            { scim_id: "99999999-9999-4999-8999-999999999999", display_name: null, exists: false },
          ],
          users: [],
        },
      };
      const user = userEvent.setup();
      const { onSubmit } = renderDialog({ rule: onlyDangling });
      const dialog = await screen.findByRole("dialog");

      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalled());
      const submitted = onSubmit.mock.calls[0]![0] as DraftRule;
      // Not emptied: `principal.groups` still carries the one dangling id
      // rather than silently collapsing to a principal nothing can ever
      // match (`everyone: false, groups: [], users: []`, which the server's
      // `PrincipalWrite` accepts with no cross-field validator, so this is
      // not a 422 case — it is a silent-dead-rule case, checked here).
      expect(submitted.principal.groups).toEqual([
        { scim_id: "99999999-9999-4999-8999-999999999999", display_name: null, exists: false },
      ]);
    });
  });
});

// The account checklist follows the Providers checkboxes: ticking only
// "tencent" must not offer aws/alicloud accounts.
describe("RuleDialog account list follows the provider selection", () => {
  const MIXED_ACCOUNTS = [
    { account_id: "123456789012", label: "demo-prod (123456789012)", provider: "aws" },
    { account_id: "200000000001", label: "tencent-staging (200000000001)", provider: "tencent" },
    { account_id: "300000000001", label: "ali-main (300000000001)", provider: "alicloud" },
  ];

  async function openAccounts(props: Partial<React.ComponentProps<typeof RuleDialog>> = {}) {
    const user = userEvent.setup();
    renderDialog({ accounts: MIXED_ACCOUNTS, ...props });
    const dialog = await screen.findByRole("dialog");
    return { user, dialog };
  }

  const account = (dialog: HTMLElement, id: string) =>
    within(dialog).queryByRole("checkbox", { name: new RegExp(id) });

  it("lists only tencent accounts when only tencent is ticked", async () => {
    const { user, dialog } = await openAccounts();
    await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all accounts/i }));

    expect(account(dialog, "200000000001")).toBeInTheDocument();
    expect(account(dialog, "123456789012")).not.toBeInTheDocument();
    expect(account(dialog, "300000000001")).not.toBeInTheDocument();
  });

  it("lists accounts of every ticked provider", async () => {
    const { user, dialog } = await openAccounts();
    await user.click(within(dialog).getByRole("checkbox", { name: "tencent" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all accounts/i }));

    expect(account(dialog, "200000000001")).toBeInTheDocument();
    expect(account(dialog, "123456789012")).toBeInTheDocument();
    expect(account(dialog, "300000000001")).not.toBeInTheDocument();
  });

  it("lists every account while All providers is on", async () => {
    const { user, dialog } = await openAccounts();
    await user.click(within(dialog).getByRole("checkbox", { name: /all providers/i }));
    await user.click(within(dialog).getByRole("checkbox", { name: /all accounts/i }));

    expect(account(dialog, "200000000001")).toBeInTheDocument();
    expect(account(dialog, "123456789012")).toBeInTheDocument();
    expect(account(dialog, "300000000001")).toBeInTheDocument();
  });

  it("lists every account when All providers is off but nothing is ticked", async () => {
    const { user, dialog } = await openAccounts();
    await user.click(within(dialog).getByRole("checkbox", { name: /all accounts/i }));

    expect(account(dialog, "200000000001")).toBeInTheDocument();
    expect(account(dialog, "123456789012")).toBeInTheDocument();
  });

  it("keeps an already-selected account visible after its provider is unticked", async () => {
    const { user, dialog } = await openAccounts({
      rule: {
        ...EXISTING_RULE,
        providers: ["aws", "tencent"],
        accounts: ["123456789012"],
      },
    });
    await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));

    const kept = account(dialog, "123456789012");
    expect(kept).toBeInTheDocument();
    expect(kept).toBeChecked();
    expect(account(dialog, "200000000001")).toBeInTheDocument();
    expect(account(dialog, "300000000001")).not.toBeInTheDocument();
  });
});
