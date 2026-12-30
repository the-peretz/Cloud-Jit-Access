// web/src/components/workflows/__tests__/WorkflowDialog.test.tsx
//
// Task 12 — the approval-workflow builder dialog. Mirrors the ordered
// access-rules console's own RuleDialog.test.tsx shape and harness
// (`renderApp`, presentational props, no hooks inside the dialog itself) but
// pins THIS dialog's own load-bearing properties:
//
//  * FOUR VISUAL SECTIONS IN ONE DIALOG (Details, Trigger, Conditions,
//    Action) -- not a wizard with page-navigation state. The trigger is
//    fixed, rendered as READ-ONLY TEXT rather than a disabled control: a
//    disabled <select> implies other values exist, and "request_created" is
//    the only one there will ever be in v1.
//  * The dialog REFUSES TO SUBMIT WITH ZERO CONDITIONS and says why -- the
//    router's own >=1-condition guard, brought forward so an admin never
//    believes they authored a rule that a subsequent 400 then erases.
//  * Groups are offered by NAME, submitted as scim_id -- the same
//    constraint RuleDialog pins, for the same reason (useScimGroups
//    exists to make that split possible).
//  * Ruling 30 (this phase's ledger): the action's duration input produces
//    an INTEGER or nothing -- never a bool, float, or string -- because the
//    MCP door's identical guard was found to be dead code (Pydantic lax
//    coercion turns `true` into `1` before validation runs). This is a NEW
//    door and must not repeat that assumption.
//  * Ruling 29: a NON-NARROWING rule (only `_not_in` keys and/or duration
//    bounds, or a `providers_in` naming every supported provider) shows a
//    CONFIRM ("This rule will match most requests -- continue?"), never a
//    block -- such a rule can be entirely legitimate.
import { describe, expect, it, vi } from "vitest";
import userEvent from "@testing-library/user-event";
import { screen, waitFor, within } from "@testing-library/react";

import { renderApp } from "../../../test/render";
import { WorkflowDialog } from "../WorkflowDialog";
import type { Workflow } from "../../../api/types";

const GROUPS = [
  { scim_id: "11111111-1111-4111-8111-111111111111", display_name: "data-team", member_count: 3 },
  { scim_id: "22222222-2222-4222-8222-222222222222", display_name: "sre", member_count: 5 },
];

const PROVIDERS = ["aws", "tencent", "alicloud"];
const PERMISSIONS = ["AdminPermissions", "Billing", "ReadOnly"];
const ACCOUNTS = [{ account_id: "200000000001", label: "dev2 (200000000001)" }];

function setup(overrides: Partial<React.ComponentProps<typeof WorkflowDialog>> = {}) {
  const onSubmit = vi.fn().mockResolvedValue(undefined);
  const onClose = vi.fn();
  renderApp(
    <WorkflowDialog
      open
      groups={GROUPS}
      providers={PROVIDERS}
      permissions={PERMISSIONS}
      accounts={ACCOUNTS}
      onSubmit={onSubmit}
      onClose={onClose}
      {...overrides}
    />,
  );
  return { onSubmit, onClose };
}

/** Add one condition row of `type`, filling whatever control that type offers, so tests that only need "some condition" don't repeat the whole add-row dance. */
async function addProviderCondition(user: ReturnType<typeof userEvent.setup>, provider = "aws") {
  await user.click(screen.getByRole("button", { name: /add condition/i }));
  const typeSelect = screen.getAllByLabelText(/condition type/i).at(-1)!;
  await user.selectOptions(typeSelect, "providers_in");
  const valueControl = screen.getAllByLabelText(/providers/i).at(-1)!;
  await user.selectOptions(valueControl, provider);
}

const EDIT_WORKFLOW: Workflow = {
  workflow_id: "wf-1",
  name: "Auto-approve read-only",
  description: "Low-risk requests",
  enabled: true,
  priority: 1,
  trigger: "request.created",
  conditions: { permissions_in: ["ReadOnly"], providers_in: ["aws"] },
  action: { auto_approve: true, duration_hours: 4 },
  created_by: "admin@example.org",
  created_at: "2026-08-01T00:00:00Z",
  updated_by: null,
  updated_at: null,
};

describe("WorkflowDialog", () => {
  it("renders all four sections", () => {
    setup();
    expect(screen.getByRole("heading", { name: /details/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /trigger/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /conditions/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /action/i })).toBeInTheDocument();
  });

  it("shows the trigger as fixed, read-only text", () => {
    // No control: "request_created" is the only value, and a disabled select
    // implies others exist.
    setup();
    expect(screen.getByText(/when a request is created/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/trigger/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: /trigger/i })).not.toBeInTheDocument();
  });

  it("refuses to submit with no conditions and says why", async () => {
    // The edge half of the >=1-condition guard. A dialog that lets an admin
    // save an empty rule and reports a 400 afterwards has already let them
    // believe they authored something.
    const { onSubmit } = setup();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/name/i), "New rule");
    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    expect(onSubmit).not.toHaveBeenCalled();
    expect(await screen.findByText(/at least one condition/i)).toBeInTheDocument();
  });

  it("adds a condition row and offers the right control per type", async () => {
    setup();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /add condition/i }));

    const typeSelect = screen.getByLabelText(/condition type/i);
    await user.selectOptions(typeSelect, "providers_in");
    expect(screen.getByLabelText(/providers/i)).toBeInTheDocument();

    await user.selectOptions(typeSelect, "requested_duration_gte");
    expect(screen.getByLabelText(/minimum requested duration/i)).toBeInTheDocument();
  });

  it("offers group NAMES but submits scim_ids", async () => {
    // The whole reason useScimGroups returns both. Submitting a display name
    // is a 422, and the admin would have no idea which field was wrong.
    const { onSubmit } = setup();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/name/i), "Data team auto-approve");
    await user.click(screen.getByRole("button", { name: /add condition/i }));
    await user.selectOptions(screen.getByLabelText(/condition type/i), "requester_group_ids");

    const groupControl = screen.getByLabelText(/groups/i);
    expect(within(groupControl).getByRole("option", { name: "data-team" })).toBeInTheDocument();
    await user.selectOptions(groupControl, "data-team");

    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0].conditions.requester_group_ids).toEqual([
      "11111111-1111-4111-8111-111111111111",
    ]);
    expect(JSON.stringify(onSubmit.mock.calls[0][0])).not.toContain("data-team");
  });

  it("removes a condition row", async () => {
    setup();
    const user = userEvent.setup();
    await addProviderCondition(user);
    expect(screen.getByLabelText(/condition type/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /remove condition/i }));
    expect(screen.queryByLabelText(/condition type/i)).not.toBeInTheDocument();
  });

  it("submits Original duration as an action with no duration_hours", async () => {
    const { onSubmit } = setup();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/name/i), "Rule A");
    await addProviderCondition(user);
    // "Original duration" is the default radio selection.
    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0].action).toEqual({ auto_approve: true });
    expect(onSubmit.mock.calls[0][0].action).not.toHaveProperty("duration_hours");
  });

  it("submits Change duration as an action carrying the number", async () => {
    const { onSubmit } = setup();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/name/i), "Rule B");
    await addProviderCondition(user);
    await user.click(screen.getByRole("radio", { name: /change duration/i }));
    await user.type(screen.getByLabelText(/duration \(hours\)/i), "8");
    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0].action).toEqual({ auto_approve: true, duration_hours: 8 });
  });

  // Ruling 30a (this phase's ledger): the action duration input must produce
  // an INTEGER or nothing -- never a bool, float, or string. `_validate_action`
  // rejects anything outside 1-720; blank/zero/negative/non-numeric must never
  // reach onSubmit as a duration_hours value at all.
  describe("Ruling 30 -- action duration produces an integer or nothing", () => {
    it("refuses to submit Change duration with a blank number and says why", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule C");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      expect(await screen.findByText(/duration.*between 1 and 720/i)).toBeInTheDocument();
    });

    it("refuses zero", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule D");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      await user.type(screen.getByLabelText(/duration \(hours\)/i), "0");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      expect(await screen.findByText(/duration.*between 1 and 720/i)).toBeInTheDocument();
    });

    it("refuses a negative number", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule E");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      const durationInput = screen.getByLabelText(/duration \(hours\)/i);
      await user.type(durationInput, "-1");
      // Pin what actually landed in the control BEFORE clicking Save: without
      // this, an environment where "-1" is sanitized down to "" or "1" would
      // make this indistinguishable from the already-covered blank-value
      // case, and the assertion below would pass for the wrong reason.
      expect(durationInput).toHaveValue(-1);
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      expect(await screen.findByText(/duration.*between 1 and 720/i)).toBeInTheDocument();
    });

    it("refuses a value above 720", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule F");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      const durationInput = screen.getByLabelText(/duration \(hours\)/i);
      await user.type(durationInput, "721");
      expect(durationInput).toHaveValue(721);
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      expect(await screen.findByText(/duration.*between 1 and 720/i)).toBeInTheDocument();
    });

    it("submits a whole-number duration as a genuine integer, never a numeric string", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule G");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      await user.type(screen.getByLabelText(/duration \(hours\)/i), "12");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      const duration = onSubmit.mock.calls[0][0].action.duration_hours;
      expect(duration).toBe(12);
      expect(typeof duration).toBe("number");
      expect(Number.isInteger(duration)).toBe(true);
    });

    it("a fractional number input is rejected rather than silently truncated or floated through", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule H");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      const durationInput = screen.getByLabelText(/duration \(hours\)/i);
      await user.type(durationInput, "4.5");
      expect(durationInput).toHaveValue(4.5);
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      expect(await screen.findByText(/duration.*between 1 and 720/i)).toBeInTheDocument();
    });

    it("switching back to Original duration after typing a number omits duration_hours entirely", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Rule I");
      await addProviderCondition(user);
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      await user.type(screen.getByLabelText(/duration \(hours\)/i), "6");
      await user.click(screen.getByRole("radio", { name: /original duration/i }));
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(onSubmit.mock.calls[0][0].action).toEqual({ auto_approve: true });
    });
  });

  it("prefills every field in edit mode", () => {
    setup({ workflow: EDIT_WORKFLOW });
    expect(screen.getByLabelText(/name/i)).toHaveValue("Auto-approve read-only");
    expect(screen.getByLabelText(/description/i)).toHaveValue("Low-risk requests");
    expect(screen.getByRole("radio", { name: /change duration/i })).toBeChecked();
    expect(screen.getByLabelText(/duration \(hours\)/i)).toHaveValue(4);
    // Both authored conditions render as pre-populated rows -- and, not just
    // the count: each row's own TYPE and VALUE must round-trip too, or a
    // `rowsFromConditions` bug that produced two rows of the wrong shape
    // would still pass a length-only assertion. EDIT_WORKFLOW carries
    // `permissions_in: ["ReadOnly"]` and `providers_in: ["aws"]`.
    const typeSelects = screen.getAllByLabelText(/condition type/i) as HTMLSelectElement[];
    expect(typeSelects).toHaveLength(2);
    const types = typeSelects.map((select) => select.value).sort();
    expect(types).toEqual(["permissions_in", "providers_in"]);

    // `.closest()` starts matching at the element itself, and the <select>'s
    // OWN classes happen to include "rounded-md border" too -- so this must
    // walk from the select's PARENT, not the select, to reach the row's outer
    // container rather than matching the select against its own class list.
    const permissionsRowSelect = typeSelects.find((s) => s.value === "permissions_in")!;
    const permissionsRow = permissionsRowSelect.parentElement!.closest(
      ".rounded-md.border",
    ) as HTMLElement;
    expect(within(permissionsRow).getByLabelText("Permissions")).toHaveValue(["ReadOnly"]);

    const providersRowSelect = typeSelects.find((s) => s.value === "providers_in")!;
    const providersRow = providersRowSelect.parentElement!.closest(
      ".rounded-md.border",
    ) as HTMLElement;
    expect(within(providersRow).getByLabelText("Providers")).toHaveValue(["aws"]);
  });

  it("surfaces a submit error without closing the dialog", async () => {
    // Closing on error loses the admin's work and hides the reason.
    const onSubmit = vi.fn().mockRejectedValue(new Error("workflow already exists"));
    renderApp(
      <WorkflowDialog
        open
        groups={GROUPS}
        providers={PROVIDERS}
        permissions={PERMISSIONS}
        accounts={ACCOUNTS}
        onSubmit={onSubmit}
        onClose={vi.fn()}
      />,
    );
    const user = userEvent.setup();
    await user.type(screen.getByLabelText(/name/i), "Rule J");
    await addProviderCondition(user);
    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    expect(await screen.findByText(/workflow already exists/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /save workflow/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/name/i)).toHaveValue("Rule J");
  });

  it("closes on cancel without calling onSubmit", async () => {
    const { onSubmit, onClose } = setup();
    await userEvent.setup().click(screen.getByRole("button", { name: /cancel/i }));
    expect(onClose).toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("traps focus and restores it on close", async () => {
    const trigger = document.createElement("button");
    trigger.textContent = "New workflow";
    document.body.appendChild(trigger);
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    const { unmount } = renderApp(
      <WorkflowDialog
        open
        groups={GROUPS}
        providers={PROVIDERS}
        permissions={PERMISSIONS}
        accounts={ACCOUNTS}
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    // Entry: focus moves INTO the dialog, off the trigger.
    await waitFor(() => expect(document.activeElement).not.toBe(trigger));
    expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true);

    // Restore: unmounting (the dialog closing) must move focus back to the
    // trigger -- asserted BEFORE the trigger is removed from the document, so
    // this actually exercises `restoreFocus`'s outcome rather than merely its
    // no-throw path once the element is already gone.
    unmount();
    expect(document.activeElement).toBe(trigger);

    trigger.remove();
  });

  // Ruling 29 (this phase's ledger, defined here before it is coded): a rule is
  // non-narrowing when it contains only `_not_in` keys and/or duration bounds,
  // OR when `providers_in` names every supported provider. The affordance is a
  // CONFIRM, never a block -- such a rule can be entirely legitimate
  // ("auto-approve everywhere except prod").
  describe("Ruling 29 -- the non-narrowing confirm affordance", () => {
    it("fires for a rule whose only condition is providers_not_in", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Everywhere except prod");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "providers_not_in");
      await user.selectOptions(screen.getByLabelText(/not providers/i), "aws");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(
        await screen.findByText(/this rule will match most requests/i),
      ).toBeInTheDocument();
      // A confirm, never a block: onSubmit has not fired YET (awaiting the
      // admin's confirm), but the dialog has not rejected the rule either --
      // there is no "at least one condition" validation error alongside it.
      expect(onSubmit).not.toHaveBeenCalled();
      expect(screen.queryByText(/at least one condition/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /continue/i }));
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    });

    it("fires for a rule whose only condition is a duration bound", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Any short request");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "requested_duration_lte");
      await user.type(screen.getByLabelText(/maximum requested duration/i), "4");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(
        await screen.findByText(/this rule will match most requests/i),
      ).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /continue/i }));
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    });

    it("fires for a providers_in listing every supported provider", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "All providers");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "providers_in");
      const providersControl = screen.getByLabelText("Providers");
      await user.selectOptions(providersControl, ["aws", "tencent", "alicloud"]);
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      expect(
        await screen.findByText(/this rule will match most requests/i),
      ).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /continue/i }));
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    });

    it("does NOT fire for a narrowing providers_in naming only some providers", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "AWS only");
      await addProviderCondition(user, "aws");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(screen.queryByText(/this rule will match most requests/i)).not.toBeInTheDocument();
    });

    it("does NOT fire for a narrowing permissions_in condition", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "ReadOnly only");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "permissions_in");
      await user.selectOptions(screen.getByLabelText("Permissions"), "ReadOnly");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(screen.queryByText(/this rule will match most requests/i)).not.toBeInTheDocument();
    });

    // The discriminating case: `providers_in` naming EVERY supported provider
    // is non-narrowing on its own (the case above), but a rule that ALSO
    // scopes to one requester group is genuinely narrow -- it only fires for
    // that one group, regardless of how many providers it lists. A predicate
    // that checked `providers_in` first (before the other keys) would wrongly
    // confirm this rule.
    it("does NOT fire for providers_in naming every provider when a requester_group_ids condition narrows it", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "All providers, one group");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "providers_in");
      await user.selectOptions(screen.getByLabelText("Providers"), ["aws", "tencent", "alicloud"]);

      await user.click(screen.getByRole("button", { name: /add condition/i }));
      const typeSelects = screen.getAllByLabelText(/condition type/i);
      await user.selectOptions(typeSelects.at(-1)!, "requester_group_ids");
      await user.selectOptions(screen.getByLabelText(/groups/i), "data-team");

      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(screen.queryByText(/this rule will match most requests/i)).not.toBeInTheDocument();
    });

    it("withdraws the confirm on any edit and saves only what is then shown", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Edited after asking");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "requested_duration_lte");
      await user.type(screen.getByLabelText(/maximum requested duration/i), "4");

      const ask = async () => {
        await user.click(screen.getByRole("button", { name: /save workflow/i }));
        await screen.findByText(/this rule will match most requests/i);
      };
      const expectWithdrawn = () => {
        expect(screen.queryByRole("button", { name: /continue/i })).not.toBeInTheDocument();
        expect(screen.queryByText(/this rule will match most requests/i)).not.toBeInTheDocument();
      };

      await ask();
      await user.type(screen.getByLabelText(/maximum requested duration/i), "8");
      expectWithdrawn();

      await ask();
      await user.click(screen.getByRole("radio", { name: /change duration/i }));
      expectWithdrawn();
      await user.type(screen.getByLabelText("Duration (hours)"), "2");

      await ask();
      await user.type(screen.getByLabelText("Duration (hours)"), "4");
      expectWithdrawn();
      expect(onSubmit).not.toHaveBeenCalled();

      await ask();
      await user.click(screen.getByRole("button", { name: /continue/i }));
      await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
      expect(onSubmit.mock.calls[0]![0]).toMatchObject({
        conditions: { requested_duration_lte: 48 },
        action: { auto_approve: true, duration_hours: 24 },
      });
    });

    it("checks the form again on Continue", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Renamed after asking");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "providers_not_in");
      await user.selectOptions(screen.getByLabelText(/not providers/i), "aws");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));
      await screen.findByText(/this rule will match most requests/i);

      await user.clear(screen.getByLabelText(/name/i));
      await user.click(screen.getByRole("button", { name: /continue/i }));

      expect(await screen.findByText(/name this rule/i)).toBeInTheDocument();
      expect(onSubmit).not.toHaveBeenCalled();
    });

    it("cancelling the confirm does not submit", async () => {
      const { onSubmit } = setup();
      const user = userEvent.setup();
      await user.type(screen.getByLabelText(/name/i), "Everywhere except prod, cancelled");
      await user.click(screen.getByRole("button", { name: /add condition/i }));
      await user.selectOptions(screen.getByLabelText(/condition type/i), "providers_not_in");
      await user.selectOptions(screen.getByLabelText(/not providers/i), "aws");
      await user.click(screen.getByRole("button", { name: /save workflow/i }));

      await screen.findByText(/this rule will match most requests/i);
      await user.click(screen.getByRole("button", { name: /go back/i }));

      expect(onSubmit).not.toHaveBeenCalled();
      // The dialog itself must still be open with the admin's work intact --
      // a confirm is not a close.
      expect(screen.getByLabelText(/name/i)).toHaveValue("Everywhere except prod, cancelled");
    });
  });
});

describe("WorkflowDialog account condition search", () => {
  const MANY = [
    { account_id: "200000000001", label: "dev2 (200000000001)" },
    { account_id: "200000000002", label: "security-prod (200000000002)" },
    { account_id: "300099887766", label: "billing-sandbox (300099887766)" },
  ];

  /** Add an `account_ids_in` row and return its search box + account multi-select. */
  async function addAccountCondition(user: ReturnType<typeof userEvent.setup>) {
    await user.click(screen.getByRole("button", { name: /add condition/i }));
    const typeSelect = screen.getAllByLabelText(/condition type/i).at(-1)!;
    await user.selectOptions(typeSelect, "account_ids_in");
    return {
      search: screen.getAllByLabelText(/search accounts/i).at(-1)!,
      select: screen.getAllByLabelText(/^accounts$/i).at(-1)!,
    };
  }

  function optionLabels(select: HTMLElement) {
    return within(select).getAllByRole("option").map((o) => o.textContent);
  }

  it("narrows the account options as the admin types", async () => {
    setup({ accounts: MANY });
    const user = userEvent.setup();
    const { search, select } = await addAccountCondition(user);

    expect(optionLabels(select)).toHaveLength(3);

    await user.type(search, "security");

    const labels = optionLabels(select);
    expect(labels).toEqual(["security-prod (200000000002)"]);
  });

  it("narrows on a partial account id too", async () => {
    setup({ accounts: MANY });
    const user = userEvent.setup();
    const { search, select } = await addAccountCondition(user);

    await user.type(search, "3000998");
    expect(optionLabels(select)).toEqual(["billing-sandbox (300099887766)"]);
  });

  it("KEEPS already-picked accounts when the search no longer matches them", async () => {
    // THE trap this search box has to avoid. MultiSelectField is a controlled
    // <select multiple> whose onChange rebuilds the value from the DOM's
    // selectedOptions, so an option that stops being rendered stops being
    // selected. Without the union in visibleAccountOptions, searching after
    // picking would silently erase the earlier picks.
    setup({ accounts: MANY });
    const user = userEvent.setup();
    const { search, select } = await addAccountCondition(user);

    await user.selectOptions(select, ["200000000002"]);

    await user.type(search, "billing");
    // still rendered despite not matching "billing"
    expect(optionLabels(select)).toContain("security-prod (200000000002)");
    expect(optionLabels(select)).toContain("billing-sandbox (300099887766)");
    expect(within(select).getByRole("option", { name: "security-prod (200000000002)" })).toBeInTheDocument();
  });

  it("submits every account picked across DIFFERENT searches", async () => {
    // The end-to-end version of the trap: pick under one search, retype, pick
    // again, and both must reach the payload.
    const { onSubmit } = setup({ accounts: MANY });
    const user = userEvent.setup();

    await user.type(screen.getByLabelText(/^name$/i), "Auto-approve");
    const { search, select } = await addAccountCondition(user);

    await user.type(search, "security");
    await user.selectOptions(select, ["200000000002"]);

    await user.clear(search);
    await user.type(search, "billing");
    // selecting is additive over the union of visible options
    await user.selectOptions(select, ["200000000002", "300099887766"]);

    await user.click(screen.getByRole("button", { name: /save workflow/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const payload = onSubmit.mock.calls[0][0];
    expect(payload.conditions.account_ids_in).toEqual(
      expect.arrayContaining(["200000000002", "300099887766"]),
    );
    expect(payload.conditions.account_ids_in).toHaveLength(2);
  });

  it("gives the `account_ids_not_in` row its own independent search box", async () => {
    // Two account rows in one dialog must not share search state.
    setup({ accounts: MANY });
    const user = userEvent.setup();

    await addAccountCondition(user);
    await user.click(screen.getByRole("button", { name: /add condition/i }));
    const secondType = screen.getAllByLabelText(/condition type/i).at(-1)!;
    await user.selectOptions(secondType, "account_ids_not_in");

    const searches = screen.getAllByLabelText(/search accounts/i);
    expect(searches).toHaveLength(2);

    await user.type(searches[0], "security");
    const firstSelect = screen.getByLabelText(/^accounts$/i);
    const secondSelect = screen.getByLabelText(/^not accounts$/i);
    expect(optionLabels(firstSelect)).toEqual(["security-prod (200000000002)"]);
    expect(optionLabels(secondSelect)).toHaveLength(3); // untouched
  });
});

describe("WorkflowDialog saves exactly what it shows", () => {
  async function addCondition(user: ReturnType<typeof userEvent.setup>, type: string) {
    await user.click(screen.getByRole("button", { name: /add condition/i }));
    await user.selectOptions(screen.getAllByLabelText(/condition type/i).at(-1)!, type);
  }

  async function save(user: ReturnType<typeof userEvent.setup>) {
    await user.click(screen.getByRole("button", { name: /save workflow/i }));
  }

  it("refuses a second row of the same condition type", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup();
    await user.type(screen.getByLabelText(/^name$/i), "two rows");
    await addProviderCondition(user, "aws");
    await addProviderCondition(user, "tencent");
    await save(user);

    expect(screen.getByRole("alert")).toHaveTextContent(/condition 2 \(provider is one of\).*already used/i);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it.each([
    ["account_ids_not_in", "", /condition 2 \(account is not one of\): choose at least one value/i],
    ["requested_duration_lte", "", /condition 2 \(requested duration is at most\): enter a number/i],
    ["requested_duration_lte", "1.5", /condition 2 .*whole number/i],
    ["requested_duration_gte", "0", /condition 2 .*at least 1/i],
    ["requested_duration_gte", "-2", /condition 2 .*at least 1/i],
  ])("refuses a %s row with value '%s'", async (type, value, message) => {
    const user = userEvent.setup();
    const { onSubmit } = setup();
    await user.type(screen.getByLabelText(/^name$/i), "bad row");
    await addProviderCondition(user);
    await addCondition(user, type);
    if (value) await user.type(screen.getByLabelText(/requested duration \(hours\)/i), value);
    await save(user);

    expect(screen.getByRole("alert")).toHaveTextContent(message);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  const STORED: Workflow = {
    ...EDIT_WORKFLOW,
    conditions: {
      requester_group_ids: ["33333333-3333-4333-8333-333333333333"],
      providers_in: ["aws"],
      providers_not_in: ["retired-provider"],
      account_ids_in: ["200000000001"],
      account_ids_not_in: ["999999999999"],
      permissions_in: ["NoLongerOffered"],
      requested_duration_gte: 1,
      requested_duration_lte: 8,
    },
  };

  it("sends a loaded workflow back unchanged, including unlisted values", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup({ workflow: STORED });
    await save(user);

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0]).toEqual({
      name: STORED.name,
      description: STORED.description,
      enabled: STORED.enabled,
      priority: STORED.priority,
      conditions: STORED.conditions,
      action: STORED.action,
    });
  });

  it("keeps an unlisted account when the list is edited", async () => {
    const user = userEvent.setup();
    const { onSubmit } = setup({
      workflow: { ...EDIT_WORKFLOW, conditions: { account_ids_not_in: ["999999999999"], permissions_in: ["ReadOnly"] } },
    });
    const list = screen.getByLabelText("Not accounts");
    expect(within(list).getByRole("option", { name: /999999999999 \(not currently listed\)/ })).toBeInTheDocument();
    await user.selectOptions(list, "200000000001");
    await save(user);

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0].conditions.account_ids_not_in.sort()).toEqual(["200000000001", "999999999999"]);
  });
});
