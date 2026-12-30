// web/src/components/settings/__tests__/RulesSection.test.tsx
//
// Task 10 — the ordered access-rules console on the admin Settings page,
// backed by `GET/PUT /v1/rules` (Task 9's useRuleset/useSaveRuleset).
//
// Harness ported from the deleted per-permission policy table's own test
// file (removed in this same commit): MSW against the real hooks, so
// transport, query keys and invalidation genuinely run.
//
// ONE TEST PER NUMBERED BEHAVIOR in the task-10 brief (8 items), plus the
// order-preserving save-payload pin Task 9's handoff deferred here.
import { screen, waitFor, within, fireEvent, createEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse, delay } from "msw";

import { renderApp } from "../../../test/render";
import { server } from "../../../mocks/server";
import { API_BASE, resetRuleset, setMockIdentity } from "../../../mocks/handlers";
import { ADMIN_PERMISSIONS, GITHUB_TEAM_CATALOG, ME_ADMIN, ME_USER, RULESET } from "../../../mocks/data";
import { RulesSection, moveRule } from "../RulesSection";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
// Every rules route is admin-only, same as policies before it — the section
// only ever mounts inside SettingsPage's own admin gate.
beforeEach(() => setMockIdentity(ME_ADMIN));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
  resetRuleset();
});
afterAll(() => server.close());

async function findRuleRows() {
  const table = await screen.findByRole("table", { name: /access rules/i });
  return within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
}

describe("moveRule (pure reorder function)", () => {
  const rules = ["a", "b", "c", "d"];

  it("moves an element forward, preserving the rest of the order", () => {
    expect(moveRule(rules, 0, 2)).toEqual(["b", "c", "a", "d"]);
  });

  it("moves an element backward, preserving the rest of the order", () => {
    expect(moveRule(rules, 3, 1)).toEqual(["a", "d", "b", "c"]);
  });

  it("is a no-op when from equals to", () => {
    expect(moveRule(rules, 1, 1)).toEqual(["a", "b", "c", "d"]);
  });

  it("does not mutate the input array", () => {
    const input = ["a", "b", "c"];
    const snapshot = [...input];
    moveRule(input, 0, 2);
    expect(input).toEqual(snapshot);
  });

  it("returns a new array reference, not the same array mutated in place", () => {
    const input = ["a", "b", "c"];
    const result = moveRule(input, 0, 1);
    expect(result).not.toBe(input);
  });
});

const SANDBOX_APPROVAL_WARNING =
  "Sandbox requests that need approval aren't supported yet. People matching this rule will be refused.";

describe("RulesSection", () => {
  // --- Behavior 1: rows render in document order with position numbers,
  // action badges, providers/accounts/permissions, principal chips, an
  // enabled switch, Up/Down, Edit, Delete. ------------------------------
  describe("behavior 1: row rendering", () => {
    it("renders one row per rule, in document order, with position numbers", async () => {
      renderApp(<RulesSection />);
      const rows = await findRuleRows();
      // +1 for the pinned default_action row (behavior 2).
      expect(rows.length).toBe(RULESET.rules.length + 1);
      expect(rows[0]!.textContent).toContain("1");
      expect(rows[0]!.textContent).toMatch(new RegExp(RULESET.rules[0]!.description!));
      expect(rows[1]!.textContent).toContain("2");
      expect(rows[1]!.textContent).toMatch(new RegExp(RULESET.rules[1]!.description!));
    });

    it("renders an action badge: Allow (active), Require approval (neutral), Deny (failed)", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const allowRow = (await findRuleRows()).find((r) => r.textContent?.includes("rule-allow".slice(0, 0)) || r.textContent?.match(/Allow read-only for SRE/i));
      expect(allowRow).toBeDefined();
      expect(within(allowRow as HTMLElement).getByText(/^Allow$/)).toBeInTheDocument();

      const approvalRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Require approval for tencent/i));
      expect(
        within(approvalRow as HTMLElement).getByText(/^Require approval$/i),
      ).toBeInTheDocument();

      const denyRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Deny two named users/i));
      expect(within(denyRow as HTMLElement).getByText(/^Deny$/)).toBeInTheDocument();
    });

    it("renders '*' accounts as 'All accounts' and '*' permissions as 'All permissions'", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Allow read-only for SRE/i));
      expect(within(row as HTMLElement).getByText(/all accounts/i)).toBeInTheDocument();
      expect(within(row as HTMLElement).getByText(/all permissions/i)).toBeInTheDocument();
    });

    it("renders an Everyone badge for a rule whose principal.everyone is true", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Require approval for tencent/i));
      expect(within(row as HTMLElement).getByText(/^Everyone$/)).toBeInTheDocument();
    });

    it("renders a live group as a name badge and a dangling group as a failed badge", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });

      const liveRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Allow read-only for SRE/i));
      expect(within(liveRow as HTMLElement).getByText("sre")).toBeInTheDocument();

      const staleRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/references a group no longer/i));
      expect(
        within(staleRow as HTMLElement).getByText(/no longer exists|unknown group/i),
      ).toBeInTheDocument();
      // The raw scim_id is an implementation detail, never shown.
      expect(table.textContent).not.toContain("99999999-9999-4999-8999-999999999999");
    });

    it("renders a user-email chip for a rule with principal.users", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Deny two named users/i));
      expect(within(row as HTMLElement).getByText("blocked@example.org")).toBeInTheDocument();
    });

    it("renders an enabled Switch, Up/Down, Edit and Delete controls per row", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Allow read-only for SRE/i)) as HTMLElement;
      expect(within(row).getByRole("switch")).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /move up/i })).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /move down/i })).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /^edit$/i })).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /^delete$/i })).toBeInTheDocument();
    });
  });

  // --- Behavior 2: a pinned, non-interactive final row renders the default
  // action, driven by a default_action <select> in the header. ----------
  describe("behavior 2: the pinned default-action row", () => {
    it("renders a final row 'Everything else -> Deny' matching the loaded default_action", async () => {
      renderApp(<RulesSection />);
      const rows = await findRuleRows();
      const last = rows[rows.length - 1]!;
      expect(last.textContent).toMatch(/everything else/i);
      expect(last.textContent).toMatch(/deny/i);
    });

    it("has no interactive reorder/edit/delete controls on the pinned row", async () => {
      renderApp(<RulesSection />);
      const rows = await findRuleRows();
      const last = rows[rows.length - 1]!;
      expect(within(last).queryByRole("button", { name: /move up/i })).not.toBeInTheDocument();
      expect(within(last).queryByRole("button", { name: /move down/i })).not.toBeInTheDocument();
      expect(within(last).queryByRole("button", { name: /^edit$/i })).not.toBeInTheDocument();
      expect(within(last).queryByRole("button", { name: /^delete$/i })).not.toBeInTheDocument();
    });

    it("changing the header default_action select updates the pinned row's copy", async () => {
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      await screen.findByRole("table", { name: /access rules/i });
      const select = screen.getByLabelText(/default action|everything else/i);
      expect(select).toHaveValue("deny");

      await user.selectOptions(select, "allow");

      const rows = await findRuleRows();
      const last = rows[rows.length - 1]!;
      expect(last.textContent).toMatch(/allow/i);
      expect(last.textContent).not.toMatch(/deny/i);
    });
  });

  // --- Behavior 3: ALL edits mutate local draft state; nothing calls the
  // API until Save. -------------------------------------------------------
  describe("behavior 3: local draft state — no PUT before Save", () => {
    it("issues zero PUTs for reorder, toggle, default_action change, add, edit, and delete, and issues exactly one on Save", async () => {
      let putCount = 0;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          putCount += 1;
          const body = (await request.json()) as { version: number };
          return HttpResponse.json({ ...RULESET, version: body.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });

      const firstRow = within(table).getAllByRole("row")[1]!; // header row is index 0
      await user.click(within(firstRow).getByRole("button", { name: /move down/i }));
      await user.click(within(firstRow).getByRole("switch"));
      await user.selectOptions(screen.getByLabelText(/default action|everything else/i), "allow");

      // Add: opens the dialog and submits a brand-new row — this goes
      // through the exact same `upsertRule` draft-only path as reorder/
      // toggle above, but the brief enumerates it separately (behavior 3
      // lists reorder, enable, add, edit, delete, default_action as the six
      // edit kinds), so it gets its own assertion rather than resting on
      // "add/edit/delete happen to call the same helper as reorder/toggle."
      await user.click(screen.getByRole("button", { name: /new rule/i }));
      const addDialog = await screen.findByRole("dialog");
      await user.click(within(addDialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(addDialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(addDialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(putCount).toBe(0);

      // Edit: reopens the just-added row and changes its description. The
      // LAST body row is the pinned, non-interactive default_action row
      // (see the "pinned final row" comment below) — the new rule is the
      // second-to-last.
      const rowsAfterAdd = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
      const newRow = rowsAfterAdd[rowsAfterAdd.length - 2]!;
      await user.click(within(newRow).getByRole("button", { name: /^edit$/i }));
      const editDialog = await screen.findByRole("dialog");
      await user.type(within(editDialog).getByLabelText(/description/i), "Edited");
      await user.click(within(editDialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(putCount).toBe(0);

      // Delete: removes the same row via the confirm dialog.
      const rowsBeforeDelete = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
      const rowToDelete = rowsBeforeDelete[rowsBeforeDelete.length - 2]!;
      await user.click(within(rowToDelete).getByRole("button", { name: /^delete$/i }));
      const confirmDialog = await screen.findByRole("dialog");
      await user.click(within(confirmDialog).getByRole("button", { name: /confirm|delete/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      expect(putCount).toBe(0);

      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await waitFor(() => expect(putCount).toBe(1));
    });

    it("reflects a reorder in the rendered row order before Save (draft-only)", async () => {
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const bodyRows = () => within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");

      const before = bodyRows()[0]!.textContent;
      await user.click(within(bodyRows()[0]!).getByRole("button", { name: /move down/i }));

      const after = bodyRows()[0]!.textContent;
      expect(after).not.toBe(before);
    });
  });

  // --- Behavior 4: Save calls useSaveRuleset with the lowered payload. ---
  describe("behavior 4: Save payload shape", () => {
    it("PUTs {version, default_action, rules} with rules lowered to RuleWrite shape", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      // Save is disabled while clean (behavior 6) — make a trivial edit first.
      const firstRow = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!;
      await user.click(within(firstRow).getByRole("switch"));

      await user.click(screen.getByRole("button", { name: /^save$/i }));

      await waitFor(() => expect(body).not.toBeNull());
      const parsed = body as {
        version: number;
        default_action: string;
        rules: Array<{ rule_id: string | null; principal: { groups: string[] } }>;
      };
      expect(parsed.version).toBe(RULESET.version);
      expect(parsed.default_action).toBe(RULESET.default_action);
      expect(parsed.rules).toHaveLength(RULESET.rules.length);
      // Groups lowered to bare scim_id strings, never the joined objects.
      expect(parsed.rules[0]!.principal.groups).toEqual(["22222222-2222-4222-8222-222222222222"]);
      // Never a displayName on the wire.
      expect(JSON.stringify(parsed)).not.toContain("\"sre\"");
    });

    it("sends rule_id: null for a newly added rule and preserves existing ids", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      await screen.findByRole("table", { name: /access rules/i });

      await user.click(screen.getByRole("button", { name: /new rule/i }));
      const dialog = await screen.findByRole("dialog");
      await user.type(within(dialog).getByLabelText(/description/i), "Fresh rule");
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      await user.click(screen.getByRole("button", { name: /^save$/i }));

      await waitFor(() => expect(body).not.toBeNull());
      const parsed = body as { rules: Array<{ rule_id: string | null; description: string | null }> };
      const added = parsed.rules.find((r) => r.description === "Fresh rule");
      expect(added?.rule_id).toBeNull();
      expect(parsed.rules[0]!.rule_id).toBe(RULESET.rules[0]!.rule_id);
    });

    // Regression pin: row identity for an unsaved new rule must NOT be
    // `rule_id` (every brand-new row shares `rule_id: null`) — see
    // ruleDraft.ts's `draftKey`. Add a rule, then immediately edit that SAME
    // just-added row and change its description: this must REPLACE the row,
    // never append a duplicate.
    it("editing a just-added, not-yet-saved rule replaces it rather than appending a duplicate", async () => {
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const bodyRows = () => within(table.querySelector("tbody") as HTMLElement).getAllByRole("row");
      const countBefore = bodyRows().length;

      await user.click(screen.getByRole("button", { name: /new rule/i }));
      let dialog = await screen.findByRole("dialog");
      await user.type(within(dialog).getByLabelText(/description/i), "Draft rule v1");
      await user.click(within(dialog).getByRole("checkbox", { name: "aws" }));
      await user.click(within(dialog).getByRole("checkbox", { name: /all permissions/i }));
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      expect(bodyRows().length).toBe(countBefore + 1);
      expect(screen.getByText("Draft rule v1")).toBeInTheDocument();

      // Edit that SAME just-added row (still rule_id: null in the draft).
      const newRow = bodyRows().find((r) => r.textContent?.includes("Draft rule v1")) as HTMLElement;
      await user.click(within(newRow).getByRole("button", { name: /^edit$/i }));
      dialog = await screen.findByRole("dialog");
      const descriptionInput = within(dialog).getByLabelText(/description/i) as HTMLInputElement;
      await user.clear(descriptionInput);
      await user.type(descriptionInput, "Draft rule v2");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      // Still exactly ONE more row than before — a duplicate would make this two more.
      expect(bodyRows().length).toBe(countBefore + 1);
      expect(screen.getByText("Draft rule v2")).toBeInTheDocument();
      expect(screen.queryByText("Draft rule v1")).not.toBeInTheDocument();
    });

    // Regression pin: `handleSave` must not clear the draft until the
    // invalidated refetch has actually landed (`onSettled`, not
    // `onSuccess`) — otherwise the draft reseeds against stale pre-save
    // data on the NEXT render and never gets another chance to reseed once
    // the real refetch resolves, leaving "Unsaved changes" and an enabled
    // Save lit forever after a successful save. Uses the REAL /v1/rules PUT
    // handler (no override): it assigns a genuinely NEW rule_id and fresh
    // timestamps to the added row, which is exactly the server-side change
    // an `onSuccess`-only clear would race.
    it("clears the dirty state and re-disables Save after a real successful save", async () => {
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const firstRow = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!;
      await user.click(within(firstRow).getByRole("switch"));

      expect(await screen.findByText(/unsaved changes/i)).toBeInTheDocument();
      const saveButton = screen.getByRole("button", { name: /^save$/i });
      expect(saveButton).toBeEnabled();

      await user.click(saveButton);

      await waitFor(() => expect(screen.queryByText(/unsaved changes/i)).not.toBeInTheDocument());
      await waitFor(() => expect(screen.getByRole("button", { name: /^save$/i })).toBeDisabled());
    });

    // Deferred pin from Task 9's handoff: the save payload preserves ORDER.
    it("preserves rule order in the save payload after a reorder", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const bodyEl = () => table.querySelector("tbody") as HTMLElement;

      // Move the first row down one rank.
      await user.click(within(within(bodyEl()).getAllByRole("row")[0]!).getByRole("button", { name: /move down/i }));
      await user.click(screen.getByRole("button", { name: /^save$/i }));

      await waitFor(() => expect(body).not.toBeNull());
      const parsed = body as { rules: Array<{ rule_id: string }> };
      const ids = parsed.rules.map((r) => r.rule_id);
      expect(ids).toEqual([
        RULESET.rules[1]!.rule_id,
        RULESET.rules[0]!.rule_id,
        RULESET.rules[2]!.rule_id,
        RULESET.rules[3]!.rule_id,
      ]);
    });
  });

  describe("saving against the version the draft was based on", () => {
    const newer = { ...RULESET, version: RULESET.version + 1 };
    const firstSwitch = async () => {
      const table = await screen.findByRole("table", { name: /access rules/i });
      return within(within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!).getByRole("switch");
    };

    /** A server that holds `stored` and refuses a PUT for any other version. */
    function serve() {
      const state = { stored: RULESET, versionsSent: [] as number[] };
      server.use(
        http.get(`${API_BASE}/v1/rules`, () => HttpResponse.json(state.stored)),
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          const { version } = (await request.json()) as { version: number };
          state.versionsSent.push(version);
          return version === state.stored.version
            ? HttpResponse.json(state.stored)
            : HttpResponse.json({ code: "conflict", message: "stale", request_id: "r" }, { status: 409 });
        }),
      );
      return state;
    }

    it("keeps Save disabled after a conflict until the newer version is loaded", async () => {
      const state = serve();
      const user = userEvent.setup();
      const { queryClient } = renderApp(<RulesSection />);
      await user.click(await firstSwitch());
      state.stored = newer;

      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await screen.findByText(/someone else saved a newer version/i);
      await waitFor(() => expect(queryClient.getQueryData(["rules"])).toEqual(newer));

      expect(screen.getByRole("button", { name: /^save$/i })).toBeDisabled();
      await user.click(screen.getByRole("button", { name: /reload/i }));
      await user.click(await firstSwitch());
      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await waitFor(() => expect(state.versionsSent).toEqual([RULESET.version, newer.version]));
    });

    it("follows a newer version while there are no unsaved changes", async () => {
      const state = serve();
      const user = userEvent.setup();
      const { queryClient } = renderApp(<RulesSection />);
      await firstSwitch();
      state.stored = newer;
      await queryClient.invalidateQueries({ queryKey: ["rules"] });

      await user.click(await firstSwitch());
      await user.click(screen.getByRole("button", { name: /^save$/i }));

      await waitFor(() => expect(state.versionsSent).toEqual([newer.version]));
    });

    it("sends the draft's own version after a background refetch", async () => {
      const state = serve();
      const user = userEvent.setup();
      const { queryClient } = renderApp(<RulesSection />);
      await user.click(await firstSwitch());
      state.stored = newer;
      await queryClient.invalidateQueries({ queryKey: ["rules"] });

      await user.click(screen.getByRole("button", { name: /^save$/i }));

      await screen.findByText(/someone else saved a newer version/i);
      expect(state.versionsSent).toEqual([RULESET.version]);
    });
  });

  // --- Behavior 5: a 409 conflict renders an alert with a Reload button. -
  describe("behavior 5: version-conflict handling", () => {
    it("shows the conflict alert with a Reload button on a 409, and does not lose the edit until Reload", async () => {
      server.use(
        http.put(`${API_BASE}/v1/rules`, () =>
          HttpResponse.json(
            { code: "conflict", message: "stale version", request_id: "req-mock" },
            { status: 409 },
          ),
        ),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      // Re-queried each time (not memoized): Reload transiently drops back
      // to a skeleton (draft === null) before the refetch repopulates the
      // table, and a stale `table`/`tbody` reference would go null under it.
      const firstRow = async () => {
        const table = await screen.findByRole("table", { name: /access rules/i });
        return within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!;
      };
      await user.click(within(await firstRow()).getByRole("switch"));

      await user.click(screen.getByRole("button", { name: /^save$/i }));

      expect(
        await screen.findByText(/someone else saved a newer version.*reload/i),
      ).toBeInTheDocument();
      const reloadButton = screen.getByRole("button", { name: /reload/i });
      expect(reloadButton).toBeInTheDocument();

      // The edit is STILL visible — the draft is not clobbered merely by the
      // failed save's own onSettled refetch.
      expect(within(await firstRow()).getByRole("switch")).toHaveAttribute("aria-checked", "false");

      await user.click(reloadButton);

      await waitFor(async () =>
        expect(within(await firstRow()).getByRole("switch")).toHaveAttribute("aria-checked", "true"),
      );
      expect(screen.queryByText(/someone else saved a newer version/i)).not.toBeInTheDocument();
    });
  });

  // --- Behavior 6: an "Unsaved changes" indicator when dirty; Save disabled
  // while clean or pending. ------------------------------------------------
  describe("behavior 6: dirty indicator and Save disabled state", () => {
    it("shows no unsaved-changes indicator and a disabled Save on initial load", async () => {
      renderApp(<RulesSection />);
      await screen.findByRole("table", { name: /access rules/i });
      expect(screen.queryByText(/unsaved changes/i)).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: /^save$/i })).toBeDisabled();
    });

    it("shows the indicator and enables Save once an edit is made", async () => {
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const firstRow = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!;
      await user.click(within(firstRow).getByRole("switch"));

      expect(await screen.findByText(/unsaved changes/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /^save$/i })).toBeEnabled();
    });

    it("disables Save while the save mutation is pending", async () => {
      let resolvePut: () => void = () => {};
      server.use(
        http.put(
          `${API_BASE}/v1/rules`,
          () =>
            new Promise<Response>((resolve) => {
              resolvePut = () => resolve(HttpResponse.json({ ...RULESET, version: RULESET.version + 1 }));
            }),
        ),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const firstRow = within(table.querySelector("tbody") as HTMLElement).getAllByRole("row")[0]!;
      await user.click(within(firstRow).getByRole("switch"));

      const saveButton = screen.getByRole("button", { name: /^save$/i });
      await user.click(saveButton);
      await waitFor(() => expect(saveButton).toBeDisabled());

      resolvePut();
      await waitFor(() => expect(screen.queryByText(/unsaved changes/i)).not.toBeInTheDocument());
    });
  });

  // --- Behavior 7: disabled rules render greyed but keep position and stay
  // editable. ---------------------------------------------------------------
  describe("behavior 7: disabled row rendering", () => {
    it("renders a disabled rule's row content with opacity-60, but keeps its position and controls", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Deny two named users/i)) as HTMLElement;

      expect(row.className).toMatch(/opacity-60/);
      // Still editable: Edit/Delete/Up/Down/Switch all present.
      expect(within(row).getByRole("switch")).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /^edit$/i })).toBeInTheDocument();
      expect(within(row).getByRole("button", { name: /^delete$/i })).toBeInTheDocument();
    });

    it("does not grey out an enabled row", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const row = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/Allow read-only for SRE/i)) as HTMLElement;
      expect(row.className).not.toMatch(/opacity-60/);
    });
  });

  // --- Behavior 8: native HTML5 drag reorders via the same moveRule as
  // Up/Down. ------------------------------------------------------------
  describe("behavior 8: native drag reorder", () => {
    it("rows are draggable and reorder via dragstart/dragover/drop through moveRule", async () => {
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      const bodyEl = table.querySelector("tbody") as HTMLElement;
      const rows = () => within(bodyEl).getAllByRole("row");

      expect(rows()[0]).toHaveAttribute("draggable", "true");

      const dataTransfer = {
        data: {} as Record<string, string>,
        setData(format: string, value: string) {
          this.data[format] = value;
        },
        getData(format: string) {
          return this.data[format] ?? "";
        },
        effectAllowed: "",
        dropEffect: "",
      };

      const firstBefore = rows()[0]!.textContent;
      const secondBefore = rows()[1]!.textContent;

      fireEvent.dragStart(rows()[0]!, { dataTransfer });

      const dragOverEvent = createEvent.dragOver(rows()[1]!, { dataTransfer });
      fireEvent(rows()[1]!, dragOverEvent);
      expect(dragOverEvent.defaultPrevented).toBe(true);

      fireEvent.drop(rows()[1]!, { dataTransfer });

      await waitFor(() => expect(rows()[0]!.textContent).not.toBe(firstBefore));
      expect(rows()[1]!.textContent).not.toBe(secondBefore);
    });
  });

  // --- Loading / error states, matching the deleted per-permission policy
  // table's own coverage of the same shapes. -------------------------------
  describe("loading and error states", () => {
    it("renders skeletons while loading", async () => {
      server.use(
        http.get(`${API_BASE}/v1/rules`, async () => {
          await delay(50);
          return HttpResponse.json(RULESET);
        }),
      );
      const { container } = renderApp(<RulesSection />);
      await waitFor(() =>
        expect(container.querySelector('[aria-busy="true"]')).toBeInTheDocument(),
      );
    });

    it("renders the error state when the list fails", async () => {
      server.use(
        http.get(`${API_BASE}/v1/rules`, () =>
          HttpResponse.json(
            { code: "core_error", message: "rules unavailable", request_id: "req-mock" },
            { status: 500 },
          ),
        ),
      );
      renderApp(<RulesSection />);
      expect(await screen.findByText(/rules unavailable/i)).toBeInTheDocument();
    });

    it("disables New rule while the permission catalog is pending or errored", async () => {
      server.use(
        http.get(`${API_BASE}/v1/admin/permissions`, () =>
          HttpResponse.json(
            { code: "core_error", message: "permissions unavailable", request_id: "req-mock" },
            { status: 500 },
          ),
        ),
      );
      renderApp(<RulesSection />);
      await screen.findByRole("table", { name: /access rules/i });
      await waitFor(() => expect(screen.getByRole("button", { name: /new rule/i })).toBeDisabled());
    });

    // Post-review fix (finding 3): the brief's own idiom covers "the
    // New/Edit affordances" — every row's Edit button must be gated
    // identically to New rule, not just New rule alone. Without this, an
    // admin can open Edit on an existing row during the exact window New
    // rule is disabled for, and re-save it against a truncated
    // provider/permission vocabulary it never actually had.
    it("disables every row's Edit button while the permission catalog is pending or errored", async () => {
      server.use(
        http.get(`${API_BASE}/v1/admin/permissions`, () =>
          HttpResponse.json(
            { code: "core_error", message: "permissions unavailable", request_id: "req-mock" },
            { status: 500 },
          ),
        ),
      );
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });
      await waitFor(() => expect(screen.getByRole("button", { name: /new rule/i })).toBeDisabled());

      const editButtons = within(table).getAllByRole("button", { name: /^edit$/i });
      expect(editButtons.length).toBeGreaterThan(0);
      for (const button of editButtons) {
        expect(button).toBeDisabled();
      }
    });
  });

  // Post-review fix (finding 2): the full dialog -> upsertRule -> draftToWrite
  // -> PUT path for a rule referencing a group the live directory no longer
  // knows about. The dialog-level test in RuleDialog.test.tsx pins the same
  // idiom in isolation; this exercises where a silent drop would actually
  // manifest — the wire payload a real Save produces.
  describe("dangling group retention through a real save (post-review fix)", () => {
    it("keeps a dangling group id in the PUT payload after editing and saving that row unchanged", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });

      const staleRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/references a group no longer/i)) as HTMLElement;
      await user.click(within(staleRow).getByRole("button", { name: /^edit$/i }));
      const dialog = await screen.findByRole("dialog");
      // A trivial, unrelated change (description) is enough to dirty the
      // draft and enable the outer Save — the point under test is that the
      // dangling group SURVIVES this edit, not that the row was untouched.
      // (Editing and re-saving with literally nothing changed produces an
      // identical draft and leaves Save correctly disabled — that is
      // `dirty`'s post-review key-order fix working as intended, not a bug
      // to route around with a no-op submit.)
      await user.type(within(dialog).getByLabelText(/description/i), " (reviewed)");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await waitFor(() => expect(body).not.toBeNull());

      const parsed = body as {
        rules: Array<{ description: string | null; principal: { groups: string[] } }>;
      };
      const savedStaleRule = parsed.rules.find((r) =>
        r.description?.match(/references a group no longer/i),
      );
      expect(savedStaleRule?.principal.groups).toEqual([
        "99999999-9999-4999-8999-999999999999",
      ]);
    });

    // Fix-forward (coordinator review): agent_initiated is TRI-STATE, and
    // there is no console UI to author or change it. RULESET's "rule-deny"
    // fixture carries agent_initiated: true — like a real agent-admin-deny
    // rule would — so editing and re-saving that row (through RuleDialog,
    // which has no control for this field) must forward it UNCHANGED, not
    // silently drop it. See RuleDialog.tsx's submit handler and
    // RulesSection.tsx's ruleToWrite.
    it("preserves agent_initiated: true through an edit-and-save round trip", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });

      const denyRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/deny two named users/i)) as HTMLElement;
      await user.click(within(denyRow).getByRole("button", { name: /^edit$/i }));
      const dialog = await screen.findByRole("dialog");
      // A trivial, unrelated change dirties the draft and enables Save —
      // the field under test has no UI control to change directly.
      await user.type(within(dialog).getByLabelText(/description/i), " (reviewed)");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await waitFor(() => expect(body).not.toBeNull());

      const parsed = body as {
        rules: Array<{ description: string | null; agent_initiated?: boolean | null }>;
      };
      const savedDenyRule = parsed.rules.find((r) => r.description?.match(/deny two named users/i));
      expect(savedDenyRule?.agent_initiated).toBe(true);
    });

    it("a rule without agent_initiated stays without the key after an edit-and-save round trip", async () => {
      let body: unknown = null;
      server.use(
        http.put(`${API_BASE}/v1/rules`, async ({ request }) => {
          body = await request.json();
          return HttpResponse.json({ ...RULESET, version: RULESET.version + 1 });
        }),
      );
      const user = userEvent.setup();
      renderApp(<RulesSection />);
      const table = await screen.findByRole("table", { name: /access rules/i });

      // "rule-allow" (RULESET.rules[0]) carries no agent_initiated at all.
      const allowRow = within(table)
        .getAllByRole("row")
        .find((r) => r.textContent?.match(/allow read-only for sre/i)) as HTMLElement;
      await user.click(within(allowRow).getByRole("button", { name: /^edit$/i }));
      const dialog = await screen.findByRole("dialog");
      await user.type(within(dialog).getByLabelText(/description/i), " (reviewed)");
      await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

      await user.click(screen.getByRole("button", { name: /^save$/i }));
      await waitFor(() => expect(body).not.toBeNull());

      const parsed = body as { rules: Array<Record<string, unknown>> };
      const savedAllowRule = parsed.rules.find((r) =>
        (r.description as string | null)?.match(/allow read-only for sre/i),
      );
      expect(savedAllowRule).toBeDefined();
      expect(Object.prototype.hasOwnProperty.call(savedAllowRule as object, "agent_initiated")).toBe(false);
    });
  });

  it("uses the unfiltered admin permission catalog fixture (sanity check)", () => {
    expect(ADMIN_PERMISSIONS.length).toBeGreaterThan(0);
  });

  // Task 4 (github-jit-requestable-repos) — the New rule dialog's provider
  // checkboxes come straight from the PROVIDERS constant (passed bare as
  // `providers={PROVIDERS}`, not derived from the accounts/permissions
  // catalog), so no github account or permission fixture is needed here:
  // this is a direct pin on the constant itself.
  it("offers github as a provider so a repository rule can be authored", async () => {
    const user = userEvent.setup();
    renderApp(<RulesSection />);
    const newRule = screen.getByRole("button", { name: /new rule/i });
    await waitFor(() => expect(newRule).toBeEnabled());
    await user.click(newRule);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("checkbox", { name: "github" })).toBeInTheDocument();
  });

  it("offers aws-gov from the all-providers catalog", async () => {
    renderApp(<RulesSection />);
    await userEvent.click(await screen.findByRole("button", { name: /new rule/i }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByRole("checkbox", { name: "aws-gov" })).toBeInTheDocument();
  });

  it.each(["loading", "failure"] as const)("keeps the legacy provider picker while catalog is %s", async (state) => {
    if (state === "loading") {
      server.use(http.get(`${API_BASE}/v1/providers`, async () => {
        await new Promise(() => {});
        return HttpResponse.json({ items: [] });
      }));
    } else {
      server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ error: "unavailable" }, { status: 500 })));
    }
    renderApp(<RulesSection />);
    await userEvent.click(await screen.findByRole("button", { name: /new rule/i }));
    const dialog = await screen.findByRole("dialog");
    for (const id of ["aws", "tencent", "alicloud", "github"]) {
      expect(within(dialog).getByRole("checkbox", { name: id })).toBeInTheDocument();
    }
    expect(within(dialog).getByRole("checkbox", { name: "AWS sandbox (lease)" })).toBeInTheDocument();
  });

  it("aws-sandbox is offered as a rule provider", async () => {
    const user = userEvent.setup();
    renderApp(<RulesSection />);
    const newRule = screen.getByRole("button", { name: /new rule/i });
    await waitFor(() => expect(newRule).toBeEnabled());
    await user.click(newRule);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("checkbox", { name: "AWS sandbox (lease)" })).toBeInTheDocument();
  });

  it("require_approval on aws-sandbox shows the warning", async () => {
    const user = userEvent.setup();
    renderApp(<RulesSection />);
    const newRule = screen.getByRole("button", { name: /new rule/i });
    await waitFor(() => expect(newRule).toBeEnabled());
    await user.click(newRule);
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: "AWS sandbox (lease)" }));
    expect(within(dialog).queryByText(SANDBOX_APPROVAL_WARNING)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("radio", { name: /require approval/i }));
    expect(within(dialog).getByText(SANDBOX_APPROVAL_WARNING)).toBeInTheDocument();
  });

  it("orders and deduplicates provider choices, including GitHub and the sandbox", async () => {
    server.use(http.get(`${API_BASE}/v1/providers`, () => HttpResponse.json({ items: [
      { id: "tencent", display_name: "Tencent Cloud", family: "tencent" },
      { id: "alicloud", display_name: "Alicloud", family: "alicloud" },
      { id: "aws-gov", display_name: "AWS GovCloud", family: "aws" },
      { id: "aws", display_name: "AWS", family: "aws" },
      { id: "github", display_name: "GitHub", family: "github" },
      { id: "github", display_name: "GitHub", family: "github" },
    ] })));
    renderApp(<RulesSection />);
    await userEvent.click(await screen.findByRole("button", { name: /new rule/i }));
    const dialog = await screen.findByRole("dialog");
    const providersFieldset = within(dialog).getByRole("group", { name: "Providers" });
    const labels = Array.from(providersFieldset.querySelectorAll("label span")).map((span) => span.textContent);
    expect(labels).toEqual(["All providers", "aws", "tencent", "alicloud", "aws-gov", "github", "GitHub teams", "AWS sandbox (lease)"]);
    expect(within(providersFieldset).getAllByRole("checkbox", { name: "github" })).toHaveLength(1);
  });
});

// --- GitHub team rules -------------------------------------------------------
describe("RulesSection: GitHub team rules", () => {
  const CATALOG = `${API_BASE}/v1/github/team-catalog`;
  // The first team is open, the second blocked; "999" is in no list.
  const [open, blocked] = [GITHUB_TEAM_CATALOG.teams[0]!, GITHUB_TEAM_CATALOG.teams[1]!];
  const teamRule = {
    ...RULESET.rules[0]!,
    rule_id: "rule-team",
    description: "Teams for everyone",
    providers: ["github-team"],
    accounts: ["999", blocked.team_id, open.team_id],
    permissions: ["member"],
    principal: { everyone: true, groups: [], users: [] },
  };
  const names = `999 (not in the team list), ${blocked.team_id} (cannot be requested), ${open.name}`;
  const ids = `999, ${blocked.team_id}, ${open.team_id}`;

  function serveRules(rules = [teamRule, RULESET.rules[0]!]) {
    server.use(http.get(`${API_BASE}/v1/rules`, () => HttpResponse.json({ ...RULESET, rules })));
  }

  const row = async (text: string) => (await screen.findByText(text)).closest("tr") as HTMLElement;

  it("shows a team rule's teams by name, and a missing or blocked one by id with a note", async () => {
    serveRules();
    renderApp(<RulesSection />);

    const teamRow = await row("Teams for everyone");
    expect(await within(teamRow).findByText(names)).toBeInTheDocument();
    expect(within(teamRow).getByText("GitHub teams")).toBeInTheDocument();
  });

  it("shows * on a team rule as all teams that can be requested", async () => {
    serveRules([{ ...teamRule, accounts: ["*"] }]);
    renderApp(<RulesSection />);

    expect(await screen.findByText("All teams that can be requested")).toBeInTheDocument();
  });

  it("saving a team rule unchanged in the dialog leaves the draft clean", async () => {
    serveRules();
    const user = userEvent.setup();
    renderApp(<RulesSection />);
    const teamRow = await row("Teams for everyone");
    await within(teamRow).findByText(names);
    await waitFor(() => expect(within(teamRow).getByRole("button", { name: /edit/i })).toBeEnabled());

    await user.click(within(teamRow).getByRole("button", { name: /edit/i }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: /save rule/i }));

    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();
  });

  it("offers GitHub teams in a new rule", async () => {
    const user = userEvent.setup();
    renderApp(<RulesSection />);
    const newRule = await screen.findByRole("button", { name: /new rule/i });
    await waitFor(() => expect(newRule).toBeEnabled());

    await user.click(newRule);
    const dialog = screen.getByRole("dialog");
    await user.click(await within(dialog).findByRole("checkbox", { name: "GitHub teams" }));

    expect(await within(dialog).findByRole("checkbox", { name: open.name })).toBeInTheDocument();
  });

  it.each([
    ["is still loading", async () => { await delay("infinite"); return new HttpResponse(null); }],
    ["fails", () => HttpResponse.json({ code: "github_catalog_unavailable" }, { status: 503 })],
  ])("keeps every rule editable while the team list %s", async (_how, resolver) => {
    serveRules();
    server.use(http.get(CATALOG, resolver));
    const user = userEvent.setup();
    renderApp(<RulesSection />);

    const teamRow = await row("Teams for everyone");
    expect(within(teamRow).getByText(ids)).toBeInTheDocument();
    const newRule = screen.getByRole("button", { name: /new rule/i });
    await waitFor(() => expect(newRule).toBeEnabled());
    await user.click(within(await row(RULESET.rules[0]!.description!)).getByRole("button", { name: /edit/i }));
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: /save rule/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();
  });

  it("does not ask for the team list for a read-only viewer, who sees team ids", async () => {
    serveRules();
    const paths: string[] = [];
    server.events.on("request:start", ({ request }) => paths.push(new URL(request.url).pathname));
    renderApp(<RulesSection readOnly />);

    const teamRow = await row("Teams for everyone");
    expect(within(teamRow).getByText(ids)).toBeInTheDocument();
    expect(paths.some((path) => path.endsWith("/v1/rules"))).toBe(true);
    expect(paths.some((path) => path.endsWith("/v1/github/team-catalog"))).toBe(false);
    server.events.removeAllListeners();
  });
});
