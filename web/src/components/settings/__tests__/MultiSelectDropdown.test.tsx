// web/src/components/settings/__tests__/MultiSelectDropdown.test.tsx
//
// The shared searchable multi-select used by the rule dialog's Permissions and
// Groups fields. The component is controlled (`selected` / `onChange`), so the
// harness below holds the state the way RuleDialog does and the assertions are
// about what the user can do: filter, add a chip, remove a chip, drive it from
// the keyboard — and what `onChange` is handed, never about internal DOM.
import { useState } from "react";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MultiSelectDropdown, type MultiSelectOption } from "../MultiSelectDropdown";

const OPTIONS: MultiSelectOption[] = [
  { value: "AdministratorAccess", label: "AdministratorAccess" },
  { value: "ReadOnlyAccess", label: "ReadOnlyAccess" },
  { value: "Billing", label: "Billing" },
];

function Harness({
  initial = [],
  options = OPTIONS,
  disabled,
  emptyText,
  onChangeSpy,
}: {
  initial?: string[];
  options?: MultiSelectOption[];
  disabled?: boolean;
  emptyText?: string;
  onChangeSpy?: (next: string[]) => void;
}) {
  const [selected, setSelected] = useState<string[]>(initial);
  return (
    <div>
      <button type="button">outside</button>
      <MultiSelectDropdown
        options={options}
        selected={selected}
        onChange={(next) => {
          onChangeSpy?.(next);
          setSelected(next);
        }}
        placeholder="Search permissions"
        ariaLabel="Permissions"
        disabled={disabled}
        emptyText={emptyText}
      />
      <output data-testid="value">{JSON.stringify(selected)}</output>
    </div>
  );
}

const value = () => JSON.parse(screen.getByTestId("value").textContent ?? "null") as string[];
const combo = () => screen.getByRole("combobox", { name: "Permissions" });

describe("MultiSelectDropdown", () => {
  it("exposes a combobox that controls a listbox of options", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    expect(combo()).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();

    await user.click(combo());

    expect(combo()).toHaveAttribute("aria-expanded", "true");
    const listbox = screen.getByRole("listbox");
    expect(combo()).toHaveAttribute("aria-controls", listbox.id);
    const options = within(listbox).getAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual([
      "AdministratorAccess",
      "ReadOnlyAccess",
      "Billing",
    ]);
    options.forEach((o) => expect(o).toHaveAttribute("aria-selected", "false"));
  });

  it("filters the options case-insensitively as the user types", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    await user.type(combo(), "BILL");

    const options = within(screen.getByRole("listbox")).getAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual(["Billing"]);
  });

  it("adds a chip and clears the search when an option is clicked", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    await user.type(combo(), "read");
    await user.click(screen.getByRole("option", { name: "ReadOnlyAccess" }));

    expect(value()).toEqual(["ReadOnlyAccess"]);
    expect(screen.getByRole("button", { name: "Remove ReadOnlyAccess" })).toBeInTheDocument();
    expect(combo()).toHaveValue("");
  });

  it("does not offer an already-selected option a second time", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["Billing"]} />);

    await user.click(combo());

    const labels = within(screen.getByRole("listbox"))
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(labels).toEqual(["AdministratorAccess", "ReadOnlyAccess"]);
  });

  it("removes a chip with its x button", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["Billing", "ReadOnlyAccess"]} />);

    await user.click(screen.getByRole("button", { name: "Remove Billing" }));

    expect(value()).toEqual(["ReadOnlyAccess"]);
    expect(screen.queryByRole("button", { name: "Remove Billing" })).not.toBeInTheDocument();
  });

  it("renders a selected value that is not among the options as a removable chip", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["LegacyThing"]} />);

    await user.click(screen.getByRole("button", { name: "Remove LegacyThing" }));

    expect(value()).toEqual([]);
  });

  it("moves with ArrowDown/ArrowUp and selects the active option with Enter", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    // Opening highlights the first option; the highlight is exposed through
    // aria-activedescendant (aria-selected stays false: nothing listed is chosen yet).
    await user.click(combo());
    expect(combo()).toHaveAttribute(
      "aria-activedescendant",
      screen.getByRole("option", { name: "AdministratorAccess" }).id,
    );
    await user.keyboard("{ArrowDown}");
    expect(combo()).toHaveAttribute(
      "aria-activedescendant",
      screen.getByRole("option", { name: "ReadOnlyAccess" }).id,
    );
    await user.keyboard("{ArrowDown}");
    await user.keyboard("{ArrowUp}");
    await user.keyboard("{Enter}");

    expect(value()).toEqual(["ReadOnlyAccess"]);
  });

  it("opens on ArrowDown when closed and selects the first option on Enter", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    combo().focus();
    await user.keyboard("{ArrowDown}");
    expect(combo()).toHaveAttribute("aria-expanded", "true");
    await user.keyboard("{Enter}");

    expect(value()).toEqual(["AdministratorAccess"]);
  });

  it("Enter selects the first match of the typed text", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    await user.type(combo(), "bill{Enter}");

    expect(value()).toEqual(["Billing"]);
  });

  it("closes on Escape without selecting", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    await user.click(combo());
    await user.keyboard("{Escape}");

    expect(combo()).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
    expect(value()).toEqual([]);
  });

  it("does not let Escape escape to an enclosing handler while the panel is open", async () => {
    const user = userEvent.setup();
    const outer = vi.fn();
    render(
      <div onKeyDown={(e) => e.key === "Escape" && outer()}>
        <Harness />
      </div>,
    );

    await user.click(combo());
    await user.keyboard("{Escape}");
    expect(outer).not.toHaveBeenCalled();

    // Closed already: Escape is the enclosing dialog's to handle.
    await user.keyboard("{Escape}");
    expect(outer).toHaveBeenCalledTimes(1);
  });

  it("Backspace on an empty input removes the last chip", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["Billing", "ReadOnlyAccess"]} />);

    await user.click(combo());
    await user.keyboard("{Backspace}");

    expect(value()).toEqual(["Billing"]);
  });

  it("Backspace with text in the input edits the text and keeps the chips", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["Billing"]} />);

    await user.type(combo(), "ab{Backspace}");

    expect(combo()).toHaveValue("a");
    expect(value()).toEqual(["Billing"]);
  });

  it("closes when the user clicks outside", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    await user.click(combo());
    expect(screen.getByRole("listbox")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "outside" }));

    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
    expect(combo()).toHaveAttribute("aria-expanded", "false");
  });

  it("shows the caller's emptyText only when there are no options at all", async () => {
    const user = userEvent.setup();
    render(<Harness options={[]} emptyText="Pick a provider first" />);

    await user.click(combo());

    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("Pick a provider first")).toBeInTheDocument();
  });

  it("says 'No matches', not the caller's emptyText, when the search matches nothing", async () => {
    const user = userEvent.setup();
    render(<Harness emptyText="No permissions available" />);

    await user.type(combo(), "zzz");

    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("No matches")).toBeInTheDocument();
    expect(screen.queryByText("No permissions available")).not.toBeInTheDocument();
  });

  it("says 'All options selected', not the caller's emptyText, once every option is a chip", async () => {
    const user = userEvent.setup();
    render(
      <Harness initial={["AdministratorAccess", "ReadOnlyAccess"]} emptyText="No permissions available" />,
    );

    await user.click(combo());
    await user.click(screen.getByRole("option", { name: "Billing" }));
    await user.click(combo());

    expect(value()).toEqual(["AdministratorAccess", "ReadOnlyAccess", "Billing"]);
    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("All options selected")).toBeInTheDocument();
    expect(screen.queryByText("No permissions available")).not.toBeInTheDocument();
    expect(screen.queryByText("No matches")).not.toBeInTheDocument();
  });

  it("shows an option's note on its chip", () => {
    render(
      <Harness
        initial={["gone"]}
        options={[{ value: "gone", label: "old-team", note: "No longer exists" }]}
      />,
    );

    expect(screen.getByText("No longer exists")).toBeInTheDocument();
  });

  it("is inert when disabled: no opening, no chip removal, no typing", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["Billing"]} disabled />);

    expect(combo()).toBeDisabled();
    await user.click(combo());
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove Billing" })).toBeDisabled();

    // The click handler on the control's frame is a separate entry point from
    // the (disabled) input: it must not open the panel either. The listbox is
    // also gated on `!disabled` at render, so assert on the combobox's own
    // expanded state, which only the handler guard keeps false.
    await user.click(combo().parentElement!);
    expect(combo()).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  });

  it("hands onChange the full next list, in selection order", async () => {
    const user = userEvent.setup();
    const spy = vi.fn();
    render(<Harness onChangeSpy={spy} />);

    await user.type(combo(), "bill{Enter}");
    await user.type(combo(), "admin{Enter}");

    expect(spy).toHaveBeenNthCalledWith(1, ["Billing"]);
    expect(spy).toHaveBeenNthCalledWith(2, ["Billing", "AdministratorAccess"]);
  });
});
