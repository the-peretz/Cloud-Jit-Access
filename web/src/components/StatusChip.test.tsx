// web/src/components/StatusChip.test.tsx
//
// The shipped backend has ELEVEN request statuses (routers/requests.py:68-71),
// not the seven the plan assumed. Grants reuse the SAME vocabulary — there is no
// separate active/expired/revoked grant status set — so this one component
// covers both surfaces. Every one of the eleven is asserted here because a
// status that falls through to a default renders a chip whose tone lies about
// the state of a real access grant.
import { render, screen } from "@testing-library/react";
import { StatusChip } from "./StatusChip";
import type { RequestStatus } from "../api/types";

/**
 * The full shipped union, paired with the tone each must resolve to.
 *
 * FIVE tones, not the four this table used to assert. The console restyle splits
 * the old catch-all "pending" bucket in two: `pending` alone is blocked on a
 * HUMAN decision (tone `wait`), while initializing/processing/grant_pending/
 * finalizing are the pipeline advancing on its own (tone `prog`). That
 * distinction is the point of the split — an admin scanning the queue has to
 * be able to tell "this one is waiting on me" from "this one is working".
 */
const CASES: Array<{ status: RequestStatus; label: string; tone: string }> = [
  // Blocked on a human decision.
  { status: "pending", label: "Pending", tone: "status-wait" },
  // In-flight: the pipeline is moving under its own power.
  { status: "initializing", label: "Initializing", tone: "status-prog" },
  { status: "processing", label: "Processing", tone: "status-prog" },
  { status: "grant_pending", label: "Grant pending", tone: "status-prog" },
  { status: "finalizing", label: "Finalizing", tone: "status-prog" },
  // Live access.
  { status: "approved", label: "Approved", tone: "status-live" },
  { status: "granted", label: "Granted", tone: "status-live" },
  // Terminated without fault.
  { status: "denied", label: "Denied", tone: "status-end" },
  { status: "expired", label: "Expired", tone: "status-end" },
  { status: "revoked", label: "Revoked", tone: "status-end" },
  // Fault.
  { status: "failed", label: "Failed", tone: "status-fail" },
];

describe("StatusChip", () => {
  it.each(CASES)("renders $status as '$label' with tone $tone", ({ status, label, tone }) => {
    render(<StatusChip status={status} />);
    const chip = screen.getByText(label);
    expect(chip).toBeInTheDocument();
    expect(chip.className).toContain(tone);
  });

  it("covers every shipped status with an explicit tone", () => {
    // Guards against a future status being added to the union without a tone:
    // the map is typed Record<RequestStatus, Tone>, and this asserts the test
    // table itself stayed exhaustive alongside it.
    expect(CASES).toHaveLength(11);
    expect(new Set(CASES.map((c) => c.status)).size).toBe(11);
  });

  it("humanises underscored statuses rather than showing the raw wire value", () => {
    render(<StatusChip status="grant_pending" />);
    // Not "grant_pending" (raw) and not "Grant_pending" (naive capitalise).
    expect(screen.getByText("Grant pending")).toBeInTheDocument();
    expect(screen.queryByText("grant_pending")).not.toBeInTheDocument();
    expect(screen.queryByText("Grant_pending")).not.toBeInTheDocument();
  });

  it("exposes role=status so a state change is announced", () => {
    render(<StatusChip status="granted" />);
    expect(screen.getByRole("status")).toHaveTextContent("Granted");
  });

  it("carries meaning in shape as well as colour, and hides the dot from AT", () => {
    // The five tones include pairs that collapse under a colour-vision
    // deficiency (live cyan vs prog grey, wait amber vs end grey), so the dot's
    // SHAPE has to differ too — a chip that encodes its state in hue alone is
    // unreadable to roughly 1 in 12 men. Asserted as five DISTINCT shape
    // signatures rather than five specific class strings, so restyling the dot
    // stays free while collapsing two shapes into one fails here.
    const shapes = new Set<string>();
    for (const { status } of CASES) {
      const { container, unmount } = render(<StatusChip status={status} />);
      const dot = container.querySelector("[aria-hidden='true']");
      expect(dot).not.toBeNull();
      shapes.add(dot!.className);
      unmount();
    }
    // pending -> wait, four in-flight -> prog, two live, three end, one fail.
    expect(shapes.size).toBe(5);
  });

  it("keeps the decorative dot out of what gets announced", () => {
    // role=status is a live region: what a screen reader reads is its text
    // content, not an accessible name computed from it (which is why this
    // asserts textContent — toHaveAccessibleName is empty here by spec, not by
    // bug). The dot is aria-hidden, so the announcement is exactly the label.
    render(<StatusChip status="grant_pending" />);
    expect(screen.getByRole("status").textContent).toBe("Grant pending");
  });
});
