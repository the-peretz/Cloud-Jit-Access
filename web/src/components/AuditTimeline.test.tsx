import { render, screen, within } from "@testing-library/react";
import { AuditTimeline, humanizeAction } from "./AuditTimeline";
import type { AuditEvent } from "../api/types";

function event(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    event_id: "e-1",
    timestamp: "2026-08-07T11:00:00+00:00",
    actor: "alex.lee@example.org",
    actor_type: "user",
    action: "request.created",
    provider: "aws",
    request_id: "r-1002",
    details: null,
    ...overrides,
  };
}

describe("humanizeAction", () => {
  /**
   * No single generic rule satisfies both shapes below: "request.created" uses
   * BOTH segments ("Request created") while an unknown "weird.custom_thing"
   * uses only the LAST ("Custom thing"). So the shipped actions
   * (src/core/audit.py ACTIONS) take a known-vocabulary branch, and anything
   * else falls back to the last segment.
   */
  it("humanises the shipped action vocabulary", () => {
    expect(humanizeAction("request.created")).toBe("Request created");
    expect(humanizeAction("request.approved")).toBe("Request approved");
    expect(humanizeAction("request.denied")).toBe("Request denied");
    expect(humanizeAction("grant.created")).toBe("Grant created");
    expect(humanizeAction("grant.revoked")).toBe("Grant revoked");
    expect(humanizeAction("grant.expired")).toBe("Grant expired");
    expect(humanizeAction("sync.requested")).toBe("Sync requested");
    expect(humanizeAction("sync.completed")).toBe("Sync completed");
    expect(humanizeAction("sync.failed")).toBe("Sync failed");
  });

  // The one shipped action whose second segment carries an underscore. It must
  // never surface as the raw "Request auto_approved".
  it("unescapes underscores inside a known action's segment", () => {
    expect(humanizeAction("request.auto_approved")).toBe("Request auto approved");
    expect(humanizeAction("request.auto_approved")).not.toContain("_");
  });

  // All fourteen `sandbox.*` entries of `src/core/audit.py::ACTIONS`. Unregistered, each would degrade to its
  // last segment ("Lease requested") and lose the entity prefix that tells a lease event from a request event.
  it("sandbox audit actions render as known", () => {
    const expected: Record<string, string> = {
      "sandbox.lease_requested": "Sandbox lease requested",
      "sandbox.lease_refused": "Sandbox lease refused",
      "sandbox.lease_activated": "Sandbox lease activated",
      "sandbox.lease_extension_requested": "Sandbox lease extension requested",
      "sandbox.lease_extended": "Sandbox lease extended",
      "sandbox.lease_extend_failed": "Sandbox lease extend failed",
      "sandbox.lease_frozen": "Sandbox lease frozen",
      "sandbox.lease_unfrozen": "Sandbox lease unfrozen",
      "sandbox.lease_ended": "Sandbox lease ended",
      "sandbox.lease_failed": "Sandbox lease failed",
      "sandbox.grants_swept": "Sandbox grants swept",
      "sandbox.grant_retired_local": "Sandbox grant retired local",
      "sandbox.stale_processing_failed": "Sandbox stale processing failed",
      "sandbox.lease_operator_resolved": "Sandbox lease operator resolved",
    };
    expect(Object.keys(expected)).toHaveLength(14);
    for (const [action, label] of Object.entries(expected)) {
      expect(humanizeAction(action)).toBe(label);
    }
  });

  it("names the object of a change", () => {
    expect(humanizeAction("ruleset.updated")).toBe("Ruleset updated");
    expect(humanizeAction("api_key.revoked")).toBe("API key revoked");
    expect(humanizeAction("grant.expire_failed")).toBe("Grant expire failed");
    expect(humanizeAction("scim.user_deactivated")).toBe("SCIM user deactivated");
  });

  it("falls back to the sentence-cased last segment for an unknown action", () => {
    expect(humanizeAction("weird.custom_thing")).toBe("Custom thing");
  });

  it("handles an undotted action without dropping it", () => {
    expect(humanizeAction("mystery")).toBe("Mystery");
  });
});

describe("AuditTimeline", () => {
  it("renders a list with one item per event", () => {
    render(<AuditTimeline events={[event(), event({ event_id: "e-2" })]} />);
    const list = screen.getByRole("list");
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
  });

  it("uses a real ordered list element", () => {
    const { container } = render(<AuditTimeline events={[event()]} />);
    expect(container.querySelector("ol")).not.toBeNull();
  });

  it("renders events in the order given, without re-sorting", () => {
    // Deliberately NOT chronological: the API's per-request timeline is already
    // ordered server-side, and a client-side sort would paper over an ordering
    // bug that belongs upstream.
    render(
      <AuditTimeline
        events={[
          event({ event_id: "e-a", action: "grant.revoked" }),
          event({ event_id: "e-b", action: "request.created" }),
        ]}
      />,
    );
    const items = screen.getAllByRole("listitem");
    expect(items[0]).toHaveTextContent("Grant revoked");
    expect(items[1]).toHaveTextContent("Request created");
  });

  it("shows the humanised action and the actor on each item", () => {
    render(<AuditTimeline events={[event({ actor: "admin@example.org" })]} />);
    const item = screen.getByRole("listitem");
    expect(within(item).getByText("Request created")).toBeInTheDocument();
    expect(within(item).getByText("admin@example.org")).toBeInTheDocument();
    // The raw wire value never leaks into the UI.
    expect(screen.queryByText("request.created")).not.toBeInTheDocument();
  });

  it("badges a system actor", () => {
    // The fixture shape where actor AND actor_type are both "system", so an
    // /system/i query would match the actor text too — assert the badge exactly.
    render(<AuditTimeline events={[event({ actor: "system", actor_type: "system" })]} />);
    expect(screen.getByText("System")).toBeInTheDocument();
  });

  it("badges an api_key actor as 'API key'", () => {
    render(<AuditTimeline events={[event({ actor: "ci-bot", actor_type: "api_key" })]} />);
    expect(screen.getByText("API key")).toBeInTheDocument();
    expect(screen.queryByText("api_key")).not.toBeInTheDocument();
  });

  it("renders no badge for a user actor", () => {
    render(<AuditTimeline events={[event({ actor_type: "user" })]} />);
    const item = screen.getByRole("listitem");
    expect(within(item).queryByTestId("actor-type-badge")).not.toBeInTheDocument();
  });

  it("formats timestamps in the viewer's locale, never as raw ISO", () => {
    // Two events with DIFFERENT timestamps: a literal assertion would only
    // cover whichever one it names, so the guard matches the ISO SHAPE instead.
    render(
      <AuditTimeline
        events={[
          event(),
          event({ event_id: "e-2", timestamp: "2026-08-08T02:00:00+00:00" }),
        ]}
      />,
    );
    // TZ is pinned to UTC for tests, so this is deterministic.
    expect(screen.getByText(/Aug 07, 2026/)).toBeInTheDocument();
    // A <time dateTime={iso}> would satisfy a text assertion while still
    // smuggling the ISO string into the DOM as an attribute, so this checks the
    // serialised HTML — attributes included — for anything ISO-shaped.
    expect(document.body.innerHTML).not.toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:/);
  });

  it("renders an empty state for no events", () => {
    render(<AuditTimeline events={[]} />);
    expect(screen.getByText("No audit events recorded")).toBeInTheDocument();
    expect(screen.queryByRole("list")).not.toBeInTheDocument();
  });
});
