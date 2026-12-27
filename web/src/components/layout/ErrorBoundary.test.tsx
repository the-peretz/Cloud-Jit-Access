// web/src/components/layout/ErrorBoundary.test.tsx
//
// The boundary in isolation. Its behaviour INSIDE the shell — that a crashed
// page leaves the sidebar usable and the user can navigate back out — is tested
// in AppShell.test.tsx, where the real nav and routes exist to click.
//
// Every case here renders a component that throws on purpose, which React
// reports via console.error (twice: once for the error, once for the component
// stack) regardless of the boundary catching it. Those are spied and silenced
// per-test, the way routes.test.tsx handles its router-complaint spies — an
// unsilenced run buries real failures in expected noise.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { ErrorBoundary } from "./ErrorBoundary";

/** Throws on first render. The message is deliberately developer-flavoured. */
function Boom(): React.ReactNode {
  throw new Error("useApiBaseUrl must be used within ApiProvider");
}

let errorSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  errorSpy.mockRestore();
});

describe("ErrorBoundary", () => {
  it("renders its children when nothing throws", () => {
    render(
      <ErrorBoundary resetKey="/">
        <h1>Requests</h1>
      </ErrorBoundary>,
    );

    expect(screen.getByRole("heading", { level: 1, name: "Requests" })).toBeInTheDocument();
  });

  it("renders the fallback instead of the crashed subtree", () => {
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText(/something went wrong on this page/i)).toBeInTheDocument();
  });

  it("does not show the user the raw error message", () => {
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );

    // ErrorState's usual contract is to render `error.message` verbatim, which is
    // right for an ApiError (the server writes operator-appropriate copy) and
    // wrong for a render crash, where the message is a developer string about
    // provider wiring. The fallback passes its OWN copy for exactly this reason,
    // so a thrown message must never reach the screen.
    expect(screen.queryByText(/must be used within ApiProvider/)).not.toBeInTheDocument();
  });

  it("offers no retry control", () => {
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );

    // Every throw this boundary can currently catch is deterministic — the four
    // provider-wiring guards in web/src (useAuth, useTheme, useApi,
    // useApiBaseUrl) — so re-rendering the same subtree throws again instantly.
    // A button that visibly does nothing is worse than no button; the sidebar is
    // the way out.
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("keeps the crash loud in the console", () => {
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );

    // THE POINT OF THIS TEST. A boundary that silently swallows a render error
    // converts a loud, test-caught wiring bug into a quietly degraded page —
    // the specific regression that made adding a boundary at all worth arguing
    // about. componentDidCatch must log, so it stays visible in dev and CI
    // without any error-reporting service.
    const loggedOurMarker = errorSpy.mock.calls.some((args: unknown[]) =>
      args.some((arg) => typeof arg === "string" && arg.includes("Unhandled render error")),
    );
    expect(loggedOurMarker).toBe(true);
  });

  it("gives the crashed page a heading and puts focus on it", () => {
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );

    // Every route mounts exactly one <h1> (PageHeader owns it) and a11y.test.tsx
    // pins that per page — but it renders pages BARE, never through AppShell, so
    // nothing pinned the fallback and a caught crash left the document with zero
    // headings. That strands anyone navigating by heading.
    const heading = screen.getByRole("heading", { level: 1 });
    expect(heading).toBeInTheDocument();

    // And focus must land there. AppShell's focus effect keys on the location,
    // so it does NOT fire for a crash from an in-page interaction — no
    // navigation happened, the focused element was just unmounted, and
    // activeElement falls to <body>: the next Tab restarts from the top of the
    // document and a screen reader announces nothing.
    expect(document.activeElement).toBe(heading);
  });

  it("clears the error when resetKey changes", () => {
    const { rerender } = render(
      <ErrorBoundary resetKey="/explorer">
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();

    // React boundaries LATCH: hasError stays true until something clears it.
    // AppShell passes the pathname as resetKey, so a navigation is what clears
    // it. Without this, a crash on one route leaves the fallback on screen for
    // every subsequent route and "the sidebar still works" is cosmetic.
    rerender(
      <ErrorBoundary resetKey="/requests">
        <h1>Requests</h1>
      </ErrorBoundary>,
    );

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Requests" })).toBeInTheDocument();
  });

  it("does not remount healthy children when resetKey changes", () => {
    // THE REGRESSION THIS PINS: refactoring `resetKey` into `key={resetKey}` on
    // the boundary looks equivalent and passes every other test in this file,
    // while silently discarding the routed page's own state on EVERY navigation
    // — /requests/r-1 -> /requests/r-2 would throw away the detail page, and
    // (since AppShell keys on pathname + search) changing any filter would reset
    // the page under the user.
    //
    // A counter is the cheapest way to tell "re-rendered" from "remounted":
    // remounting resets it to 0, re-rendering does not.
    function Counter() {
      const [n, setN] = useState(0);
      return (
        <button type="button" onClick={() => setN((v) => v + 1)}>
          count {n}
        </button>
      );
    }

    const { rerender } = render(
      <ErrorBoundary resetKey="/requests?status=pending">
        <Counter />
      </ErrorBoundary>,
    );

    fireEvent.click(screen.getByRole("button", { name: /count 0/ }));
    expect(screen.getByRole("button", { name: /count 1/ })).toBeInTheDocument();

    rerender(
      <ErrorBoundary resetKey="/requests?status=approved">
        <Counter />
      </ErrorBoundary>,
    );

    // Survived: the boundary re-rendered rather than remounting the subtree.
    expect(screen.getByRole("button", { name: /count 1/ })).toBeInTheDocument();
  });

  it("stays in the fallback while resetKey is unchanged", () => {
    const { rerender } = render(
      <ErrorBoundary resetKey="/explorer">
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();

    // The complement of the case above, and the reason the reset is keyed on the
    // pathname rather than firing on every render: an unrelated re-render (a
    // theme toggle, a parent state change) must NOT retry a subtree that is
    // still broken, or the boundary flickers between fallback and crash.
    rerender(
      <ErrorBoundary resetKey="/explorer">
        <Boom />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("alert")).toBeInTheDocument();
  });
});
