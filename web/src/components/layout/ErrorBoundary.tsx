// web/src/components/layout/ErrorBoundary.tsx
//
// Catches a render error in the routed page so it takes down THAT PAGE instead
// of the whole console. Before this existed, any throw below the shell unmounted
// everything and left a white screen with no way back — the user's only recourse
// was reloading and guessing which page was safe.
//
// A CLASS COMPONENT because there is no hook equivalent: `getDerivedStateFromError`
// and `componentDidCatch` are the only APIs React exposes for this (React 18.3).
//
// IT STAYS LOUD ON PURPOSE. `componentDidCatch` logs the error and the component
// stack. A boundary that silently renders a tidy fallback converts a loud,
// test-caught wiring bug into a quietly degraded page in production — the exact
// regression that made adding a boundary at all worth arguing about. The FOUR
// `useX must be used within XProvider` guards in web/src — `useAuth`
// (auth/useAuth.ts), `useTheme` (theme/useTheme.ts), `useApi` and
// `useApiBaseUrl` (api/ApiProvider.tsx) — are programmer errors, not user-facing
// conditions, and must stay obvious in dev and CI. No error-reporting service is
// wired in (deliberately out of scope); the console is the whole reporting story.
//
// That enumeration is load-bearing for the no-retry decision below, so it is
// spelled out rather than counted: every throw reachable here is a deterministic
// wiring fault, which is why re-rendering the same subtree cannot help.
//
// WHAT IT DOES NOT COVER: it is mounted INSIDE AppShell, wrapping only the
// <Outlet />. A throw in `Sidebar` itself — `useMe`, `useTheme` — is above this
// boundary and still takes down the app. That is the accepted trade: the sidebar
// has to render for "you can navigate away from the broken page" to mean
// anything, so it cannot also be the thing this protects.
import { Component, createRef, type ErrorInfo, type ReactNode } from "react";
import { ErrorState } from "../ErrorState";

interface Props {
  /**
   * Changing this clears a latched error. AppShell passes the current pathname,
   * so navigating away from a crashed page is what recovers it.
   *
   * This is a PROP rather than a `key` on the boundary itself, and the
   * difference is not cosmetic: `key={pathname}` remounts the entire routed
   * subtree on every navigation, including the ones where nothing is broken, so
   * /requests/r-1 -> /requests/r-2 would discard the detail page's own state.
   * Clearing a flag in getDerivedStateFromProps touches only the error.
   */
  resetKey: string;
  children: ReactNode;
}

interface State {
  hasError: boolean;
  /** The key the current error belongs to, so a later navigation can clear it. */
  errorKey: string | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, errorKey: null };

  static getDerivedStateFromError(): Partial<State> {
    // The error object is deliberately NOT stored. Nothing renders it — see the
    // fallback below — so keeping it would only invite a later edit to leak a
    // developer string onto a user's screen.
    return { hasError: true };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    if (!state.hasError) {
      // Track the key even in the healthy case: without this, the FIRST error's
      // errorKey would be null and the comparison below could never fire.
      return state.errorKey === props.resetKey ? null : { errorKey: props.resetKey };
    }
    // Latched. Only a change of key clears it — never a bare re-render, or a
    // theme toggle would retry a still-broken subtree and flicker.
    if (state.errorKey !== props.resetKey) {
      return { hasError: false, errorKey: props.resetKey };
    }
    return null;
  }

  /** The fallback's heading, focused on mount so keyboard focus is never orphaned. */
  private readonly headingRef = createRef<HTMLHeadingElement>();

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Both arguments, and the marker string the test greps for. The component
    // stack is the half that actually locates the fault — the message alone
    // rarely says which page threw.
    console.error("Unhandled render error in routed content:", error, info.componentStack);

    // MOVE FOCUS, because nothing else will. AppShell's focus effect keys on the
    // location, so it does not fire for a crash triggered by an in-page
    // interaction (expanding a row, submitting a filter) — no navigation
    // happened. The element that had focus has just been unmounted, which drops
    // `document.activeElement` to <body>: a keyboard user's next Tab restarts
    // from the top of the document, and a screen-reader user is told nothing at
    // all. Focusing the fallback's heading puts them at the explanation.
    this.headingRef.current?.focus();
  }

  render(): ReactNode {
    if (!this.state.hasError) return this.props.children;

    return (
      <div>
        {/*
          A CRASHED PAGE MUST STILL HAVE ITS ONE <h1>. Every route mounts exactly
          one (PageHeader owns it) and `__tests__/a11y` pins that per page — but
          it renders pages BARE, never through AppShell, so nothing pinned the
          fallback and a caught crash left the document with zero headings. That
          strands anyone navigating by heading, which is a primary screen-reader
          mode for "where am I".

          `tabIndex={-1}` makes it programmatically focusable without adding a
          tab stop; componentDidCatch focuses it. `sr-only` because the panel
          below already carries the visible message — a second visible headline
          would say the same thing twice.
        */}
        <h1 ref={this.headingRef} tabIndex={-1} className="sr-only outline-none">
          This page could not be displayed
        </h1>
        <ErrorState
          // OWN COPY, not `error.message`. ErrorState renders the message verbatim
          // because its usual input is an ApiError, where the server has written
          // operator-appropriate text. A render crash carries no such thing — its
          // message is a developer string about provider wiring — so the fallback
          // says what a user can act on and the real message goes to the console.
          //
          // No `onRetry`: every throw reachable here today is deterministic, so
          // re-rendering the same subtree throws again immediately. The sidebar is
          // the way out, and it is still there.
          error={
            new Error(
              "Something went wrong on this page. Use the navigation to continue — the rest of the console is unaffected.",
            )
          }
        />
      </div>
    );
  }
}
