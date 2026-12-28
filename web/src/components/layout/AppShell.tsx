import { Suspense, useEffect, useRef, useState } from "react";
import { Outlet, useLocation } from "react-router";
import { Sidebar } from "./Sidebar";
import { SkipLink } from "./SkipLink";
import { ErrorBoundary } from "./ErrorBoundary";

export function AppShell() {
  const { pathname, search } = useLocation();
  const [menu, setMenu] = useState(false);
  const mainRef = useRef<HTMLElement>(null);

  // Client-side navigation does not move focus on its own. Without this, a
  // keyboard or screen-reader user stays parked on the nav link they activated
  // while the entire page content has changed underneath them.
  useEffect(() => {
    setMenu(false);
    mainRef.current?.focus();
  }, [pathname]);

  return (
    <div className="relative flex min-h-screen max-md:flex-col bg-canvas">
      {/* First in DOM order so it is the first tab stop. */}
      <SkipLink />
      {/*
        The brand's atmospheric ground: a faint blue/cyan aurora bloom over a
        44px grid, evoking the sonar-scan-over-cloudscape motif. Fixed and
        pointer-events-none so it never intercepts a click, and hidden entirely
        in light theme (where the mock drops it to zero opacity — on a white
        canvas the same wash reads as dirt rather than depth).
      */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 [background-image:radial-gradient(ellipse_80%_55%_at_70%_-10%,rgba(0,128,255,0.10),transparent_60%),radial-gradient(ellipse_60%_40%_at_10%_110%,rgba(2,214,255,0.05),transparent_60%),linear-gradient(rgba(134,147,178,0.045)_1px,transparent_1px),linear-gradient(90deg,rgba(134,147,178,0.045)_1px,transparent_1px)] [background-size:auto,auto,44px_44px,44px_44px] [[data-theme='light']_&]:opacity-0"
      />
      <button className="z-10 self-start px-4 py-3 text-ink md:hidden" aria-expanded={menu}
        aria-controls="console-navigation" onClick={() => setMenu(!menu)}>
        {menu ? "Close menu" : "Menu"}
      </button>
      <div id="console-navigation" className={menu ? "contents" : "hidden md:contents"}>
        <Sidebar />
      </div>
      <main
        id="main-content"
        ref={mainRef}
        tabIndex={-1}
        className="relative z-[1] min-w-0 flex-1 px-4 md:px-9 pt-7 pb-16 outline-none"
      >
        {/*
          Inside <main>, so a crashed page is replaced in place and the Sidebar —
          which renders ABOVE this boundary — keeps working. Changing `resetKey`
          is what clears the error, because React boundaries latch until
          something does; without it the fallback would survive every later
          navigation and the still-rendered nav would be decorative.

          THE KEY IS pathname + search, NOT pathname ALONE. Requests, Explorer
          and Audit keep every filter and pagination cursor in the QUERY STRING
          (`setSearchParams(next, { replace: true })`), so changing a filter
          moves `search` and leaves `pathname` untouched. Keyed on the pathname
          only, a crash on /requests?status=pending outlived the user changing
          the Status filter — a state change that would have rendered fine — and
          because the filter bar is itself inside the fallback's place, there was
          no control left to try again with. The user was stuck until they
          clicked a different nav item.
        */}
        <ErrorBoundary resetKey={`${pathname}${search}`}>
          <Suspense fallback={<p role="status" className="text-ink-muted">Loading page…</p>}>
            <Outlet />
          </Suspense>
        </ErrorBoundary>
      </main>
    </div>
  );
}
