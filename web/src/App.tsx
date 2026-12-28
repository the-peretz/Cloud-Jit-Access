import { lazy, type ComponentType } from "react";
import { Button } from "./components/ui/button";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import type { AppConfig } from "./config/runtime";
import { AuthProvider } from "./auth/AuthProvider";
import { RequireAuth } from "./auth/RequireAuth";
import { CallbackPage } from "./auth/CallbackPage";
import { ApiProvider } from "./api/ApiProvider";
import { AppShell } from "./components/layout/AppShell";
import { ThemeProvider } from "./theme/ThemeProvider";
import { HomePage } from "./pages/HomePage";

function LoadFailure() {
  return (
    <div role="alert">
      <h1 className="text-lg font-semibold text-ink">This page could not be loaded</h1>
      <p className="my-3 text-ink-muted">Check your connection and reload, or choose another page.</p>
      <Button onClick={() => window.location.reload()}>Reload page</Button>
    </div>
  );
}

// React caches a failed lazy import. Reloading also fetches the current
// entry point if a deployment has replaced the old hashed chunk.
function lazyPage(load: () => Promise<ComponentType>) {
  return lazy(async () => {
    try {
      return { default: await load() };
    } catch (error) {
      console.error("Could not load route", error);
      return { default: LoadFailure };
    }
  });
}

const PlatformPage = lazyPage(() => import("./pages/Platform").then(m => m.PlatformPage));
const RequestsPage = lazyPage(() => import("./pages/RequestsPage").then(m => m.RequestsPage));
const RequestDetailPage = lazyPage(() => import("./pages/RequestDetailPage").then(m => m.RequestDetailPage));
const ExplorerPage = lazyPage(() => import("./pages/ExplorerPage").then(m => m.ExplorerPage));
const AuditPage = lazyPage(() => import("./pages/AuditPage").then(m => m.AuditPage));
const IdentityPage = lazyPage(() => import("./pages/Identity").then(m => m.IdentityPage));
const SettingsPage = lazyPage(() => import("./pages/Settings").then(m => m.SettingsPage));
const WorkflowsPage = lazyPage(() => import("./pages/WorkflowsPage").then(m => m.WorkflowsPage));
const McpPage = lazyPage(() => import("./pages/McpPage").then(m => m.McpPage));
const MySandboxPage = lazyPage(() => import("./features/sandbox/pages/MySandboxPage").then(m => m.MySandboxPage));
const RequestSandboxPage = lazyPage(() => import("./features/sandbox/pages/RequestSandboxPage").then(m => m.RequestSandboxPage));
const AdminSandboxesPage = lazyPage(() => import("./features/sandbox/pages/AdminSandboxesPage").then(m => m.AdminSandboxesPage));

export default function App({ config }: { config: AppConfig }) {
  return (
    // Outside the router on purpose: the theme owns the `.app` element that
    // every colour token keys off, so it has to be in place for the sign-in and
    // OAuth-callback screens too, not just the authenticated shell.
    <ThemeProvider>
      <BrowserRouter>
        <Routes>
        <Route
          path="/*"
          element={
            <AuthProvider config={config}>
              <Routes>
                {/*
                  The callback route lives outside RequireAuth: completing this
                  exchange is what MAKES the user authenticated, so guarding it
                  would bounce the user back to sign-in mid-handshake.
                */}
                <Route path="/auth/callback" element={<CallbackPage />} />
                <Route
                  path="/*"
                  element={
                    <RequireAuth>
                      <ApiProvider config={config}>
                        <Routes>
                          <Route element={<AppShell />}>
                            <Route index element={<HomePage />} />
                            <Route path="requests" element={<RequestsPage />} />
                            <Route path="requests/:id" element={<RequestDetailPage />} />
                            <Route path="explorer" element={<ExplorerPage />} />
                            {/*
                              Unlike every route below, this one is not paired
                              with a hidden sidebar link: McpPage is static
                              documentation with no endpoint behind it, so there
                              is no 403 to spare a non-admin from and no reason
                              to hide it. See McpPage.tsx's header.
                            */}
                            <Route path="mcp" element={<McpPage />} />
                            {/*
                              The route exists for every user, admin or not. The
                              sidebar hides the LINK from non-admins, but a
                              direct visit still renders the API's own 403 —
                              authorization is the API's job, not the router's.
                            */}
                            <Route path="audit" element={<AuditPage />} />
                            {/*
                              Same posture as /audit: the route exists for
                              every user, admin or not. The sidebar hides the
                              LINK from non-admins, and SettingsPage itself
                              renders nothing for a resolved non-admin — but
                              GET /v1/api-keys is the actual authorization
                              boundary (403 not_authorized), not this route.
                            */}
                            <Route path="identity" element={<IdentityPage />} />
                            <Route path="platform" element={<PlatformPage />} />
                            <Route path="settings" element={<SettingsPage />} />
                            {/*
                              Same posture as /audit and /settings: the route
                              exists for every user, admin or not. The sidebar
                              hides the LINK from non-admins, but
                              GET /v1/workflows is the actual authorization
                              boundary (403 not_authorized), not this route.
                            */}
                            <Route path="workflows" element={<WorkflowsPage />} />
                            {/*
                              The Sandbox routes exist for every user, but each
                              page wraps itself in SandboxGate, which follows
                              `sandbox.visible` from /v1/me (not the raw flag:
                              a current holder stays in while it is off) and
                              redirects home when it is false. The sidebar link
                              follows the same value; the API stays the
                              authorization boundary.
                            */}
                            <Route path="sandbox" element={<MySandboxPage />} />
                            {/* Same posture as /sandbox. */}
                            <Route path="sandbox/request" element={<RequestSandboxPage />} />
                            {/*
                              Same gate as /sandbox, plus an admin-only link.
                              GET /v1/admin/sandbox/leases is the actual authorization
                              boundary (403 for a non-admin), not this route.
                            */}
                            <Route path="sandbox/admin" element={<AdminSandboxesPage />} />
                            <Route path="*" element={<Navigate to="/" replace />} />
                          </Route>
                        </Routes>
                      </ApiProvider>
                    </RequireAuth>
                  }
                />
              </Routes>
            </AuthProvider>
          }
        />
        </Routes>
      </BrowserRouter>
    </ThemeProvider>
  );
}
