// web/src/features/sandbox/components/SandboxGate.test.tsx
//
// The gate is the page-level half of Review Focus 1: while /v1/me is loading
// or failed, a sandbox page renders nothing of its own and never redirects on
// a guess; once resolved, it follows `sandbox.visible` and nothing else.
import { act, screen, waitFor } from "@testing-library/react";
import { Route, Routes, useNavigationType } from "react-router";
import { http, HttpResponse, delay } from "msw";
import { server } from "../../../mocks/server";
import { API_BASE, setMockIdentity } from "../../../mocks/handlers";
import {
  ME_USER,
  ME_USER_SANDBOX,
  ME_USER_SANDBOX_PAUSED,
} from "../../../mocks/data";
import { renderApp } from "../../../test/render";
import { SandboxGate } from "./SandboxGate";

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => {
  server.resetHandlers();
  setMockIdentity(ME_USER);
});
afterAll(() => server.close());

function gated() {
  return renderApp(
    <Routes>
      <Route index element={<Home />} />
      <Route
        path="sandbox"
        element={
          <SandboxGate>
            <h1>Sandbox content</h1>
          </SandboxGate>
        }
      />
    </Routes>,
    { route: "/sandbox" },
  );
}

function Home() {
  return (
    <>
      <h1>Home</h1>
      <p data-testid="navigation-type">{useNavigationType()}</p>
    </>
  );
}

describe("SandboxGate", () => {
  it("renders nothing, and does not redirect, while /v1/me loads", () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, async () => {
        await delay("infinite");
        return HttpResponse.json(ME_USER_SANDBOX);
      }),
    );
    const { container } = gated();
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByRole("heading", { level: 1 })).not.toBeInTheDocument();
  });

  it("shows the error state, not the page or a redirect, when /v1/me fails", async () => {
    server.use(
      http.get(`${API_BASE}/v1/me`, () =>
        HttpResponse.json({ code: "internal", message: "Identity is down" }, { status: 500 }),
      ),
    );
    gated();
    expect(await screen.findByRole("alert")).toHaveTextContent("Identity is down");
    expect(screen.queryByRole("heading", { level: 1 })).not.toBeInTheDocument();
  });

  it("redirects home once /v1/me says the section is not visible", async () => {
    gated();
    expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
    expect(screen.queryByText("Sandbox content")).not.toBeInTheDocument();
  });

  it("renders the children when visible", async () => {
    setMockIdentity(ME_USER_SANDBOX);
    gated();
    expect(await screen.findByRole("heading", { level: 1, name: "Sandbox content" })).toBeInTheDocument();
  });

  it("renders the children when visible but not accepting (paused)", async () => {
    // A holder keeps the page while new requests are paused: the gate follows
    // `visible`, never `accepting`.
    setMockIdentity(ME_USER_SANDBOX_PAUSED);
    gated();
    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 1, name: "Sandbox content" })).toBeInTheDocument(),
    );
  });

  it("redirects with replace, so Back does not return to the gated page", async () => {
    gated();
    expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
    expect(screen.getByTestId("navigation-type")).toHaveTextContent("REPLACE");
  });

  it("keeps the children mounted when a background /v1/me refetch fails", async () => {
    // An error screen here would unmount a form and lose what the person typed.
    let calls = 0;
    server.use(
      http.get(`${API_BASE}/v1/me`, () => {
        calls += 1;
        return calls === 1
          ? HttpResponse.json(ME_USER_SANDBOX)
          : HttpResponse.json({ code: "internal", message: "Identity is down" }, { status: 500 });
      }),
    );
    const { queryClient } = renderApp(
      <Routes>
        <Route index element={<Home />} />
        <Route
          path="sandbox"
          element={
            <SandboxGate>
              <input aria-label="Draft" />
            </SandboxGate>
          }
        />
      </Routes>,
      { route: "/sandbox" },
    );
    const draft = await screen.findByLabelText("Draft");
    await act(async () => {
      await queryClient.refetchQueries({ queryKey: ["me"] });
    });
    expect(queryClient.getQueryState(["me"])?.status).toBe("error");
    // Observers are notified on a macrotask; let the failed state reach the gate.
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(screen.getByLabelText("Draft")).toBe(draft);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
