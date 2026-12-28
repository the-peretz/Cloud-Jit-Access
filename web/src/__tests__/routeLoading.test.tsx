import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";
import { server } from "../mocks/server";

const { loadAudit, auth } = vi.hoisted(() => ({
  loadAudit: vi.fn(),
  auth: { status: "unauthenticated", accessToken: "test-token" },
}));

vi.mock("../auth/useAuth", async (actual) => ({ ...await actual<object>(), useAuth: () => auth }));
vi.mock("../pages/AuditPage", async () => {
  await loadAudit();
  return { AuditPage: () => <h1>Audit</h1> };
});

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
afterAll(() => server.close());

it("defers the route until sign-in and keeps navigation usable after a failed import", async () => {
  const user = userEvent.setup();
  let fail!: () => void;
  loadAudit.mockReturnValue(new Promise((_, reject) => {
    fail = () => reject(new Error("private chunk URL"));
  }));
  window.history.pushState({}, "", "/audit");
  const config = {
    apiBaseUrl: "https://api.test",
    oauth: { clientId: "cid" },
    environment: "test",
    allowTestTokenInjection: false,
  };
  const view = render(<App config={config} />);
  expect(screen.getByRole("button", { name: /sign in/i })).toBeInTheDocument();
  expect(loadAudit).not.toHaveBeenCalled();

  auth.status = "authenticated";
  view.rerender(<App config={config} />);
  const main = within(screen.getByRole("main"));
  expect(main.getByRole("status")).toHaveTextContent("Loading page");
  expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();

  await waitFor(() => expect(loadAudit).toHaveBeenCalledOnce());
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  fail();
  expect(await main.findByRole("alert")).not.toHaveTextContent("private chunk URL");
  expect(log).toHaveBeenCalledWith("Could not load route", expect.any(Error));
  log.mockRestore();
  expect(main.getByRole("button", { name: "Reload page" })).toBeInTheDocument();
  await user.click(screen.getByRole("link", { name: "Home" }));
  expect(await main.findByRole("heading", { name: "Your access" })).toBeInTheDocument();
});
