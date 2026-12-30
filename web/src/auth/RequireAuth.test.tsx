import { render, screen } from "@testing-library/react";
import { RequireAuth } from "./RequireAuth";
import { AuthContext } from "./useAuth";
import type { AuthContextValue } from "./useAuth";
import { ThemeProvider } from "../theme/ThemeProvider";

function withAuth(value: Partial<AuthContextValue>, children: React.ReactNode) {
  const full: AuthContextValue = {
    status: "unauthenticated", accessToken: null, error: null,
    signIn: vi.fn(), signOut: vi.fn(), endIfSessionGone: () => false, completeSignIn: vi.fn().mockResolvedValue({ ok: true, returnTo: "/" }), ...value,
  };
  // The children must go THROUGH the guard — rendering them directly into the
  // provider would make "renders children when authenticated" pass vacuously
  // and leave the other three cases with nothing to assert against.
  //
  return (
    <ThemeProvider>
      <AuthContext.Provider value={full}>
        <RequireAuth>{children}</RequireAuth>
      </AuthContext.Provider>
    </ThemeProvider>
  );
}

describe("RequireAuth", () => {
  it("renders children when authenticated", () => {
    render(withAuth({ status: "authenticated", accessToken: "t" }, <p>secret</p>));
    expect(screen.getByText("secret")).toBeInTheDocument();
  });

  it("renders the sign-in screen when unauthenticated and never leaks children", () => {
    render(withAuth({ status: "unauthenticated" }, <p>secret</p>));
    expect(screen.getByRole("button", { name: /sign in with jumpcloud/i })).toBeInTheDocument();
    expect(screen.queryByText("secret")).not.toBeInTheDocument();
  });

  it("announces a busy state while initializing and hides children", () => {
    render(withAuth({ status: "initializing" }, <p>secret</p>));
    expect(screen.getByRole("status")).toHaveTextContent(/signing you in|checking/i);
    expect(screen.queryByText("secret")).not.toBeInTheDocument();
  });

  it("shows the error with a retry affordance when auth errored", () => {
    render(withAuth({ status: "error", error: new Error("bad nonce") }, <p>secret</p>));
    expect(screen.getByRole("alert")).toHaveTextContent(/bad nonce/);
    expect(screen.getByRole("button", { name: /sign in with jumpcloud/i })).toBeInTheDocument();
  });
});
