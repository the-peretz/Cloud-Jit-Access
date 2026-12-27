import { render, screen } from "@testing-library/react";
import { cn } from "../lib/cn";
import App from "../App";

describe("scaffold", () => {
  it("mounts the router and gates the app behind auth", () => {
    // Task 6 replaced the stub App with the real router. An unauthenticated
    // boot with NO stored refresh token settles synchronously (no network
    // call at all — see AuthProvider's boot effect), landing directly on
    // RequireAuth's sign-in surface rather than its initializing state.
    // Asserting the sign-in gate renders, not the shell, is what proves the
    // guard is actually wired in front of it — that is the property that
    // matters here.
    render(
      <App
        config={{
          apiBaseUrl: "http://x",
          oauth: { clientId: "c" },
          environment: "test",
          allowTestTokenInjection: false,
        }}
      />,
    );
    expect(screen.getByRole("button", { name: /sign in with jumpcloud/i })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary" })).not.toBeInTheDocument();
  });

  it("cn merges conflicting tailwind classes, last wins", () => {
    expect(cn("p-2", "p-4")).toBe("p-4");
    expect(cn("text-sm", false && "hidden", "font-medium")).toBe("text-sm font-medium");
  });

  it("runs with TZ pinned to UTC so time assertions are stable", () => {
    expect(new Date("2026-08-08T12:00:00Z").getHours()).toBe(12);
  });
});
