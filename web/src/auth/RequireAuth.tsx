import { useAuth } from "./useAuth";
import { SignIn } from "./SignIn";

export function RequireAuth({ children }: { children: React.ReactNode }) {
  const { status } = useAuth();

  if (status === "initializing") {
    return (
      <main className="flex min-h-screen items-center justify-center">
        <p role="status" aria-live="polite" className="text-sm text-ink-muted">
          Checking your session…
        </p>
      </main>
    );
  }
  if (status !== "authenticated") return <SignIn />;
  return <>{children}</>;
}
