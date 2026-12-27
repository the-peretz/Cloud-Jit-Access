import { useAuth } from "./useAuth";
import { Button } from "../components/ui/button";
import { Logo } from "../components/brand/Logo";

export function SignIn() {
  const { signIn, error } = useAuth();
  return (
    <main className="relative flex min-h-screen items-center justify-center bg-canvas px-4">
      {/*
        The same aurora-over-grid ground the authenticated shell uses, so
        signing in does not feel like a different product. Hidden in light
        theme, where the wash reads as dirt on white rather than depth.
      */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 [background-image:radial-gradient(ellipse_80%_55%_at_70%_-10%,rgba(0,128,255,0.10),transparent_60%),radial-gradient(ellipse_60%_40%_at_10%_110%,rgba(2,214,255,0.05),transparent_60%),linear-gradient(rgba(134,147,178,0.045)_1px,transparent_1px),linear-gradient(90deg,rgba(134,147,178,0.045)_1px,transparent_1px)] [background-size:auto,auto,44px_44px,44px_44px] [[data-theme='light']_&]:opacity-0"
      />
      <div className="relative z-[1] w-full max-w-[420px] animate-rise-in rounded-2xl border border-border-subtle bg-surface p-8 shadow-panel">
        <Logo height={32} />
        <div className="mt-5 font-eyebrow text-[11px] font-bold tracking-[0.14em] uppercase text-ink-muted">
          Cloud Access Console
        </div>
        <h1 className="mt-2 font-display text-[26px] leading-tight font-medium text-ink">
          Sign in
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-ink-muted">
          Sign in with your work account to view access requests, active grants, and the audit log.
        </p>
        {error && (
          <p
            role="alert"
            className="mt-4 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
          >
            {error.message}
          </p>
        )}
        <Button className="mt-6 w-full" onClick={() => void signIn()}>
          Sign in with JumpCloud
        </Button>
      </div>
    </main>
  );
}
