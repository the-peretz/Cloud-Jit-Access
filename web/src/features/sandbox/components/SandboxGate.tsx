// web/src/features/sandbox/components/SandboxGate.tsx
//
// Wraps every Sandbox page. It follows `sandbox.visible` from /v1/me and
// nothing else: holders and ISB-configured admins stay in with the rollout flag
// off, and `accepting` only pauses new requests, so it never gates a page.
//
// Loading renders nothing and a failed first lookup renders the error, so
// neither state redirects on a guess or flashes page content that then
// disappears. A refetch that fails while /v1/me already has data is ignored:
// swapping a form for an error screen would unmount it and lose what was typed.
import { Navigate } from "react-router";
import { useMe } from "../../../api/ApiProvider";
import { ErrorState } from "../../../components/ErrorState";

export function SandboxGate({ children }: { children: React.ReactNode }) {
  const me = useMe();

  if (me.data === undefined) {
    if (me.isError) {
      return <ErrorState error={me.error} onRetry={() => void me.refetch()} />;
    }
    return null;
  }
  if (me.data.sandbox?.visible !== true) return <Navigate to="/" replace />;
  return <>{children}</>;
}
