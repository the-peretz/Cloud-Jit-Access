import { ApiError } from "../api/ApiError";
import { Button } from "./ui/button";

/**
 * The generic failure surface for every error the UI can receive.
 *
 * It deliberately does NOT switch over known error codes, and deliberately does
 * NOT branch on `status`. Two shipped realities make either a bug:
 *
 *  - `invalid_response` is minted client-side (client.ts) and is absent from the
 *    backend's `API_ERROR_CODES`, so an exhaustive code switch renders it as
 *    nothing at all.
 *  - That same error carries a 2xx `status` — it is only reachable after
 *    `response.ok` — so a `status >= 500` branch misses it entirely.
 *
 * So: render whatever message the error carries, and surface the request id
 * when there is one. The server already writes operator-appropriate copy.
 */
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : "Something went wrong.";
  const requestId = error instanceof ApiError ? error.requestId : null;

  return (
    <div
      role="alert"
      className="rounded-xl border border-status-fail-bd bg-surface px-6 py-10 text-center"
    >
      <p className="text-sm font-medium text-status-fail">{message}</p>
      {requestId && (
        // The correlation id an operator joins CloudWatch logs on.
        <p className="mt-1 font-mono text-xs text-ink-muted">Reference: {requestId}</p>
      )}
      {onRetry && (
        <Button variant="outline" className="mt-4" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}
