// web/src/features/sandbox/components/SubmitError.tsx
//
// A submit failure rendered verbatim, as `NewRequestDialog` does: the server's
// code, then its message, then the request id an operator joins logs on. The
// server's copy is never replaced; `transient` only gets a one-line lead-in.

/** Duck-typed, not `instanceof ApiError`: a test double is a plain `Error` carrying `code`/`requestId`. */
function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null
    ? (error as { code?: string }).code
    : undefined;
}

function errorRequestId(error: unknown): string | null {
  const id =
    typeof error === "object" && error !== null
      ? (error as { requestId?: string | null }).requestId
      : undefined;
  return id ?? null;
}

export function SubmitError({ error, id }: { error: unknown; id?: string }) {
  const message = error instanceof Error ? error.message : "Something went wrong.";
  const code = errorCode(error);
  const requestId = errorRequestId(error);

  return (
    <div
      id={id}
      role="alert"
      className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm"
    >
      {code === "transient" && (
        <p className="font-medium text-status-fail">Temporarily unavailable — retry.</p>
      )}
      <p className="text-status-fail">
        {code && <span className="font-mono text-xs">{code}</span>}
        {code && ": "}
        {message}
      </p>
      {requestId && <p className="mt-1 font-mono text-xs text-ink-muted">Reference: {requestId}</p>}
    </div>
  );
}
