// web/src/components/RequestAgainButton.tsx
//
// Mirrors the Slack button's semantics exactly (spec §3, §6): one click
// creates a FRESH request through the normal approval flow, carrying the
// original provider/account/role and the original justification prefixed
// "Re-request: ". It never re-grants — this always goes through
// POST /v1/requests, never a grant/revoke endpoint — and it is a NEW request
// with a NEW idempotency key, never a replay of the original request's key
// (the `re_request:` identity format and the
// "cloud-access-slack-view-submission:" modal prefix are frozen Slack-path
// concerns and are not touched or imitated here).
//
// THE REPEAT-CLICK DECISION (code review, round 2). A held Enter key or a
// slow re-render can deliver two "click" events for what the user experienced
// as one activation. Minting a fresh idempotency key per click would let that
// create TWO real, distinct requests — and this button re-submits a single
// prior intent, so an accidental double-fire silently producing a second
// grant is a worse failure than making a user click twice on purpose. This
// mirrors NewRequestDialog's own pattern exactly: hold ONE key per "attempt"
// in a ref, minted lazily on first click and reused verbatim on a repeat
// activation, cleared only on a successful submit (so the NEXT genuine click
// — after this one has landed — is unambiguously a new attempt and gets its
// own key). The `re_request:` identity format and the
// "cloud-access-slack-view-submission:" modal prefix are frozen Slack-path
// concerns and are not touched or imitated here.
import { useRef } from "react";
import { Button } from "./ui/button";
import { useCreateRequest } from "../hooks/useCreateRequest";
import { newIdempotencyKey } from "../lib/idempotency";
import type { Provider, RequestRecord } from "../api/types";

const RE_REQUEST_PREFIX = "Re-request: ";

/** Duck-typed, matching NewRequestDialog's error reader — a mocked hook error is a plain Error with code/requestId assigned, not a real ApiError. */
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

export function RequestAgainButton({ request }: { request: RequestRecord }) {
  const { mutate, isPending, isError, error } = useCreateRequest();

  // One key per submission ATTEMPT for this row, same lifecycle as the
  // dialog's `keyRef`: null means "no attempt in flight, or the last one
  // succeeded" — the mint happens lazily on click, not here.
  const keyRef = useRef<string | null>(null);

  function handleClick() {
    keyRef.current ??= newIdempotencyKey();
    mutate(
      {
        // `RequestRecord.provider` is a bare `string` on the wire type (it
        // never round-trips through the Provider-typed picker), but every
        // row rendered here came from the API's own vocabulary, so the cast
        // is safe at this one call site.
        provider: request.provider as Provider,
        accountId: request.account_id,
        role: request.role,
        justification: `${RE_REQUEST_PREFIX}${request.justification}`,
        idempotencyKey: keyRef.current,
      },
      {
        // Clears the held key only once the request has actually landed —
        // the NEXT click (a genuinely new attempt, e.g. after the row
        // reappears in a later "ended" list) mints its own fresh key rather
        // than inheriting this one.
        onSuccess: () => {
          keyRef.current = null;
        },
      },
    );
  }

  return (
    <div>
      {/* The accessible name stays "Request again" even while pending —
          `aria-busy` communicates the in-flight state without renaming the
          control out from under a caller that queries it by that name, and
          `disabled` is the honest signal a screen reader announces. */}
      <Button size="sm" variant="outline" onClick={handleClick} disabled={isPending} aria-busy={isPending}>
        Request again
      </Button>
      {isError && (
        <p role="alert" className="mt-1 text-xs text-status-fail">
          {errorCode(error) && <span className="font-mono">{errorCode(error)}</span>}
          {errorCode(error) && ": "}
          {error instanceof Error ? error.message : "Something went wrong."}
          {errorRequestId(error) && ` (ref: ${errorRequestId(error)})`}
        </p>
      )}
    </div>
  );
}
