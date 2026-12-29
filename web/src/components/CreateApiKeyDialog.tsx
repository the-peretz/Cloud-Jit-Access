// web/src/components/CreateApiKeyDialog.tsx
//
// Task 13 — mint a scoped API key. Owner-email input + four scope checkboxes
// labeled with the EXACT wire scope name (`API_KEY_SCOPES`); submit disabled
// until the email is non-empty and at least one scope is checked.
//
// SECRET HANDLING IS THE LOAD-BEARING PART OF THIS FILE. `POST /v1/api-keys`
// is the ONLY response that ever carries the plaintext `cab_...` secret — see
// `ApiKeyCreated` in api/types.ts — and it is never re-served by any other
// endpoint. The reveal panel below reads the secret from the mutation's OWN
// result (`mutation.data`), never copies it into a `useState`.
//
// `Close` does TWO things to the mutation, not one, and BOTH are required:
//
//   1. `mutation.reset()` — clears what THIS OBSERVER (the hook instance)
//      reports: `data`/`error` go back to undefined on the next render.
//   2. Explicitly finding and removing the mutation from
//      `queryClient.getMutationCache()` by its `mutationKey` — because
//      `reset()` ALONE does NOT do this. Read `MutationObserver.reset()` in
//      `@tanstack/query-core`: it only does
//      `this.#currentMutation = undefined` on the OBSERVER — the underlying
//      `Mutation` object, with its terminal `state.data.api_key` still
//      attached, stays in the cache (subject to `gcTime`, several minutes by
//      default) until something removes it. A test that reads
//      `queryClient.getMutationCache().getAll()` after `reset()` alone still
//      finds the secret sitting there — verified directly while writing this
//      fix. So (2) is not defensive redundancy; it is the actual fix, and (1)
//      alone was a false sense of security this component briefly shipped
//      with.
//
// (See useCreateApiKey's docstring: the create response is also deliberately
// never written into the `["api-keys"]` list cache.)
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { CREATE_API_KEY_MUTATION_KEY, useCreateApiKey } from "../api/apiKeys";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../lib/modalFocus";
import { formatDateTime } from "../lib/time";

const TITLE_ID = "create-api-key-title";

export function CreateApiKeyDialog({
  open,
  onOpenChange,
  allowedScopes,
  fixedOwnerEmail,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The scopes the caller may grant; only these are offered. */
  allowedScopes: readonly string[];
  /** When set, the owner is this address and the field is read-only. */
  fixedOwnerEmail?: string;
}) {
  const [typedOwnerEmail, setOwnerEmail] = useState("");
  const ownerEmail = fixedOwnerEmail ?? typedOwnerEmail;
  const [scopes, setScopes] = useState<string[]>([]);
  const [copied, setCopied] = useState(false);
  const { mutate, data, isPending, isError, error, reset } = useCreateApiKey();
  const queryClient = useQueryClient();

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  const isValid = ownerEmail.trim() !== "" && scopes.length > 0;

  function toggleScope(scope: string) {
    setScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]));
  }

  function handleSubmit() {
    if (!isValid || isPending) return;
    mutate({ ownerEmail: ownerEmail.trim(), scopes });
  }

  /**
   * Closing the reveal panel (or the whole dialog) MUST clear the secret from
   * every place this component could be holding it. See the file header for
   * why BOTH `reset()` (the observer's own view) AND an explicit
   * cache-removal by `mutationKey` (the underlying `Mutation` object's
   * terminal state, which `reset()` alone leaves behind) are required.
   */
  function handleClose() {
    setOwnerEmail("");
    setScopes([]);
    setCopied(false);
    reset();
    for (const mutation of queryClient
      .getMutationCache()
      .findAll({ mutationKey: [...CREATE_API_KEY_MUTATION_KEY] })) {
      queryClient.getMutationCache().remove(mutation);
    }
    onOpenChange(false);
  }

  async function handleCopy() {
    if (!data) return;
    try {
      await navigator.clipboard.writeText(data.api_key);
      setCopied(true);
    } catch {
      // Clipboard access can be denied/unavailable in some contexts; the
      // secret is still selectable text in the panel, so this is non-fatal.
    }
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, handleClose)}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id={TITLE_ID} className="font-display text-[19px] font-medium text-ink">
            {data ? "API key created" : "Create API key"}
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close" onClick={handleClose}>
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        {data ? (
          <div className="space-y-4">
            <div
              role="alert"
              className="rounded-lg border border-status-wait-bd bg-status-wait-bg px-3 py-2 text-sm text-status-wait"
            >
              This is the only time this key will be shown. Copy it now — it cannot be
              retrieved again.
            </div>
            <p className="text-sm text-ink-muted">Expires {formatDateTime(data.expires_at)}</p>
            <div className="space-y-1">
              <span className="block text-xs font-medium text-ink-muted">API key</span>
              <div className="flex items-center gap-2">
                <code className="min-w-0 flex-1 truncate rounded-lg border-[1.5px] border-border-strong bg-canvas px-3 py-2 text-xs text-ink">
                  {data.api_key}
                </code>
                <Button variant="outline" size="sm" onClick={() => void handleCopy()}>
                  {copied ? "Copied" : "Copy"}
                </Button>
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2.5">
              <Button variant="default" onClick={handleClose}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <label htmlFor="create-api-key-email" className="mb-1 block text-xs font-medium text-ink-muted">
                Owner email
              </label>
              <Input
                id="create-api-key-email"
                type="email"
                placeholder="someone@example.org"
                value={ownerEmail}
                onChange={(e) => setOwnerEmail(e.target.value)}
                readOnly={fixedOwnerEmail !== undefined}
                disabled={isPending}
              />
            </div>

            <p className="text-xs text-ink-muted">Keys expire 90 days after creation.</p>

            <fieldset>
              <legend className="mb-1 block text-xs font-medium text-ink-muted">Scopes</legend>
              <div className="space-y-2">
                {allowedScopes.map((scope) => (
                  <label key={scope} className="flex items-center gap-2 text-sm text-ink">
                    <input
                      type="checkbox"
                      checked={scopes.includes(scope)}
                      onChange={() => toggleScope(scope)}
                      disabled={isPending}
                      aria-label={scope}
                    />
                    <span className="font-mono text-xs">{scope}</span>
                  </label>
                ))}
              </div>
            </fieldset>

            {isError && (
              <div role="alert" className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-status-fail">
                {error instanceof Error ? error.message : "Something went wrong."}
              </div>
            )}

            <div className="mt-5 flex justify-end gap-2.5">
              <Button variant="outline" onClick={handleClose} disabled={isPending}>
                Cancel
              </Button>
              <Button onClick={handleSubmit} disabled={!isValid || isPending} aria-busy={isPending}>
                {isPending ? "Creating…" : "Create key"}
              </Button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
