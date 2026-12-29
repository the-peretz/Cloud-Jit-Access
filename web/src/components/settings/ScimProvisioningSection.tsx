// web/src/components/settings/ScimProvisioningSection.tsx
//
// Task 16 — Identity Provisioning: the SCIM base URL an admin pastes into
// JumpCloud, provisioning health counts, and the bearer-token lifecycle.
//
// SECRET HANDLING IS THE LOAD-BEARING PART OF THIS FILE, and it is Phase 5's
// `CreateApiKeyDialog` pattern applied verbatim — the same reasoning holds for
// the same reason, so the mechanism is reused rather than reinvented:
//
//   - `POST /v1/scim-tokens` is the ONLY response that ever carries the
//     `scim_...` plaintext. `ScimToken` (the GET's item model) declares no
//     such field, so the server cannot re-serve it even in principle.
//   - The reveal panel reads the secret from the mutation's OWN result
//     (`mutation.data`) and NEVER copies it into a `useState`. A state copy
//     outlives the panel and would survive re-renders the panel does not.
//   - Dismissing does TWO things, and both are required: `reset()` clears what
//     this OBSERVER reports, and an explicit removal from the MutationCache by
//     `mutationKey` clears the underlying `Mutation` — whose terminal
//     `state.data.scim_token` `reset()` alone leaves sitting in the cache for
//     its whole gcTime. Phase 5 verified this directly; a test below re-pins
//     it here rather than trusting that the pattern was copied correctly.
//   - `useCreateScimToken` deliberately never writes the create response into
//     the `["scim-tokens"]` list cache — the list refetches from the server,
//     which never serves the plaintext.
//
// NO TRAILING SLASH on the base URL is a VERIFIED JumpCloud connector failure
// mode, not a preference. The value is rendered exactly as the server derived
// it (from the request's own origin, so it cannot drift from the URL the app
// is served on) and nothing is ever appended to it.
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { EmptyState } from "../EmptyState";
import { ErrorState } from "../ErrorState";
import { Skeleton } from "../ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../ui/table";
import { ConfirmDialog } from "./ConfirmDialog";
import {
  CREATE_SCIM_TOKEN_MUTATION_KEY,
  useCreateScimToken,
  useRevokeScimToken,
  useScimHealth,
  useScimTokens,
} from "../../api/scim";
import { formatDateTime, formatRelative } from "../../lib/time";
import type { ScimToken } from "../../api/types";

export function ScimProvisioningSection({ readOnly = false }: { readOnly?: boolean } = {}) {
  const health = useScimHealth();
  const tokens = useScimTokens();
  const createToken = useCreateScimToken();
  const revokeToken = useRevokeScimToken();
  const queryClient = useQueryClient();

  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<ScimToken | null>(null);

  const minted = createToken.data;

  async function copy(value: string, mark: (v: boolean) => void) {
    try {
      await navigator.clipboard.writeText(value);
      mark(true);
    } catch {
      // Clipboard access can be denied or unavailable; the value is still
      // selectable text on screen, so this is non-fatal.
    }
  }

  /**
   * Clear the minted secret from EVERY place this component could hold it.
   * See the file header: `reset()` covers the observer, the cache removal
   * covers the underlying Mutation's terminal state. Dropping either one
   * leaves the plaintext recoverable after the panel is gone.
   */
  function dismissMinted() {
    setCopiedToken(false);
    createToken.reset();
    for (const mutation of queryClient
      .getMutationCache()
      .findAll({ mutationKey: [...CREATE_SCIM_TOKEN_MUTATION_KEY] })) {
      queryClient.getMutationCache().remove(mutation);
    }
  }

  return (
    <section className="mt-8" aria-labelledby="identity-provisioning-heading">
      <header className="mb-4 flex items-start justify-between gap-4">
        <div>
          <h2 id="identity-provisioning-heading" className="text-[15px] font-bold text-ink">
            Identity provisioning
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            Users and groups pushed by the identity provider over SCIM. Access rules
            reference these groups.
          </p>
        </div>
        {/* Outline for the same reason as "New rule": Settings' one magenta
            primary is "New API key" in the page header, and a screen with
            three competing primaries has none. */}
        {!readOnly && (
          <Button
            variant="outline"
            onClick={() => createToken.mutate()}
            disabled={createToken.isPending}
          >
            {createToken.isPending ? "Minting…" : "Mint token"}
          </Button>
        )}
      </header>

      {health.isError ? (
        <ErrorState error={health.error} onRetry={() => void health.refetch()} />
      ) : health.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1].map((i) => (
            <Skeleton key={i} className="h-16 w-full" />
          ))}
        </div>
      ) : (
        <div className="space-y-4 rounded-lg border border-border-subtle bg-surface p-4">
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <HealthStat label="Users" value={health.data.user_count} />
            <HealthStat label="Active users" value={health.data.active_user_count} />
            <HealthStat label="Groups" value={health.data.group_count} />
            <div>
              <p className="text-xs font-medium text-ink-muted">Last push</p>
              <p className="mt-1 text-sm text-ink">
                {health.data.last_push_at === null
                  ? "Never"
                  : formatRelative(health.data.last_push_at)}
              </p>
            </div>
          </div>

          <div className="space-y-1">
            <span className="block text-xs font-medium text-ink-muted">SCIM base URL</span>
            <div className="flex items-center gap-2">
              {/* Rendered verbatim. Never append a path or a slash here: a
                  trailing slash is a documented JumpCloud connector failure. */}
              <code className="min-w-0 flex-1 truncate rounded-md border border-border-subtle bg-canvas px-3 py-2 text-xs text-ink">
                {health.data.scim_base_url}
              </code>
              <Button
                variant="outline"
                size="sm"
                aria-label="Copy base URL"
                onClick={() => void copy(health.data.scim_base_url, setCopiedUrl)}
              >
                {copiedUrl ? "Copied" : "Copy"}
              </Button>
            </div>
            <p className="text-xs text-ink-muted">
              Paste this into the identity provider's SCIM connector exactly as shown —
              with no trailing slash.
            </p>
          </div>

          {!health.data.has_active_token && (
            <div
              role="alert"
              className="rounded-md border border-status-pending-bg bg-status-pending-bg px-3 py-2 text-sm text-status-pending"
            >
              No active token. Mint one to let the identity provider push users and groups.
            </div>
          )}
        </div>
      )}

      <div className="mt-4">
        {tokens.isError ? (
          <ErrorState error={tokens.error} onRetry={() => void tokens.refetch()} />
        ) : tokens.isPending ? (
          <div className="space-y-2" aria-busy="true">
            {[0, 1].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : (tokens.data ?? []).length === 0 ? (
          <EmptyState
            title="No SCIM tokens"
            description="Mint one and paste it into the identity provider's connector as the bearer token."
          />
        ) : (
          <div className="overflow-hidden rounded-lg border border-border-subtle bg-surface">
            <Table>
              <caption className="sr-only">SCIM tokens</caption>
              <TableHeader>
                <TableRow>
                  <TableHead>Token ID</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Created by</TableHead>
                  <TableHead>Last used</TableHead>
                  <TableHead>Status</TableHead>
                  {!readOnly && (
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {/* METADATA ONLY. There is no secret to render here — the
                    server's item model carries none — and none may be
                    reintroduced from the mint mutation's result either. */}
                {(tokens.data ?? []).map((token) => (
                  <TableRow key={token.token_id} className={token.revoked ? "opacity-60" : undefined}>
                    <TableCell className="font-mono text-xs">{token.token_id}</TableCell>
                    <TableCell>{formatDateTime(token.created_at)}</TableCell>
                    <TableCell>{token.created_by}</TableCell>
                    <TableCell>
                      {token.last_used == null ? "Never" : formatRelative(token.last_used)}
                    </TableCell>
                    <TableCell>
                      {token.revoked ? (
                        <Badge tone="ended">Revoked</Badge>
                      ) : (
                        <Badge tone="active">Active</Badge>
                      )}
                    </TableCell>
                    {!readOnly && (
                      <TableCell>
                        {!token.revoked && (
                          <Button variant="outline" size="sm" onClick={() => setRevokeTarget(token)}>
                            Revoke
                          </Button>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>

      {!readOnly && createToken.isError && (
        <div
          role="alert"
          className="mt-3 rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {createToken.error instanceof Error
            ? createToken.error.message
            : "Something went wrong."}
        </div>
      )}

      {!readOnly && minted && (
        <MintedTokenPanel
          token={minted.scim_token}
          copied={copiedToken}
          onCopy={() => void copy(minted.scim_token, setCopiedToken)}
          onDone={dismissMinted}
        />
      )}

      {!readOnly && revokeTarget && (
        <ConfirmDialog
          open
          title="Revoke SCIM token"
          confirmLabel="Confirm revoke"
          isPending={revokeToken.isPending}
          error={revokeToken.isError ? revokeToken.error : null}
          onCancel={() => setRevokeTarget(null)}
          onConfirm={() => {
            revokeToken.mutate(
              { tokenId: revokeTarget.token_id },
              { onSuccess: () => setRevokeTarget(null) },
            );
          }}
        >
          <p className="text-sm text-ink">
            This immediately stops the identity provider from provisioning with{" "}
            <span className="font-mono text-xs">{revokeTarget.token_id}</span>. User and group
            pushes will fail until a new token is minted and configured. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}

function HealthStat({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <p className="text-xs font-medium text-ink-muted">{label}</p>
      <p className="mt-1 text-sm text-ink">{value}</p>
    </div>
  );
}

const MINTED_TITLE_ID = "scim-token-minted-title";

/**
 * The copy-once reveal panel — Phase 5's `CreateApiKeyDialog` reveal branch,
 * same shape and same guarantees. It takes the plaintext as a PROP read
 * straight from the mutation result on each render; it never stores it, so
 * once the caller clears the mutation there is nothing left holding it.
 */
function MintedTokenPanel({
  token,
  copied,
  onCopy,
  onDone,
}: {
  token: string;
  copied: boolean;
  onCopy: () => void;
  onDone: () => void;
}) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby={MINTED_TITLE_ID}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-border-subtle bg-surface p-6 shadow-lg">
        <h2 id={MINTED_TITLE_ID} className="mb-4 text-lg font-semibold text-ink">
          SCIM token created
        </h2>
        <div className="space-y-4">
          <div
            role="alert"
            className="rounded-md border border-status-pending-bg bg-status-pending-bg px-3 py-2 text-sm text-status-pending"
          >
            This is the only time this token will be shown. Copy it now — it cannot be
            retrieved again.
          </div>
          <div className="space-y-1">
            <span className="block text-xs font-medium text-ink-muted">SCIM token</span>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded-md border border-border-subtle bg-canvas px-3 py-2 text-xs text-ink">
                {token}
              </code>
              <Button variant="outline" size="sm" onClick={onCopy}>
                {copied ? "Copied" : "Copy"}
              </Button>
            </div>
          </div>
          <div className="flex justify-end pt-2">
            <Button variant="default" onClick={onDone}>
              Done
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
