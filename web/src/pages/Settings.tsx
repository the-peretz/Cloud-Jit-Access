// web/src/pages/Settings.tsx
//
// Settings: each section gates on its own console role level (an admin is
// `edit` everywhere). Originally Task 13 — admin API-key management. `GET /v1/api-keys` is
// human-admin-only (routers/api_keys.py's `_require_human_admin` 403s
// anyone else before the route body runs), so this mirrors AuditPage's
// three-state identity gate:
//
//  - PENDING: `me.data` is undefined, which is NOT `is_admin: false` —
//    rendering nothing is fine either way here (there is no "checking access"
//    copy to flash prematurely), but the query must stay disabled so a
//    guaranteed-403 request never fires while identity is still resolving.
//  - ERROR: `isPending` goes false once `/v1/me` errors, so a naive
//    `!me.data?.is_admin` would read a failed identity lookup as "not an
//    admin" and report a privilege verdict nobody reached.
//  - RESOLVED and not admin: render nothing (brief: "non-admin sees no
//    settings page").
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { ApiKeyTable } from "../components/ApiKeyTable";
import { CreateApiKeyDialog } from "../components/CreateApiKeyDialog";
import { Button } from "../components/ui/button";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { Skeleton } from "../components/ui/skeleton";
import { useMe } from "../api/ApiProvider";
import { API_KEYS_QUERY_KEY, useApiKeys, useRevokeApiKey } from "../api/apiKeys";
import { API_KEY_SCOPES, type ApiKey } from "../api/types";
import { canSeeSettings, levelFor } from "../lib/consolePermissions";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../lib/modalFocus";
import { AutoApproveToggle } from "../components/settings/AutoApproveToggle";
import { RulesSection } from "../components/settings/RulesSection";
import { ScimProvisioningSection } from "../components/settings/ScimProvisioningSection";
import { AccountSyncSection } from "../components/settings/AccountSyncSection";
import { RolesSection } from "../components/settings/RolesSection";

export function SettingsPage() {
  const me = useMe();
  // `levelFor`/`canSeeSettings` read a pending identity as `none`, so nothing
  // below fetches or renders until `/v1/me` has resolved with some access.
  const apiKeysLevel = levelFor(me.data, "api_keys");
  const rulesLevel = levelFor(me.data, "rules");
  const scimLevel = levelFor(me.data, "scim_tokens");
  const syncLevel = levelFor(me.data, "account_sync");
  const isAdmin = me.data?.is_admin === true;

  const query = useApiKeys({ enabled: apiKeysLevel !== "none" });
  const [createOpen, setCreateOpen] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<ApiKey | null>(null);

  if (me.isError) {
    return <ErrorState error={me.error} onRetry={() => void me.refetch()} />;
  }
  if (!canSeeSettings(me.data)) {
    // Covers BOTH "resolved with no area" (brief: "non-admin sees no settings
    // page") and "identity still pending" (`me.data` undefined is NOT
    // `is_admin: false`) — the page renders nothing in either case, which
    // also means it never issues a guaranteed-403 request (every section's
    // hook is gated on its own level above). The identity-error case is
    // handled separately above so a failed `/v1/me` never reports a
    // privilege verdict nobody reached.
    return null;
  }

  const isEmpty = (query.data ?? []).length === 0;
  const canEditKeys = apiKeysLevel === "edit";

  return (
    <>
      <PageHeader
        eyebrow="Settings"
        title="Settings"
        description="Manage scoped API keys for machine access to the v1 API."
        actions={
          canEditKeys ? <Button onClick={() => setCreateOpen(true)}>New API key</Button> : undefined
        }
      />

      {rulesLevel !== "none" && <AutoApproveToggle readOnly={rulesLevel !== "edit"} />}

      {apiKeysLevel !== "none" &&
        (query.isError ? (
          <ErrorState error={query.error} onRetry={() => void query.refetch()} />
        ) : query.isPending ? (
          <div className="space-y-2" aria-busy="true">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : isEmpty ? (
          <EmptyState
            title="No API keys yet"
            description="Create one to let a script or integration call the v1 API with scoped access."
          />
        ) : (
          <ApiKeyTable
            apiKeys={query.data ?? []}
            onRevoke={canEditKeys ? setRevokeTarget : undefined}
            // The server lets a role holder revoke only keys they own.
            canRevoke={
              isAdmin
                ? undefined
                : (k) =>
                    k.owner_email.trim().toLowerCase() === (me.data?.email ?? "").trim().toLowerCase()
            }
          />
        ))}

      {/* Each section below mounts only for a user whose level for it is not
          `none`, so none issues a request otherwise. `read` renders the data
          without any write control. */}
      {rulesLevel !== "none" && <RulesSection readOnly={rulesLevel !== "edit"} />}
      {scimLevel !== "none" && <ScimProvisioningSection readOnly={scimLevel !== "edit"} />}
      {syncLevel !== "none" && <AccountSyncSection readOnly={syncLevel !== "edit"} />}
      {/* Roles are managed by full admins only: a role holder, even at `edit`
          everywhere, never mounts this, so it never requests /v1/console-roles. */}
      {isAdmin && <RolesSection />}

      {canEditKeys && (
        <CreateApiKeyDialog
          open={createOpen}
          onOpenChange={setCreateOpen}
          allowedScopes={isAdmin ? API_KEY_SCOPES : ROLE_HOLDER_SCOPES}
          fixedOwnerEmail={isAdmin ? undefined : me.data?.email}
        />
      )}
      {canEditKeys && revokeTarget && (
        <RevokeApiKeyDialog
          apiKey={revokeTarget}
          open
          onOpenChange={(open) => {
            if (!open) setRevokeTarget(null);
          }}
        />
      )}
    </>
  );
}

// A role holder can only mint self-owned keys with these two scopes (the
// server enforces it too; this keeps the dialog from offering a dead end).
const ROLE_HOLDER_SCOPES: readonly string[] = ["requests:create", "requests:read"];

const REVOKE_TITLE_ID = "revoke-api-key-title";

function RevokeApiKeyDialog({
  apiKey,
  open,
  onOpenChange,
}: {
  apiKey: ApiKey;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { mutate, isPending, isError, error } = useRevokeApiKey();
  const queryClient = useQueryClient();

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  function handleConfirm() {
    if (isPending) return;
    mutate(
      { keyId: apiKey.key_id },
      {
        onSuccess: () => {
          onOpenChange(false);
        },
        onError: () => {
          // Invalidation already happens in useRevokeApiKey.onSuccess; a
          // failed attempt (e.g. the key was already revoked elsewhere)
          // still benefits from a fresh list so the table reflects reality.
          queryClient.invalidateQueries({ queryKey: API_KEYS_QUERY_KEY });
        },
      },
    );
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={REVOKE_TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, () => onOpenChange(false))}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <div>
            {/* Tinted to the failure tone: this destroys a live credential, and
                the eyebrow is the first thing read in the dialog. */}
            <div className="mb-1 font-eyebrow text-[11px] font-bold tracking-[0.1em] uppercase text-status-fail">
              Destructive action
            </div>
            <h2 id={REVOKE_TITLE_ID} className="font-display text-[19px] font-medium text-ink">
              Revoke API key
            </h2>
          </div>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={() => onOpenChange(false)}
            disabled={isPending}
          >
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-3">
          <p className="text-[13px] leading-relaxed text-ink-dim">
            This immediately revokes the key for{" "}
            <span className="font-bold text-ink">{apiKey.owner_email}</span>{" "}
            <span className="font-mono text-xs text-ink-muted">({apiKey.key_id})</span>. This
            cannot be undone.
          </p>

          {isError && (
            <div
              role="alert"
              className="rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {error instanceof Error ? error.message : "Something went wrong."}
            </div>
          )}

          <div className="mt-5 flex justify-end gap-2.5">
            <Button variant="outline" onClick={() => onOpenChange(false)} disabled={isPending}>
              Cancel
            </Button>
            {/* Destructive, not the magenta primary: the magenta pill is
                reserved for the one CONSTRUCTIVE primary action per screen. */}
            <Button
              variant="destructive"
              onClick={handleConfirm}
              disabled={isPending}
              aria-busy={isPending}
            >
              Confirm revoke
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
