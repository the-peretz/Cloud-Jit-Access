// web/src/components/settings/AccountSyncSection.tsx
//
// Manual cloud-account sync: an admin "Sync now" control and each provider's
// last sync outcome. The backend runs the sync on a 6-hour schedule and allows
// one manual request per cooldown window (src/core/account_sync.py).
//
// The cooldown clock is a `useState` re-armed by a timeout at `cooldownUntil`,
// so the button re-enables on time without a refetch. Polling while a sync is
// in flight is owned by `useAccountSyncStatus`, not this component.
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "../ui/button";
import { ErrorState } from "../ErrorState";
import { Skeleton } from "../ui/skeleton";
import {
  latestIso,
  syncInProgress,
  useAccountSyncStatus,
  useCreateAccountSync,
} from "../../api/accountSync";
import { ADMIN_PERMISSIONS_QUERY_KEY } from "../../api/directory";
import { formatDateTime, formatRelative } from "../../lib/time";
import type { AccountSyncProviderStatus } from "../../api/types";

export function AccountSyncSection({ readOnly = false, confirmWrites = false }: { readOnly?: boolean; confirmWrites?: boolean } = {}) {
  const mutation = useCreateAccountSync();
  const requestedFloor = mutation.data?.requested_at ?? null;
  const status = useAccountSyncStatus({ requestedFloor });

  // A completed provider result newer than any seen before means a sync landed
  // new accounts/roles while this page stayed mounted. The first load only
  // records the baseline, so it never invalidates.
  const queryClient = useQueryClient();
  const seenCompletedMs = useRef<number | null>(null);
  useEffect(() => {
    if (!status.data) return;
    const completed = status.data.providers
      .filter((p) => p.status === "completed")
      .map((p) => Date.parse(p.at));
    const newest = completed.length > 0 ? Math.max(...completed) : 0;
    const seen = seenCompletedMs.current;
    seenCompletedMs.current = Math.max(seen ?? 0, newest);
    if (seen !== null && newest > seen) {
      void queryClient.invalidateQueries({ queryKey: ["accounts"] });
      void queryClient.invalidateQueries({ queryKey: ADMIN_PERMISSIONS_QUERY_KEY });
    }
  }, [status.data, queryClient]);

  const cooldownUntil = latestIso(status.data?.cooldown_until, mutation.data?.cooldown_until);

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!cooldownUntil) return;
    const id = setTimeout(
      () => setNow(Date.now()),
      Math.max(0, Date.parse(cooldownUntil) - Date.now()),
    );
    return () => clearTimeout(id);
  }, [cooldownUntil]);

  const coolingDown = cooldownUntil !== null && Date.parse(cooldownUntil) > now;
  // The 300 s running cap relies on ACCOUNT_SYNC_POLL_MAX_MS equalling the
  // cooldown; `now` advances via the cooldown timer, so the cap is re-checked.
  const syncing = syncInProgress(status.data, requestedFloor, now);
  const failed = (status.data?.providers ?? []).filter((p) => p.status === "failed");

  return (
    <section className="mt-8" aria-labelledby="account-sync-heading">
      <header className="mb-4 flex items-start justify-between gap-4">
        <div>
          <h2 id="account-sync-heading" className="text-[15px] font-bold text-ink">
            Cloud account sync
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            Accounts sync automatically every 6 hours. Sync now pulls them in ahead of schedule.
          </p>
        </div>
        {!readOnly && (
        <div className="flex flex-col items-end gap-1">
          <Button
            variant="outline"
            onClick={() => {
              if (!confirmWrites || window.confirm("Sync accounts, users and configured role catalogs for all enabled providers on " + window.location.host + "?")) {
                mutation.mutate();
              }
            }}
            disabled={mutation.isPending || coolingDown}
          >
            {mutation.isPending ? "Queuing…" : "Sync now"}
          </Button>
          {coolingDown && cooldownUntil && (
            <p className="text-xs text-ink-muted">
              Available again at {formatDateTime(cooldownUntil)}
            </p>
          )}
        </div>
        )}
      </header>

      {mutation.isSuccess && (
        <p role="status" className="mb-3 text-sm text-ink-dim">
          Sync queued — usually finishes within a few minutes.
        </p>
      )}
      {mutation.isError && (
        <div
          role="alert"
          className="mb-3 rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
        >
          {mutation.error.message}
        </div>
      )}

      {status.isError ? (
        <ErrorState error={status.error} onRetry={() => void status.refetch()} />
      ) : status.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1].map((i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      ) : (
        <div className="space-y-3 rounded-lg border border-border-subtle bg-surface p-4">
          <p className="text-sm text-ink-dim">
            {status.data.last_requested
              ? `Last requested by ${status.data.last_requested.by} ${formatRelative(status.data.last_requested.at)}`
              : "No manual sync in the last 24 hours"}
          </p>

          {syncing && (
            <p className="text-sm text-ink-dim">
              Sync running — this panel refreshes automatically.
            </p>
          )}

          {failed.length > 0 && (
            <div
              role="alert"
              className="rounded-lg border border-status-fail-bd bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {failed.map((p) => (
                <p key={p.provider}>{failureLine(p)}</p>
              ))}
            </div>
          )}

          {status.data.providers.length === 0 ? (
            <p className="text-sm text-ink-muted">No sync recorded in the last 24 hours.</p>
          ) : (
            <ul className="divide-y divide-border-subtle">
              {status.data.providers.map((p) => (
                <li key={p.provider} className="flex items-center justify-between py-2 text-sm">
                  <span className="font-medium text-ink">{p.display_name}</span>
                  {p.status === "completed" && (
                    <span className="text-ink-muted">Last synced {formatRelative(p.at)}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

function failureLine(p: AccountSyncProviderStatus): string {
  const stage = p.details.stage;
  const suffix = typeof stage === "string" ? ` (stage: ${stage})` : "";
  return `${p.display_name}: last sync failed ${formatRelative(p.at)}${suffix}`;
}
