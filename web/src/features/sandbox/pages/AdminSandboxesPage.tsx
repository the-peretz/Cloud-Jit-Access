// web/src/features/sandbox/pages/AdminSandboxesPage.tsx
//
// "All sandboxes": every lease, newest first, plus the pool counts and the CSV
// export FinOps uses for per-lease attribution. For admins and console
// `sandboxes` viewers, with the same identity gate as Settings: a failed
// `/v1/me` is an error rather than a verdict, and "not allowed" and "still
// loading" both render nothing and fire no request.
// The API (403 for anyone else) stays the authorization boundary.
//
// The list is paged by `next_token`, which is the ONLY end-of-list signal: the
// backend filters after reading a page, so an empty page can still carry a token.
// Export walks every remaining page by that rule, then downloads; if any page
// fails it reports the failure and writes no file, never a partial one.
import { useState } from "react";
import { useMe } from "../../../api/ApiProvider";
import { canView } from "../../../lib/consolePermissions";
import { EmptyState } from "../../../components/EmptyState";
import { ErrorState } from "../../../components/ErrorState";
import { LoadMoreButton } from "../../../components/LoadMoreButton";
import { PageHeader } from "../../../components/layout/PageHeader";
import { Button } from "../../../components/ui/button";
import { Skeleton } from "../../../components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../../components/ui/table";
import { formatUsd } from "../../../lib/money";
import { formatDate, lastNDays } from "../../../lib/time";
import { useAdminSandboxes } from "../api";
import { SandboxGate } from "../components/SandboxGate";
import { SandboxStatusChip } from "../components/SandboxStatusChip";
import { leasesToCsv } from "../lib/csv";
import type { AdminSandboxPage, SandboxLease, SandboxPoolSummary } from "../types";

const DASH = "—";
const EYEBROW =
  "font-eyebrow text-[11px] font-bold tracking-[0.14em] uppercase text-ink-muted";

function hasMore(pages: AdminSandboxPage[]): boolean {
  const token = pages[pages.length - 1]?.next_token;
  return token !== null && token !== undefined;
}

/** A spend the server did not report, or one that is not a number, is a dash. */
function spend(lease: SandboxLease): string {
  const value = lease.last_spend_usd;
  return formatUsd(typeof value === "number" && Number.isFinite(value) ? value : null);
}

/** A Jira reference is a link only when it already is an https:// URL. */
function JiraValue({ value }: { value: string | null }) {
  if (value === null || value.trim() === "") return <>{DASH}</>;
  if (value.startsWith("https://")) {
    return (
      <a
        href={value}
        target="_blank"
        rel="noreferrer noopener"
        className="text-accent underline underline-offset-2"
      >
        {value}
      </a>
    );
  }
  return <>{value}</>;
}

function PoolTile({ label, value }: { label: string; value: number | null | undefined }) {
  return (
    <div className="rounded-2xl border border-border-subtle bg-surface px-5 py-4">
      <p className={EYEBROW}>{label}</p>
      <p className="mt-1 font-eyebrow text-2xl font-bold text-ink">
        {value === null || value === undefined ? DASH : String(value)}
      </p>
    </div>
  );
}

function PoolTiles({ pool }: { pool: SandboxPoolSummary | undefined }) {
  return (
    <div className="mb-6 grid max-w-md grid-cols-3 gap-3">
      <PoolTile label="Total" value={pool?.total} />
      <PoolTile label="Leased" value={pool?.leased} />
      <PoolTile label="Idle" value={pool?.idle} />
    </div>
  );
}

function LeaseRow({ lease }: { lease: SandboxLease }) {
  return (
    <TableRow>
      <TableCell>{lease.holder_email}</TableCell>
      <TableCell>{lease.team ?? DASH}</TableCell>
      <TableCell>
        {lease.account_name === null && lease.account_id === null ? (
          DASH
        ) : (
          <>
            {lease.account_name !== null && <div>{lease.account_name}</div>}
            {lease.account_id !== null && (
              <div className="font-mono text-xs text-ink-muted">{lease.account_id}</div>
            )}
          </>
        )}
      </TableCell>
      <TableCell>
        <SandboxStatusChip status={lease.status} />
      </TableCell>
      <TableCell>{spend(lease)}</TableCell>
      <TableCell>{formatDate(lease.expires_at)}</TableCell>
      <TableCell>
        <JiraValue value={lease.jira_ref} />
      </TableCell>
    </TableRow>
  );
}

/**
 * The file name carries the UTC day, the same convention as the audit date
 * range in lib/time.ts (and the only date helper that module offers).
 */
function downloadCsv(csv: string): void {
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `sandbox-leases-${lastNDays(1).to_date}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function AllSandboxes() {
  const me = useMe();
  const canRead = canView(me.data, "sandboxes");
  const query = useAdminSandboxes({ enabled: canRead });
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);

  if (me.isError) {
    return <ErrorState error={me.error} onRetry={() => void me.refetch()} />;
  }
  // Covers a resolved refusal and an identity still loading: neither is allowed
  // to render the page or reach the (guaranteed-403) list.
  if (!canRead) return null;

  const pages = query.data?.pages ?? [];
  const leases = pages.flatMap((p) => p.items);
  const more = hasMore(pages);
  const pool = pages[pages.length - 1]?.pool;
  const failedFirstPage = query.isError && query.data === undefined;
  const failedLaterPage = query.isError && query.data !== undefined && exportError === null;

  async function exportAll() {
    setExporting(true);
    setExportError(null);
    try {
      let loaded = query.data?.pages ?? [];
      while (hasMore(loaded)) {
        const token = loaded[loaded.length - 1]?.next_token;
        const result = await query.fetchNextPage();
        if (result.isError) throw result.error;
        loaded = result.data?.pages ?? loaded;
        if (loaded[loaded.length - 1]?.next_token === token) {
          throw new Error("The server repeated a page token, so the export was stopped.");
        }
      }
      downloadCsv(leasesToCsv(loaded.flatMap((p) => p.items)));
    } catch (error) {
      setExportError(error);
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Sandbox"
        title="All sandboxes"
        actions={
          <Button
            variant="outline"
            onClick={() => void exportAll()}
            disabled={exporting || query.data === undefined}
          >
            {exporting ? "Exporting…" : "Export CSV"}
          </Button>
        }
      />

      {failedFirstPage ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.isPending ? (
        <div className="space-y-2" aria-busy="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : (
        <>
          <PoolTiles pool={pool} />
          {leases.length > 0 ? (
            <div className="overflow-hidden rounded-[14px] border border-border-subtle bg-surface">
              <Table>
                <caption className="sr-only">All sandbox leases</caption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Holder</TableHead>
                    <TableHead>Team</TableHead>
                    <TableHead>Account</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Spend</TableHead>
                    <TableHead>Ends</TableHead>
                    <TableHead>Jira</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {leases.map((lease) => (
                    <LeaseRow key={lease.lease_id} lease={lease} />
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : more ? (
            <EmptyState
              testId="empty-more-pages"
              title="No sandboxes on the pages loaded so far"
              description="Pages are filtered after they are read, so later pages may still hold some."
            />
          ) : (
            <EmptyState title="No sandboxes yet" />
          )}

          {exportError !== null && (
            <div className="mt-4">
              <ErrorState error={exportError} onRetry={() => void exportAll()} />
            </div>
          )}
          {failedLaterPage && (
            <div className="mt-4">
              <ErrorState error={query.error} onRetry={() => void query.fetchNextPage()} />
            </div>
          )}

          <LoadMoreButton
            hasNext={more && !failedLaterPage && !exporting}
            isLoading={query.isFetchingNextPage}
            onClick={() => void query.fetchNextPage()}
          />
        </>
      )}
    </>
  );
}

export function AdminSandboxesPage() {
  return (
    <SandboxGate>
      <AllSandboxes />
    </SandboxGate>
  );
}
