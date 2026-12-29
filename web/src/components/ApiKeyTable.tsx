// web/src/components/ApiKeyTable.tsx
//
// Task 13 — the admin API-key table. Columns: Key ID, Owner, Scopes (badges),
// Created, Expires, Last used (relative, or "Never"), Status (Active /
// Expired / Revoked), Revoke action. A revoked
// key renders struck-through/muted with the Revoke button absent — there is
// no "un-revoke", so offering the control on a dead key would be a dead end.
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "./ui/table";
import { formatDateTime, formatRelative } from "../lib/time";
import { cn } from "../lib/cn";
import type { ApiKey } from "../api/types";

export function ApiKeyTable({
  apiKeys,
  onRevoke,
  canRevoke,
  now,
}: {
  apiKeys: ApiKey[];
  /** Omit for a read-only view: the revoke column is not rendered. */
  onRevoke?: (key: ApiKey) => void;
  /** Per-row gate on the revoke control; omitted means every row can be revoked. */
  canRevoke?: (key: ApiKey) => boolean;
  /** Clock for the Expired status; tests pin it. */
  now?: Date;
}) {
  const clock = now ?? new Date();
  return (
    <div className="overflow-hidden rounded-xl border border-border-subtle bg-surface">
      <Table>
        <caption className="sr-only">API keys</caption>
        <TableHeader>
          <TableRow>
            <TableHead>Key ID</TableHead>
            <TableHead>Owner</TableHead>
            <TableHead>Scopes</TableHead>
            <TableHead>Created</TableHead>
            <TableHead>Expires</TableHead>
            <TableHead>Last used</TableHead>
            <TableHead>Status</TableHead>
            {onRevoke && (
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            )}
          </TableRow>
        </TableHeader>
        <TableBody>
          {apiKeys.map((key) => (
            <ApiKeyRow key={key.key_id} apiKey={key} onRevoke={onRevoke} canRevoke={canRevoke} now={clock} />
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function ApiKeyRow({
  apiKey,
  onRevoke,
  canRevoke,
  now,
}: {
  apiKey: ApiKey;
  onRevoke?: (key: ApiKey) => void;
  canRevoke?: (key: ApiKey) => boolean;
  now: Date;
}) {
  const expired = isExpired(apiKey, now);
  const muted = apiKey.revoked ? "text-ink-muted line-through" : undefined;

  return (
    <TableRow className={apiKey.revoked ? "opacity-60" : undefined}>
      <TableCell className={cn("font-mono text-xs", muted)}>{apiKey.key_id}</TableCell>
      <TableCell className={muted}>
        {apiKey.owner_email}
        {apiKey.created_by && (
          <span className="block text-xs text-ink-muted">Created by {apiKey.created_by}</span>
        )}
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap gap-1">
          {apiKey.scopes.map((scope) => (
            <Badge key={scope} tone="neutral" className="font-mono">
              {scope}
            </Badge>
          ))}
        </div>
      </TableCell>
      <TableCell className={muted}>{formatDateTime(apiKey.created_at)}</TableCell>
      <TableCell className={muted}>{formatDateTime(apiKey.expires_at)}</TableCell>
      {/* "Never" is an explicit branch on a nullish last_used (the boundary
          omits an absent field), not the fallback dash formatRelative(null)
          already renders — the two must not be conflated. */}
      <TableCell className={muted}>
        {apiKey.last_used == null ? "Never" : formatRelative(apiKey.last_used)}
      </TableCell>
      <TableCell>
        {apiKey.revoked ? (
          <Badge tone="ended">Revoked</Badge>
        ) : expired ? (
          <Badge tone="ended">Expired</Badge>
        ) : (
          <Badge tone="active">Active</Badge>
        )}
      </TableCell>
      {onRevoke && (
        <TableCell>
          {!apiKey.revoked && (canRevoke?.(apiKey) ?? true) && (
            <Button variant="outline" size="sm" onClick={() => onRevoke(apiKey)}>
              Revoke
            </Button>
          )}
        </TableCell>
      )}
    </TableRow>
  );
}

/** Fail closed: a key with no (or unparseable) expires_at counts as expired. */
function isExpired(apiKey: ApiKey, now: Date): boolean {
  if (!apiKey.expires_at) return true;
  const expiry = Date.parse(apiKey.expires_at);
  return Number.isNaN(expiry) || expiry <= now.getTime();
}
