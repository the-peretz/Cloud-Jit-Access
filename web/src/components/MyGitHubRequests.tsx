import type { ReactNode } from "react";
import { ApiError } from "../api/ApiError";
import { useGitHubIdentity, useMyGitHubRequests } from "../api/github";
import type { MyGitHubRepositoryRequest, MyGitHubRequest } from "../api/types";
import {
  GITHUB_IDENTITY_UNRESOLVED_HINT,
  githubRepositoryUrl,
  githubStatusLabel,
} from "../lib/githubDisplay";
import { formatDateTime } from "../lib/time";
import { Skeleton } from "./ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table";

const DASH = "—";

const ERROR_MESSAGES: Record<string, string> = {
  github_identity_unresolved:
    `Your GitHub account could not be resolved, so your GitHub requests cannot be listed. ${GITHUB_IDENTITY_UNRESOLVED_HINT}`,
  github_busy: "GitHub requests are busy right now. Please try again in a moment.",
};

/**
 * The three cells that depend on what was asked for. A row type this console does not know gets
 * dashes rather than being read as a repository.
 */
function describeRow(row: MyGitHubRequest): { target: ReactNode; role: string; expires: string } {
  const expires = row.expires_at ? formatDateTime(row.expires_at) : DASH;
  if (row.target_kind === "team") {
    return {
      target: <span>Team: {row.team_name ?? row.team_id}</span>,
      role: "Member",
      expires: row.grant_mode === "permanent" ? "Permanent" : expires,
    };
  }
  if (row.target_kind === undefined || row.target_kind === "repository") {
    return { target: <RepositoryCell row={row} />, role: row.role, expires };
  }
  return { target: DASH, role: DASH, expires: DASH };
}

/** Link built only from the catalog's organization and repository names, never from free text. */
function RepositoryCell({ row }: { row: MyGitHubRepositoryRequest }) {
  const href = githubRepositoryUrl(row.organization_login, row.repository_name);
  if (href) {
    return (
      <a href={href} target="_blank" rel="noopener noreferrer" className="text-accent underline">
        {row.organization_login}/{row.repository_name}
      </a>
    );
  }
  return <span>{row.repository_id}</span>;
}

/**
 * The signed-in person's own GitHub requests. Renders nothing unless the
 * server says the web lane is on for them: a dark or paused server answers the
 * identity read 200 `web_requests_enabled: false`, which is "not available",
 * and the list is never requested.
 */
export function MyGitHubRequests() {
  const identity = useGitHubIdentity();
  const enabled = !identity.isError && identity.data?.web_requests_enabled === true;
  const list = useMyGitHubRequests(enabled);

  if (!enabled) return null;
  if (list.isPending) {
    return <Skeleton className="mb-6 h-24 rounded-[10px] bg-surface-raised animate-shimmer" aria-busy="true" />;
  }
  if (list.isError) {
    const code = list.error instanceof ApiError ? list.error.code : null;
    if (code === "github_confirm_in_slack") return null;
    const message = (code && ERROR_MESSAGES[code]) ?? "Your GitHub requests could not be loaded. Please try again.";
    return (
      <section className="mb-6" aria-label="My GitHub requests">
        <h2 className="mb-2 text-base font-semibold text-ink">My GitHub requests</h2>
        <p role="alert" className="text-sm text-ink-muted">
          {message}
        </p>
      </section>
    );
  }

  const { requests, truncated } = list.data;
  const hasTeams = requests.some((row) => row.target_kind === "team");
  return (
    <section className="mb-6" aria-label="My GitHub requests">
      <h2 className="mb-2 text-base font-semibold text-ink">My GitHub requests</h2>
      {requests.length === 0 ? (
        <p className="text-sm text-ink-muted">You have no GitHub requests.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{hasTeams ? "Repository or team" : "Repository"}</TableHead>
              <TableHead>Role</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Source</TableHead>
              <TableHead>Requested</TableHead>
              <TableHead>Expires</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {requests.map((row) => {
              const { target, role, expires } = describeRow(row);
              return (
                <TableRow key={row.request_id}>
                  <TableCell>{target}</TableCell>
                  <TableCell>{role}</TableCell>
                  <TableCell>
                    {row.status ? (
                      <span className="inline-flex rounded-full border border-border-subtle px-2.5 py-0.5 text-xs font-bold">
                        {githubStatusLabel(row.status)}
                      </span>
                    ) : (
                      DASH
                    )}
                  </TableCell>
                  <TableCell>{row.source}</TableCell>
                  <TableCell>{formatDateTime(row.requested_at)}</TableCell>
                  <TableCell>{expires}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
      {truncated && (
        <p className="mt-2 text-xs text-ink-muted">This list is partial: showing only your most recent requests.</p>
      )}
    </section>
  );
}
