// web/src/api/github.ts
//
// TanStack bindings over the GitHub JIT web routes served by the trusted
// boundary (`/v1/github/*`). Zero business logic: what a valid request looks
// like is the server's decision.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { queryRetry, useApi } from "./ApiProvider";
import type {
  CreateGitHubRequestBody,
  CreateGitHubTeamRequestBody,
  GitHubIdentity,
  GitHubRepositories,
  GitHubRequestCreated,
  GitHubTeamCatalog,
  GitHubTeams,
  MyGitHubRequestsPage,
} from "./types";

export const GITHUB_IDENTITY_QUERY_KEY = ["github-identity"] as const;
export const GITHUB_REPOSITORIES_QUERY_KEY = ["github-repositories"] as const;
export const GITHUB_REQUESTS_QUERY_KEY = ["github-requests"] as const;
export const GITHUB_TEAMS_QUERY_KEY = ["github-teams"] as const;
export const GITHUB_TEAM_CATALOG_QUERY_KEY = ["github-team-catalog"] as const;

/**
 * The GitHub login each organization resolves for the signed-in person.
 *
 * `retry: false` is deliberate. The dialog falls back to its presentation-only
 * panel on ANY failure, so retrying would only delay a fallback that is already
 * the right answer. The route answers 200 while the lane is dark (a 200 with
 * `web_requests_enabled: false`), so a failure here is a real fault or an
 * unresolved GitHub account (409 `github_identity_unresolved`), not "not available".
 */
export function useGitHubIdentity(enabled = true) {
  const api = useApi();
  return useQuery<GitHubIdentity>({
    queryKey: GITHUB_IDENTITY_QUERY_KEY,
    queryFn: () => api.getGitHubIdentity(),
    enabled,
    retry: false,
    // The identity is what the form SHOWS and then asserts back as
    // `shown_github_*`. A cached copy would make "close and reopen" after a
    // `github_subject_mismatch` resend the same stale subject, so every open
    // reads it fresh.
    staleTime: 0,
    refetchOnMount: "always",
  });
}

export function useGitHubRepositories(enabled: boolean) {
  const api = useApi();
  return useQuery<GitHubRepositories>({
    queryKey: GITHUB_REPOSITORIES_QUERY_KEY,
    queryFn: () => api.listGitHubRepositories(),
    enabled,
  });
}

/** Enabled only when the identity says team requests are on: the route does not exist otherwise. */
export function useGitHubTeams(enabled: boolean) {
  const api = useApi();
  return useQuery<GitHubTeams>({
    queryKey: GITHUB_TEAMS_QUERY_KEY,
    queryFn: () => api.getGitHubTeams(),
    enabled,
    // The choice is hidden while the first read runs, so a failure shows at once with its own retry.
    retry: false,
  });
}

/** Every published team, for the rule editor. It does not depend on team requests being on. */
export function useGitHubTeamCatalog(enabled: boolean) {
  const api = useApi();
  return useQuery<GitHubTeamCatalog>({
    queryKey: GITHUB_TEAM_CATALOG_QUERY_KEY,
    queryFn: () => api.getGitHubTeamCatalog(),
    enabled,
  });
}

/** `POST /v1/github/requests`. No optimistic update; on success the person's own list refetches. */
export function useCreateGitHubRequest() {
  const api = useApi();
  const queryClient = useQueryClient();
  return useMutation<
    GitHubRequestCreated,
    Error,
    { body: CreateGitHubRequestBody | CreateGitHubTeamRequestBody; idempotencyKey: string }
  >({
    mutationFn: ({ body, idempotencyKey }) => api.createGitHubRequest(body, idempotencyKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: GITHUB_REQUESTS_QUERY_KEY }),
  });
}

export function useMyGitHubRequests(enabled: boolean, limit = 20) {
  const api = useApi();
  return useQuery<MyGitHubRequestsPage>({
    queryKey: [...GITHUB_REQUESTS_QUERY_KEY, limit],
    queryFn: () => api.listMyGitHubRequests(limit),
    enabled,
    // A 409 (`github_identity_unresolved`) is a stable answer, not a transient fault: it joins the
    // app-wide no-retry set (401/403/404) instead of holding the skeleton for seconds.
    retry: queryRetry([409]),
  });
}
