// web/src/api/scim.ts
//
// Task 16 — SCIM provisioning bindings for the admin Settings page, wrapping
// `GET/POST /v1/scim-tokens`, `DELETE /v1/scim-tokens/{token_id}` and
// `GET /v1/scim/health` (src/api/routers/scim_admin.py). All four are
// admin-only, so both queries take the same `enabled` gate `useApiKeys` uses.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { ScimHealth, ScimToken, ScimTokenCreated } from "./types";

/** The token-list query key both mutations invalidate on success. */
export const SCIM_TOKENS_QUERY_KEY = ["scim-tokens"] as const;

/** Minting or revoking a token changes `has_active_token`, so health refetches too. */
export const SCIM_HEALTH_QUERY_KEY = ["scim-health"] as const;

/**
 * `useCreateScimToken`'s own `mutationKey`, so the copy-once panel can find
 * and REMOVE that specific mutation from the MutationCache by key on close.
 *
 * This is not belt-and-braces — it is the actual fix, and Phase 5 shipped the
 * bug it closes. `MutationObserver.reset()` only does
 * `this.#currentMutation = undefined` on the OBSERVER; the underlying
 * `Mutation`, with its terminal `state.data.scim_token` still attached, stays
 * in the cache for its whole `gcTime` (minutes) until something removes it.
 * See `CreateApiKeyDialog`'s header for the full account.
 *
 * Scoped narrowly, shared with no other mutation, so removing it can never
 * reach into an unrelated in-flight mutation elsewhere in the app.
 */
export const CREATE_SCIM_TOKEN_MUTATION_KEY = ["scim-tokens", "create"] as const;

export function useScimTokens(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<ScimToken[]>({
    queryKey: SCIM_TOKENS_QUERY_KEY,
    queryFn: () => api.listScimTokens(),
    enabled: options.enabled ?? true,
  });
}

export function useScimHealth(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery<ScimHealth>({
    queryKey: SCIM_HEALTH_QUERY_KEY,
    queryFn: () => api.getScimHealth(),
    enabled: options.enabled ?? true,
  });
}

/**
 * `POST /v1/scim-tokens`. No optimistic update and — deliberately — no write
 * of the response into the `["scim-tokens"]` list cache either: the response
 * body carries the one-time `scim_token` plaintext, and writing it into a
 * cache entry that outlives the reveal panel would let the secret leak back
 * onto screen (or into devtools) well after the panel closes. The caller reads
 * it from the mutation's OWN result for exactly as long as the panel is open,
 * and the list refetches fresh from the server — which never re-serves
 * `scim_token` on any endpoint — via the invalidations below.
 *
 * Both keys are invalidated: minting flips `has_active_token` on health as
 * well as adding a list row.
 */
export function useCreateScimToken() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<ScimTokenCreated, Error, void>({
    mutationKey: [...CREATE_SCIM_TOKEN_MUTATION_KEY],
    mutationFn: () => api.createScimToken(),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: SCIM_TOKENS_QUERY_KEY });
      await queryClient.invalidateQueries({ queryKey: SCIM_HEALTH_QUERY_KEY });
    },
  });
}

export interface RevokeScimTokenVars {
  tokenId: string;
}

/**
 * `DELETE /v1/scim-tokens/{token_id}` — 204, or `404 not_found` for an unknown
 * OR already-revoked token. Revoking the last active token flips
 * `has_active_token`, so health is invalidated alongside the list.
 */
export function useRevokeScimToken() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<void, Error, RevokeScimTokenVars>({
    mutationFn: (vars) => api.revokeScimToken(vars.tokenId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: SCIM_TOKENS_QUERY_KEY });
      await queryClient.invalidateQueries({ queryKey: SCIM_HEALTH_QUERY_KEY });
    },
  });
}

export type { ScimHealth, ScimToken, ScimTokenCreated };
