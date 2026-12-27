// web/src/api/apiKeys.ts
//
// Task 13 — API-key management bindings for the admin Settings page.
// `GET /v1/api-keys` is unpaginated and human-admin-only (routers/api_keys.py
// `_require_human_admin` 403s an `api_key` principal outright, before ever
// checking `is_admin`), so `useApiKeys` follows `useAuditQuery`'s `enabled`
// pattern rather than firing unconditionally: a non-admin's request is a
// guaranteed 403, and the caller (Settings.tsx) already knows that from
// `useMe()` before this hook's queryFn would run.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useApi } from "./ApiProvider";
import type { ApiKey, ApiKeyCreated } from "./types";

/** The single query key every mutation below invalidates on success. */
export const API_KEYS_QUERY_KEY = ["api-keys"] as const;

/**
 * `useCreateApiKey`'s own `mutationKey`, so a caller can find-and-remove that
 * SPECIFIC mutation from `queryClient.getMutationCache()` by key — see
 * `CreateApiKeyDialog.handleClose`'s docstring for why `reset()` alone is not
 * enough. Scoped narrowly (not shared with any other mutation) so removing it
 * can never reach into an unrelated in-flight mutation elsewhere in the app.
 */
export const CREATE_API_KEY_MUTATION_KEY = ["api-keys", "create"] as const;

export function useApiKeys(options: { enabled?: boolean } = {}) {
  const api = useApi();
  return useQuery({
    queryKey: API_KEYS_QUERY_KEY,
    queryFn: () => api.listApiKeys(),
    enabled: options.enabled ?? true,
  });
}

export interface CreateApiKeyVars {
  ownerEmail: string;
  scopes: string[];
}

/**
 * `POST /v1/api-keys`. No optimistic update and — deliberately — no write of
 * the response into the `["api-keys"]` list cache either: the response body
 * carries the one-time `api_key` secret, and writing it into a cache entry
 * that outlives the reveal panel would let the secret leak back onto screen
 * (or into devtools) well after the "shown once" panel closes. The caller
 * reads the secret from the mutation's OWN result (`mutation.data.api_key`)
 * for exactly as long as the reveal panel is open, and the list refetches
 * fresh from the server — which never re-serves `api_key` on any endpoint —
 * via `invalidateQueries` below.
 */
export function useCreateApiKey() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<ApiKeyCreated, Error, CreateApiKeyVars>({
    mutationKey: [...CREATE_API_KEY_MUTATION_KEY],
    mutationFn: (vars) => api.createApiKey({ owner_email: vars.ownerEmail, scopes: vars.scopes }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: API_KEYS_QUERY_KEY }),
  });
}

export interface RevokeApiKeyVars {
  keyId: string;
}

/** `DELETE /v1/api-keys/{key_id}`. 404 `not_found` if unknown or already revoked. */
export function useRevokeApiKey() {
  const api = useApi();
  const queryClient = useQueryClient();

  return useMutation<void, Error, RevokeApiKeyVars>({
    mutationFn: (vars) => api.revokeApiKey(vars.keyId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: API_KEYS_QUERY_KEY }),
  });
}

export type { ApiKey, ApiKeyCreated };
