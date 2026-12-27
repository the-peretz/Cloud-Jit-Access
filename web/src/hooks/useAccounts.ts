// web/src/hooks/useAccounts.ts
import { useQuery } from "@tanstack/react-query";
import { useApi } from "../api/ApiProvider";
import type { AccountFilters } from "../api/client";
import type { Account } from "../api/types";

/**
 * `GET /v1/accounts`. Unpaginated — the router returns the complete set in one
 * response, so this is a plain `useQuery`, not the infinite-query shape the
 * list pages use for `/v1/requests`/`/v1/grants`/`/v1/audit`.
 *
 * `NewRequestDialog` fetches the WHOLE unfiltered set (`{}`) and filters it
 * client-side by provider, and then by name AND id as the user types (spec
 * §6 — matching Slack's picker) rather than refetching on every keystroke or
 * every provider change. Task 2 depends on this: the dialog derives its
 * provider `<select>` options from which providers appear anywhere in this
 * set, which only works if the fetch itself is not already narrowed to one
 * provider.
 */
export function useAccounts(filters: AccountFilters = {}) {
  const api = useApi();
  return useQuery<Account[]>({
    queryKey: ["accounts", filters],
    queryFn: async () => (await api.listAccounts(filters)).items,
  });
}
