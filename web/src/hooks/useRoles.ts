// web/src/hooks/useRoles.ts
import { useQuery } from "@tanstack/react-query";
import { useApi } from "../api/ApiProvider";
import type { Provider, Role } from "../api/types";

/**
 * `GET /v1/roles?provider=&account=`. `provider` is REQUIRED server-side —
 * omitting it is a 422 from FastAPI — so this hook takes `provider: Provider
 * | null` and simply does not fire while no provider is chosen yet (the
 * picker's "disabled until a provider is chosen" state, enforced here rather
 * than only in the UI so a caller cannot fire the guaranteed-422 request by
 * mistake).
 *
 * `account` is OPTIONAL but load-bearing: without it, `evaluate_ruleset`
 * (policies.py) matches only wildcard (`accounts == ["*"]`) rules, which
 * hides every account-scoped allow rule from the picker and lets
 * account-scoped deny rules through undetected until submit. Once the caller
 * knows the target account it MUST be passed here, and it belongs in the
 * `queryKey` — otherwise switching accounts would keep serving the
 * previously-fetched (differently-filtered) list from cache instead of
 * refetching against the new account.
 */
export function useRoles(provider: Provider | null, account?: string | null) {
  const api = useApi();
  return useQuery<Role[]>({
    queryKey: ["roles", provider, account ?? null],
    queryFn: async () => (await api.listRoles(provider as Provider, account ?? undefined)).items,
    enabled: provider !== null,
  });
}
