import { useQuery } from "@tanstack/react-query";
import { useApi } from "../api/ApiProvider";
import type { ProviderInfo } from "../api/types";

export const PROVIDERS_QUERY_KEY = ["providers"] as const;

export function useProviders(scope?: "all") {
  const api = useApi();
  return useQuery<{ items: ProviderInfo[] }>({
    queryKey: [...PROVIDERS_QUERY_KEY, scope],
    queryFn: () => api.listProviders(scope),
  });
}
