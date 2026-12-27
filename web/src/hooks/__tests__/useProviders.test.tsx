import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import React from "react";
import { describe, expect, it, vi } from "vitest";
import { ApiTestProvider } from "../../api/ApiProvider";
import type { ApiClient } from "../../api/client";
import { useProviders } from "../useProviders";

describe("useProviders", () => {
  it("requests the requested scope and returns provider records", async () => {
    const items = [{ id: "aws-gov", display_name: "AWS GovCloud", family: "aws" }];
    const api = { listProviders: vi.fn().mockResolvedValue({ items }) } as unknown as ApiClient;
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: React.ReactNode }) =>
      React.createElement(
        QueryClientProvider,
        { client: queryClient },
        React.createElement(ApiTestProvider, { client: api, children }),
      );
    const { result } = renderHook(() => useProviders("all"), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(api.listProviders).toHaveBeenCalledWith("all");
    expect(result.current.data).toEqual({ items });
  });
});
