// A next page can fail with no visible rows, and a refresh can fail with cached rows.
export function retryList(query: {
  isFetchNextPageError: boolean;
  fetchNextPage: () => Promise<unknown>;
  refetch: () => Promise<unknown>;
}) {
  return () => {
    if (query.isFetchNextPageError) void query.fetchNextPage();
    else void query.refetch();
  };
}
