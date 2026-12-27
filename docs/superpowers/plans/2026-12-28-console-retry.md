# Console list retry implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Retry the failed operation regardless of the number of visible rows.

**Architecture:** TanStack Query tracks which operation failed. Share one callback factory across infinite lists. Row count controls error placement only.

**Tech Stack:** React, TypeScript, TanStack Query, Vitest, MSW.

---

### Task 1 — Recover from refresh and pagination failures

- [x] In `web/src/pages/RequestsPage.test.tsx`, extend the empty-page 503 case to return a successful third response. Record the next_token parameter on each call and click Try again. Assert recovery with `expect(tokens).toEqual([null, "page-2", "page-2"])`. Add a populated first page with a live token, trigger a failing background refresh via the render helper's query client, click Try again and assert updated rows and `expect(tokens).toEqual([null, null, null])`. In `web/src/pages/HomePage.test.tsx` cover a failed refresh with retained rows and recovery on retry.
- [x] From web run `npm run test:run -- --maxWorkers=1 src/pages/{RequestsPage,HomePage}.test.tsx`. Confirm incorrect token use or missing recovery before changing production code.
- [x] Create `web/src/api/retryList.ts` with this structural helper.

```ts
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
```

- [x] In `web/src/pages/RequestsPage.tsx`, `web/src/pages/ExplorerPage.tsx` and `web/src/pages/AuditPage.tsx` import the helper from `../api/retryList`. Use `onRetry={retryList(query)}` in both list errors. Leave Audit identity retry intact. In `web/src/pages/HomePage.tsx` replace onRetryInitial with onRetry in the section and both error branches. Pass `onRetry={retry(retryList(grants))}` and `onRetry={retry(retryList(requests))}` to retain identity recovery. Keep successful Load more callbacks unchanged. Correct stale comments.
- [x] Run `npm run test:run -- --maxWorkers=1 src/pages/{HomePage,RequestsPage,ExplorerPage,AuditPage}.test.tsx` in web. Expect all tests to pass. Commit only helper, page and test changes with `git add src/api/retryList.ts src/pages/{HomePage,RequestsPage,ExplorerPage,AuditPage}.tsx src/pages/{HomePage,RequestsPage}.test.tsx && git commit -m "Retry the failed console query operation"`.
- [x] After independent reviews, run `npm run lint`, `npm run build` and `npm run test:run -- --maxWorkers=1` sequentially in web. Expect no failures. No live services are needed.

## Verification

Three regression cases reproduced the failure before the change. All 173 targeted tests and 1,404 frontend tests passed afterward. Lint and production build passed. Chromium passed 23 tests with 16 optional screenshot cases skipped.
