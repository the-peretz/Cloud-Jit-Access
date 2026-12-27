// web/src/pages/WorkflowsPage.tsx
//
// Task 11 — the admin approval-workflows page. Same posture as the shipped
// `audit`/`settings` routes: the sidebar hides the LINK from non-admins
// (adminOnly: true), but the ROUTE itself carries no guard. Authorization is
// the API's job — `GET /v1/workflows` 403s a non-admin principal outright —
// and a direct visit here renders that same failure through `WorkflowsList`'s
// own `ErrorState`, not a client-side gate duplicating a check the server
// already makes authoritatively.
import { PageHeader } from "../components/layout/PageHeader";
import { WorkflowsList } from "../components/workflows/WorkflowsList";

export function WorkflowsPage() {
  return (
    <>
      <PageHeader
        eyebrow="Approval workflows"
        title="Workflows"
        description="Ordered rules that auto-approve matching requests without human review. Evaluated top to bottom; the first matching rule wins."
      />
      <WorkflowsList />
    </>
  );
}
