// web/src/pages/WorkflowsPage.tsx
//
// Task 11 — the admin approval-workflows page. Same posture as the shipped
// `audit`/`settings` routes: the sidebar shows the LINK only to admins and
// console `workflows` viewers, but the ROUTE itself carries no guard.
// Authorization is the API's job — `GET /v1/workflows` 403s anyone else.
// `WorkflowsList` reads `/v1/me` so that such a visitor gets a refusal instead
// of a doomed request.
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
