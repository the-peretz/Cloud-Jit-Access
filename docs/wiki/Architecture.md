# Architecture

[Wiki home](Home.md) · [Provider configuration](Providers.md) · [Terraform installation](../setup.md)

The platform runs in AWS even when the requested role belongs to another cloud. The console is a React application. The backend uses Python Lambda functions, API Gateway, DynamoDB, queues and scheduled jobs.

## A cloud request that needs review

```mermaid
sequenceDiagram
    actor User as Requester
    participant App as Request handler
    participant Store as Policy and request stores
    actor Reviewer
    participant Worker as Provider workers
    participant Cloud as Target provider
    User->>App: Select account and role
    App->>Store: Resolve identity, rules and request state
    App->>Reviewer: Request a decision
    Reviewer->>App: Approve
    App->>Store: Record decision
    App->>Worker: Dispatch grant
    Worker->>Cloud: Assign temporary access
    Worker->>Store: Record outcome
    Note over Worker,Cloud: At expiry or early revocation
    Worker->>Cloud: Remove temporary assignment
    Worker->>Store: Record outcome for audit and reconciliation
```

This shows the successful path. A network timeout can leave the provider outcome unknown. Reconcile the assignment before retrying an ambiguous operation.

## Where to look in the code

| Responsibility | Starting point |
| --- | --- |
| Console navigation and views | [React application](../../web/src/App.tsx) |
| Slack picker and request entry | [Command handlers](../../src/handlers/commands.py) |
| Authentication and sensitive operations | [Identity boundary](../../src/app_identity_boundary.py) |
| Eligibility and automatic approval | [Policies](../../src/core/policies.py) and [workflows](../../src/core/workflows.py) |
| Provider-specific operations | [Provider adapters](../../src/services/providers) |
| Expiry and revocation | [Revoke handler](../../src/app_revoke.py) |
| Experimental GitHub repository and team access | [GitHub JIT modules](../../src/github_jit) |

## Trust and deployment

CloudFront serves the web bundle. The browser receives public runtime settings. Confidential identity provider credentials stay on the server. Protected policy records authorize administrator changes. Ordinary configuration rows alone cannot confer administrator access.

Terraform creates a private state backend in a separate bootstrap step. The main stack publishes the console and uses an immutable ECR image digest for Lambda. A Terraform provisioner invokes the [Python release client](../../scripts/terraform_release.py) for CodeDeploy promotion. Building and pushing that image requires operator tooling.

GitHub workers use dedicated credentials and share the deployment image and Terraform state. Restrict both to trusted maintainers. Google and Oracle have separate executors so an operator can stop intake while keeping revocation available.

For a guide to what each Terraform root owns, see [Providers](Providers.md).

## Deployment boundaries

```mermaid
flowchart LR
    Browser --> CDN
    Browser --> Gateway
    Slack --> Gateway
    subgraph AWS hosting account
        CDN[CloudFront] --> Assets[Console assets]
        Gateway[API Gateway] --> App[Lambda handlers]
        App --> DB[(DynamoDB)]
        App --> Secrets[SSM SecureString]
        App --> Queue[Work queues]
        Queue --> Workers[Provider workers]
        Workers --> DB
        ECR[ECR image digest] --> App
        ECR --> Workers
    end
    App --> IdP[External identity provider]
    Workers --> Target[Managed accounts and directories]
```

Arrows show dependencies. Operators use [bootstrap](../../infrastructure/bootstrap) and
[platform](../../infrastructure/terraform) state separately. The optional
[GitHub controls](../../infrastructure/github) govern publication outside this account.
See [signed distribution](Distribution.md) for the build and signing diagram and
[troubleshooting](Troubleshooting.md) for deployment checks.
