// web/src/pages/McpPage.tsx
//
// "AI access" — how to connect an AI assistant to the cloud-access MCP server
// and what it can then do. The console's only STATIC page: it issues no
// request, so it has no loading, empty, or error branch.
//
// NOT `adminOnly` in the sidebar, unlike Audit / Settings / Workflows. Those
// three are hidden because their endpoints 403 a non-admin, so the link would
// advertise a dead end (see Sidebar.tsx). This page has no endpoint and no dead
// end, and the people who most need it are exactly the non-admins who cannot
// see the other three.
//
// THE ENDPOINT IS DERIVED, NEVER WRITTEN DOWN. `useApiBaseUrl()` reads the
// origin the app was configured with at boot (config.json, fetched at runtime
// so one build artifact promotes across environments — see config/runtime.ts).
// A hardcoded host here would compile, look right in every review, and point
// staging users at production.
//
// NO LITERAL EXTERNAL URL appears in this file — not even in a comment.
// `__tests__/readonly-guard` enforces a permanent no-external-origin rule over
// all of `src/`, and a documentation page is the most plausible place for that
// rule to be breached by accident. So Claude's own settings and the JumpCloud
// admin console are described by name and navigation path, never linked. The
// rule keys on the `//host.tld` shape, so a bare vendor NAME is fine and worth
// spending: "ask an admin to check JumpCloud" is actionable where "ask an admin
// to check the identity provider" is not.
//
// The admin/ops half of docs/mcp.md — SSM parameter paths, the OauthTokens
// table, the JumpCloud broker's redirect URI — is deliberately absent. It stays
// in the repo doc, behind repo access, rather than shipping in a bundle every
// signed-in user downloads.
//
// That line runs THROUGH the troubleshooting section rather than around it.
// Every known failure is named here, because a user hitting one needs to know
// it is not their fault — but each is described by symptom and next step, never
// by the server-side mechanism. Two of them are only an admin's to fix, and
// docs/mcp.md carries the operator-side diagnosis for those same two symptoms.
// `McpPage.test.tsx` pins the boundary.
import { useState } from "react";
import { PageHeader } from "../components/layout/PageHeader";
import { Button } from "../components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { useApiBaseUrl } from "../api/ApiProvider";

interface ToolDoc {
  name: string;
  /** Rendered verbatim in the "Who" column, and asserted against for the admin rows. */
  who: string;
  what: string;
}

/**
 * The seven AWS/Tencent/Alicloud tools `src/api/mcp_tools.py`'s `register` puts on the server,
 * then the six GitHub tools (names from `src/core/github_mcp_contract.py`).
 *
 * Kept in the same order the server registers them so the two read as one list
 * when compared side by side. A tool added there and forgotten here fails
 * `McpPage.test.tsx`, which checks for each name individually rather than
 * counting rows.
 */
const GITHUB_PERSON_NOTE =
  "Needs your own signed-in connector (not an API key or agent token).";

const TOOLS: ToolDoc[] = [
  {
    name: "request_access",
    who: "Everyone",
    what: "Opens an access request, optionally for a chosen number of hours (each role has its own maximum). Eligibility is decided by the same policies as a request made from Slack, but a request opened here ALWAYS waits for a human to approve it — auto-approve never applies. You cannot open a second request for an account while your first one is still pending.",
  },
  {
    name: "get_request_status",
    who: "Everyone",
    what: "The status of one of your own requests. Admins may look up any request.",
  },
  {
    name: "list_my_access",
    who: "Everyone",
    what: "Your currently active grants.",
  },
  {
    name: "list_accounts",
    who: "Everyone",
    what: "Accounts with a usable role catalogue, for one provider. Not filtered by your eligibility — see the note below.",
  },
  {
    name: "list_roles",
    who: "Everyone",
    what: "Permissions available for one provider, filtered to what your policies allow, with each role's maximum duration.",
  },
  {
    name: "approve_request",
    who: "Admins",
    what: "Approve a pending request. You cannot approve your own — someone else has to.",
  },
  {
    name: "deny_request",
    who: "Admins",
    what: "Deny a pending request, with a reason. As with approving, not your own.",
  },
  {
    name: "list_github_repositories",
    who: "Everyone",
    what: `The GitHub repositories you can request access to (writable, not archived; at most 200), optionally narrowed by organization or name. ${GITHUB_PERSON_NOTE}`,
  },
  {
    name: "request_github_access",
    who: "Everyone",
    what: `Requests time-limited access to one GitHub repository, for your own GitHub login. ${GITHUB_PERSON_NOTE} The request waits for Slack approval unless you are an approver; an approver's own requests follow the ruleset.`,
  },
  {
    name: "list_my_github_requests",
    who: "Everyone",
    what: `Your own recent GitHub requests, newest first. ${GITHUB_PERSON_NOTE}`,
  },
  {
    name: "get_github_request_status",
    who: "Everyone",
    what: `The status of one of your own GitHub requests. ${GITHUB_PERSON_NOTE}`,
  },
  {
    name: "list_github_teams",
    who: "Everyone",
    what: `The GitHub teams you can request membership of (at most 200), optionally narrowed by name. ${GITHUB_PERSON_NOTE}`,
  },
  {
    name: "request_github_team_access",
    who: "Everyone",
    what: `Requests temporary or permanent membership of one GitHub team, for your own GitHub login. ${GITHUB_PERSON_NOTE} Every team request waits for another person to approve it in Slack, approvers included.`,
  },
];

const TROUBLESHOOTING: { symptom: string; meaning: string }[] = [
  {
    symptom: "The browser never opens, or you get “unauthorized” with no login prompt.",
    meaning:
      "Your client did not receive the discovery hint it needs to start the login flow. This is a server-side configuration gap, not something you can fix from your machine — ask an admin.",
  },
  {
    symptom: "“Login could not be verified.”",
    meaning:
      "The identity provider vouched for you, but the server rejected the result. The usual cause is an account whose email address is not marked verified, which this server requires. Ask an admin to check your user in the JumpCloud admin console.",
  },
  {
    symptom: "Everything returns “not eligible”, or every list comes back empty.",
    meaning:
      "You authenticated fine, but you are not in a group with a policy covering the account and permission you asked for. Access is deny-by-default here, so this is the expected result for someone not yet provisioned — ask an admin to add you to the right group. It takes effect immediately; you do not need to log in again.",
  },
  {
    symptom: "“You already have an open request for account …”",
    meaning:
      "You have a request for that same account that is waiting for approval or is being granted right now. One open request per account, per person — the message names the one that is blocking you. Wait for it to finish; asking again will not speed it up. A colleague's request never blocks yours.",
  },
  {
    symptom: "A request opened here stays pending, when the same ask auto-approves from Slack.",
    meaning:
      "That is deliberate, not a fault. Every request opened through this server waits for a human, whatever the auto-approve rules say. Nothing you can change from your side — an admin has to approve it.",
  },
  {
    symptom: "“You cannot approve or deny your own request.”",
    meaning:
      "Approving needs a second person, even when you hold the admin scope. Ask another admin to action it.",
  },
  {
    symptom: "“Too many token requests.”",
    meaning:
      "A per-client rate limit. Wait a minute and try again. If it keeps happening, your client is looping — remove the connection and add it back.",
  },
  {
    symptom: "It worked yesterday and now asks you to log in again.",
    meaning: "Sessions have a hard 30-day ceiling. Logging in again is the fix, not a symptom.",
  },
];

export function McpPage() {
  const apiBaseUrl = useApiBaseUrl();
  const endpoint = `${apiBaseUrl}/mcp`;
  const cliCommand = `claude mcp add --transport http cloud-access ${endpoint}`;

  return (
    <>
      <PageHeader
        eyebrow="AI access"
        title="Use cloud access from your AI assistant"
        description="Connect Claude — or any MCP-capable client — to request access, check a request, and list your active grants without leaving the tool you are already in."
      />

      <div className="max-w-3xl space-y-8">
        <Section
          title="The endpoint"
          lead="One URL, the same for everyone. Your client discovers everything else — including how to log you in — from it."
        >
          <CopyableCode
            value={endpoint}
            copyLabel="Copy endpoint"
            copiedLabel="Endpoint copied"
          />
          <p className="mt-2 text-xs text-ink-muted">
            Sign-in goes through the same identity provider as this console, including MFA if
            your organisation requires it. Your credentials never reach the cloud-access
            server — only a verified email address does.
          </p>
        </Section>

        <Section
          title="Claude Code"
          lead="One command. The first tool call opens your browser to log in; after that it reconnects silently."
        >
          <CopyableCode
            value={cliCommand}
            copyLabel="Copy command"
            copiedLabel="Command copied"
            testId="mcp-cli-command"
          />
          <p className="mt-3 text-sm text-ink-muted">
            Then ask for something in plain language — “list my active cloud access” is the
            quickest way to confirm it worked. To disconnect:{" "}
            {/* The command ENDS the sentence — no trailing period. Verified in a
                real browser (the DOM is `...</code>.` with no whitespace node,
                so this was never a JSX spacing slip): the gap the screenshot
                showed is this element's own `px-1.5`, which stands a following
                period 6px clear of the last glyph and reads as a typo. jsdom
                computes no padding and could never have caught it. */}
            <code className="rounded bg-canvas px-1.5 py-0.5 text-xs text-ink">claude mcp remove cloud-access</code>
          </p>
        </Section>

        <Section
          title="Claude desktop and web"
          lead="Added as a custom connector in Claude's own settings."
        >
          <ol className="ml-5 list-decimal space-y-2 text-sm text-ink-muted">
            <li>
              Open <strong className="font-medium text-ink">Settings → Connectors → Add
              custom connector</strong>.
            </li>
            <li>Paste the endpoint above as the server URL.</li>
            <li>
              Leave the advanced OAuth fields blank. The server registers your client
              automatically and supplies its own login endpoints.
            </li>
            <li>
              Click <strong className="font-medium text-ink">Connect</strong> and sign in when
              the login window appears.
            </li>
            <li>The tools below become available in new conversations.</li>
          </ol>
        </Section>

        <Section
          title="What you can do"
          lead="The same access-request engine behind Slack and this console, exposed as tools your assistant can call."
        >
          <Table>
            <caption className="sr-only">Tools available over MCP</caption>
            <TableHeader>
              <TableRow>
                <TableHead scope="col">Tool</TableHead>
                <TableHead scope="col">Who</TableHead>
                <TableHead scope="col">What it does</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {TOOLS.map((tool) => (
                <TableRow key={tool.name}>
                  <TableCell>
                    <code className="text-xs text-ink">{tool.name}</code>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-ink-muted">{tool.who}</TableCell>
                  <TableCell className="text-ink-muted">{tool.what}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>

          <div className="mt-4 space-y-2 rounded-lg border border-border-subtle bg-surface p-4 text-sm text-ink-muted">
            <p>
              <strong className="font-medium text-ink">“My” always means you.</strong> Every
              tool resolves to the email address you logged in with. There is no way to ask
              about someone else's access through these tools.
            </p>
            <p>
              <strong className="font-medium text-ink">
                An account can be listed and still be refused.
              </strong>{" "}
              <code className="text-xs">list_accounts</code> shows every account with
              requestable roles configured; it does not check your eligibility.{" "}
              <code className="text-xs">list_roles</code> does — a permission missing there is
              one you cannot request on any account for that provider today.
            </p>
          </div>
        </Section>

        <Section
          title="Who can connect"
          lead="Anyone with an account in the organisation's identity provider."
        >
          <p className="text-sm text-ink-muted">
            Logging in is not the same as being eligible. What you can actually request is
            decided by your group memberships and the policies attached to them — the same
            rules that apply when you ask from Slack. Signing in successfully and finding you
            are eligible for nothing is a normal outcome for someone not yet provisioned; ask
            an admin to add you to the group covering the account and permission you need.
          </p>
          <p className="mt-2 text-sm text-ink-muted">
            An account can also be blocked outright, in which case none of its permissions are
            requestable by anyone — group membership makes no difference, and a request already
            waiting for approval will be refused rather than granted.
          </p>
          <p className="mt-2 text-sm text-ink-muted">
            Admins additionally get the approve and deny tools. That check runs on every call,
            so being added or removed takes effect immediately, without logging out. Approving
            is the one thing an admin cannot do for their own request.
          </p>
          <p className="mt-2 text-sm text-ink-muted">
            One difference from asking in Slack is worth knowing up front: a request opened
            through this server always waits for a human, even where an auto-approve rule would
            have granted the same ask made from Slack.
          </p>
        </Section>

        {/* No count in the copy at all. Deriving it from TROUBLESHOOTING.length
            kept it honest but rendered "The 5 failures", and a bare digit reads
            as a defect in prose that spells every other number out. Spelling it
            in code would need a number-to-word map for a string nobody needs:
            the list is right there to be counted. */}
        <Section
          title="If something goes wrong"
          lead="The failures worth recognising, and what each one actually means."
        >
          <dl className="space-y-4">
            {TROUBLESHOOTING.map((entry) => (
              <div key={entry.symptom}>
                <dt className="text-sm font-medium text-ink">{entry.symptom}</dt>
                <dd className="mt-1 text-sm text-ink-muted">{entry.meaning}</dd>
              </div>
            ))}
          </dl>
        </Section>
      </div>
    </>
  );
}

/**
 * A titled block with a lead line. `<h2>` throughout: PageHeader owns the
 * page's single `<h1>`, an invariant `__tests__/a11y` pins per route.
 */
function Section({
  title,
  lead,
  children,
}: {
  title: string;
  lead: string;
  children: React.ReactNode;
}) {
  return (
    <section>
      <h2 className="font-display text-[19px] font-medium text-ink">{title}</h2>
      <p className="mt-1 mb-3 text-sm text-ink-muted">{lead}</p>
      {children}
    </section>
  );
}

/**
 * A read-only value with a copy button — the layout ScimProvisioningSection
 * uses for the SCIM base URL, with one deliberate divergence.
 *
 * The labels are per-instance and land on `aria-label` because the VISIBLE
 * label is just "Copy": with two of these on one page, a screen-reader user
 * hearing "Copy, button" twice cannot tell which is which.
 *
 * `copiedLabel` is the divergence. A single static `aria-label` — what
 * ScimProvisioningSection has — overrides the visible text permanently, so the
 * Copy -> Copied flip that a sighted user sees is announced to nobody. Here the
 * accessible name moves with the state AND the transition lands in a live
 * region, so the confirmation reaches the user who cannot see it.
 */
function CopyableCode({
  value,
  copyLabel,
  copiedLabel,
  testId,
}: {
  value: string;
  copyLabel: string;
  copiedLabel: string;
  testId?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // A denied clipboard permission must not break the page: the value is
      // visible and selectable either way, so the button silently stays on
      // "Copy" rather than claiming a copy that did not happen.
    }
  }

  return (
    <div className="flex items-center gap-2">
      <code
        data-testid={testId}
        className="min-w-0 flex-1 overflow-x-auto rounded-md border border-border-subtle bg-canvas px-3 py-2 text-xs whitespace-pre text-ink"
      >
        {value}
      </code>
      <Button
        variant="outline"
        size="sm"
        // The accessible name MOVES with the state — `Copy endpoint` becomes
        // `Copied endpoint`. A static `aria-label` would pin the name to
        // "Copy endpoint" forever and override the visible text entirely, so a
        // screen-reader user would get no confirmation at all: the one user who
        // cannot see the label flip is the one who most needs it announced.
        aria-label={copied ? copiedLabel : copyLabel}
        onClick={() => void handleCopy()}
      >
        {copied ? "Copied" : "Copy"}
      </Button>
      {/*
        A name change alone is not announced unless focus happens to be on the
        button, so the same transition also lands in a live region. `polite` and
        not `assertive`: a copy confirmation must never interrupt.
      */}
      <span role="status" aria-live="polite" className="sr-only">
        {copied ? copiedLabel : ""}
      </span>
    </div>
  );
}
