// web/src/features/sandbox/pages/RequestSandboxPage.tsx
//
// "Request a sandbox": one form, one POST. Everything the page promises comes
// from `GET /v1/sandbox/leases/mine` (the terms, whether requests are open,
// which teams the person is in), never from constants.
//
// THE IDEMPOTENCY-KEY RULE is `NewRequestDialog`'s: ONE key per submit ATTEMPT,
// held in a ref and minted on the first submit. Clicking again without touching
// a field reuses it, so the server sees one logical request; any field edit
// clears it, so the next submit is a new attempt. The button is disabled while
// the request is pending. There is deliberately no retry of the POST here: a
// refused or failed attempt is shown as the server said it and the person
// decides.
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { ErrorState } from "../../../components/ErrorState";
import { PageHeader } from "../../../components/layout/PageHeader";
import { Button } from "../../../components/ui/button";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { newIdempotencyKey } from "../../../lib/idempotency";
import { formatUsd } from "../../../lib/money";
import { useMySandbox, useRequestSandbox } from "../api";
import { Field } from "../components/Field";
import { SandboxGate } from "../components/SandboxGate";
import { SubmitError } from "../components/SubmitError";
import type { CreateSandboxLeaseBody, SandboxLease, SandboxTerms } from "../types";

// `mine` carries no message for this; it is the create refusal's text in
// src/core/sandbox/leases.py (NO_TEAM_MESSAGE), copied verbatim.
const NO_TEAM_MESSAGE =
  "You're not in a team group in the directory, so a sandbox can't be tagged to a team. " +
  "Ask IT to add you to your Team-… group.";

const JIRA_MESSAGE = "The Jira ticket must be a key like RND-1234 or an https:// link.";
const JIRA_KEY = /^[A-Z][A-Z0-9]+-[0-9]+$/;

const SUBMIT_ERROR_ID = "request-sandbox-submit-error";
const JIRA_ERROR_ID = "request-sandbox-jira-error";

const CARD = "rounded-2xl border border-border-subtle bg-surface p-6";
const CARD_HEADING = "text-[15px] font-bold text-ink";

/** Statuses in which the person already holds (or is about to get) a sandbox. */
const OPEN_STATUSES: ReadonlySet<SandboxLease["status"]> = new Set([
  "requested",
  "provisioning",
  "activating",
  "active",
  "frozen",
]);

/** Mirrors `_clean_jira_ref` (leases.py): a key, or an https URL with a host and no whitespace. */
function jiraProblem(raw: string): string | null {
  const ref = raw.trim();
  if (ref === "" || JIRA_KEY.test(ref)) return null;
  if (ref.startsWith("https://") && !/\s/.test(ref)) {
    try {
      if (new URL(ref).hostname !== "") return null;
    } catch {
      // An unparseable URL falls through to the refusal below.
    }
  }
  return JIRA_MESSAGE;
}

function TermsCard({ terms }: { terms: SandboxTerms }) {
  const rows: { lead: string; body: React.ReactNode }[] = [
    {
      lead: `${terms.lease_days} days`,
      body: (
        <>
          Your own AWS account. You can <strong>extend once</strong>, up to{" "}
          {terms.extend_total_days} days in total.
        </>
      ),
    },
    { lead: formatUsd(terms.notice_usd), body: "You get a Slack message about the spend so far." },
    {
      lead: formatUsd(terms.freeze_usd),
      body: (
        <>
          The account <strong>freezes</strong>, and everyone&apos;s access is removed.
        </>
      ),
    },
    {
      lead: "Daily",
      body: "Request access to it like any other account. Teammates can request access too.",
    },
    {
      lead: "End",
      body: (
        <>
          <strong>Everything in it is deleted</strong>, and the account goes back to the pool.
        </>
      ),
    },
  ];

  return (
    <section className={CARD} aria-labelledby="sandbox-terms-heading">
      <h2 id="sandbox-terms-heading" className={CARD_HEADING}>
        What you get
      </h2>
      <ul className="mt-4 space-y-4">
        {rows.map((row) => (
          <li key={row.lead} className="flex gap-4">
            <span className="w-20 shrink-0 font-eyebrow text-base font-bold text-ink">{row.lead}</span>
            <p className="text-sm text-ink-muted">{row.body}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

function NoticeCard({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className={`${CARD} text-center`}>
      <p className="text-sm font-medium text-ink">{title}</p>
      {description && <p className="mt-1 text-sm text-ink-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

function RequestForm({
  teams,
  onRecheck,
}: {
  teams: string[] | null;
  onRecheck: () => void;
}) {
  const navigate = useNavigate();
  const { mutate, isPending, isError, error } = useRequestSandbox();

  const [justification, setJustification] = useState("");
  const [jira, setJira] = useState("");
  const [jiraTouched, setJiraTouched] = useState(false);
  const [team, setTeam] = useState("");
  const [attempted, setAttempted] = useState(false);

  // One key per submit attempt; null = no attempt yet, or a field changed since.
  const keyRef = useRef<string | null>(null);

  function edited<T>(set: (value: T) => void) {
    return (value: T) => {
      keyRef.current = null;
      set(value);
    };
  }

  const directory = teams === null ? "unreadable" : teams.length === 0 ? "none" : "ready";
  const chosenTeam = teams !== null && teams.includes(team) ? team : "";
  const needsChoice = teams !== null && teams.length > 1;

  const justificationMissing = justification.trim() === "";
  const jiraError = jiraProblem(jira);
  const teamMissing = needsChoice && chosenTeam === "";
  const showJiraError = (jiraTouched || attempted) && jiraError !== null;

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (isPending || directory !== "ready") return;
    setAttempted(true);
    if (justificationMissing || jiraError !== null || teamMissing) return;

    const body: CreateSandboxLeaseBody = { justification: justification.trim() };
    if (jira.trim() !== "") body.jira_ref = jira.trim();
    if (needsChoice) body.team = chosenTeam;

    keyRef.current ??= newIdempotencyKey();
    mutate(
      { body, idempotencyKey: keyRef.current },
      { onSuccess: () => navigate("/sandbox") },
    );
  }

  return (
    <form className={`${CARD} space-y-4`} onSubmit={handleSubmit} noValidate>
      <h2 className={CARD_HEADING}>Details</h2>

      <Field label="What will you use it for?" htmlFor="sandbox-justification">
        <textarea
          id="sandbox-justification"
          className="min-h-20 w-full rounded-lg border-[1.5px] border-border-strong bg-input px-3 py-2.5 text-sm text-ink placeholder:text-ink-muted"
          value={justification}
          maxLength={2000}
          onChange={(e) => edited(setJustification)(e.target.value)}
          aria-invalid={(attempted && justificationMissing) || undefined}
          aria-describedby={isError ? SUBMIT_ERROR_ID : undefined}
        />
      </Field>

      <Field label="Jira ticket" htmlFor="sandbox-jira">
        <Input
          id="sandbox-jira"
          value={jira}
          maxLength={500}
          placeholder="RND-1234 or a Jira link (optional)"
          onChange={(e) => edited(setJira)(e.target.value)}
          onBlur={() => setJiraTouched(true)}
          aria-invalid={showJiraError || undefined}
          aria-describedby={showJiraError ? JIRA_ERROR_ID : undefined}
        />
        {showJiraError && (
          <p id={JIRA_ERROR_ID} className="mt-1 text-xs text-status-fail">
            {JIRA_MESSAGE}
          </p>
        )}
      </Field>

      {directory === "unreadable" && (
        <div
          role="alert"
          className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-status-fail"
        >
          <p>
            The team directory is unavailable right now, so a sandbox can&apos;t be tagged to your
            team. Try again shortly.
          </p>
          <Button type="button" variant="outline" size="sm" className="mt-2" onClick={onRecheck}>
            Check again
          </Button>
        </div>
      )}
      {directory === "none" && (
        <div
          role="alert"
          className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-status-fail"
        >
          {NO_TEAM_MESSAGE}
        </div>
      )}
      {teams !== null && teams.length === 1 && (
        <Field label="Team" htmlFor="sandbox-team">
          <p id="sandbox-team" className="text-sm text-ink">
            <span className="font-medium">{teams[0]}</span>{" "}
            <span className="text-ink-muted">from your directory profile</span>
          </p>
        </Field>
      )}
      {needsChoice && teams !== null && (
        <Field label="Team" htmlFor="sandbox-team">
          <Select
            id="sandbox-team"
            className="w-full"
            value={chosenTeam}
            onChange={(e) => edited(setTeam)(e.target.value)}
            aria-invalid={(attempted && teamMissing) || undefined}
          >
            <option value="">Choose your team</option>
            {teams.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
      )}

      {isError && <SubmitError error={error} id={SUBMIT_ERROR_ID} />}

      <div className="flex justify-end gap-2.5 pt-1">
        <Button variant="outline" asChild>
          <Link to="/sandbox">Cancel</Link>
        </Button>
        <Button type="submit" disabled={isPending || directory !== "ready"}>
          {isPending ? "Requesting…" : "Request sandbox"}
        </Button>
      </div>
    </form>
  );
}

function PageBody() {
  const mine = useMySandbox();

  // A refetch that fails while data is on screen keeps the data (and the form's
  // typed text); only a first load with nothing to show becomes an error.
  if (mine.data === undefined) {
    if (mine.isError) {
      return <ErrorState error={mine.error} onRetry={() => void mine.refetch()} />;
    }
    return null;
  }

  const { lease, teams, terms, accepting } = mine.data;

  let primary: React.ReactNode;
  if (lease !== null && OPEN_STATUSES.has(lease.status)) {
    primary = (
      <NoticeCard
        title="You already have a sandbox"
        description="You can have one at a time. It shows under My sandbox."
        action={
          <Button asChild>
            <Link to="/sandbox">Go to My sandbox</Link>
          </Button>
        }
      />
    );
  } else if (!accepting) {
    primary = (
      <NoticeCard
        title="New sandboxes are paused right now"
        description="Please check back later."
      />
    );
  } else {
    primary = <RequestForm teams={teams} onRecheck={() => void mine.refetch()} />;
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[1.25fr_1fr]">
      {primary}
      <TermsCard terms={terms} />
    </div>
  );
}

export function RequestSandboxPage() {
  return (
    <SandboxGate>
      <PageHeader
        eyebrow="Sandbox"
        title="Request a sandbox"
        description="Your own AWS account for experiments. It's wiped automatically when it ends."
      />
      <PageBody />
    </SandboxGate>
  );
}
