// web/src/features/sandbox/pages/MySandboxPage.tsx
//
// "My sandbox": the person's one lease, whatever state it is in. Everything the
// page says about money and days comes from `GET /v1/sandbox/leases/mine`
// (`terms`), never from constants, and every nullable wire field is rendered
// safely: `grants: null` on an ACTIVE lease means "could not be read", which is
// not "nobody", while `[]` is the only thing that reads "Nobody yet".
//
// Buttons follow the backend, not a guess: Extend shows only when the server
// says `can_extend` (it is false while paused, once extended, and for anyone but
// the holder), and a frozen lease offers nothing. `accepting` pauses only the
// links that start a NEW sandbox; a holder's own lease is always shown.
import { useState } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../../components/EmptyState";
import { ErrorState } from "../../../components/ErrorState";
import { NewRequestDialog } from "../../../components/NewRequestDialog";
import { PageHeader } from "../../../components/layout/PageHeader";
import { Button } from "../../../components/ui/button";
import { formatUsd } from "../../../lib/money";
import { formatDate, formatDateTime, formatRelative } from "../../../lib/time";
import { useMySandbox } from "../api";
import { ExtendDialog } from "../components/ExtendDialog";
import { SandboxGate } from "../components/SandboxGate";
import { SandboxStatusChip } from "../components/SandboxStatusChip";
import { SpendCard } from "../components/SpendCard";
import type { SandboxEndReason, SandboxLease, SandboxTerms } from "../types";

const CARD = "rounded-2xl border border-border-subtle bg-surface p-6";
const CARD_HEADING = "text-[15px] font-bold text-ink";
const EYEBROW =
  "font-eyebrow text-[11px] font-bold tracking-[0.14em] uppercase text-ink-muted";

const PAUSED_TITLE = "New sandboxes are paused right now";
const PAUSED_BODY = "Please check back later.";

const END_SENTENCE: Record<SandboxEndReason, string> = {
  expired: "It reached its end date and was wiped.",
  budget_exceeded: "It was ended and wiped.",
  terminated: "It was ended and wiped.",
  admin: "It was ended and wiped.",
  pool_empty: "No sandbox was available. Try again later.",
  provisioning_failed: "We couldn't set it up. Try again, or tell the IT team.",
};

function endSentence(lease: SandboxLease): string {
  const known = lease.end_reason === null ? undefined : END_SENTENCE[lease.end_reason];
  if (known !== undefined) return known;
  return lease.status === "failed" ? "It couldn't be set up." : "It has ended.";
}

function isPreparing(lease: SandboxLease): boolean {
  return (
    lease.status === "requested" ||
    lease.status === "provisioning" ||
    lease.status === "activating"
  );
}

/** A Jira reference is a link only when it already is an https:// URL. */
function JiraValue({ value }: { value: string | null }) {
  if (value === null || value.trim() === "") return <>—</>;
  if (value.startsWith("https://")) {
    return (
      <a
        href={value}
        target="_blank"
        rel="noreferrer noopener"
        className="text-accent underline underline-offset-2"
      >
        {value}
      </a>
    );
  }
  return <>{value}</>;
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className={EYEBROW}>{label}</dt>
      <dd className="text-sm text-ink">{children}</dd>
    </>
  );
}

function Access({ grants }: { grants: SandboxLease["grants"] }) {
  if (grants === null) {
    return <span className="text-ink-muted">Couldn&apos;t load who has access</span>;
  }
  if (grants.length === 0) return <span className="text-ink-muted">Nobody yet</span>;
  return (
    <ul className="space-y-1">
      {grants.map((grant) => (
        <li key={`${grant.email}/${grant.role}`} className="flex flex-wrap gap-x-2">
          <span>{grant.email}</span>
          <span className="text-ink-muted">{grant.role}</span>
          {grant.expires_at !== null && (
            <span className="text-ink-muted">until {formatDateTime(grant.expires_at)}</span>
          )}
        </li>
      ))}
    </ul>
  );
}

function CardTitle({ lease }: { lease: SandboxLease }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className={CARD_HEADING}>{lease.account_name ?? "Your sandbox"}</h2>
      <SandboxStatusChip status={lease.status} />
    </div>
  );
}

function PausedNotice() {
  return (
    <p className="text-sm text-ink-muted">
      <span className="font-medium text-ink">{PAUSED_TITLE}.</span> {PAUSED_BODY}
    </p>
  );
}

function RequestLink({ label, accepting }: { label: string; accepting: boolean }) {
  if (!accepting) return <PausedNotice />;
  return (
    <Button asChild>
      <Link to="/sandbox/request">{label}</Link>
    </Button>
  );
}

function PreparingCard({ lease }: { lease: SandboxLease }) {
  return (
    <section className={CARD}>
      <CardTitle lease={lease} />
      <p className="mt-4 text-sm text-ink-muted">
        {lease.provisioning_delayed
          ? "This is taking longer than usual. The IT team has been notified and will sort it out; you don't need to request again."
          : "Getting your sandbox ready… this usually takes a few minutes."}
      </p>
    </section>
  );
}

function ActiveCard({
  lease,
  terms,
  onRequestAccess,
  onExtend,
}: {
  lease: SandboxLease;
  terms: SandboxTerms;
  onRequestAccess: () => void;
  onExtend: () => void;
}) {
  const extension = lease.extension?.status ?? null;
  const showExtend = lease.can_extend && extension !== "pending";

  return (
    <section className={CARD}>
      <CardTitle lease={lease} />

      <dl className="mt-5 grid grid-cols-[7rem_1fr] items-baseline gap-x-4 gap-y-3">
        <Detail label="Account">
          <span className="font-mono text-xs text-ink-muted">{lease.account_id ?? "—"}</span>
        </Detail>
        <Detail label="Started">{formatDateTime(lease.started_at)}</Detail>
        <Detail label="Ends">
          {lease.expires_at === null
            ? "—"
            : `${formatDate(lease.expires_at)} · ${formatRelative(lease.expires_at)}`}
        </Detail>
        <Detail label="Team">{lease.team ?? "—"}</Detail>
        <Detail label="Jira">
          <JiraValue value={lease.jira_ref} />
        </Detail>
        <Detail label="Who has access">
          <Access grants={lease.grants} />
        </Detail>
      </dl>

      {extension === "failed" && (
        <p className="mt-5 text-sm text-status-fail">
          {`Extending didn't work. Your sandbox still ends ${formatDate(lease.expires_at)}.`}
        </p>
      )}

      <div className="mt-6 flex flex-wrap items-center gap-2.5">
        <Button onClick={onRequestAccess}>Request access</Button>
        {showExtend && (
          <Button variant="outline" onClick={onExtend}>
            {`Extend to ${terms.extend_total_days} days`}
          </Button>
        )}
        {extension === "pending" && (
          <p className="text-sm text-ink-muted">Extension requested — confirming with AWS…</p>
        )}
      </div>
    </section>
  );
}

function FrozenCard({ lease, terms }: { lease: SandboxLease; terms: SandboxTerms }) {
  const stays =
    lease.expires_at === null
      ? "until an admin ends it"
      : `until ${formatDate(lease.expires_at)} or until an admin ends it`;
  return (
    <section className={CARD}>
      <CardTitle lease={lease} />
      <p className="mt-4 text-sm text-ink-muted">
        {`This sandbox froze at ${formatUsd(terms.freeze_usd)}. Everyone's access was removed. Its resources stay ${stays}.`}
      </p>
    </section>
  );
}

function EndedCard({ lease, accepting }: { lease: SandboxLease; accepting: boolean }) {
  return (
    <section className={CARD}>
      <CardTitle lease={lease} />
      <p className="mt-4 text-sm text-ink-muted">{endSentence(lease)}</p>
      <div className="mt-6">
        <RequestLink label="Request a new sandbox" accepting={accepting} />
      </div>
    </section>
  );
}

function PageBody() {
  const mine = useMySandbox();
  const [requestOpen, setRequestOpen] = useState(false);
  const [extendOpen, setExtendOpen] = useState(false);

  // A refetch that fails while data is on screen (the page polls) keeps the data;
  // only a first load with nothing to show becomes an error.
  if (mine.data === undefined) {
    if (mine.isError) {
      return <ErrorState error={mine.error} onRetry={() => void mine.refetch()} />;
    }
    return null;
  }

  const { lease, terms, accepting } = mine.data;

  if (lease === null) {
    return (
      <div className="space-y-5">
        <EmptyState
          title="You don't have a sandbox"
          description={accepting ? undefined : `${PAUSED_TITLE}. ${PAUSED_BODY}`}
        />
        {accepting && (
          <div className="text-center">
            <RequestLink label="Request a sandbox" accepting />
          </div>
        )}
      </div>
    );
  }

  if (isPreparing(lease)) return <PreparingCard lease={lease} />;
  if (lease.status === "ended" || lease.status === "failed") {
    return <EndedCard lease={lease} accepting={accepting} />;
  }

  const withSpend = (card: React.ReactNode, note?: string) => (
    <div className="grid items-start gap-5 lg:grid-cols-[1.25fr_1fr]">
      {card}
      <div className="space-y-3">
        <SpendCard spendUsd={lease.last_spend_usd} spendAt={lease.last_spend_at} terms={terms} />
        {note && <p className="px-1 text-xs text-ink-muted">{note}</p>}
      </div>
    </div>
  );

  if (lease.status === "frozen") return withSpend(<FrozenCard lease={lease} terms={terms} />);

  return (
    <>
      {withSpend(
        <ActiveCard
          lease={lease}
          terms={terms}
          onRequestAccess={() => setRequestOpen(true)}
          onExtend={() => setExtendOpen(true)}
        />,
        "Three days before the end, you'll get a Slack message with the Extend link.",
      )}
      {requestOpen && (
        <NewRequestDialog
          open
          onOpenChange={setRequestOpen}
          defaults={{
            provider: "aws",
            accountId: lease.account_id ?? undefined,
            role: mine.data?.default_role ?? undefined,
          }}
        />
      )}
      {extendOpen && (
        <ExtendDialog
          lease={lease}
          totalDays={terms.extend_total_days}
          onClose={() => setExtendOpen(false)}
        />
      )}
    </>
  );
}

export function MySandboxPage() {
  return (
    <SandboxGate>
      <PageHeader eyebrow="Sandbox" title="My sandbox" />
      <PageBody />
    </SandboxGate>
  );
}
