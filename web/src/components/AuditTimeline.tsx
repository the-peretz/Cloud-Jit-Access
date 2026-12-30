import { EmptyState } from "./EmptyState";
import { formatDateTime, formatRelative } from "../lib/time";
import type { AuditEvent } from "../api/types";

/**
 * The action vocabulary of `src/core/audit.py` ACTIONS
 * (`tests/test_console_audit_actions.py` compares the two).
 *
 * A known action humanises using EVERY segment, so the label always names the
 * object it happened to.
 */
const KNOWN_ACTIONS: ReadonlySet<string> = new Set([
  "request.created",
  "request.create_failed",
  "request.duplicate_refused",
  "request.eligibility_denied",
  "request.replaced",
  "request.approved",
  "request.approve_failed",
  "request.approve_blocked",
  "request.auto_approved",
  "request.denied",
  "request.deny_failed",
  "grant.created",
  "grant.revoked",
  "grant.revoke_failed",
  "grant.expired",
  "grant.expire_failed",
  "agent.request.created",
  "agent.request.create_failed",
  "agent.request.deduped",
  "agent.request.rate_limited",
  "agent.request.rate_limit_degraded",
  "agent.request.timeout",
  "agent.owner.approved",
  "agent.owner.denied",
  "agent.admin.approved",
  "agent.admin.denied",
  "sync.requested",
  "sync.completed",
  "sync.failed",
  "sandbox.lease_requested",
  "sandbox.lease_refused",
  "sandbox.lease_activated",
  "sandbox.lease_extension_requested",
  "sandbox.lease_extended",
  "sandbox.lease_extend_failed",
  "sandbox.lease_frozen",
  "sandbox.lease_unfrozen",
  "sandbox.lease_ended",
  "sandbox.lease_failed",
  "sandbox.grants_swept",
  "sandbox.grant_retired_local",
  "sandbox.stale_processing_failed",
  "sandbox.lease_operator_resolved",
  "config.identity_changed",
  "config.auto_approve_changed",
  "console_roles.updated",
  "api_key.created",
  "api_key.revoked",
  "ruleset.updated",
  "policy.created",
  "policy.updated",
  "policy.deleted",
  "workflow.created",
  "workflow.updated",
  "workflow.deleted",
  "scim.user_provisioned",
  "scim.user_updated",
  "scim.user_deactivated",
  "scim.user_deleted",
  "scim.group_created",
  "scim.group_updated",
  "scim.group_member_added",
  "scim.group_member_removed",
  "scim.group_deleted",
  "scim.token_created",
  "scim.token_revoked",
]);

/** Segments that are not ordinary words once the underscores are gone. */
const ENTITY_LABELS: Record<string, string> = {
  api_key: "API key",
  scim: "SCIM",
};

/** "auto_approved" → "auto approved"; the wire is snake_case, the UI is not. */
function unescapeSegment(segment: string): string {
  return segment.replace(/_/g, " ");
}

function sentenceCase(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * Turn a wire action into display text.
 *
 * Two branches, because no single rule satisfies both required behaviours:
 * `"request.created"` must read "Request created" (BOTH segments) while an
 * unknown `"weird.custom_thing"` must read "Custom thing" (LAST segment only).
 * Joining all segments would render the unknown case as "Weird custom thing";
 * taking only the last would render the known case as "Created".
 *
 * So: a known action keeps its entity prefix, since "Request created" and
 * "Grant created" are genuinely different events and collapsing both to
 * "Created" would make the timeline ambiguous. An unknown action — one the
 * server added ahead of this client — degrades to its last segment rather than
 * leaking a raw dotted identifier.
 *
 * Exported here and imported by the Audit page; this is the single definition.
 */
export function humanizeAction(action: string): string {
  if (KNOWN_ACTIONS.has(action)) {
    const [entity = "", ...rest] = action.split(".");
    const name = ENTITY_LABELS[entity] ?? unescapeSegment(entity);
    return sentenceCase(`${name} ${unescapeSegment(rest.join(" "))}`.trim());
  }
  const last = action.split(".").pop() ?? action;
  return sentenceCase(unescapeSegment(last));
}

/**
 * Actor-type badges. `user` is the overwhelming default and carries no badge —
 * labelling every human event "User" is noise that buries the two cases an
 * operator actually needs to spot.
 */
const ACTOR_TYPE_LABELS: Record<string, string> = {
  system: "System",
  api_key: "API key",
};

/**
 * The audit trail for one request, rendered as a real ordered list.
 *
 * Events render in the order the API returned them and are NEVER re-sorted
 * here: the per-request timeline is ordered server-side, so a client-side sort
 * would silently paper over an upstream ordering bug instead of surfacing it.
 */
export function AuditTimeline({ events }: { events: AuditEvent[] }) {
  if (events.length === 0) {
    return <EmptyState testId="audit-timeline-empty" title="No audit events recorded" />;
  }

  return (
    <ol aria-label="Audit timeline" className="relative m-0 list-none p-0">
      {/* The connector line behind every node. The timeline does not visually
          distinguish event kinds today (every node renders identically), so
          this is a single neutral tone rather than an invented per-action
          state. */}
      <div aria-hidden="true" className="absolute top-2 bottom-2 left-[5px] w-px bg-border-strong" />
      {events.map((event) => {
        const badge = ACTOR_TYPE_LABELS[event.actor_type];
        return (
          <li key={event.event_id} className="relative pb-4.5 pl-6">
            <span
              aria-hidden="true"
              className="absolute top-1 left-0 size-[11px] border-2 border-status-end-bd bg-status-end-bg"
            />
            <div className="text-[13px] font-bold text-ink">{humanizeAction(event.action)}</div>
            <div className="mt-0.5 flex items-center gap-1.5 text-xs text-ink-dim">
              {event.actor}
              {badge && (
                <span
                  data-testid="actor-type-badge"
                  className="rounded border border-border-subtle bg-surface-raised px-1.5 py-px font-eyebrow text-[9px] font-bold tracking-[0.08em] text-ink-muted"
                >
                  {badge}
                </span>
              )}
            </div>
            {/* Never a <time dateTime={iso}> — that would put the raw ISO
                string in the DOM as an attribute. */}
            <div
              className="mt-0.5 text-[11px] text-ink-muted tabular-nums"
              title={formatRelative(event.timestamp)}
            >
              {formatDateTime(event.timestamp)}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
