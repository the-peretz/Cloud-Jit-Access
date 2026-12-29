// web/src/components/settings/RuleDialog.tsx
//
// Task 10 — author or edit one ordered access rule.
//
// PRESENTATIONAL BY DESIGN, same discipline as the deleted per-permission
// policy dialog and WorkflowDialog: options and `onSubmit` arrive as props rather than through
// hooks, so this component's tests are about its own field logic and nothing
// about transport. `RulesSection` owns the fetching, the LOCAL DRAFT STATE,
// and the eventual save mutation — this dialog never calls the API.
//
// THE SUBMIT PAYLOAD IS A `DraftRule`-SHAPED OBJECT, NOT A WIRE `RuleWrite`.
// `RulesSection.draftToWrite` does the read->write lowering (groups ->
// scim_id strings, `draftKey` dropped) once, in one place, for every row in
// the draft — this dialog only ever produces or edits ONE row. `draftKey` is
// preserved from the edited row, or freshly minted (`nextDraftKey()`) for a
// brand-new one — see `ruleDraft.ts` for why row identity cannot be
// `rule_id` here (every new row shares `rule_id: null`).
//
// GROUPS ARE OFFERED BY NAME, SUBMITTED AS `{scim_id, display_name, exists:
// true}` — the joined `RulePrincipalGroup` shape a live selection always
// satisfies (Global Constraint: never a display-name-only entry masquerading
// as an id). `RulesSection.draftToWrite` is what strips this back down to a
// bare scim_id string for the wire; keeping the full joined shape here keeps
// this dialog symmetric with the `Rule` type it edits.
//
// GITHUB TEAMS STAND ALONE (the server refuses a mixed rule). Choosing them clears the other
// providers, and choosing anything else clears them. Accounts are then team ids, so crossing that
// line drops the chosen accounts and permissions, the "All" ticks included: a cloud account id must
// never be sent as a team, and the admin fills the empty list, which is never widened to "all".
//
// PROVIDERS ARE A CHECKBOX GROUP, PERMISSIONS A SEARCHABLE MULTI-SELECT, NOT
// SINGLE SELECTS — unlike the deleted per-permission policy dialog, a rule can
// span multiple providers/permissions at once (`Rule.providers`/
// `Rule.permissions` are arrays). "All providers" and "All permissions" are
// their own checkboxes rather than a value inside the list; the permissions
// (and the principal groups below) are chosen in a `MultiSelectDropdown`.
// PROVIDERS GENUINELY DO HAVE A WILDCARD ON THE WIRE: `RuleWrite._known_providers`
// (src/api/routers/rules.py) explicitly allows `"*"`, and the engine matches
// providers through the same `_dimension_matches` as accounts/permissions
// (src/core/policies.py) — so "All providers" submits the literal `["*"]`,
// exactly like "All accounts" submits `accounts: ["*"]` and "All permissions"
// submits `permissions: ["*"]`. It is tracked as its own `allProviders`
// boolean (not derived from "every individual provider is checked") so that
// checking all three providers by hand still submits
// `["aws","tencent","alicloud"]` — a real rule that stops covering a FUTURE
// fourth provider — while "All providers" submits `["*"]`, which does.
//
// ACCOUNTS: "All accounts" is ON by default (mirrors a rule matching
// everywhere unless narrowed), and turning it off reveals the deleted
// per-permission policy dialog's own searchable multi-select box, ported
// verbatim (`visibleAccountOptions`).
//
// PRINCIPAL: Everyone / Specific, a two-way radio (unlike Policy's three-way
// Everyone/Groups/Blocked — a rule has no "blocked" principal shape; `action:
// "deny"` is how a rule denies). Specific reveals a groups multi-select (by
// name, submitted by scim_id, same split as everywhere else in this file) and
// a comma/space-separated email input, VALIDATED CLIENT-SIDE against a
// simple `x@y.z` shape before it can ever reach the draft — a malformed
// address here silently matches no real requester downstream with no error
// surfaced anywhere else in this pipeline.
//
// DANGLING GROUPS ARE OFFERED, NOT DROPPED, THE SAME IDIOM THE DELETED
// PER-PERMISSION POLICY DIALOG USED: the group options are the live `groups`
// prop UNIONED with any group the edited rule's own `principal.groups`
// references that the directory no longer knows about. Without the union, a
// dangling id would vanish from the form the moment an admin opens Edit, and
// the next Save would silently drop it — quietly WIDENING what the rule
// matches (a rule scoped to "just this dangling group" becomes, after the
// drop, `groups: []`), and the group could come back on a later IdP push
// with no way to tell it was ever there. `exists` on the submitted entry
// reflects whether the id is still live at submit time — never hardcoded —
// so `RuleRow`'s "Unknown group — no longer exists" badge (`RulesSection.tsx`)
// stays correct after a no-op edit-then-save of a rule with a stale group.
import { useState } from "react";
import { useEffect, useRef } from "react";
import { Button } from "../ui/button";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../lib/modalFocus";
import { visibleAccountOptions } from "../../lib/accountSearch";
import { MultiSelectDropdown } from "./MultiSelectDropdown";
import { nextDraftKey, teamIdLabel, type DraftRule } from "./ruleDraft";
import type { GitHubCatalogTeam, RuleAction } from "../../api/types";
import { GITHUB_TEAM_PROVIDER_ID, SANDBOX_PROVIDER_ID, ruleProviderLabel } from "../../lib/searchParams";

const TITLE_ID = "rule-dialog-title";

/** The permission a sandbox lease is requested under. The backend does not validate it as a permission name. */
const SANDBOX_PERMISSION = "lease";

/** The only permission of a team rule. */
const TEAM_PERMISSION = "member";

/** Inline warning: the sandbox lane has no approval rung yet, so a require_approval rule refuses the requester. */
const SANDBOX_APPROVAL_WARNING =
  "Sandbox requests that need approval aren't supported yet. People matching this rule will be refused.";

/** One selectable group — display_name is what the admin sees, scim_id is what is stored. */
export interface RuleGroupOption {
  scim_id: string;
  display_name: string | null;
}

export interface RuleAccountOption {
  account_id: string;
  label: string;
  provider: string;
}

/** A loose but deliberately simple `x@y.z` shape check — good enough to catch a typo, not a full RFC 5322 validator. */
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function parseUsers(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function RuleDialog({
  open,
  rule,
  providers,
  permissionsByProvider,
  accounts,
  groups,
  teams,
  teamsError = false,
  onSubmit,
  onClose,
}: {
  open: boolean;
  /** Present = edit mode: prefills every field. */
  rule?: DraftRule;
  providers: string[];
  permissionsByProvider: Record<string, string[]>;
  accounts: RuleAccountOption[];
  groups: RuleGroupOption[];
  /** The published GitHub teams; absent while they load or when the list failed (`teamsError`). */
  teams?: GitHubCatalogTeam[];
  teamsError?: boolean;
  onSubmit: (values: DraftRule) => Promise<unknown>;
  onClose: () => void;
}) {
  const isEdit = rule !== undefined;

  const [description, setDescription] = useState(rule?.description ?? "");
  const [action, setAction] = useState<RuleAction>(rule?.action ?? "allow");
  const [allProviders, setAllProviders] = useState(
    rule ? rule.providers.length === 1 && rule.providers[0] === "*" : false,
  );
  const [selectedProviders, setSelectedProviders] = useState<string[]>(
    rule && !(rule.providers.length === 1 && rule.providers[0] === "*") ? rule.providers : [],
  );
  const [allAccounts, setAllAccounts] = useState(
    rule ? rule.accounts.length === 1 && rule.accounts[0] === "*" : true,
  );
  const [selectedAccounts, setSelectedAccounts] = useState<string[]>(
    rule && !(rule.accounts.length === 1 && rule.accounts[0] === "*") ? rule.accounts : [],
  );
  const [accountSearch, setAccountSearch] = useState("");
  const [allPermissions, setAllPermissions] = useState(
    rule ? rule.permissions.length === 1 && rule.permissions[0] === "*" : false,
  );
  const [selectedPermissions, setSelectedPermissions] = useState<string[]>(
    rule && !(rule.permissions.length === 1 && rule.permissions[0] === "*") ? rule.permissions : [],
  );
  const [principalMode, setPrincipalMode] = useState<"everyone" | "specific">(() => {
    if (!rule) return "everyone";
    return rule.principal.everyone ? "everyone" : "specific";
  });
  const [selectedGroups, setSelectedGroups] = useState<string[]>(
    () => rule?.principal.groups.map((g) => g.scim_id) ?? [],
  );
  const [usersInput, setUsersInput] = useState(() => (rule?.principal.users ?? []).join(", "));
  const [azureHours, setAzureHours] = useState(String(rule?.azure_max_hours ?? ""));
  const timedAzureRole =
    action !== "deny" && !allProviders && !allPermissions &&
    selectedProviders.some((id) => id.startsWith("azure-")) &&
    selectedPermissions.some((name) =>
      ["Owner", "User Access Administrator", "Storage Blob Data Reader", "Key Vault Secrets User"].includes(name),
    );
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);

  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  /**
   * The permissions still offered once `nextProviders` is the checked set —
   * used both to compute `offeredPermissions` for render and to prune a
   * selection that scope change just made stale.
   */
  function permissionsOfferedFor(nextProviders: string[]): string[] {
    return Array.from(new Set(nextProviders.flatMap((p) => permissionsByProvider[p] ?? [])));
  }

  /** Accounts and permissions mean something else on each side of the team line. */
  function resetScope() {
    setAllAccounts(false);
    setSelectedAccounts([]);
    setAccountSearch("");
    setSelectedPermissions([]);
    setAllPermissions(false);
  }

  function toggleProvider(provider: string) {
    const wasTeamRule = selectedProviders.includes(GITHUB_TEAM_PROVIDER_ID);
    let next: string[];
    if (selectedProviders.includes(provider)) {
      next = selectedProviders.filter((p) => p !== provider);
    } else if (provider === GITHUB_TEAM_PROVIDER_ID) {
      next = [provider];
    } else {
      next = [...selectedProviders.filter((p) => p !== GITHUB_TEAM_PROVIDER_ID), provider];
    }
    setSelectedProviders(next);
    if (wasTeamRule !== next.includes(GITHUB_TEAM_PROVIDER_ID)) {
      resetScope();
      return;
    }
    // A permission selected for a provider that just got unchecked can no
    // longer be offered — same "clear what the new scope no longer allows"
    // discipline the deleted per-permission policy dialog's changeProvider
    // used, generalized to a set. "All permissions" is untouched: it is a
    // standalone wildcard, not a derived selection, so narrowing providers
    // never demotes it.
    const stillOffered = new Set(permissionsOfferedFor(next));
    setSelectedPermissions((prevPermissions) =>
      prevPermissions.filter((p) => stillOffered.has(p)),
    );
  }

  function toggleAllProviders() {
    const next = !allProviders;
    setAllProviders(next);
    if (!next) {
      // Narrowing away from the wildcard starts from an empty individual
      // selection (mirrors the initial "no providers checked" state), so
      // clear whatever permissions were only reachable through it.
      setSelectedPermissions([]);
    } else if (selectedProviders.includes(GITHUB_TEAM_PROVIDER_ID)) {
      // "All providers" does not include teams, so the team choice goes.
      setSelectedProviders(selectedProviders.filter((p) => p !== GITHUB_TEAM_PROVIDER_ID));
      resetScope();
    }
  }

  /**
   * The permissions offered for the CURRENTLY checked providers — the union
   * across every checked provider (or every provider, once "All providers"
   * is on), never pooled with an unchecked provider's vocabulary (same
   * reasoning the deleted per-permission policy dialog documented for its
   * per-provider split).
   */
  // The sandbox lane's vocabulary is fixed (one permission, no per-account catalog), so it is only suggested
  // while it is the sole provider; mixed with another provider the two vocabularies no longer line up.
  const soleSandbox =
    !allProviders && selectedProviders.length === 1 && selectedProviders[0] === SANDBOX_PROVIDER_ID;
  const teamRule = !allProviders && selectedProviders.includes(GITHUB_TEAM_PROVIDER_ID);
  // `evaluate_ruleset` lets a wildcard-provider deny reach teams, subject to the usual account and
  // permission match; a wildcard allow never does.
  const denyReachesTeams =
    allProviders && allAccounts && (allPermissions || selectedPermissions.includes(TEAM_PERMISSION));
  const teamsNote =
    action !== "deny"
      ? "All providers does not include GitHub teams."
      : denyReachesTeams
        ? "A deny rule for All providers also applies to GitHub teams."
        : null;
  const catalogPermissions = permissionsOfferedFor(allProviders ? providers : selectedProviders);
  const offeredPermissions =
    soleSandbox && !catalogPermissions.includes(SANDBOX_PERMISSION)
      ? [...catalogPermissions, SANDBOX_PERMISSION]
      : catalogPermissions;
  const sandboxNeedsApproval = action === "require_approval" && selectedProviders.includes(SANDBOX_PROVIDER_ID);

  /**
   * Every group the dropdown must offer: the live directory PLUS any id
   * the edited rule already references that the directory no longer knows
   * about. Same idiom the deleted per-permission policy dialog used for
   * `allowed_groups` — without the union, a dangling id would vanish from
   * the form and be silently dropped on the next save, quietly WIDENING
   * what the rule matches (the group could come back on a later IdP push).
   */
  const staleGroups = (rule?.principal.groups ?? []).filter(
    (g) => !groups.some((option) => option.scim_id === g.scim_id),
  );
  const groupOptions: RuleGroupOption[] = [
    ...groups,
    ...staleGroups.map((g) => ({ scim_id: g.scim_id, display_name: g.display_name })),
  ];

  const danglingAccount =
    selectedAccounts.length > 0
      ? selectedAccounts
          .filter((id) => !accounts.some((a) => a.account_id === id))
          .map((id) => ({ account_id: id, label: `${id} (not currently listed)`, provider: "" }))
      : [];
  // Narrow to the ticked providers (nothing ticked or "All providers" = no
  // narrowing). Already-selected accounts stay even when their provider was
  // unticked, so a save never silently drops them.
  const providerScoped =
    !allProviders && selectedProviders.length > 0
      ? [...accounts, ...danglingAccount].filter(
          (a) => selectedProviders.includes(a.provider) || selectedAccounts.includes(a.account_id),
        )
      : [...accounts, ...danglingAccount];
  // Blocked teams are not offered. A chosen one, or one no longer listed, stays so a save keeps it.
  const teamOptions: RuleAccountOption[] = [
    ...(teams ?? []).filter((t) => !t.blocked || selectedAccounts.includes(t.team_id)).map((t) => t.team_id),
    ...selectedAccounts.filter((id) => !teams?.some((t) => t.team_id === id)),
  ].map((id) => ({ account_id: id, label: teamIdLabel(id, teams), provider: GITHUB_TEAM_PROVIDER_ID }));
  const visibleAccounts = visibleAccountOptions(
    teamRule ? teamOptions : providerScoped,
    accountSearch,
    selectedAccounts,
  );

  async function handleSubmit() {
    if (isSubmitting) return;
    setValidationError(null);
    setSubmitError(null);

    if (timedAzureRole && (!/^\d+$/.test(azureHours) || Number(azureHours) < 1 || Number(azureHours) > 720)) {
      setValidationError("Set the Azure maximum to a whole number of hours from 1 to 720.");
      return;
    }
    if (!allProviders && selectedProviders.length === 0) {
      setValidationError("Choose at least one provider, or All providers.");
      return;
    }
    if (!teamRule && !allPermissions && selectedPermissions.length === 0) {
      setValidationError("Choose at least one permission, or All permissions.");
      return;
    }
    if (!allAccounts && selectedAccounts.length === 0) {
      setValidationError(
        teamRule
          ? "Choose at least one team, or All teams that can be requested."
          : "Choose at least one account, or All accounts.",
      );
      return;
    }

    let users: string[] = [];
    if (principalMode === "specific") {
      users = parseUsers(usersInput);
      const bogus = users.find((u) => !EMAIL_SHAPE.test(u));
      if (bogus) {
        setValidationError(`"${bogus}" is not a valid email address (expected x@y.z).`);
        return;
      }
    }

    // Filtered against `groupOptions` (live UNION dangling), never the bare
    // `groups` prop — filtering against `groups` alone is exactly the bug
    // this dialog exists to avoid: a checked dangling id would fail that
    // filter and silently vanish from the payload. `exists` reflects
    // whether the id is CURRENTLY live (i.e. still in `groups`, not merely
    // in the unioned options), never hardcoded, so a stale entry saved back
    // unchanged still renders `RuleRow`'s "no longer exists" badge.
    const groupEntries = groupOptions
      .filter((g) => selectedGroups.includes(g.scim_id))
      .map((g) => ({
        scim_id: g.scim_id,
        display_name: g.display_name,
        exists: groups.some((option) => option.scim_id === g.scim_id),
      }));

    const values: DraftRule = {
      // `RulesSection`'s dirty check is `JSON.stringify(draft) !==
      // JSON.stringify(draftFrom(loaded))`, which is key-ORDER-sensitive.
      // `ruleDraft.ts#toDraftRule` builds a loaded row as `{ ...rule,
      // draftKey }` — every `Rule` field first, `draftKey` last — so this
      // object's key order must match that exactly, or saving a row back
      // unchanged (edit-then-Cancel-the-changes) would flip "Unsaved
      // changes" on for a semantically identical draft.
      rule_id: rule?.rule_id ?? null,
      description: description.trim() === "" ? null : description.trim(),
      providers: allProviders ? ["*"] : selectedProviders,
      accounts: allAccounts ? ["*"] : selectedAccounts,
      permissions: teamRule ? [TEAM_PERMISSION] : allPermissions ? ["*"] : selectedPermissions,
      principal:
        principalMode === "everyone"
          ? { everyone: true, groups: [], users: [] }
          : { everyone: false, groups: groupEntries, users },
      action,
      enabled,
      created_at: rule?.created_at ?? null,
      updated_at: rule?.updated_at ?? null,
      updated_by: rule?.updated_by ?? null,
      // There is no UI control for this field — it is carried through
      // UNTOUCHED from the row being edited (or absent/undefined for a
      // brand-new row), never defaulted to `null`/`false`. Defaulting it
      // would LOSE an existing agent_initiated on the first edit of any
      // kind (e.g. toggling enabled elsewhere in this dialog), which is the
      // same silent-strip bug Task 10 fixed server-side, just one layer
      // higher — and for a rule like `agent-admin-deny`, absent-means-
      // matches-BOTH would turn a targeted agent-only deny into a
      // platform-wide human admin lockout.
      agent_initiated: rule?.agent_initiated,
      ...(timedAzureRole ? { azure_max_hours: Number(azureHours) } : {}),
      // Preserved from the row being edited, or freshly minted for a
      // brand-new one — NEVER derived from `rule_id` (every unsaved new row
      // shares `rule_id: null`; see ruleDraft.ts).
      draftKey: rule?.draftKey ?? nextDraftKey(),
    };

    setIsSubmitting(true);
    try {
      await onSubmit(values);
    } catch (error) {
      setSubmitError(error instanceof Error ? error.message : "Something went wrong.");
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, onClose)}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
    >
      <div className="max-h-full w-full max-w-lg overflow-y-auto rounded-lg border border-border-subtle bg-surface p-6 shadow-lg">
        <div className="mb-4 flex items-start justify-between">
          <h2 id={TITLE_ID} className="font-display text-[19px] font-medium text-ink">
            {isEdit ? "Edit rule" : "New rule"}
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close" onClick={onClose}>
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-4">
          <div>
            <label htmlFor="rule-description" className="mb-1 block text-xs font-medium text-ink-muted">
              Description
            </label>
            <input
              id="rule-description"
              className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              disabled={isSubmitting}
            />
          </div>

          <fieldset>
            <legend className="mb-1 block text-xs font-medium text-ink-muted">Action</legend>
            <div className="flex gap-4">
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="rule-action"
                  checked={action === "allow"}
                  onChange={() => setAction("allow")}
                  disabled={isSubmitting}
                />
                <span>Allow</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="rule-action"
                  checked={action === "require_approval"}
                  onChange={() => setAction("require_approval")}
                  disabled={isSubmitting}
                />
                <span>Require approval</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="rule-action"
                  checked={action === "deny"}
                  onChange={() => setAction("deny")}
                  disabled={isSubmitting}
                />
                <span>Deny</span>
              </label>
            </div>
          </fieldset>

          <fieldset>
            <legend className="mb-1 block text-xs font-medium text-ink-muted">Providers</legend>
            <div className="flex flex-wrap gap-3">
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="checkbox"
                  checked={allProviders}
                  onChange={toggleAllProviders}
                  disabled={isSubmitting}
                />
                <span>All providers</span>
              </label>
              {!allProviders &&
                providers.map((provider) => (
                  <label key={provider} className="flex items-center gap-2 text-sm text-ink">
                    <input
                      type="checkbox"
                      checked={selectedProviders.includes(provider)}
                      onChange={() => toggleProvider(provider)}
                      disabled={isSubmitting}
                    />
                    <span>{ruleProviderLabel(provider)}</span>
                  </label>
                ))}
            </div>
            {providers.includes(GITHUB_TEAM_PROVIDER_ID) && teamsNote && (
              <p className="mt-2 text-xs text-ink-muted">{teamsNote}</p>
            )}
            {sandboxNeedsApproval && (
              <p role="status" className="mt-2 rounded-lg border border-status-wait-bd bg-status-wait-bg px-3 py-2 text-xs text-status-wait">
                {SANDBOX_APPROVAL_WARNING}
              </p>
            )}
          </fieldset>

          <fieldset>
            <legend className="mb-1 block text-xs font-medium text-ink-muted">
              {teamRule ? "Teams" : "Accounts"}
            </legend>
            <label className="mb-2 flex items-center gap-2 text-sm text-ink">
              <input
                type="checkbox"
                checked={allAccounts}
                onChange={(e) => setAllAccounts(e.target.checked)}
                disabled={isSubmitting}
              />
              <span>{teamRule ? "All teams that can be requested" : "All accounts"}</span>
            </label>
            {soleSandbox && (
              <p data-testid="sandbox-accounts-suggestion" className="mb-2 text-xs text-ink-muted">
                Sandbox rules usually match every account: suggested <span className="font-mono">*</span> (All accounts).
              </p>
            )}
            {!allAccounts && (
              <div className="space-y-2">
                {teamRule && !teams && (
                  <p role="status" className="text-xs text-ink-muted">
                    {teamsError
                      ? "The team list could not be loaded. Chosen teams are shown by id."
                      : "Loading teams…"}
                  </p>
                )}
                <input
                  type="text"
                  placeholder={teamRule ? "Team name or id" : "Name or account ID"}
                  aria-label={teamRule ? "Search teams" : "Search accounts"}
                  className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                  value={accountSearch}
                  onChange={(e) => setAccountSearch(e.target.value)}
                  disabled={isSubmitting}
                />
                <div className="max-h-40 space-y-1 overflow-y-auto">
                  {visibleAccounts.map((account) => (
                    <label
                      key={account.account_id}
                      className="flex items-center gap-2 text-sm text-ink"
                    >
                      <input
                        type="checkbox"
                        checked={selectedAccounts.includes(account.account_id)}
                        onChange={() =>
                          setSelectedAccounts((prev) =>
                            prev.includes(account.account_id)
                              ? prev.filter((id) => id !== account.account_id)
                              : [...prev, account.account_id],
                          )
                        }
                        disabled={isSubmitting}
                      />
                      <span>{account.label}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </fieldset>

          <fieldset>
            <legend className="mb-1 block text-xs font-medium text-ink-muted">Permissions</legend>
            {soleSandbox && (
              <p data-testid="sandbox-permission-suggestion" className="mb-2 text-xs text-ink-muted">
                Sandbox leases are requested as <span className="font-mono">{SANDBOX_PERMISSION}</span>: suggested
                permission.
              </p>
            )}
            {teamRule ? (
              <p className="text-xs text-ink-muted">
                {`Team rules always use the ${TEAM_PERMISSION} permission.`}
              </p>
            ) : (
              <>
                <label className="mb-2 flex items-center gap-2 text-sm text-ink">
                  <input
                    type="checkbox"
                    checked={allPermissions}
                    onChange={(e) => setAllPermissions(e.target.checked)}
                    disabled={isSubmitting}
                  />
                  <span>All permissions</span>
                </label>
                {!allPermissions && (
                  <MultiSelectDropdown
                    options={offeredPermissions.map((permission) => ({
                      value: permission,
                      label: permission,
                    }))}
                    selected={selectedPermissions}
                    onChange={setSelectedPermissions}
                    placeholder="Search permissions"
                    ariaLabel="Permissions"
                    disabled={isSubmitting}
                    emptyText="Choose a provider to see its permissions."
                  />
                )}
              </>
            )}
          </fieldset>

          {timedAzureRole && (
            <div>
              <label htmlFor="azure-hours" className="block text-sm font-medium text-ink">
                Maximum hours for Azure access
              </label>
              <input
                id="azure-hours"
                type="number"
                min={1}
                max={720}
                step={1}
                required
                value={azureHours}
                onChange={(event) => setAzureHours(event.target.value)}
                className="mt-1 w-28 rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm"
              />
              <p className="mt-1 text-xs text-ink-muted">
                Applies to Owner, User Access Administrator, Storage Blob Data Reader and Key Vault Secrets User.
                A shorter request or workflow takes precedence. Expiry cannot undo access granted to others.
              </p>
            </div>
          )}
          <fieldset>
            <legend className="mb-1 block text-xs font-medium text-ink-muted">Principal</legend>
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="rule-principal-mode"
                  checked={principalMode === "everyone"}
                  onChange={() => setPrincipalMode("everyone")}
                  disabled={isSubmitting}
                />
                <span>Everyone</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="radio"
                  name="rule-principal-mode"
                  checked={principalMode === "specific"}
                  onChange={() => setPrincipalMode("specific")}
                  disabled={isSubmitting}
                />
                <span>Specific</span>
              </label>
            </div>

            {principalMode === "specific" && (
              <div className="mt-3 space-y-3 pl-6">
                <div>
                  <span className="mb-1 block text-xs font-medium text-ink-muted">Groups</span>
                  <MultiSelectDropdown
                    // Option label = display name, falling back to the scim_id
                    // for a dangling reference (it has no name; the id is the
                    // only handle an admin has for it). `note` marks the ones
                    // the directory no longer knows about.
                    options={groupOptions.map((group) => ({
                      value: group.scim_id,
                      label: group.display_name ?? group.scim_id,
                      note: groups.some((option) => option.scim_id === group.scim_id)
                        ? undefined
                        : "This group no longer exists in the directory",
                    }))}
                    selected={selectedGroups}
                    onChange={setSelectedGroups}
                    placeholder="Search groups"
                    ariaLabel="Groups"
                    disabled={isSubmitting}
                    emptyText="No SCIM groups are available yet."
                  />
                </div>
                <div>
                  <label
                    htmlFor="rule-users"
                    className="mb-1 block text-xs font-medium text-ink-muted"
                  >
                    Users (email, comma or space separated)
                  </label>
                  <input
                    id="rule-users"
                    type="text"
                    className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                    value={usersInput}
                    onChange={(e) => setUsersInput(e.target.value)}
                    disabled={isSubmitting}
                  />
                </div>
              </div>
            )}
          </fieldset>

          <label className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-ink">Enabled</span>
            <button
              type="button"
              role="switch"
              aria-checked={enabled}
              aria-label="Enabled"
              onClick={() => setEnabled((v) => !v)}
              disabled={isSubmitting}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:pointer-events-none disabled:opacity-50 ${
                enabled ? "bg-accent" : "bg-border-subtle"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                  enabled ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </label>

          {validationError && (
            <div
              role="alert"
              className="rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {validationError}
            </div>
          )}

          {submitError && (
            <div
              role="alert"
              className="rounded-md border border-status-failed-bg bg-status-failed-bg px-3 py-2 text-sm text-status-failed"
            >
              {submitError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" onClick={onClose} disabled={isSubmitting}>
              Cancel
            </Button>
            <Button
              onClick={() => void handleSubmit()}
              disabled={isSubmitting}
              aria-busy={isSubmitting}
            >
              {isSubmitting ? "Saving…" : "Save rule"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
