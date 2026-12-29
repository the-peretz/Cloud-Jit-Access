// web/src/components/settings/RoleDialog.tsx
//
// Author or edit one console role. PRESENTATIONAL, like RuleDialog: the area
// vocabulary and the other roles arrive as props, `onSubmit` receives one
// `ConsoleRole`, and `RolesSection` owns the draft and the save.
//
// THE ID IS NEVER A FIELD. A new role's `id` is a slug of its name, made unique
// against the other roles with a numeric suffix; an existing role keeps its
// saved id whatever its name becomes (the server treats ids as immutable).
//
// `permissions` in the submitted role holds only `read`/`edit` areas: `none`
// is the absence of an entry, never a stored value. The limits here mirror the
// server's (name 1-60, description <= 300, <= 200 people, emails lowercased
// and unique) so the form can say so before a round trip; the server stays the
// authority.
import { useEffect, useRef, useState } from "react";
import { Button } from "../ui/button";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../lib/modalFocus";
import { SETTINGS_AREAS } from "../../lib/consolePermissions";
import type { ConsoleArea, ConsoleLevel, ConsoleRole, ConsoleRolesDocument } from "../../api/types";

export const NAME_MAX = 60;
export const DESCRIPTION_MAX = 300;
export const MEMBERS_MAX = 200;
const EMAIL_MAX = 254;
const ID_MAX = 64;
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const TITLE_ID = "role-dialog-title";

export const AREA_LABELS: Record<ConsoleArea, string> = {
  api_keys: "API keys",
  rules: "Access rules",
  scim_tokens: "SCIM tokens",
  account_sync: "Account sync",
  audit: "Audit log",
  workflows: "Workflows",
  requests: "Requests and grants",
  sandboxes: "All sandboxes",
};

const isSettingsArea = (area: ConsoleArea) =>
  (SETTINGS_AREAS as readonly ConsoleArea[]).includes(area);

/** Areas whose page has no write action, so Edit grants nothing more than Read. */
const NOTHING_TO_EDIT: ReadonlySet<ConsoleArea> = new Set(["audit", "sandboxes"]);

const LEVEL_LABELS: Record<ConsoleLevel, string> = { none: "None", read: "Read only", edit: "Edit" };

/** Lowercase, hyphen-separated, starts and ends alphanumeric; `role` when nothing is left. */
export function slugify(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    // Leave room for a numeric suffix inside the 64-char id limit.
    .slice(0, ID_MAX - 6)
    .replace(/-+$/g, "");
  return base === "" ? "role" : base;
}

export function uniqueId(name: string, taken: readonly string[]): string {
  const base = slugify(name);
  if (!taken.includes(base)) return base;
  let n = 2;
  while (taken.includes(`${base}-${n}`)) n += 1;
  return `${base}-${n}`;
}

export function RoleDialog({
  role,
  areas,
  otherRoles,
  onSubmit,
  onClose,
}: {
  /** Absent for a new role. */
  role?: ConsoleRole;
  areas: ConsoleRolesDocument["areas"];
  /** Every role except the one being edited (for the unique name and id checks). */
  otherRoles: ConsoleRole[];
  onSubmit: (role: ConsoleRole) => void;
  onClose: () => void;
}) {
  const isEdit = role !== undefined;
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [levels, setLevels] = useState<Partial<Record<ConsoleArea, ConsoleLevel>>>(
    () => ({ ...role?.permissions }),
  );
  const [members, setMembers] = useState<string[]>(role?.members ?? []);
  const [emailInput, setEmailInput] = useState("");
  const [emailError, setEmailError] = useState<string | null>(null);

  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);
  useEffect(() => {
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, []);

  // The server sends one flat list; the split is ours. An older server sends no
  // page areas, and then that group is not rendered.
  const groups = [
    {
      id: "role-group-settings",
      title: "Settings",
      areas: areas.filter((a) => isSettingsArea(a.key)),
    },
    {
      id: "role-group-pages",
      title: "Admin pages",
      areas: areas.filter((a) => !isSettingsArea(a.key)),
    },
  ].filter((group) => group.areas.length > 0);

  const trimmedName = name.trim();
  const nameTaken = otherRoles.some((r) => r.name.trim().toLowerCase() === trimmedName.toLowerCase());
  const nameError = nameTaken ? "A role with this name already exists." : null;
  const tooManyMembers = members.length > MEMBERS_MAX;
  const valid = trimmedName !== "" && !nameTaken && !tooManyMembers;

  function addEmail() {
    const email = emailInput.trim().toLowerCase();
    if (email === "") return;
    if (email.length > EMAIL_MAX || !EMAIL_SHAPE.test(email)) {
      setEmailError(`"${email}" is not a valid email address.`);
      return;
    }
    if (members.includes(email)) {
      setEmailInput("");
      setEmailError(null);
      return;
    }
    if (members.length >= MEMBERS_MAX) {
      setEmailError(`A role can have at most ${MEMBERS_MAX} people.`);
      return;
    }
    setMembers([...members, email]);
    setEmailInput("");
    setEmailError(null);
  }

  function handleSave() {
    if (!valid) return;
    const permissions: ConsoleRole["permissions"] = {};
    for (const { key } of areas) {
      const level = levels[key];
      if (level === "read" || level === "edit") permissions[key] = level;
    }
    onSubmit({
      id: role?.id ?? uniqueId(trimmedName, otherRoles.map((r) => r.id)),
      name: trimmedName,
      description: description.trim(),
      permissions,
      members,
    });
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
            {isEdit ? "Edit role" : "New role"}
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close" onClick={onClose}>
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-4">
          <div>
            <label htmlFor="role-name" className="mb-1 block text-xs font-medium text-ink-muted">
              Name
            </label>
            <input
              id="role-name"
              className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
              value={name}
              maxLength={NAME_MAX}
              onChange={(e) => setName(e.target.value)}
              aria-invalid={nameError !== null}
              aria-describedby={nameError ? "role-name-error" : undefined}
            />
            {nameError && (
              <p id="role-name-error" className="mt-1 text-xs text-status-failed">
                {nameError}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="role-description" className="mb-1 block text-xs font-medium text-ink-muted">
              Description
            </label>
            <textarea
              id="role-description"
              rows={2}
              className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
              value={description}
              maxLength={DESCRIPTION_MAX}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>

          {groups.map((group) => (
            <div key={group.id} role="group" aria-labelledby={group.id} className="space-y-2">
              <p id={group.id} className="text-xs font-medium text-ink-muted">
                {group.title}
              </p>
              {group.areas.map((area) => {
                const current = levels[area.key] ?? "none";
                const warnId = `role-warn-${area.key}`;
                const warn = area.admin_equivalent_level === "edit";
                const hintId = `role-hint-${area.key}`;
                const hint = current === "edit" && NOTHING_TO_EDIT.has(area.key);
                const noteId = warn ? warnId : hint ? hintId : undefined;
                return (
                  <fieldset key={area.key} className="flex flex-wrap items-center gap-x-4 gap-y-1">
                    <legend className="sr-only">{AREA_LABELS[area.key]}</legend>
                    <span aria-hidden="true" className="w-36 text-sm text-ink">
                      {AREA_LABELS[area.key]}
                    </span>
                    {area.levels.map((level) => (
                      <label key={level} className="flex items-center gap-1.5 text-sm text-ink">
                        <input
                          type="radio"
                          name={`role-area-${area.key}`}
                          checked={current === level}
                          onChange={() => setLevels((prev) => ({ ...prev, [area.key]: level }))}
                          aria-describedby={level === "edit" ? noteId : undefined}
                        />
                        {LEVEL_LABELS[level]}
                      </label>
                    ))}
                    {warn && (
                      <span id={warnId} className="text-xs font-medium text-status-wait">
                        <span aria-hidden="true">⚠ </span>Edit is equal to full admin
                      </span>
                    )}
                    {hint && (
                      <span id={hintId} className="basis-full text-xs text-ink-muted">
                        Nothing to edit on this page yet. Edit works the same as Read only.
                      </span>
                    )}
                  </fieldset>
                );
              })}
            </div>
          ))}

          <div>
            <label htmlFor="role-add-email" className="mb-1 block text-xs font-medium text-ink-muted">
              People ({members.length}/{MEMBERS_MAX})
            </label>
            {members.length > 0 && (
              <ul className="mb-2 flex flex-wrap gap-1.5">
                {members.map((email) => (
                  <li
                    key={email}
                    className="flex items-center gap-1 rounded-full border border-border-subtle bg-canvas px-2 py-0.5 text-xs text-ink"
                  >
                    <span>{email}</span>
                    <button
                      type="button"
                      aria-label={`Remove ${email}`}
                      className="text-ink-muted hover:text-ink"
                      onClick={() => setMembers(members.filter((m) => m !== email))}
                    >
                      <span aria-hidden="true">×</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex gap-2">
              <input
                id="role-add-email"
                aria-label="Add email"
                placeholder="name@example.com"
                className="w-full rounded-md border border-border-subtle bg-canvas px-3 py-2 text-sm text-ink"
                value={emailInput}
                onChange={(e) => {
                  setEmailInput(e.target.value);
                  setEmailError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    addEmail();
                  }
                }}
              />
              <Button type="button" variant="outline" onClick={addEmail}>
                Add
              </Button>
            </div>
            {emailError && (
              <p role="alert" className="mt-1 text-xs text-status-failed">
                {emailError}
              </p>
            )}
            {tooManyMembers && (
              <p className="mt-1 text-xs text-status-failed">
                A role can have at most {MEMBERS_MAX} people.
              </p>
            )}
          </div>
        </div>

        <div className="mt-5 flex justify-end gap-2.5">
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={handleSave} disabled={!valid}>
            Save role
          </Button>
        </div>
      </div>
    </div>
  );
}
