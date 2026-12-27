// web/src/components/settings/ConfirmDialog.tsx
//
// Task 16 — the confirmation shell shared by "delete policy" and "revoke SCIM
// token". Both are irreversible and both weaken or remove a control, so both
// get the same deliberate stop.
//
// Extracted rather than copied a third time: it is the same modal shape
// `Settings.tsx`'s RevokeApiKeyDialog already uses — same focus entry/restore
// via `lib/modalFocus`, same `role="dialog"`/`aria-modal`/`aria-labelledby`
// wiring, same escape-and-trap key handling, same inline `role="alert"` error
// block. The body is a child so each caller states its own consequences in its
// own words; only the mechanics are shared.
import { useEffect, useRef } from "react";
import { Button } from "../ui/button";
import { focusDialogEntry, handleModalKeyDown, restoreFocus } from "../../lib/modalFocus";

const TITLE_ID = "settings-confirm-title";

export function ConfirmDialog({
  open,
  title,
  confirmLabel,
  isPending = false,
  error = null,
  children,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  title: string;
  confirmLabel: string;
  isPending?: boolean;
  error?: unknown;
  children: React.ReactNode;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    triggerRef.current = focusDialogEntry(dialogRef.current);
    return () => restoreFocus(triggerRef.current);
  }, [open]);

  if (!open) return null;

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
      onKeyDown={(e) => handleModalKeyDown(e, dialogRef.current, onCancel)}
      className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4"
    >
      <div className="w-full max-w-[520px] rounded-2xl border border-border-subtle bg-surface p-6 shadow-panel">
        <div className="mb-4 flex items-start justify-between">
          <h2 id={TITLE_ID} className="font-display text-[19px] font-medium text-ink">
            {title}
          </h2>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close"
            onClick={onCancel}
            disabled={isPending}
          >
            <span aria-hidden="true">×</span>
          </Button>
        </div>

        <div className="space-y-3">
          {children}

          {error != null && (
            <div
              role="alert"
              className="rounded-lg border border-status-fail-bd bg-status-fail-bg px-3 py-2 text-sm text-status-fail"
            >
              {error instanceof Error ? error.message : "Something went wrong."}
            </div>
          )}

          <div className="mt-5 flex justify-end gap-2.5">
            <Button variant="outline" onClick={onCancel} disabled={isPending}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={onConfirm}
              disabled={isPending}
              aria-busy={isPending}
            >
              {confirmLabel}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
