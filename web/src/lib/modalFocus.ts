// web/src/lib/modalFocus.ts
//
// Shared modality mechanics for Task 10's two new dialogs (DenyReasonDialog,
// RevokeConfirmDialog), extracted so both get the SAME real modality Task 9's
// NewRequestDialog implements — initial focus, a Tab AND Shift+Tab trap,
// Escape-to-close, and focus restore to the trigger on close — without
// touching NewRequestDialog itself. That component's tests took three rounds
// to get right; refactoring it to share this module is unnecessary scope and
// regression risk, so it is deliberately left alone and keeps its own
// identical-in-spirit, independently-verified copy of this logic.

/** Every element type that can hold keyboard focus, for the Tab-trap's boundary scan. */
export const FOCUSABLE_SELECTOR = [
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "a[href]",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

/**
 * Move focus onto the dialog's first focusable control and remember what had
 * focus before, for later restoration. Call from an effect gated on `open`.
 */
export function focusDialogEntry(dialog: HTMLElement | null): Element | null {
  const trigger = document.activeElement;
  const first = dialog?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
  first?.focus();
  return trigger;
}

/**
 * Restore focus to whatever had it before the dialog opened — but ONLY if
 * that element is still attached. A trigger that vanished from the underlying
 * list (e.g. a row removed by a post-mutation refetch) would otherwise throw.
 */
export function restoreFocus(trigger: Element | null): void {
  if (trigger instanceof HTMLElement && document.contains(trigger)) {
    trigger.focus();
  }
}

/**
 * Handle a keydown on the dialog's root: Escape calls `onClose`; Tab/Shift+Tab
 * are trapped within `dialog`'s own focusable set instead of escaping into the
 * page behind it.
 */
export function handleModalKeyDown(
  e: React.KeyboardEvent<HTMLElement>,
  dialog: HTMLElement | null,
  onClose: () => void,
): void {
  if (e.key === "Escape") {
    e.stopPropagation();
    onClose();
    return;
  }
  if (e.key !== "Tab" || !dialog) return;

  const focusable = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
  if (focusable.length === 0) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];

  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}
