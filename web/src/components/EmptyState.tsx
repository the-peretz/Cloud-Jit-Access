/**
 * `testId` lets a caller distinguish two empty states that differ only in copy
 * — notably "nothing matched" vs "nothing on the pages loaded SO FAR", which a
 * list page must never conflate. Asserting on the id rather than the wording
 * keeps that guard alive through a copy edit.
 */
export function EmptyState({
  title,
  description,
  testId,
}: {
  title: string;
  description?: string;
  testId?: string;
}) {
  return (
    <div
      data-testid={testId}
      className="rounded-xl border border-border-subtle bg-surface px-6 py-10 text-center"
    >
      <p className="text-sm font-medium text-ink">{title}</p>
      {description && <p className="mt-1 text-sm text-ink-muted">{description}</p>}
    </div>
  );
}
