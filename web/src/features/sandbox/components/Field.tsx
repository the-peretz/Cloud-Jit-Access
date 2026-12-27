// web/src/features/sandbox/components/Field.tsx
//
// The label-over-control row, with the same markup as `NewRequestDialog`'s
// local Field so the two forms look alike.
export function Field({
  label,
  htmlFor,
  children,
}: {
  label: string;
  htmlFor: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="mb-1 block text-xs font-medium text-ink-muted">
        {label}
      </label>
      {children}
    </div>
  );
}
