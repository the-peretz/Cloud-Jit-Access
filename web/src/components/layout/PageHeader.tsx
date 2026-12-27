/**
 * Renders the page's single `<h1>`. Every route mounts exactly one of these.
 */
export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <header className="mb-6 flex items-end justify-between gap-4 animate-rise-in">
      <div>
        {eyebrow && (
          <div className="mb-1.5 font-eyebrow text-xs font-bold tracking-[0.09em] uppercase text-accent">
            {eyebrow}
          </div>
        )}
        <h1 className="font-display text-[26px] leading-tight font-medium text-ink">{title}</h1>
        {description && <p className="mt-1.5 text-sm text-ink-muted">{description}</p>}
      </div>
      {actions}
    </header>
  );
}
