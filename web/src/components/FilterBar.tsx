import { useEffect, useRef, useState } from "react";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { Select } from "./ui/select";

/**
 * A field's `name` is the URL key AND the API query param — they are the same
 * vocabulary by design (see lib/searchParams.ts), so nothing here translates.
 */
export interface FilterField {
  name: string;
  label: string;
  type: "select" | "text" | "date";
  value: string;
  placeholder?: string;
  options?: Array<{ value: string; label: string }>;
}

export function FilterBar({
  fields,
  onChange,
  onClear,
}: {
  fields: FilterField[];
  onChange: (name: string, value: string) => void;
  onClear: () => void;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-border-subtle bg-surface px-4 py-3">
      {fields.map((field) => (
        <div key={field.name} className="flex flex-col gap-1">
          <label
            htmlFor={`filter-${field.name}`}
            className="font-eyebrow text-[10px] font-bold tracking-[0.1em] uppercase text-ink-muted"
          >
            {field.label}
          </label>
          {field.type === "select" ? (
            <Select
              id={`filter-${field.name}`}
              value={field.value}
              onChange={(event) => onChange(field.name, event.target.value)}
              className="w-40"
            >
              <option value="">All</option>
              {field.options?.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
          ) : field.type === "date" ? (
            <Input
              id={`filter-${field.name}`}
              type="date"
              value={field.value}
              onChange={(event) => onChange(field.name, event.target.value)}
              className="w-40"
            />
          ) : (
            <DebouncedTextFilter field={field} onChange={onChange} />
          )}
        </div>
      ))}
      <Button variant="ghost" size="sm" onClick={onClear}>
        Clear filters
      </Button>
    </div>
  );
}

/**
 * Free-text filters debounce before committing to the URL, so typing "alex"
 * fires one request instead of four — and, more importantly, mints one
 * pagination cursor instead of four.
 *
 * `onChange` is held in a ref so the timer effect does not re-run (and reset
 * the debounce window) when the parent passes a fresh callback identity on
 * every render. Only `draft` changing should restart the clock.
 */
function DebouncedTextFilter({
  field,
  onChange,
}: {
  field: FilterField;
  onChange: (name: string, value: string) => void;
}) {
  const [draft, setDraft] = useState(field.value);

  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  // Re-seed from the URL when it changes underneath us (back/forward, Clear
  // filters), without clobbering what the user is mid-way through typing.
  useEffect(() => setDraft(field.value), [field.value]);

  useEffect(() => {
    if (draft === field.value) return;
    const timer = setTimeout(() => onChangeRef.current(field.name, draft), 300);
    return () => clearTimeout(timer);
  }, [draft, field.value, field.name]);

  return (
    <Input
      id={`filter-${field.name}`}
      type="search"
      value={draft}
      placeholder={field.placeholder}
      onChange={(event) => setDraft(event.target.value)}
      className="w-48"
    />
  );
}
