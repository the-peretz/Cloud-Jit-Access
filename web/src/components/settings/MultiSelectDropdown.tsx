// web/src/components/settings/MultiSelectDropdown.tsx
//
// A searchable multi-select: chips for what is chosen, a type-to-filter input,
// and a listbox of what is still choosable. Controlled (`selected` /
// `onChange`) and generic over `{value, label}` options, so the rule dialog's
// Permissions and Groups fields share one implementation.
//
// CHOSEN VALUES ARE CHIPS, AND ONLY CHIPS: an option disappears from the list
// the moment it is picked, so no row is ever "checked but still listed" — the
// list is exactly what can still be added. A selected value that is not among
// `options` (e.g. a saved permission the catalog no longer offers) still gets
// a chip, labelled by its raw value, so the admin can see and remove it; it is
// never silently dropped from `selected`.
//
// ARIA: the input is the combobox (`aria-activedescendant` names the
// highlighted option) and the panel is a listbox. `aria-selected` is therefore
// always false — the listed options are by construction not selected; the
// highlight is conveyed through the active descendant, not through selection.
//
// The panel is absolutely positioned inside a `relative` wrapper, so it floats
// over the following fields instead of growing the dialog, and scrolls inside
// itself past `max-h-48`. It is still part of the dialog card's scrollable
// overflow: when the card is already scrolling, the panel's lower rows can be
// hidden until the card is scrolled — they are never unreachable.
//
// An empty panel says one of three different things: no options exist at all
// (the caller's `emptyText`), the search matches nothing ("No matches"), or
// everything is already a chip ("All options selected"). Only the first is the
// caller's to word; the others are about the control's own state.
import { useEffect, useId, useRef, useState } from "react";
import { cn } from "../../lib/cn";

export interface MultiSelectOption {
  value: string;
  label: string;
  /** Short warning shown next to the label on the chip (e.g. a group that no longer exists). */
  note?: string;
}

export function MultiSelectDropdown({
  options,
  selected,
  onChange,
  placeholder,
  ariaLabel,
  disabled = false,
  emptyText = "No options available",
}: {
  options: MultiSelectOption[];
  selected: string[];
  onChange: (next: string[]) => void;
  placeholder?: string;
  ariaLabel: string;
  disabled?: boolean;
  emptyText?: string;
}) {
  const baseId = useId();
  const listboxId = `${baseId}-listbox`;
  const optionId = (index: number) => `${baseId}-option-${index}`;

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const wrapperRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (!wrapperRef.current?.contains(event.target as Node)) setOpen(false);
    }
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, [open]);

  const byValue = new Map(options.map((o) => [o.value, o]));
  const needle = query.trim().toLowerCase();
  const visible = options.filter(
    (o) => !selected.includes(o.value) && (needle === "" || o.label.toLowerCase().includes(needle)),
  );
  const emptyMessage =
    options.length === 0
      ? emptyText
      : needle !== "" && options.some((o) => !selected.includes(o.value))
        ? "No matches"
        : "All options selected";
  // The option list shrinks as chips are added or the query narrows, so the
  // stored index is clamped at read time rather than re-synced in an effect.
  const active = visible.length === 0 ? -1 : Math.min(activeIndex, visible.length - 1);

  function choose(option: MultiSelectOption) {
    onChange([...selected, option.value]);
    setQuery("");
    setActiveIndex(0);
    inputRef.current?.focus();
  }

  function remove(value: string) {
    onChange(selected.filter((v) => v !== value));
  }

  function move(delta: number) {
    if (!open) {
      setOpen(true);
      setActiveIndex(0);
      return;
    }
    if (visible.length === 0) return;
    setActiveIndex((active + delta + visible.length) % visible.length);
  }

  function onKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        move(1);
        break;
      case "ArrowUp":
        event.preventDefault();
        move(-1);
        break;
      case "Enter":
        if (open && active >= 0) {
          event.preventDefault();
          choose(visible[active]!);
        }
        break;
      case "Escape":
        // Only swallow Escape when it closes the panel; a closed dropdown
        // leaves it to the enclosing dialog's own close handler.
        if (open) {
          event.preventDefault();
          event.stopPropagation();
          setOpen(false);
        }
        break;
      case "Backspace":
        if (query === "" && selected.length > 0) {
          event.preventDefault();
          remove(selected[selected.length - 1]!);
        }
        break;
      case "Tab":
        setOpen(false);
        break;
    }
  }

  return (
    <div ref={wrapperRef} className="relative">
      <div
        onClick={() => {
          if (disabled) return;
          inputRef.current?.focus();
          setOpen(true);
        }}
        className={cn(
          "flex min-h-9 w-full flex-wrap items-center gap-1.5 rounded-lg border-[1.5px] border-border-strong bg-input px-2 py-1 text-sm text-ink focus-within:border-accent",
          disabled && "cursor-not-allowed opacity-50",
        )}
      >
        {selected.map((value) => {
          const option = byValue.get(value);
          const label = option?.label ?? value;
          return (
            <span
              key={value}
              className="inline-flex items-center gap-1 rounded-full border border-border-subtle bg-surface-raised py-0.5 pl-2.5 pr-1 text-xs text-ink"
            >
              <span>{label}</span>
              {option?.note && <span className="text-status-failed">{option.note}</span>}
              <button
                type="button"
                aria-label={`Remove ${label}`}
                disabled={disabled}
                onClick={(e) => {
                  e.stopPropagation();
                  remove(value);
                }}
                className="inline-flex h-4 w-4 items-center justify-center rounded-full text-ink-muted hover:text-ink disabled:pointer-events-none"
              >
                <span aria-hidden="true">×</span>
              </button>
            </span>
          );
        })}
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-label={ariaLabel}
          aria-expanded={open}
          aria-controls={listboxId}
          aria-autocomplete="list"
          aria-activedescendant={open && active >= 0 ? optionId(active) : undefined}
          autoComplete="off"
          placeholder={selected.length === 0 ? placeholder : undefined}
          disabled={disabled}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActiveIndex(0);
            setOpen(true);
          }}
          onKeyDown={onKeyDown}
          className="min-w-[8rem] flex-1 bg-transparent py-0.5 text-sm text-ink outline-none placeholder:text-ink-muted disabled:cursor-not-allowed"
        />
      </div>

      {open && !disabled && (
        <ul
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          aria-multiselectable="true"
          className="absolute left-0 right-0 top-full z-20 mt-1 max-h-48 overflow-y-auto rounded-lg border border-border-subtle bg-surface py-1 shadow-lg"
        >
          {visible.map((option, index) => (
            <li
              key={option.value}
              id={optionId(index)}
              role="option"
              aria-selected={false}
              // Keep focus in the input: a mousedown on the row would blur it.
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setActiveIndex(index)}
              onClick={() => choose(option)}
              className={cn(
                "cursor-pointer px-3 py-1.5 text-sm text-ink",
                index === active && "bg-surface-raised",
              )}
            >
              {option.label}
              {option.note && <span className="ml-2 text-xs text-status-failed">{option.note}</span>}
            </li>
          ))}
          {visible.length === 0 && (
            <li role="presentation" className="px-3 py-1.5 text-xs text-ink-muted">
              {emptyMessage}
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
