// web/src/lib/money.ts
//
// The one place a dollar amount is formatted for display. Whole dollars: spend
// and thresholds on the sandbox screens are read at a glance, not reconciled.
const USD = new Intl.NumberFormat(undefined, {
  style: "currency",
  currency: "USD",
  maximumFractionDigits: 0,
});

/** `"$136"` for 136.4; an em dash for a value the server has not reported. */
export function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  return USD.format(value);
}
