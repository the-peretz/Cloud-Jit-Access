// web/src/lib/accountSearch.ts
//
// ONE search rule for every account picker in the console. The Slack picker
// filters name-and-id server-side (`dynamo.get_accounts_by_provider`), so the
// web pickers matching on anything narrower would read as a different product.
// Lifted out of NewRequestDialog when the Settings and Workflows pickers
// needed the same behavior -- three private copies would drift.

/**
 * The common shape across the three call sites. `NewRequestDialog` passes the
 * full `Account` (which has `account_name`); the Settings and Workflows
 * pickers pass `{account_id, label}`, where `label` already embeds the name.
 * Matching both fields means one helper serves all of them.
 */
export interface AccountSearchable {
  account_id: string;
  account_name?: string | null;
  label?: string | null;
}

/** Case-insensitive substring match on the account's name/label OR its id. */
export function matchesAccountSearch(account: AccountSearchable, needle: string): boolean {
  const q = needle.trim().toLowerCase();
  if (!q) return true;
  return (
    (account.account_name ?? "").toLowerCase().includes(q) ||
    (account.label ?? "").toLowerCase().includes(q) ||
    account.account_id.toLowerCase().includes(q)
  );
}

/**
 * The options a filtered picker should RENDER: everything matching the search,
 * PLUS anything already selected that the search would have excluded.
 *
 * The union is not cosmetic. A controlled `<select multiple>` derives its next
 * value from the DOM's selected options, so an option that stops being
 * rendered stops being selected -- searching "security", picking two accounts,
 * then retyping would silently discard the earlier picks. Keeping selected
 * options present makes the search non-destructive.
 *
 * Original ordering is preserved (selections are not floated to the top) so
 * the list does not reshuffle under the user as they type.
 */
export function visibleAccountOptions<T extends AccountSearchable>(
  accounts: readonly T[],
  needle: string,
  selected: readonly string[],
): T[] {
  const selectedIds = new Set(selected);
  return accounts.filter(
    (account) => matchesAccountSearch(account, needle) || selectedIds.has(account.account_id),
  );
}
