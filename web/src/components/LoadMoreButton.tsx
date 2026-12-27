import { Button } from "./ui/button";

/**
 * `hasNext` MUST be derived from `next_token !== null` — never from
 * `items.length`. The API applies authorization filtering after reading each
 * DynamoDB page, so an empty page carrying a live token is normal and more
 * results follow.
 */
export function LoadMoreButton({
  hasNext,
  isLoading,
  onClick,
}: {
  hasNext: boolean;
  isLoading: boolean;
  onClick: () => void;
}) {
  if (!hasNext) return null;
  return (
    <div className="mt-4 flex justify-center">
      <Button variant="outline" onClick={onClick} disabled={isLoading}>
        {isLoading ? "Loading…" : "Load more"}
      </Button>
    </div>
  );
}
