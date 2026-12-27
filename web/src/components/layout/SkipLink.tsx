/**
 * The first focusable element in the document, so a keyboard user's very first
 * Tab offers a jump past the nav. Visually hidden until focused.
 */
export function SkipLink() {
  return (
    <a
      href="#main-content"
      className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2 focus:text-sm focus:shadow"
    >
      Skip to main content
    </a>
  );
}
