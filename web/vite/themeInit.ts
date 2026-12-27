import { createHash } from "node:crypto";
import type { Plugin } from "vite";

/**
 * The bootstrap itself.
 *
 * DELIBERATELY DUPLICATES two facts from src/theme/ThemeProvider.tsx — the
 * storage key and the dark default — and that duplication is the point rather
 * than an oversight. ThemeProvider cannot set the attribute early enough:
 * main.tsx awaits `loadConfig()` before rendering anything, so React does not
 * mount until that fetch resolves. Until then <html> carries no `data-theme`,
 * :root's dark canvas paints, and a user whose preference is light watches a
 * dark screen for a whole network round-trip — not a single frame.
 *
 * `e2e/flash.spec.ts` samples `data-theme` at first paint and fails if this
 * stops applying. Keep the key and the default in sync with ThemeProvider.
 */
const THEME_INIT_SOURCE = `(function () {
  try {
    var stored = window.localStorage.getItem("cloud-access-theme");
    /* Anything unrecognised falls through to the dark default, matching
       ThemeProvider's own validation rather than trusting the stored value. */
    document.documentElement.setAttribute("data-theme", stored === "light" ? "light" : "dark");
  } catch (e) {
    /* localStorage THROWS (not returns null) when storage is disabled — Safari
       private mode, some enterprise policies. Fall back to dark. */
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
`;

/** Short content hash, so an edit to the source above changes the filename. */
function contentHash(source: string): string {
  return createHash("sha256").update(source).digest("hex").slice(0, 8);
}

export function themeInit(): Plugin {
  const fileName = `assets/theme-init-${contentHash(THEME_INIT_SOURCE)}.js`;

  return {
    name: "cloud-access-theme-init",

    generateBundle() {
      // An explicit `fileName` bypasses rollupOptions.output.assetFileNames on
      // purpose: the tag injected below has to know the exact emitted name, and
      // the hash is already computed from the content here.
      this.emitFile({ type: "asset", fileName, source: THEME_INIT_SOURCE });
    },

    transformIndexHtml(_html, ctx) {
      // `generateBundle` never runs under `vite dev`, so referencing the emitted
      // path in serve mode would 404 and the theme would flash locally — the one
      // place the bug would be VISIBLE while production looked fine. Dev has no
      // CSP, so inlining there is correct rather than a compromise.
      const isBuild = ctx.server === undefined;

      return [
        isBuild
          ? {
              tag: "script",
              // No `type="module"`, no `defer`, no `async` — a classic blocking
              // script in <head>, which is what makes it run before first paint.
              attrs: { src: `/${fileName}` },
              injectTo: "head-prepend" as const,
            }
          : {
              tag: "script",
              children: THEME_INIT_SOURCE,
              injectTo: "head-prepend" as const,
            },
      ];
    },
  };
}
