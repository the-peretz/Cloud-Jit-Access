import { createContext, useCallback, useEffect, useMemo, useState } from "react";

export type Theme = "dark" | "light";

/**
 * Dark is the console's default — the mock's `html { color-scheme: dark }`.
 *
 * KEEP IN SYNC WITH index.html. A blocking inline script there reads the same
 * key and applies the same default before first paint, because this provider
 * cannot run early enough: main.tsx awaits loadConfig() before mounting React,
 * so a light-preferring user would otherwise see the dark canvas for the whole
 * config fetch. e2e/flash.spec.ts fails if that stops working.
 */
const DEFAULT_THEME: Theme = "dark";
const STORAGE_KEY = "cloud-access-theme";

export interface ThemeContextValue {
  theme: Theme;
  toggleTheme: () => void;
}

export const ThemeContext = createContext<ThemeContextValue | null>(null);

function isTheme(value: unknown): value is Theme {
  return value === "dark" || value === "light";
}

/**
 * Reads the persisted choice, falling back to the default.
 *
 * Wrapped in try/catch because `localStorage` throws — not returns null — when
 * storage is disabled (Safari private browsing, some enterprise policies).
 * An unreadable preference is not worth crashing the whole console over.
 */
function readStoredTheme(): Theme {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    return isTheme(stored) ? stored : DEFAULT_THEME;
  } catch {
    return DEFAULT_THEME;
  }
}

/**
 * Owns the console's light/dark state.
 *
 * The theme is expressed as a `data-theme` attribute on <html>, which every
 * colour token in index.css keys off. Putting it on the document element (and
 * NOT on a wrapper div this component renders) matters for two reasons:
 *
 *   1. `color-scheme` cascades from there, so native controls, form widgets and
 *      scrollbars repaint to match instead of staying in the default scheme.
 *   2. This provider stays DOM-TRANSPARENT — it adds no element of its own. A
 *      wrapper div would land inside every test's `container` and break honest
 *      assertions like Settings' `expect(container).toBeEmptyDOMElement()` for
 *      a non-admin, which is exactly the "renders nothing" guarantee that page
 *      is supposed to make. A provider should not change what a tree renders.
 */
export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>(readStoredTheme);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // A non-persisted preference still applies for this session; losing the
      // write is not a reason to fail the render.
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((current) => (current === "dark" ? "light" : "dark"));
  }, []);

  const value = useMemo(() => ({ theme, toggleTheme }), [theme, toggleTheme]);

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}
