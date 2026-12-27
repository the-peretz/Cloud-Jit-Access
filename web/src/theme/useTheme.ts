import { useContext } from "react";
import { ThemeContext, type ThemeContextValue } from "./ThemeProvider";

/**
 * Reads the console theme.
 *
 * Throws outside a ThemeProvider rather than inventing a default: a component
 * silently rendering against the wrong theme is far harder to spot than a
 * component that refuses to render at all.
 */
export function useTheme(): ThemeContextValue {
  const context = useContext(ThemeContext);
  if (context === null) {
    throw new Error("useTheme must be used inside a ThemeProvider");
  }
  return context;
}
