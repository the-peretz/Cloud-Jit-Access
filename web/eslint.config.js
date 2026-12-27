// web/eslint.config.js — ESLint 9 flat config.
import js from "@eslint/js";
import globals from "globals";
import tseslint from "@typescript-eslint/eslint-plugin";
import tsparser from "@typescript-eslint/parser";
import reactHooks from "eslint-plugin-react-hooks";

// Minimal vitest globals (test/expect API surface used in this repo).
// Not pulling in an extra eslint-plugin-vitest dependency for this alone.
const vitestGlobals = {
  describe: "readonly",
  it: "readonly",
  test: "readonly",
  expect: "readonly",
  beforeEach: "readonly",
  afterEach: "readonly",
  beforeAll: "readonly",
  afterAll: "readonly",
  vi: "readonly",
};

export default [
  {
    ignores: [
      "dist/**",
      "coverage/**",
      "node_modules/**",
      "playwright-report/**",
      "test-results/**",
      "vite.config.js",
      "vite.config.d.ts",
      // Same class as the two above: tsconfig.node.json is a COMPOSITE project
      // and compiles playwright.config.ts, so `tsc -b` emits this .js/.d.ts pair
      // beside the source. They are generated output (and gitignored), so
      // linting them reports errors in code nobody wrote or can fix.
      "playwright.config.js",
      "playwright.config.d.ts",
      "public/mockServiceWorker.js",
    ],
  },
  js.configs.recommended,
  {
    files: ["**/*.ts", "**/*.tsx"],
    languageOptions: {
      parser: tsparser,
      parserOptions: {
        ecmaVersion: "latest",
        sourceType: "module",
        ecmaFeatures: { jsx: true },
      },
      globals: {
        ...globals.browser,
        ...globals.node,
        ...vitestGlobals,
      },
    },
    plugins: {
      "@typescript-eslint": tseslint,
      "react-hooks": reactHooks,
    },
    rules: {
      ...tseslint.configs.recommended.rules,
      // Keep the two Hooks checks used before v7 added React Compiler diagnostics.
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "warn",
      // TypeScript's own compiler already catches undefined identifiers/types
      // (ts(2304) & ts(2552)); no-undef produces false positives on ambient
      // DOM lib types (e.g. RequestInit) that eslint's `globals` list doesn't
      // know about. This mirrors @typescript-eslint's own recommended preset.
      "no-undef": "off",
    },
  },
  {
    // Test fixtures intentionally use constant conditions (e.g. `false && "hidden"`)
    // to exercise cn()'s falsy-value handling; that's the point of the assertion,
    // not a bug.
    files: ["**/*.test.ts", "**/*.test.tsx"],
    rules: {
      "no-constant-binary-expression": "off",
    },
  },
];
