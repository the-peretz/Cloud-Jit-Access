import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";
import { themeInit } from "./vite/themeInit.ts";

// Count the entry and everything it loads synchronously, even if Rollup
// extracts shared code into vendor chunks. Dynamic routes have their own cost.
function initialJsBudget(): Plugin {
  return {
    name: "initial-js-budget",
    writeBundle(_, bundle) {
      const pending = new Set<string>();
      for (const file of Object.values(bundle)) {
        if (file.type === "chunk" && file.isEntry) pending.add(file.fileName);
      }
      if (!pending.size) this.error("Missing JavaScript entry");
      let bytes = 0;
      // Set iteration includes newly added imports and visits shared chunks once.
      for (const name of pending) {
        const chunk = bundle[name];
        if (chunk?.type !== "chunk") this.error(`Missing static chunk ${name}`);
        bytes += Buffer.byteLength(chunk.code);
        for (const dependency of chunk.imports) pending.add(dependency);
      }
      // Measured 379.65 kB after route splitting, down from 548.59 kB.
      const limit = 400_000;
      const summary = `Initial JavaScript: ${bytes} bytes (budget ${limit})`;
      if (bytes > limit) this.error(summary);
      this.info(summary);
    },
  };
}

export default defineConfig({
  // themeInit emits the pre-paint theme bootstrap as an external hashed asset
  // and injects a plain <script src> for it. It cannot be inline in index.html:
  // the edge CSP is `script-src 'self'` with no 'unsafe-inline', so the browser
  // refuses an inline script in production. See vite/themeInit.ts.
  plugins: [react(), tailwindcss(), themeInit(), initialJsBudget()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "./src") } },
  build: {
    outDir: "dist",
    // Hashed filenames are what let us cache assets immutably and only
    // ever bust index.html + config.json on deploy.
    rollupOptions: {
      output: {
        entryFileNames: "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
  server: { port: 5173 },
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    // Pin the timezone: the app renders viewer-locale times from UTC, so any
    // assertion on formatted output is machine-dependent without this.
    env: { TZ: "UTC" },
    exclude: ["e2e/**", "node_modules/**"],
    coverage: { provider: "v8", reporter: ["text", "html"] },
  },
});
