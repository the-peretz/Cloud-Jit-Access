import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";
import { themeInit } from "./vite/themeInit";

export default defineConfig({
  // themeInit emits the pre-paint theme bootstrap as an external hashed asset
  // and injects a plain <script src> for it. It cannot be inline in index.html:
  // the edge CSP is `script-src 'self'` with no 'unsafe-inline', so the browser
  // refuses an inline script in production. See vite/themeInit.ts.
  plugins: [react(), tailwindcss(), themeInit()],
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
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
