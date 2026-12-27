// web/src/mocks/server.ts
import { setupServer } from "msw/node";
import { handlers } from "./handlers";

/**
 * The node-side MSW server shared by component and integration tests. Install a
 * per-test override with `server.use(...)`; `server.resetHandlers()` in an
 * `afterEach` restores these defaults.
 */
export const server = setupServer(...handlers);
