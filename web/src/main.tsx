import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { loadConfig } from "./config/runtime";
import App from "./App";
import "./index.css";

/**
 * Boot order matters: config must be resolved BEFORE the OIDC UserManager is
 * constructed (it needs authority + clientId), and before any API call is made.
 * So the app renders nothing until config resolves.
 */
async function boot() {
  const root = createRoot(document.getElementById("root")!);
  try {
    const config = await loadConfig();
    root.render(
      <StrictMode>
        <App config={config} />
      </StrictMode>,
    );
  } catch (error) {
    root.render(
      <div role="alert" style={{ padding: "2rem", fontFamily: "system-ui" }}>
        <h1>Cannot start</h1>
        <p>Runtime configuration failed to load. {(error as Error).message}</p>
      </div>,
    );
  }
}

void boot();
