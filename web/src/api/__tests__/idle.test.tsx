// The idle cap follows the user, not the traffic: a page that polls on its own
// still goes idle, and someone using the console stays signed in.

import { act, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiProvider, useApi } from "../ApiProvider";
import type { ApiClient } from "../client";
import { AuthProvider } from "../../auth/AuthProvider";
import { useAuth, type AuthContextValue } from "../../auth/useAuth";
import { readSession, saveSession } from "../../auth/sessionStore";
import type { AppConfig } from "../../config/runtime";
import type { FormTransport } from "../../auth/oauthClient";

const CONFIG: AppConfig = {
  apiBaseUrl: "https://api.test",
  oauth: { clientId: "spa-console" },
  environment: "test",
  allowTestTokenInjection: false,
};

const MINUTE = 60_000;

beforeEach(() => {
  const store = new Map<string, string>();
  Object.defineProperty(window, "localStorage", {
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    },
    configurable: true,
    writable: true,
  });
  vi.useFakeTimers();
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { headers: { "content-type": "application/json" } })));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function signedInTab() {
  saveSession("rt-1");
  const tab: { auth?: AuthContextValue; api?: ApiClient } = {};
  const transport = {
    postForm: vi.fn(async () => ({
      access_token: "access", refresh_token: "rt-2", token_type: "Bearer", expires_in: 12 * 60 * 60,
    })),
  } as unknown as FormTransport;
  function Capture() {
    tab.auth = useAuth();
    tab.api = useApi();
    return null;
  }
  render(
    <AuthProvider config={CONFIG} transport={transport}>
      <ApiProvider config={CONFIG}>
        <Capture />
      </ApiProvider>
    </AuthProvider>,
  );
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  expect(tab.auth?.status).toBe("authenticated");
  return tab;
}

/** `minutes` of a page refetching once a minute, with `eachMinute` standing in for the user. */
async function poll(tab: Awaited<ReturnType<typeof signedInTab>>, minutes: number, eachMinute?: () => void) {
  for (let i = 0; i < minutes; i += 1) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(MINUTE);
      eachMinute?.();
      await tab.api!.getMe().catch(() => undefined);
    });
  }
}

describe("the session idle cap", () => {
  it("ends a session that only polls for an hour", async () => {
    const tab = await signedInTab();

    await poll(tab, 61);

    expect(readSession()).toBeNull();
    expect(tab.auth?.status).toBe("unauthenticated");
    expect(tab.auth?.accessToken).toBeNull();
  });

  it.each(["pointerdown", "pointermove", "keydown", "wheel", "popstate"])(
    "keeps a session alive while there is %s activity",
    async (type) => {
      const tab = await signedInTab();

      await poll(tab, 150, () => window.dispatchEvent(new Event(type)));

      expect(readSession()).not.toBeNull();
      expect(tab.auth?.status).toBe("authenticated");
    },
  );

  it("does not revive a session that has already run out", async () => {
    const tab = await signedInTab();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(61 * MINUTE);
    });

    window.dispatchEvent(new Event("keydown"));

    expect(readSession()).toBeNull();
    expect(tab.auth).toBeDefined();
  });
});
