// web/src/lib/adminActionError.test.ts
//
// F6: a `request_timeout` is an UNCERTAIN outcome, not a rejection. The action
// may or may not have reached the server, so the policy refetches the rows it
// could have changed and says so, rather than leaving a stale row or replaying.
import { QueryClient } from "@tanstack/react-query";
import { describe, expect, it, vi } from "vitest";

import { actionErrorHint, reconcileOnActionError } from "./adminActionError";

function timeoutError(): Error {
  return Object.assign(new Error("Request to /v1/requests/r-1/approve timed out after 30000 ms."), {
    code: "request_timeout",
    status: 0,
    requestId: null,
  });
}

describe("reconcileOnActionError on request_timeout", () => {
  it("refetches requests and grants, the state an uncertain approve or deny may have changed", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, timeoutError());

    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["requests"] });
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["request"] });
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["grants"] });
  });

  it("does not invalidate the identity query, since a timeout says nothing about admin status", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, timeoutError());

    expect(invalidate).not.toHaveBeenCalledWith({ queryKey: ["me"] });
  });

  it("still invalidates nothing for a transient 503, which is known not to have changed state", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, Object.assign(new Error("busy"), { code: "transient", status: 503 }));

    expect(invalidate).not.toHaveBeenCalled();
  });
});

describe("actionErrorHint on request_timeout", () => {
  it("tells the admin the outcome is unknown and to check status before retrying", () => {
    const hint = actionErrorHint(timeoutError());
    expect(hint).toMatch(/not confirm/i);
    expect(hint).toMatch(/check the current status/i);
  });
});

// The boundary answers a forwarded web request with its own 504 `gateway_timeout`
// at ~26 s, which lands before the browser's 30 s deadline. It is the same
// uncertain outcome as `request_timeout` and gets the same policy.
function gatewayTimeoutError(): Error {
  return Object.assign(new Error("The request took too long to complete"), {
    code: "gateway_timeout",
    status: 504,
    requestId: "req-1",
  });
}

describe("reconcileOnActionError on gateway_timeout (boundary 504)", () => {
  it("refetches requests, request and grants exactly as for request_timeout", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, gatewayTimeoutError());

    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["requests"] });
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["request"] });
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["grants"] });
    expect(invalidate).not.toHaveBeenCalledWith({ queryKey: ["me"] });
  });

  it("treats a bare 504 with no gateway_timeout code the same way", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, Object.assign(new Error("upstream"), { code: "unknown", status: 504 }));

    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["requests"] });
  });

  it("gives the uncertain-outcome hint, not the generic one", () => {
    expect(actionErrorHint(gatewayTimeoutError())).toMatch(/did not confirm/i);
    expect(actionErrorHint(gatewayTimeoutError())).toMatch(/check the current status/i);
  });
});

describe("self_approval (403)", () => {
  const selfApproval = () =>
    Object.assign(new Error("You cannot approve your own request."), {
      code: "self_approval",
      status: 403,
      requestId: "req-1",
    });

  it("adds no hint: it is not a lost-permission 403, and the server message says it all", () => {
    expect(actionErrorHint(selfApproval())).toBeNull();
  });

  it("invalidates nothing, since neither the row nor the identity changed", () => {
    const queryClient = new QueryClient();
    const invalidate = vi.spyOn(queryClient, "invalidateQueries").mockResolvedValue(undefined);

    reconcileOnActionError(queryClient, selfApproval());

    expect(invalidate).not.toHaveBeenCalled();
  });
});
