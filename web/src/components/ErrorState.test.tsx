// web/src/components/ErrorState.test.tsx
//
// ErrorState must render ANY failure, including codes it has never heard of.
// Two shipped realities make an exhaustive switch over known codes a bug:
//
//  1. `invalid_response` is minted CLIENT-side (client.ts) and is deliberately
//     absent from the backend's API_ERROR_CODES vocabulary. A switch over known
//     codes renders it as nothing at all.
//  2. Its `status` is a 2xx — it is only reachable after `response.ok` — so any
//     branch on `status >= 500` misses it entirely.
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ErrorState } from "./ErrorState";
import { ApiError } from "../api/ApiError";
import { INVALID_RESPONSE_CODE } from "../api/client";

describe("ErrorState", () => {
  it("renders a shipped API error as an alert with its reference", () => {
    const error = new ApiError({
      code: "not_authorized",
      message: "Administrator privileges are required",
      requestId: "req-abc",
      status: 403,
    });
    render(<ErrorState error={error} />);

    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText("Administrator privileges are required")).toBeInTheDocument();
    expect(screen.getByText(/Reference:\s*req-abc/)).toBeInTheDocument();
  });

  it("renders a client-minted invalid_response carrying a 2xx status", () => {
    // The case an exhaustive code switch drops and a `status >= 500` branch
    // misses. It must still produce a visible, referenced alert.
    const error = new ApiError({
      code: INVALID_RESPONSE_CODE,
      message: "Malformed response from /v1/requests: the response body is not valid JSON",
      requestId: "req-xyz",
      status: 200,
    });
    render(<ErrorState error={error} />);

    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText(/Malformed response from \/v1\/requests/)).toBeInTheDocument();
    expect(screen.getByText(/Reference:\s*req-xyz/)).toBeInTheDocument();
  });

  it("renders a plain Error, omitting the reference line", () => {
    render(<ErrorState error={new Error("Network unreachable")} />);
    expect(screen.getByText("Network unreachable")).toBeInTheDocument();
    expect(screen.queryByText(/Reference:/)).not.toBeInTheDocument();
  });

  it("falls back to generic copy for a non-Error throw", () => {
    render(<ErrorState error={"a bare string"} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/something went wrong/i);
  });

  it("invokes onRetry when offered and clicked", async () => {
    const onRetry = vi.fn();
    render(<ErrorState error={new Error("boom")} onRetry={onRetry} />);
    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("omits the retry control when no handler is given", () => {
    render(<ErrorState error={new Error("boom")} />);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
