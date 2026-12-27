import { describe, expect, it } from "vitest";
import { ApiError } from "./ApiError";

describe("ApiError.fromResponse", () => {
  it("carries the RFC 6749 error member of the real /oauth/token envelope", async () => {
    const response = new Response(
      JSON.stringify({ error: "invalid_grant", error_description: "Invalid or expired refresh token" }),
      { status: 400, headers: { "content-type": "application/json" } },
    );

    const error = await ApiError.fromResponse(response);

    expect(error.oauthError).toBe("invalid_grant");
    expect(error.status).toBe(400);
    // The envelope carries no `code`, so the transport falls back to the status.
    expect(error.code).toBe("http_400");
  });

  it("leaves oauthError null for an ordinary API error envelope", async () => {
    const response = new Response(
      JSON.stringify({ code: "not_found", message: "missing", request_id: "r1" }),
      { status: 404, headers: { "content-type": "application/json" } },
    );
    expect((await ApiError.fromResponse(response)).oauthError).toBeNull();
  });
});
