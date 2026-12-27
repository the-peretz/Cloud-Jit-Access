// web/src/api/ApiError.ts
import type { ApiErrorBody } from "./types";

/** The `x-request-id` header every API response carries (src/api/app.py). */
const REQUEST_ID_HEADER = "x-request-id";

/** Structured API failure per the shipped envelope: `{code, message, request_id}`. */
export class ApiError extends Error {
  readonly code: string;
  readonly requestId: string | null;
  readonly status: number;
  /**
   * The RFC 6749 `error` member when the body is an OAuth error envelope
   * (`/oauth/token` answers `{"error": "invalid_grant", ...}` with no `code`).
   * Null for every other response.
   */
  readonly oauthError: string | null;

  constructor(args: {
    code: string;
    message: string;
    requestId: string | null;
    status: number;
    oauthError?: string | null;
  }) {
    super(args.message);
    this.name = "ApiError";
    this.code = args.code;
    this.requestId = args.requestId;
    this.status = args.status;
    this.oauthError = args.oauthError ?? null;
  }

  /**
   * 401 means "go re-authenticate". 403 deliberately does NOT: the token is
   * valid and the caller simply is not an admin (e.g. `/v1/audit`), so bouncing
   * them through sign-in would loop them straight back to the same 403.
   */
  get isAuthError(): boolean {
    return this.status === 401;
  }

  static async fromResponse(response: Response): Promise<ApiError> {
    let body: Partial<ApiErrorBody> = {};
    try {
      const parsed: unknown = await response.json();
      if (parsed && typeof parsed === "object") body = parsed as Partial<ApiErrorBody>;
    } catch {
      // Non-JSON error bodies (gateway HTML, empty 401s) are expected; fall
      // through to the synthetic envelope below.
    }

    // The header is the fallback correlation id. `_CorrelationIdApp` sets it on
    // EVERY response — including ones built by the bare-Exception handler, which
    // bypasses middleware entirely — so it is present even when the body is not
    // the documented envelope. Without this, a gateway HTML 502 or an empty 401
    // gives the operator nothing to join CloudWatch logs on. The body wins when
    // both are present; they are the same value by construction anyway.
    const headerRequestId = response.headers?.get(REQUEST_ID_HEADER) ?? null;

    return new ApiError({
      code: body.code ?? `http_${response.status}`,
      message: body.message ?? `Request failed with status ${response.status}`,
      requestId: body.request_id ?? headerRequestId,
      status: response.status,
      oauthError: typeof (body as { error?: unknown }).error === "string"
        ? (body as { error: string }).error
        : null,
    });
  }
}
