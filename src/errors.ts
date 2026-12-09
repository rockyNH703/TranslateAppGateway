import type { ErrorCode, ErrorResponse } from "../contract/api.ts";

export class HttpError extends Error {
  readonly status: number;
  readonly code: ErrorCode;
  readonly retryAfter: number | undefined;

  constructor(status: number, code: ErrorCode, message: string, retryAfter?: number) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export function errorBody(code: ErrorCode, message: string, retryAfter?: number): ErrorResponse {
  return { error: { code, message, ...(retryAfter ? { retry_after: retryAfter } : {}) } };
}

export const badRequest = (message: string) => new HttpError(400, "bad_request", message);

/** Marks a failure that came after the provider answered 2xx (unreadable or unexpected body): its work is not refunded. */
export function providerAnswered(error: HttpError): HttpError {
  return Object.assign(error, { providerAnswered: true });
}

/**
 * A log-safe description of a caught error: its name and system code only. Messages are never logged because a library
 * or provider message can quote request content (JSON parse errors quote their input, provider errors echo text).
 */
export function errorTag(error: unknown): string {
  if (!(error instanceof Error)) return typeof error;
  const code = (error as { code?: unknown }).code ?? (error.cause as { code?: unknown } | undefined)?.code;
  return typeof code === "string" && /^[A-Za-z0-9_]{1,40}$/.test(code) ? `${error.name}:${code}` : error.name;
}
