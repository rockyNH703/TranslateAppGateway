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
