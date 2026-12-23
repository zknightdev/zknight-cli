/**
 * Errors the SDK throws. API errors carry the gateway's stable `code` (see docs.zknight.run/api-reference/errors), its HTTP
 * status and the request ID to quote to support. Codes are a public contract: added, never renamed within v1.
 */

/** Every error this SDK throws on purpose. */
export class ZKnightError extends Error {
  override name = "ZKnightError";
}

/** The API key is not a ZKnight key, or its checksum is wrong (a typo). Thrown before any request is sent. */
export class InvalidKeyFormatError extends ZKnightError {
  override name = "InvalidKeyFormatError";
  constructor(readonly reason: "format" | "checksum") {
    super(
      reason === "checksum"
        ? "The API key's checksum does not match: it was probably mistyped or cut short. Copy it again from app.zknight.run."
        : "The API key is not a ZKnight key. Keys start with zkn_ and have 49 letters and digits after it.",
    );
  }
}

/**
 * The exposure a request asked for cannot be met. `sent` is false when the model does not offer the level: the request
 * never left this machine. It is true when an answer came back without saying the level was applied. The gateway's own
 * refusal is a `BadRequestError` with the same `code`.
 */
export class ExposureUnavailableError extends ZKnightError {
  override name = "ExposureUnavailableError";
  readonly code = "exposure_unavailable";
  /** The model that was asked for, when the request names one. */
  readonly model: string | null;
  readonly sent: boolean;
  constructor(message: string, details: { model: string | null; sent: boolean }) {
    super(message);
    this.model = details.model;
    this.sent = details.sent;
  }
}

/**
 * The path a request requires is not the one this client uses. Thrown when the client is created or before a request is
 * sent, so `sent` is always false: neither the prompt nor the API key left this machine.
 */
export class PathUnavailableError extends ZKnightError {
  override name = "PathUnavailableError";
  readonly code = "path_unavailable";
  readonly sent = false;
  constructor(message: string, /** The path that was required. */ readonly path: "relay") {
    super(message);
  }
}

export type ErrorBody = { message?: string; type?: string; code?: string; param?: string | null };

/** The gateway answered with an error. Subclasses name the common statuses. */
export class APIError extends ZKnightError {
  override name = "APIError";
  /** The gateway's stable error code, such as `insufficient_credits` or `model_not_found`. */
  readonly code: string | null;
  /** The error type of the API format in use, such as `invalid_request_error`. */
  readonly type: string | null;
  /** The parameter the error is about, when there is one. */
  readonly param: string | null;
  /** The X-Request-Id of the failed request. */
  readonly requestId: string | null;

  constructor(
    /** The HTTP status, or undefined for an error event inside a stream. */
    readonly status: number | undefined,
    readonly error: ErrorBody | undefined,
    message: string | undefined,
    readonly headers: Headers | undefined,
  ) {
    super(message ?? error?.message ?? (status ? `The API answered HTTP ${status}.` : "The API sent an error."));
    this.code = error?.code ?? null;
    this.type = error?.type ?? null;
    this.param = error?.param ?? null;
    this.requestId = headers?.get("x-request-id") ?? null;
  }

  /** Builds the error for a status and a parsed body in either the OpenAI or the Anthropic error format. */
  static from(status: number | undefined, body: unknown, headers: Headers | undefined): APIError {
    const error = errorBodyOf(body);
    const message = error?.message;
    const Class = status === undefined ? APIError : (statusClasses[status] ?? (status >= 500 ? InternalServerError : APIError));
    return new Class(status, error, message, headers);
  }
}

/** Reads `{ error: {...} }` (OpenAI format) and `{ type: "error", error: {...} }` (Anthropic format). */
function errorBodyOf(body: unknown): ErrorBody | undefined {
  if (!body || typeof body !== "object") return undefined;
  const error = (body as { error?: unknown }).error;
  if (!error || typeof error !== "object") return undefined;
  const value = error as Record<string, unknown>;
  const text = (key: string) => (typeof value[key] === "string" ? (value[key] as string) : undefined);
  return { message: text("message"), type: text("type"), code: text("code"), param: text("param") ?? null };
}

/** 400: the request is not valid, such as a parameter ZKnight does not support or a prompt over the context window. */
export class BadRequestError extends APIError {
  override name = "BadRequestError";
}
/** 401: the key is not valid, was revoked or expired; or a credit token was refused. */
export class AuthenticationError extends APIError {
  override name = "AuthenticationError";
}
/** 402: not enough credit, a monthly limit is reached, or the credit tokens sent are worth too little. Not retried. */
export class PaymentRequiredError extends APIError {
  override name = "PaymentRequiredError";
}
/** 403: the key lacks the scope, or may not use this model. */
export class PermissionDeniedError extends APIError {
  override name = "PermissionDeniedError";
}
/** 404: no such model or endpoint. */
export class NotFoundError extends APIError {
  override name = "NotFoundError";
}
/** 409: a request with this Idempotency-Key is still running, or already finished. */
export class ConflictError extends APIError {
  override name = "ConflictError";
}
/** 413: the request body is too large. */
export class RequestTooLargeError extends APIError {
  override name = "RequestTooLargeError";
}
/** 429: too many requests; the SDK waits for Retry-After and tries again before throwing this. */
export class RateLimitError extends APIError {
  override name = "RateLimitError";
}
/** 5xx: a failure on the gateway's side or the model provider's. Retried before it is thrown. */
export class InternalServerError extends APIError {
  override name = "InternalServerError";
}

const statusClasses: Record<number, new (...args: ConstructorParameters<typeof APIError>) => APIError> = {
  400: BadRequestError,
  401: AuthenticationError,
  402: PaymentRequiredError,
  403: PermissionDeniedError,
  404: NotFoundError,
  409: ConflictError,
  413: RequestTooLargeError,
  429: RateLimitError,
};

/** The request did not get an answer: the network, DNS, TLS, or the relay failed. `cause` holds the original error. */
export class APIConnectionError extends ZKnightError {
  override name = "APIConnectionError";
  constructor(message = "Could not reach the ZKnight API.", options?: { cause?: unknown }) {
    super(message, options);
  }
}

/** No answer arrived within the timeout. */
export class APITimeoutError extends APIConnectionError {
  override name = "APITimeoutError";
  constructor(timeoutMs: number) {
    super(`The request timed out after ${timeoutMs} ms.`);
  }
}

/** The caller aborted the request with its AbortSignal. */
export class APIUserAbortError extends ZKnightError {
  override name = "APIUserAbortError";
  constructor() {
    super("The request was aborted.");
  }
}
