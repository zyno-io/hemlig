import type {
  HemligTransport,
  TransportRequest,
  TransportResponse,
} from "./index";

/** Largest `Retry-After` (seconds) the client waits for; a longer one is surfaced, not waited out. */
export const MAX_RETRY_AFTER_SECONDS = 10;
export const DEFAULT_RETRY_MAX_ATTEMPTS = 3;
const BACKOFF_BASE_MS = 250;
const BACKOFF_CAP_MS = 2_000;

export interface RetryOptions {
  /** Total attempts including the first one. Default 3; 1 disables retries. */
  readonly maxAttempts?: number;
  /** Caller abort signal: an abort stops a backoff wait at once and is rethrown. */
  readonly signal?: AbortSignal;
  /** Test hook: replaces the timer-based wait. Must reject when `signal` aborts. */
  readonly sleep?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
  /** Test hook: replaces `Date.now` (epoch milliseconds) for the deadline arithmetic. */
  readonly now?: () => number;
  /** Test hook: replaces `Math.random` (a value in [0, 1)) for the backoff jitter. */
  readonly random?: () => number;
}

export interface HemligClientOptions {
  /**
   * Bounded retries of transient failures (HTTP 502, 503, 504, 429 and network
   * errors). Only requests that are safe to repeat are retried: GET, HEAD and
   * OPTIONS, and the writes the SDK marks replay-safe (the server replays the
   * same `Idempotency-Key` and request). `false` disables retries.
   */
  readonly retry?: RetryOptions | false;
  /**
   * Overall budget in milliseconds for one client call, across every attempt and
   * backoff wait. When it elapses the in-flight attempt is aborted with a
   * `TimeoutError` and no retry starts. Unset means no overall budget.
   * A transport's own `timeoutMs` (for example `NodeHttpsTransport`) is per attempt.
   */
  readonly requestTimeoutMs?: number;
}

// Plain arrays, not Set/Map: Pulumi serializes this module into the provider, and a
// serialized Set loses its contents. Keep module state to arrays, strings and functions.
const RETRY_STATUSES: readonly number[] = [429, 502, 503, 504];
const SAFE_METHODS: readonly string[] = ["GET", "HEAD", "OPTIONS"];
const TRANSIENT_NETWORK_CODES: readonly string[] = [
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "EPIPE",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "UND_ERR_SOCKET",
];
const TIMEOUT_CODES: readonly string[] = [
  "ETIMEDOUT",
  "ABORT_ERR",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_CONNECT_TIMEOUT",
];
const TIMEOUT_NAMES: readonly string[] = ["AbortError", "TimeoutError"];

/** Parses a `Retry-After` in whole seconds; HTTP-date values are ignored. */
export const parseRetryAfterSeconds = (
  value: string | undefined,
): number | undefined =>
  value !== undefined && /^\d+$/.test(value.trim())
    ? Number(value.trim())
    : undefined;

/**
 * GET, HEAD and OPTIONS are always safe to repeat. A write is repeated only when
 * the call site marked it `replaySafe`: the server replays the same
 * `Idempotency-Key` and request instead of rejecting the reuse. An
 * `Idempotency-Key` header alone proves nothing (secret writes answer a reused
 * key with 409).
 */
export const isRepeatSafe = (
  request: TransportRequest,
  replaySafe: boolean,
): boolean =>
  SAFE_METHODS.includes(request.method.toUpperCase()) ||
  (replaySafe &&
    Object.keys(request.headers ?? {}).some(
      (name) => name.toLowerCase() === "idempotency-key",
    ));

const errorCode = (error: unknown): string | undefined => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
};

const errorName = (error: unknown): string | undefined => {
  const name = (error as { name?: unknown } | null)?.name;
  return typeof name === "string" ? name : undefined;
};

const isTimeoutShape = (error: unknown): boolean => {
  const code = errorCode(error);
  const name = errorName(error);
  return (
    (code !== undefined && TIMEOUT_CODES.includes(code)) ||
    (name !== undefined && TIMEOUT_NAMES.includes(name))
  );
};

/**
 * True for connection-level failures (reset, refused, socket hang up, fetch
 * `TypeError`). A timeout or abort is never transient: the caller asked for it.
 * undici wraps its timeouts as `TypeError("fetch failed")` with the real error
 * in `cause`, so the cause is checked before the `TypeError` fallthrough.
 */
export const isTransientNetworkError = (error: unknown): boolean => {
  if (!(error instanceof Error)) {
    return false;
  }
  const cause = (error as { cause?: unknown }).cause;
  if (isTimeoutShape(error) || isTimeoutShape(cause)) {
    return false;
  }
  for (const candidate of [error, cause]) {
    const code = errorCode(candidate);
    if (code !== undefined && TRANSIENT_NETWORK_CODES.includes(code)) {
      return true;
    }
  }
  return error instanceof TypeError || /socket hang up/i.test(error.message);
};

// Declared with `let` before use so Pulumi's closure serializer, which captures
// the client into the provider, can resolve `timer` inside `onAbort`.
const defaultSleep = (
  milliseconds: number,
  signal?: AbortSignal,
): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, milliseconds);
    signal?.addEventListener("abort", onAbort, { once: true });
  });

export const resolveMaxAttempts = (options: RetryOptions | undefined): number => {
  const value = options?.maxAttempts ?? DEFAULT_RETRY_MAX_ATTEMPTS;
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError("retry.maxAttempts must be an integer of at least 1.");
  }
  return value;
};

/** How many attempts were sent, set on the error thrown (or response returned) once it is above one. */
export const attemptsOf = (value: unknown): number => {
  const attempts = (value as { attempts?: unknown } | null)?.attempts;
  return typeof attempts === "number" ? attempts : 1;
};

const withAttempts = (error: unknown, attempts: number): unknown => {
  if (attempts > 1 && typeof error === "object" && error !== null) {
    try {
      Object.defineProperty(error, "attempts", {
        value: attempts,
        enumerable: false,
        configurable: true,
      });
    } catch {
      // A frozen error keeps its shape; the attempt count is advisory.
    }
  }
  return error;
};

export interface SendOptions {
  /** True when the server replays the same key and request for this write. */
  readonly replaySafe?: boolean;
  /** Overall budget across attempts; aborts the in-flight attempt when it elapses. */
  readonly requestTimeoutMs?: number;
}

/**
 * The one place both transports go through: sends the request and retries
 * transient failures within the policy. Returns the last response (the caller
 * turns it into a `HemligError`) or rethrows the last transport error.
 */
export const sendWithRetry = async (
  transport: HemligTransport,
  request: TransportRequest,
  retry: RetryOptions | false | undefined,
  options: SendOptions = {},
): Promise<TransportResponse> => {
  const now = (retry === false ? undefined : retry?.now) ?? Date.now;
  const callerSignal = retry === false ? undefined : retry?.signal;
  const deadlineAt =
    options.requestTimeoutMs === undefined
      ? undefined
      : now() + options.requestTimeoutMs;
  const signal =
    options.requestTimeoutMs === undefined
      ? callerSignal
      : callerSignal === undefined
        ? AbortSignal.timeout(options.requestTimeoutMs)
        : AbortSignal.any([
            callerSignal,
            AbortSignal.timeout(options.requestTimeoutMs),
          ]);
  const send = (): Promise<TransportResponse> =>
    transport.request(signal === undefined ? request : { ...request, signal });
  if (retry === false) {
    return send();
  }
  const maxAttempts = resolveMaxAttempts(retry);
  if (maxAttempts === 1 || !isRepeatSafe(request, options.replaySafe === true)) {
    return send();
  }
  const sleep = retry?.sleep ?? defaultSleep;
  const random = retry?.random ?? Math.random;
  const backoff = (retryNumber: number): number =>
    Math.floor(
      random() * Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** retryNumber),
    );
  /** False when the wait would run past the overall budget: surface the last result instead. */
  const fits = (delayMs: number): boolean =>
    deadlineAt === undefined || now() + delayMs < deadlineAt;
  for (let attempt = 1; ; attempt += 1) {
    signal?.throwIfAborted();
    let response: TransportResponse;
    try {
      response = await send();
    } catch (error) {
      if (
        attempt >= maxAttempts ||
        signal?.aborted === true ||
        !isTransientNetworkError(error)
      ) {
        throw withAttempts(error, attempt);
      }
      const delay = backoff(attempt - 1);
      if (!fits(delay)) {
        throw withAttempts(error, attempt);
      }
      await sleep(delay, signal);
      continue;
    }
    if (!RETRY_STATUSES.includes(response.status) || attempt >= maxAttempts) {
      return attempt > 1 ? { ...response, attempts: attempt } : response;
    }
    const retryAfter = parseRetryAfterSeconds(response.headers["retry-after"]);
    if (retryAfter !== undefined && retryAfter > MAX_RETRY_AFTER_SECONDS) {
      return attempt > 1 ? { ...response, attempts: attempt } : response;
    }
    const delay = retryAfter !== undefined ? retryAfter * 1_000 : backoff(attempt - 1);
    if (!fits(delay)) {
      return attempt > 1 ? { ...response, attempts: attempt } : response;
    }
    await sleep(delay, signal);
  }
};
