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
  /** Test hook: replaces `Math.random` (a value in [0, 1)) for the backoff jitter. */
  readonly random?: () => number;
}

export interface HemligClientOptions {
  /**
   * Bounded retries of transient failures (HTTP 502, 503, 504, 429 and network
   * errors). Only requests that are safe to repeat are retried: GET, HEAD and
   * OPTIONS, and writes that carry an `Idempotency-Key`. `false` disables retries.
   */
  readonly retry?: RetryOptions | false;
}

const RETRY_STATUSES: ReadonlySet<number> = new Set([429, 502, 503, 504]);
const SAFE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);
const TRANSIENT_NETWORK_CODES: ReadonlySet<string> = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "EPIPE",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "UND_ERR_SOCKET",
]);

/** Parses a `Retry-After` in whole seconds; HTTP-date values are ignored. */
export const parseRetryAfterSeconds = (
  value: string | undefined,
): number | undefined =>
  value !== undefined && /^\d+$/.test(value.trim())
    ? Number(value.trim())
    : undefined;

export const isRepeatSafe = (request: TransportRequest): boolean => {
  if (SAFE_METHODS.has(request.method.toUpperCase())) {
    return true;
  }
  return Object.keys(request.headers ?? {}).some(
    (name) => name.toLowerCase() === "idempotency-key",
  );
};

const errorCode = (error: unknown): string | undefined => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
};

/**
 * True for connection-level failures (reset, refused, socket hang up, fetch
 * `TypeError`). A timeout or abort is never transient: the caller asked for it.
 */
export const isTransientNetworkError = (error: unknown): boolean => {
  if (!(error instanceof Error)) {
    return false;
  }
  if (error.name === "AbortError" || error.name === "TimeoutError") {
    return false;
  }
  const code = errorCode(error);
  if (code === "ETIMEDOUT" || code === "ABORT_ERR") {
    return false;
  }
  if (code !== undefined && TRANSIENT_NETWORK_CODES.has(code)) {
    return true;
  }
  const causeCode = errorCode((error as { cause?: unknown }).cause);
  if (causeCode !== undefined && TRANSIENT_NETWORK_CODES.has(causeCode)) {
    return true;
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

/**
 * The one place both transports go through: sends the request and retries
 * transient failures within the policy. Returns the last response (the caller
 * turns it into a `HemligError`) or rethrows the last transport error.
 */
export const sendWithRetry = async (
  transport: HemligTransport,
  request: TransportRequest,
  retry: RetryOptions | false | undefined,
): Promise<TransportResponse> => {
  if (retry === false) {
    return transport.request(request);
  }
  const maxAttempts = resolveMaxAttempts(retry);
  if (maxAttempts === 1 || !isRepeatSafe(request)) {
    return transport.request(request);
  }
  const signal = retry?.signal;
  const sleep = retry?.sleep ?? defaultSleep;
  const random = retry?.random ?? Math.random;
  const backoff = (retryNumber: number): number =>
    Math.floor(
      random() * Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** retryNumber),
    );
  for (let attempt = 1; ; attempt += 1) {
    signal?.throwIfAborted();
    let response: TransportResponse;
    try {
      response = await transport.request(request);
    } catch (error) {
      if (
        attempt >= maxAttempts ||
        signal?.aborted === true ||
        !isTransientNetworkError(error)
      ) {
        throw error;
      }
      await sleep(backoff(attempt - 1), signal);
      continue;
    }
    if (!RETRY_STATUSES.has(response.status) || attempt >= maxAttempts) {
      return response;
    }
    const retryAfter = parseRetryAfterSeconds(response.headers["retry-after"]);
    if (retryAfter !== undefined && retryAfter > MAX_RETRY_AFTER_SECONDS) {
      return response;
    }
    await sleep(
      retryAfter !== undefined ? retryAfter * 1_000 : backoff(attempt - 1),
      signal,
    );
  }
};
