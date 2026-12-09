# @zyno-io/hemlig-client

Typed HTTP client and shared contracts for Hemlig consumers.

`HemligClient` retries transient failures (HTTP 429, 502, 503, 504 and connection errors) of requests that are safe to repeat: GET, HEAD and OPTIONS, and the writes the SDK marks replay-safe (the server replays the same `Idempotency-Key` and request). Secret writes are never retried. `requestTimeoutMs` bounds a whole call across its attempts. The default is 3 attempts in all, with full-jitter backoff and `Retry-After` honored up to 10 seconds.

```ts
new HemligClient(origin, transport, { retry: { maxAttempts: 5 } });
new HemligClient(origin, transport, { retry: false }); // no retries
```

See the [typed client reference](https://github.com/zyno-io/hemlig/blob/main/docs/reference/openapi.md#retries).
