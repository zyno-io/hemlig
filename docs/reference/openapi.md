---
title: OpenAPI contract
description: Where to find the machine-readable OpenAPI 3.1 contract for the Hemlig HTTP API and how to use it.
pageType: reference
---

# OpenAPI contract

The HTTP API is described by one OpenAPI 3.1 document in the repository: [`openapi/consumer-secrets.yaml`](https://github.com/zyno-io/hemlig/blob/main/openapi/consumer-secrets.yaml).

The file is MIT-licensed (see [licensing](https://github.com/zyno-io/hemlig/blob/main/LICENSING.md)), so you may generate clients from it.

## What it contains

| Part | Content |
| --- | --- |
| Servers | The administrator API and the delivery API |
| Security schemes | Administrator JWT, consumer mTLS, bootstrap token |
| Paths | Every route, one operation per method |
| Schemas | Request and response bodies and the error envelope |

## Where behavior is explained

The [HTTP API](api/index.md) pages explain what a schema cannot: [idempotency](api/index.md#idempotency), ETags, revocation and audit behavior. Each route appears on exactly one page.

When the document and the handlers disagree, the handlers in `src/handlers/` are authoritative. Open an issue.

## Typed client

[`@zyno-io/hemlig-client`](https://github.com/zyno-io/hemlig/tree/main/packages/client) is the maintained TypeScript client. The CLI, the Kubernetes controller and the Pulumi provider are built on it.

### Retries

`HemligClient` retries transient failures. Pass `{ retry: { maxAttempts: 5 } }` as the third constructor argument to change the limit, or `{ retry: false }` to turn retries off.

```ts
const client = new HemligClient(origin, new NodeHttpsTransport(), { retry: { maxAttempts: 5 } });
```

A transient failure is an HTTP 429, 502, 503 or 504, or a connection error (reset, refused, socket hang up, fetch `TypeError`). CloudFront returns its own 502 when it cannot reach the origin, and the request never reaches Hemlig. Any other status is never retried. A timeout or abort is never retried, including a timeout that undici wraps in a fetch `TypeError`.

GET, HEAD and OPTIONS are always retried. A write is retried only when the SDK marks it replay-safe, and the same `Idempotency-Key` is resent. An `Idempotency-Key` header alone is not enough: the server answers a reused key on secret writes with 409, 412 or 404, which would hide a lost outcome.

These writes are replay-safe, because the server checks the stored key before any precondition and answers a repeat of the same request with the recorded result: consumer enrollment, API identity rotation and consumer retirement, CA create, update, activate, retire and revoke, external CRL upload, issuance grant create, update and delete, certificate issue (admin and consumer) and single certificate revoke.

Never retried: every secret write (create, update, payload, archive, ACL), agent secret writes, agent identity rotation, API identity revoke, bootstrap redemption, bulk certificate revoke (a run cut off by its deadline leaves no record, so a resend starts over and its counts understate the total), and the CA, grant and CRL operations not listed above.

The default is 3 attempts in all. The wait before a retry is random between 0 and the smaller of 2000 ms and 250 ms times 2 to the power of the retry number. A `Retry-After` in seconds replaces that wait when it is 10 or less. A longer one is not waited out: the call throws a `HemligError` with `retryAfterSeconds`.

A transport's own `timeoutMs` (`NodeHttpsTransport`) is per attempt. To bound a whole call, pass `requestTimeoutMs` in the client options: it covers every attempt and wait, aborts the attempt in flight, and no backoff starts that would run past it. `retry.signal` stops a backoff wait at once.

After the last attempt the call throws what it threw before: the `HemligError` for the last response, or the transport error. When the SDK sent the request more than once, `HemligError.attempts` says how many times.
