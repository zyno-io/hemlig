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

A transient failure is an HTTP 429, 502, 503 or 504, or a connection error (reset, refused, socket hang up, fetch `TypeError`). CloudFront returns its own 502 when it cannot reach the origin, and the request never reaches Hemlig. Any other status, and any timeout or abort, is never retried.

Only requests that are safe to repeat are retried: GET, HEAD and OPTIONS, and POST, PUT, PATCH and DELETE that carry an `Idempotency-Key`. The same key is resent on every attempt.

The default is 3 attempts in all. The wait before a retry is random between 0 and the smaller of 2000 ms and 250 ms times 2 to the power of the retry number. A `Retry-After` in seconds replaces that wait when it is 10 or less. A longer one is not waited out: the call throws a `HemligError` with `retryAfterSeconds`.

After the last attempt the call throws what it threw before: the `HemligError` for the last response, or the transport error. Pass `retry.signal` to stop a backoff wait at once; the abort reason is thrown.
