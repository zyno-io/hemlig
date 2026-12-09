import assert from "node:assert/strict";
import test from "node:test";
import { HemligError } from "@zyno-io/hemlig-client";
import { HemligV1BetaController, retryAfterMilliseconds } from "./v1beta";

test("a HemligError's retryAfterSeconds becomes the retry delay in milliseconds", () => {
  assert.equal(
    retryAfterMilliseconds(
      new HemligError(429, "slow down", undefined, undefined, 7),
    ),
    7_000,
  );
  assert.equal(
    retryAfterMilliseconds(
      new HemligError(503, "busy", undefined, undefined, 0),
    ),
    0,
  );
});

test("no delay without a parsed Retry-After or for a non-Hemlig error", () => {
  assert.equal(retryAfterMilliseconds(new HemligError(503, "busy")), undefined);
  assert.equal(retryAfterMilliseconds(new Error("x")), undefined);
  assert.equal(retryAfterMilliseconds(undefined), undefined);
});

test("a Kubernetes ApiException's retry-after header is honored", () => {
  assert.equal(
    retryAfterMilliseconds({ code: 429, headers: { "retry-after": "5" } }),
    5_000,
  );
  assert.equal(
    retryAfterMilliseconds({ headers: { "retry-after": "soon" } }),
    undefined,
  );
  assert.equal(retryAfterMilliseconds({ headers: {} }), undefined);
});

test("the retry delay honors Retry-After but never exceeds reconcileRetryMaxMilliseconds", () => {
  const controller = new HemligV1BetaController({} as never, {} as never, {
    intervalMilliseconds: 1,
    sourceDebounceMilliseconds: 1,
    reconcileRetryMilliseconds: 10,
    reconcileRetryMaxMilliseconds: 1_000,
  });
  const delay = (error: unknown): number =>
    (
      controller as unknown as { nextRetryDelay(error: unknown): number }
    ).nextRetryDelay(error);
  assert.equal(
    delay(new HemligError(429, "slow", undefined, undefined, 3_600)),
    1_000,
  );
  const second = delay(new HemligError(429, "slow", undefined, undefined, 1));
  assert.ok(second === 1_000);
  const plain = delay(new Error("x"));
  assert.ok(plain >= 10 && plain <= 1_000);
});
