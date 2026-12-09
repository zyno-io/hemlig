import assert from "node:assert/strict";
import test from "node:test";
import { HemligError } from "@zyno-io/hemlig-client";
import { retryAfterMilliseconds } from "./v1beta";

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
  assert.equal(
    retryAfterMilliseconds({ headers: { "retry-after": "5" } }),
    undefined,
  );
  assert.equal(retryAfterMilliseconds(undefined), undefined);
});
