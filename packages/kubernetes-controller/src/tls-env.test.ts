import assert from "node:assert/strict";
import test from "node:test";
import { postQuantumModeFromEnvironment } from "@zyno-io/hemlig-client/node";
import { v1BetaControllerConfigFromEnvironment } from "./v1beta";

test("HEMLIG_TLS_POST_QUANTUM defaults to prefer", () => {
  assert.equal(postQuantumModeFromEnvironment(undefined), "prefer");
  assert.equal(postQuantumModeFromEnvironment(""), "prefer");
});

test("HEMLIG_TLS_POST_QUANTUM accepts prefer and require", () => {
  assert.equal(postQuantumModeFromEnvironment("prefer"), "prefer");
  assert.equal(postQuantumModeFromEnvironment("require"), "require");
});

test("HEMLIG_TLS_POST_QUANTUM rejects other values", () => {
  for (const value of ["REQUIRE", "true", "off", " require"]) {
    assert.throws(() => postQuantumModeFromEnvironment(value), /HEMLIG_TLS_POST_QUANTUM/);
  }
});

test("the controller config reads HEMLIG_TLS_POST_QUANTUM", () => {
  const saved = process.env.HEMLIG_TLS_POST_QUANTUM;
  try {
    delete process.env.HEMLIG_TLS_POST_QUANTUM;
    assert.equal(v1BetaControllerConfigFromEnvironment().tlsPostQuantum, "prefer");
    process.env.HEMLIG_TLS_POST_QUANTUM = "require";
    assert.equal(v1BetaControllerConfigFromEnvironment().tlsPostQuantum, "require");
    process.env.HEMLIG_TLS_POST_QUANTUM = "nope";
    assert.throws(() => v1BetaControllerConfigFromEnvironment());
  } finally {
    if (saved === undefined) delete process.env.HEMLIG_TLS_POST_QUANTUM;
    else process.env.HEMLIG_TLS_POST_QUANTUM = saved;
  }
});
