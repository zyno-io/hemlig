import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { type HemligTransport, type TransportRequest } from "@zyno-io/hemlig-client";
import { runCli } from "./index";
import { FakeTerminal } from "./ez-fake";
import type { TerminalInput } from "./tty";

const env = { HEMLIG_ADMIN_URL: "https://admin.example.test", HEMLIG_ADMIN_TOKEN: "test.header.signature" };
const target = ["--consumer-id", "payments-prod"];
const detail = (status: string, count = 2) => ({
  consumerId: "payments-prod",
  environment: "production",
  status,
  subjectUri: "spiffe://hemlig/consumer/payments-prod",
  createdAt: "2026-01-01T00:00:00.000Z",
  activeApiIdentityCount: count,
});
const retired = {
  ...detail("RETIRED", 0),
  retiredAt: "2026-02-01T00:00:00.000Z",
  retiredBy: { type: "admin" },
  retiredReason: "decommissioned",
  revokedApiIdentityCount: 2,
};

interface Options {
  stdin?: TerminalInput;
  openTerminal?: () => Promise<TerminalInput | undefined>;
  current?: string;
  retireStatus?: number;
}

async function run(args: string[], options: Options = {}) {
  const requests: TransportRequest[] = [];
  let stdout = "";
  let stderr = "";
  const transport: HemligTransport = {
    async request(request) {
      requests.push(request);
      if (request.method === "POST")
        return { status: options.retireStatus ?? 200, headers: {}, body: retired };
      if (request.url.pathname === "/v1/admin/consumers")
        return { status: 200, headers: {}, body: { consumers: [], generatedAt: "now" } };
      return { status: 200, headers: {}, body: detail(options.current ?? "ACTIVE") };
    },
  };
  const exitCode = await runCli(["consumer", ...args], {
    env,
    configDir: join(tmpdir(), "hemlig-cli-test-no-config"),
    stdin: options.stdin ?? { isTTY: false, async *[Symbol.asyncIterator]() {} },
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    transport,
    openTerminal: options.openTerminal ?? (async () => undefined),
    confirmArmMs: 0,
  });
  const errLine = stderr.split("\n").filter((l) => l.startsWith("{")).pop();
  return { exitCode, stdout, stderr, requests, error: errLine === undefined ? undefined : JSON.parse(errLine).error };
}

const retire = ["retire", ...target, "--reason", "decommissioned"];
const posts = (requests: TransportRequest[]) => requests.filter((r) => r.method === "POST");

test("retire with the typed consumer ID shows the review and posts the reason with an idempotency key", async () => {
  const tty = new FakeTerminal("payments-prod\r");
  const result = await run([...retire, "--idempotency-key", "retire-key-1"], { stdin: tty });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.match(result.stderr, /2 active API identities are revoked/);
  assert.match(result.stderr, /kept but have no effect/);
  assert.match(result.stderr, /cannot be undone/);
  assert.match(result.stderr, /stays reserved/);
  const [post] = posts(result.requests);
  assert.equal(post!.url.pathname, "/v1/admin/consumers/payments-prod/retire");
  assert.deepEqual(post!.body, { reason: "decommissioned" });
  assert.equal(post!.headers?.["idempotency-key"], "retire-key-1");
  const receipt = JSON.parse(result.stdout);
  assert.equal(receipt.data.status, "RETIRED");
  assert.equal(receipt.data.revokedApiIdentityCount, 2);
  assert.equal(receipt.idempotencyKey, "retire-key-1");
});

test("retire reads the typed ID from the controlling terminal when stdin is piped", async () => {
  const tty = new FakeTerminal("payments-prod\r");
  const result = await run(retire, { openTerminal: async () => tty });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(tty.destroyed, true);
  assert.equal(posts(result.requests).length, 1);
});

test("retire aborts with exit 2 and sends nothing when the typed ID does not match", async () => {
  const result = await run(retire, { stdin: new FakeTerminal("payments-stg\r") });
  assert.equal(result.exitCode, 2);
  assert.equal(result.error.code, "confirmation_declined");
  assert.equal(posts(result.requests).length, 0);
  assert.equal(result.stdout, "");
});

test("retire without a terminal and without --yes exits 2 terminal_required and sends nothing", async () => {
  const result = await run(retire);
  assert.equal(result.exitCode, 2);
  assert.equal(result.error.code, "terminal_required");
  assert.match(result.error.message, /--yes/);
  assert.equal(posts(result.requests).length, 0);
});

test("retire --yes skips the confirmation without a terminal", async () => {
  const result = await run([...retire, "--yes"]);
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(posts(result.requests).length, 1);
  assert.doesNotMatch(result.stderr, /cannot be undone/);
});

test("retiring an already retired consumer needs no confirmation", async () => {
  const result = await run(retire, { current: "RETIRED" });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(posts(result.requests).length, 1);
});

test("retire validates --reason before any request", async () => {
  for (const args of [
    ["retire", ...target, "--yes"],
    ["retire", ...target, "--reason", "   ", "--yes"],
    ["retire", ...target, "--reason", "x".repeat(501), "--yes"],
  ]) {
    const result = await run(args);
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
  }
  const edge = await run(["retire", ...target, "--reason", "x".repeat(500), "--yes"]);
  assert.equal(edge.exitCode, 0);
});

test("retire requires a consumer ID and rejects options of other commands", async () => {
  assert.equal((await run(["retire", "--reason", "r", "--yes"])).exitCode, 2);
  assert.equal((await run([...retire, "--fingerprint", "a".repeat(64)])).exitCode, 2);
  assert.equal((await run(["get", ...target, "--yes"])).exitCode, 2);
  assert.equal((await run(["get", ...target, "--reason", "r"])).exitCode, 2);
});

test("retire maps a retired-consumer conflict to exit 5 as a rejected mutation", async () => {
  const result = await run([...retire, "--yes"], { retireStatus: 409 });
  assert.equal(result.exitCode, 5);
  assert.equal(result.error.outcome, "rejected");
});

test("consumer list --status filters server-side, validated and case-insensitive", async () => {
  const ok = await run(["list", "--environment", "production", "--status", "active, retired,ACTIVE"]);
  assert.equal(ok.exitCode, 0, ok.stderr);
  assert.equal(ok.requests[0]!.url.searchParams.get("status"), "ACTIVE,RETIRED");
  const none = await run(["list", "--environment", "production"]);
  assert.equal(none.requests[0]!.url.searchParams.has("status"), false);
  for (const status of ["bogus", "ACTIVE,", ""]) {
    const bad = await run(["list", "--environment", "production", "--status", status]);
    assert.equal(bad.exitCode, 2, status);
    assert.equal(bad.requests.length, 0);
  }
  assert.equal((await run(["get", ...target, "--status", "ACTIVE"])).exitCode, 2);
});
