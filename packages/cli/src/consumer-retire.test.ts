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
  /** Responses for successive PKI bulk revoke calls; an object with `status` fails that call. */
  pki?: (Record<string, unknown> & { status?: number })[];
  /** Responses for successive PKI certificate list calls; `status` fails that call. Default: none issued. */
  human?: boolean;
  certs?: (Record<string, unknown> & { status?: number })[];
}

async function run(args: string[], options: Options = {}) {
  const requests: TransportRequest[] = [];
  let pkiCalls = 0;
  let certCalls = 0;
  let stdout = "";
  let stderr = "";
  const transport: HemligTransport = {
    async request(request) {
      requests.push(request);
      if (request.method === "GET" && request.url.pathname.endsWith("/certificates")) {
        const next = (options.certs ?? [{ certificates: [] }])[certCalls++]!;
        if (next.status !== undefined) return { status: next.status, headers: {}, body: {} };
        return { status: 200, headers: {}, body: { generatedAt: "now", ...next } };
      }
      if (request.url.pathname.includes("/pki/consumers/")) {
        const next = (options.pki ?? [{ complete: true, revoked: 0, alreadyRevoked: 0 }])[pkiCalls++]!;
        if (next.status !== undefined) return { status: next.status, headers: {}, body: {} };
        return { status: 200, headers: {}, body: { consumerId: "payments-prod", ...next } };
      }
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
    ...(options.human ? { stdoutIsTTY: true } : {}),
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
  assert.match(result.stderr, /2 active API client certificates \(mTLS identities\) are revoked/);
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

const cert = (status = "ISSUED", notAfter = "2999-01-01T00:00:00.000Z") => ({ status, notAfter, serial: "01" });
const certGets = (requests: TransportRequest[]) => requests.filter((r) => r.method === "GET" && r.url.pathname.endsWith("/certificates"));

test("retire without --revoke-issued-certificates reports the still-valid PKI certificate count", async () => {
  const result = await run([...retire, "--yes"], {
    certs: [{ certificates: [cert(), cert("REVOKED"), cert("EXPIRED"), cert("ISSUED", "2000-01-01T00:00:00.000Z")] }],
  });
  assert.equal(result.exitCode, 0, result.stderr);
  const data = JSON.parse(result.stdout).data;
  assert.equal(data.issuedPkiCertificatesStillValid, 1);
  assert.equal(data.issuedPkiCertificatesStillValidAtLeast, undefined);
  const human = await run([...retire, "--yes"], { human: true, certs: [{ certificates: [cert()] }] });
  assert.match(human.stdout, /Issued PKI certificates still valid(?:\x1B\[\d+m)?\s+1 \(not revoked; run `hemlig pki consumer revoke-certificates payments-prod --reason cessationOfOperation`/);
});

test("retire counts still-valid PKI certificates for an already retired consumer too", async () => {
  const result = await run(retire, { current: "RETIRED", certs: [{ certificates: [cert(), cert()] }] });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).data.issuedPkiCertificatesStillValid, 2);
});

test("retire with --revoke-issued-certificates does not count or list certificates", async () => {
  const result = await run([...retire, "--yes", "--revoke-issued-certificates"]);
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(certGets(result.requests).length, 0);
  assert.equal("issuedPkiCertificatesStillValid" in JSON.parse(result.stdout).data, false);
});

test("a failed PKI certificate lookup does not fail the retire", async () => {
  const result = await run([...retire, "--yes"], { certs: [{ status: 403 }] });
  assert.equal(result.exitCode, 0, result.stderr);
  const data = JSON.parse(result.stdout).data;
  assert.equal(data.status, "RETIRED");
  assert.equal("issuedPkiCertificatesStillValid" in data, false);
  assert.equal(data.issuedPkiCertificatesStillValidUnavailable, true);
  const human = await run([...retire, "--yes"], { human: true, certs: [{ status: 403 }] });
  assert.match(human.stdout, /could not be counted/);
});

test("the still-valid PKI certificate count pages at most 3 times and then reports at least N", async () => {
  const page = { certificates: [cert(), cert()], nextCursor: "next" };
  const result = await run([...retire, "--yes"], { certs: [page, page, page, page] });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(certGets(result.requests).length, 3);
  const data = JSON.parse(result.stdout).data;
  assert.equal(data.issuedPkiCertificatesStillValid, 6);
  assert.equal(data.issuedPkiCertificatesStillValidAtLeast, true);
});

test("retire --revoke-issued-certificates subtracts its own earlier revocations from already-revoked", async () => {
  const result = await run([...retire, "--yes", "--revoke-issued-certificates"], {
    pki: [
      { complete: false, revoked: 3, alreadyRevoked: 0 },
      { complete: true, revoked: 2, alreadyRevoked: 3 },
    ],
  });
  assert.equal(result.exitCode, 0, result.stderr);
  const data = JSON.parse(result.stdout).data;
  assert.equal(data.revokedPkiCertificateCount, 5);
  assert.equal(data.alreadyRevokedPkiCertificateCount, 0);
});

const pkiPosts = (requests: TransportRequest[]) => requests.filter((r) => r.method === "POST" && r.url.pathname.includes("/pki/consumers/"));

test("retire --revoke-issued-certificates retires first, then bulk revokes with cessationOfOperation until complete", async () => {
  const result = await run([...retire, "--yes", "--revoke-issued-certificates", "--idempotency-key", "retire-key-1"], {
    pki: [
      { complete: false, revoked: 3, alreadyRevoked: 0 },
      { complete: true, revoked: 2, alreadyRevoked: 1 },
    ],
  });
  assert.equal(result.exitCode, 0, result.stderr);
  const order = result.requests.filter((r) => r.method === "POST").map((r) => r.url.pathname);
  assert.deepEqual(order, [
    "/v1/admin/consumers/payments-prod/retire",
    "/v1/admin/pki/consumers/payments-prod/certificates/revoke",
    "/v1/admin/pki/consumers/payments-prod/certificates/revoke",
  ]);
  const [first, second] = pkiPosts(result.requests);
  assert.deepEqual(first!.body, { reason: "cessationOfOperation" });
  assert.equal(first!.headers?.["idempotency-key"], second!.headers?.["idempotency-key"]);
  const receipt = JSON.parse(result.stdout);
  assert.equal(receipt.data.revokedApiIdentityCount, 2);
  assert.equal(receipt.data.revokedPkiCertificateCount, 5);
});

test("retire --compromised uses keyCompromise and requires --revoke-issued-certificates", async () => {
  const ok = await run([...retire, "--yes", "--revoke-issued-certificates", "--compromised"]);
  assert.equal(ok.exitCode, 0, ok.stderr);
  assert.deepEqual(pkiPosts(ok.requests)[0]!.body, { reason: "keyCompromise" });
  const bad = await run([...retire, "--yes", "--compromised"]);
  assert.equal(bad.exitCode, 2);
  assert.equal(bad.requests.length, 0);
  assert.match(bad.error.message, /--revoke-issued-certificates/);
});

test("retire without the flag never calls the PKI revoke and the review says so", async () => {
  const tty = new FakeTerminal("payments-prod\r");
  const result = await run(retire, { stdin: tty });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(pkiPosts(result.requests).length, 0);
  assert.match(result.stderr, /Issued PKI certificates are NOT revoked/);
});

test("the review announces PKI revocation when the flag is given", async () => {
  const tty = new FakeTerminal("payments-prod\r");
  const result = await run([...retire, "--revoke-issued-certificates"], { stdin: tty });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.match(result.stderr, /issued PKI certificates are also revoked/i);
});

test("a failed PKI step reports the consumer as retired, how to finish, and exits non-zero", async () => {
  const result = await run([...retire, "--yes", "--revoke-issued-certificates"], { pki: [{ status: 403 }] });
  assert.notEqual(result.exitCode, 0);
  assert.equal(result.error.code, "certificate_revocation_failed");
  assert.match(result.error.message, /IS retired/);
  assert.match(result.error.message, /NOT revoked/);
  assert.match(result.error.message, /hemlig pki consumer revoke-certificates payments-prod --reason cessationOfOperation/);
  assert.equal(JSON.parse(result.stdout).data.status, "RETIRED");
});

test("an already retired consumer still revokes issued certificates without a prompt", async () => {
  const result = await run([...retire, "--revoke-issued-certificates"], { current: "RETIRED" });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(pkiPosts(result.requests).length, 1);
});
