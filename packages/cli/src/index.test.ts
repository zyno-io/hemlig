import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  type HemligTransport,
  type TransportRequest,
} from "@zyno-io/hemlig-client";
import { runCli } from "./index";

const token = "test.header.signature";
const control = {
  secretId: "payments/stripe/api-key",
  secretUid: "sec-original",
  environment: "production",
  controlVersionId: "ctl-next",
  state: "ACTIVE",
  metadata: { description: "Existing" },
  acl: [{ consumerId: "prod-east", permissions: ["read"] }],
};
const env = {
  HEMLIG_ADMIN_URL: "https://admin.example.test",
  HEMLIG_ENVIRONMENT: "production",
  HEMLIG_ADMIN_TOKEN: token,
};
const target = ["--secret-id", control.secretId];

async function execute(
  args: string[],
  options: {
    input?: string;
    env?: NodeJS.ProcessEnv;
    status?: number;
    body?: unknown;
    transport?: HemligTransport;
    isTTY?: boolean;
  } = {},
) {
  const requests: TransportRequest[] = [];
  let stdout = "";
  let stderr = "";
  const input = options.input ?? "";
  const stream = {
    isTTY: options.isTTY,
    async *[Symbol.asyncIterator]() {
      yield Buffer.from(input);
    },
  };
  const transport = options.transport ?? {
    async request(request: TransportRequest) {
      requests.push(request);
      return {
        status: options.status ?? 200,
        headers: {},
        body: options.body ?? control,
      };
    },
  };
  const exitCode = await runCli(args, {
    env: options.env ?? env,
    // Never read a developer's real cached login during tests.
    configDir: join(tmpdir(), "hemlig-cli-test-no-config"),
    stdin: stream,
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    transport,
    retry: false,
  });
  return { exitCode, stdout, stderr, requests };
}

test("create refuses a secret ID ending in a reserved API sub-route", async () => {
  for (const id of [
    "team/payload",
    "team/revisions",
    "team/archive",
    "team/control",
    "team/metadata",
    "tree",
    "new",
    "browse",
    "browse/x-y",
    "archived/sec-abc",
  ]) {
    const result = await execute(
      ["secret", "create", "--secret-id", id, "--environment", "production", "--input", "-"],
      { input: JSON.stringify({ metadata: {}, acl: [] }) },
    );
    assert.notEqual(result.exitCode, 0);
    assert.equal(result.requests.length, 0);
  }
  const bare = await execute(
    ["secret", "create", "--secret-id", "payload", "--environment", "production", "--input", "-"],
    { input: JSON.stringify({ metadata: {}, acl: [] }) },
  );
  assert.equal(bare.exitCode, 0);
});

test("create uses typed administrator contract and returns a minted operation key", async () => {
  const input = { metadata: {}, acl: [] };
  const result = await execute(
    ["secret", "create", ...target, "--input", "-"],
    { input: JSON.stringify(input) },
  );
  assert.equal(result.exitCode, 0);
  assert.equal(result.stderr, "");
  const receipt = JSON.parse(result.stdout);
  assert.match(receipt.idempotencyKey, /^[a-f0-9-]{36}$/);
  assert.equal(receipt.etag, "ctl-next");
  assert.equal(receipt.data.secretUid, "sec-original");
  assert.equal(result.requests.length, 1);
  const request = result.requests[0]!;
  assert.equal(request.method, "POST");
  assert.equal(request.url.pathname, "/v1/admin/secrets");
  assert.deepEqual(request.body, {
    ...input,
    environment: "production",
    secretId: control.secretId,
  });
  assert.equal(request.headers?.authorization, `Bearer ${token}`);
  assert.equal(request.headers?.["idempotency-key"], receipt.idempotencyKey);
  assert.equal(request.headers?.["if-match"], undefined);
});

for (const input of [
  { metadata: { tags: { owner: "payments" } } },
  { acl: [] },
]) {
  test(`update preserves omitted fields for ${Object.keys(input)[0]}-only writes`, async () => {
    const result = await execute(
      [
        "secret",
        "update",
        ...target,
        "--input",
        "-",
        "--if-match",
        '"ctl-existing"',
        "--idempotency-key",
        "operation-stable",
      ],
      { input: JSON.stringify(input) },
    );
    assert.equal(result.exitCode, 0);
    assert.equal(result.requests.length, 1);
    const request = result.requests[0]!;
    assert.equal(request.method, "PUT");
    assert.equal(
      request.url.pathname,
      "/v1/admin/secrets/payments%2Fstripe%2Fapi-key",
    );
    assert.equal(request.url.searchParams.get("environment"), "production");
    assert.deepEqual(request.body, input);
    assert.equal(request.headers?.["if-match"], '"ctl-existing"');
    assert.equal(request.headers?.["idempotency-key"], "operation-stable");
  });
}

test("payload write wraps raw entries and does not print payload material", async () => {
  const payload = {
    password: { encoding: "utf8", value: "PAYLOAD_SENTINEL" },
    binary: { encoding: "base64", value: "AP8=" },
  };
  const result = await execute(
    [
      "secret",
      "write-payload",
      ...target,
      "--input",
      "-",
      "--if-match",
      "ctl-old",
    ],
    { input: JSON.stringify(payload) },
  );
  assert.equal(result.exitCode, 0);
  assert.equal(
    result.requests[0]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key/payload",
  );
  assert.deepEqual(result.requests[0]?.body, { payload });
  assert.equal(result.requests[0]?.headers?.["if-match"], '"ctl-old"');
  assert.ok(!result.stdout.includes("PAYLOAD_SENTINEL"));
  assert.ok(!result.stderr.includes("PAYLOAD_SENTINEL"));
});

test("current performs exactly one metadata read then a guarded write, never a payload read", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(
    ["secret", "archive", ...target, "--if-match", "current"],
    {
      transport: {
        async request(request) {
          requests.push(request);
          return {
            status: 200,
            headers: {},
            body: {
              ...control,
              controlVersionId:
                request.method === "GET" ? "ctl-current" : "ctl-archived",
              state: request.method === "GET" ? "ACTIVE" : "ARCHIVED",
            },
          };
        },
      },
    },
  );
  assert.equal(result.exitCode, 0);
  assert.equal(requests.length, 2);
  assert.equal(requests[0]?.method, "GET");
  assert.equal(
    requests[0]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key",
  );
  assert.equal(requests[1]?.method, "POST");
  assert.equal(
    requests[1]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key/archive",
  );
  assert.equal(requests[1]?.headers?.["if-match"], '"ctl-current"');
  assert.equal(requests[1]?.body, undefined);
  const receipt = JSON.parse(result.stdout);
  assert.equal(receipt.ifMatch, "ctl-current");
  assert.equal(receipt.data.secretUid, "sec-original");
});

test("archived reads address old immutable UID even after public ID reuse", async () => {
  const result = await execute(
    ["secret", "read", "--secret-uid", "sec-original"],
    { body: { ...control, state: "ARCHIVED" } },
  );
  assert.equal(result.exitCode, 0);
  assert.equal(result.requests.length, 1);
  assert.equal(
    result.requests[0]?.url.pathname,
    "/v1/admin/archived-secrets/sec-original",
  );
  assert.equal(result.requests[0]?.headers?.["idempotency-key"], undefined);
  assert.equal(JSON.parse(result.stdout).data.state, "ARCHIVED");
});

test("metadata and payload reads are distinct explicit commands", async () => {
  const metadata = await execute(["secret", "read", ...target]);
  assert.equal(metadata.exitCode, 0);
  assert.equal(
    metadata.requests[0]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key",
  );
  const payload = await execute(["secret", "read-payload", ...target], {
    body: {
      secretId: control.secretId,
      controlVersionId: "ctl-next",
      payloadVersionId: "pay-current",
      payload: { value: { encoding: "utf8", value: "REQUESTED_VALUE" } },
    },
  });
  assert.equal(payload.exitCode, 0);
  assert.equal(
    payload.requests[0]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key/payload",
  );
  assert.equal(
    JSON.parse(payload.stdout).data.payload.value.value,
    "REQUESTED_VALUE",
  );
  assert.equal(payload.stderr, "");
});

for (const [status, exitCode] of [
  [400, 2],
  [401, 3],
  [403, 3],
  [404, 4],
  [409, 5],
  [412, 6],
  [429, 7],
  [500, 7],
  [503, 7],
]) {
  test(`HTTP ${status} has stable exit ${exitCode} and never leaks remote error details`, async () => {
    const result = await execute(
      [
        "secret",
        "archive",
        ...target,
        "--if-match",
        "ctl-old",
        "--idempotency-key",
        "durable-operation",
      ],
      {
        status,
        body: {
          error: {
            message: "SECRET_TOKEN_PAYLOAD_SENTINEL",
            code: "SECRET_TOKEN_PAYLOAD_SENTINEL",
          },
        },
      },
    );
    assert.equal(result.exitCode, exitCode);
    assert.equal(result.stdout, "");
    assert.equal(result.requests.length, 1);
    assert.ok(!result.stderr.includes("SENTINEL"));
    const error = JSON.parse(result.stderr);
    assert.equal(error.error.status, status);
    assert.equal(error.idempotencyKey, "durable-operation");
    assert.equal(error.ifMatch, "ctl-old");
    assert.equal(error.error.outcome, exitCode === 7 ? "unknown" : "rejected");
  });
}

test("concurrent update returns 412 without refetching, minting a replacement key, or retrying", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(
    [
      "secret",
      "archive",
      ...target,
      "--if-match",
      "current",
      "--idempotency-key",
      "durable-operation",
    ],
    {
      transport: {
        async request(request) {
          requests.push(request);
          return request.method === "GET"
            ? { status: 200, headers: {}, body: control }
            : { status: 412, headers: {}, body: {} };
        },
      },
    },
  );
  assert.equal(result.exitCode, 6);
  assert.equal(requests.length, 2);
  assert.equal(JSON.parse(result.stderr).ifMatch, "ctl-next");
  assert.equal(JSON.parse(result.stderr).idempotencyKey, "durable-operation");
});

test("lost response retains operation key and reports unknown outcome with no retry", async () => {
  let calls = 0;
  const result = await execute(
    ["secret", "archive", ...target, "--if-match", "ctl-old"],
    {
      transport: {
        async request() {
          calls++;
          throw new TypeError("NETWORK_TOKEN_SENTINEL");
        },
      },
    },
  );
  assert.equal(calls, 1);
  assert.equal(result.exitCode, 8);
  assert.equal(result.stdout, "");
  assert.ok(!result.stderr.includes("SENTINEL"));
  const error = JSON.parse(result.stderr);
  assert.equal(error.error.outcome, "unknown");
  assert.match(error.idempotencyKey, /^[a-f0-9-]{36}$/);
});

const revokeArgs = [
  "pki",
  "ca",
  "retire",
  "ca-11111111-2222-3333-4444-555555555555",
  "--idempotency-key",
  "durable-operation",
];
const revoked = { caId: "ca-11111111-2222-3333-4444-555555555555", status: "RETIRED" };

async function executeWithRetry(
  args: string[],
  answers: Array<{ status: number; body?: unknown }>,
) {
  const requests: TransportRequest[] = [];
  const sleeps: number[] = [];
  let stdout = "";
  let stderr = "";
  const exitCode = await runCli(args, {
    env,
    configDir: join(tmpdir(), "hemlig-cli-test-no-config"),
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    transport: {
      async request(request: TransportRequest) {
        requests.push(request);
        const answer = answers[Math.min(requests.length, answers.length) - 1]!;
        return { status: answer.status, headers: {}, body: answer.body };
      },
    },
    retry: {
      random: () => 0,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    },
  });
  return { exitCode, stdout, stderr, requests, sleeps };
}

test("a replay-safe PKI mutation inherits SDK retries and resends the same idempotency key", async () => {
  const result = await executeWithRetry(revokeArgs, [
    { status: 502 },
    { status: 503 },
    { status: 200, body: revoked },
  ]);
  assert.equal(result.exitCode, 0, result.stderr);
  assert.deepEqual(
    result.requests.map((request) => request.headers?.["idempotency-key"]),
    ["durable-operation", "durable-operation", "durable-operation"],
  );
  assert.equal(result.sleeps.length, 2);
});

test("a secret write is sent once: a 504 stays a single attempt with the key retained", async () => {
  const result = await executeWithRetry(
    ["secret", "archive", ...target, "--if-match", "ctl-old", "--idempotency-key", "durable-operation"],
    [{ status: 504 }, { status: 412 }],
  );
  assert.equal(result.exitCode, 7);
  assert.equal(result.requests.length, 1);
  const error = JSON.parse(result.stderr);
  assert.equal(error.error.status, 504);
  assert.equal(error.error.outcome, "unknown");
  assert.equal(error.idempotencyKey, "durable-operation");
  assert.match(error.error.message, /no retry was made/);
});

test("a 4xx after a retried mutation is reported as an unknown outcome, exit 7", async () => {
  const result = await executeWithRetry(revokeArgs, [
    { status: 504 },
    { status: 409, body: { error: { code: "conflict", message: "m" } } },
  ]);
  assert.equal(result.exitCode, 7);
  assert.equal(result.requests.length, 2);
  const error = JSON.parse(result.stderr);
  assert.equal(error.error.status, 409);
  assert.equal(error.error.outcome, "unknown");
  assert.equal(error.idempotencyKey, "durable-operation");
  assert.match(error.error.message, /sent the request 2 times/);
});

test("a retried pre-flight read that ends in a 4xx keeps its exit code and sends no mutation", async () => {
  for (const [status, exitCode] of [
    [404, 4],
    [403, 3],
  ] as const) {
    const result = await executeWithRetry(
      ["secret", "archive", ...target, "--if-match", "current", "--idempotency-key", "durable-operation"],
      [{ status: 502 }, { status }],
    );
    assert.equal(result.exitCode, exitCode, String(status));
    assert.equal(result.requests.length, 2);
    assert.ok(result.requests.every((request) => request.method === "GET"));
    const error = JSON.parse(result.stderr);
    assert.equal(error.error.status, status);
    assert.equal(error.error.outcome, "not_sent");
    assert.doesNotMatch(error.error.message, /mutation may already/);
  }
});

test("a read retried to the end reports the attempts, not 'no retry was made' or an idempotency key it lacks", async () => {
  const result = await executeWithRetry(
    ["secret", "read", ...target],
    [{ status: 502 }],
  );
  assert.equal(result.exitCode, 7);
  assert.equal(result.requests.length, 3);
  const error = JSON.parse(result.stderr);
  assert.match(error.error.message, /after 3 attempts/);
  assert.doesNotMatch(error.error.message, /no retry was made|idempotency key/i);
});

test("after the last attempt the failure keeps the key and reports an unknown outcome", async () => {
  const result = await executeWithRetry(revokeArgs, [{ status: 502 }]);
  assert.equal(result.exitCode, 7);
  assert.equal(result.requests.length, 3);
  const error = JSON.parse(result.stderr);
  assert.equal(error.error.outcome, "unknown");
  assert.equal(error.idempotencyKey, "durable-operation");
  assert.match(error.error.message, /rerun with the same idempotency key/);
});

test("failed current-version read never sends mutation and retains the chosen key", async () => {
  const result = await execute(
    ["secret", "archive", ...target, "--if-match", "current"],
    { status: 404 },
  );
  assert.equal(result.exitCode, 4);
  assert.equal(result.requests.length, 1);
  assert.equal(result.requests[0]?.method, "GET");
  assert.equal(JSON.parse(result.stderr).error.outcome, "not_sent");
});

for (const args of [
  ["secret", "archive", ...target],
  ["secret", "archive", ...target, "--if-match", "*"],
  ["secret", "archive", ...target, "--if-match", 'W/"ctl-old"'],
  ["secret", "archive", ...target, "--if-match", "ctl-old\r\nINJECTED"],
  [
    "secret",
    "archive",
    ...target,
    "--if-match",
    "ctl-old",
    "--idempotency-key",
    "short",
  ],
  [
    "secret",
    "archive",
    ...target,
    "--if-match",
    "ctl-old",
    "--idempotency-key",
    "operation\r\nINJECTED",
  ],
  ["secret", "read", ...target, "--secret-uid", "sec-original"],
  ["secret", "read-payload", "--secret-uid", "sec-original"],
  [
    "secret",
    "read",
    ...target,
    "--environment",
    "production",
    "--environment",
    "staging",
  ],
  ["secret", "read", ...target, "--admin-url", "http://remote.example.test"],
  [
    "secret",
    "read",
    ...target,
    "--admin-url",
    "https://TOKEN_SENTINEL@admin.example.test",
  ],
  [
    "secret",
    "read",
    ...target,
    "--admin-url",
    "https://admin.example.test/base",
  ],
  ["secret", "read", ...target, "--input", "-"],
  ["secret", "read", ...target, "--token", "TOKEN_SENTINEL"],
  ["secret", "read", ...target, "--timeout-ms", "Infinity"],
  ["secret", "read", ...target, "--secret-id", "../bad"],
]) {
  test(`unsafe/unsupported arguments rejected before HTTP: ${args.slice(0, 2).join(" ")} case ${JSON.stringify(args).length}`, async () => {
    const result = await execute(args);
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
    assert.equal(result.stdout, "");
    assert.ok(!result.stderr.includes("TOKEN_SENTINEL"));
  });
}

for (const input of [
  "{PAYLOAD_SENTINEL",
  "null",
  "[]",
  "{}",
  '{"payload":{"value":"PAYLOAD_SENTINEL"}}',
  '{"metadata":{"path":"PAYLOAD_SENTINEL"},"acl":[]}',
]) {
  test(`invalid control input never echoes data (length ${input.length})`, async () => {
    const result = await execute(
      ["secret", "create", ...target, "--input", "-"],
      { input },
    );
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
    assert.ok(!result.stderr.includes("PAYLOAD_SENTINEL"));
  });
}

for (const input of [
  '{"password":{"encoding":"base64","value":"YQ"}}',
  '{"password":{"encoding":"utf8","value":5}}',
  '{"bad/key":{"encoding":"utf8","value":"PAYLOAD_SENTINEL"}}',
]) {
  test(`invalid payload fails safely before network (length ${input.length})`, async () => {
    const result = await execute(
      [
        "secret",
        "write-payload",
        ...target,
        "--if-match",
        "current",
        "--input",
        "-",
      ],
      { input },
    );
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
    assert.ok(!result.stderr.includes("PAYLOAD_SENTINEL"));
  });
}

test("payload limit is measured on the compact payload, as the server measures it", async () => {
  const args = [
    "secret",
    "write-payload",
    ...target,
    "--input",
    "-",
    "--if-match",
    "ctl-old",
  ];
  const sized = (bytes: number) => {
    const entry = { encoding: "utf8", value: "" };
    const overhead = Buffer.byteLength(JSON.stringify({ k: entry }), "utf8");
    entry.value = "x".repeat(bytes - overhead);
    return { k: entry };
  };
  // Pretty-printed, so the raw input is larger than the compact payload.
  const atLimit = await execute(args, {
    input: JSON.stringify(sized(256000), null, 2),
  });
  assert.equal(atLimit.exitCode, 0);
  assert.equal(atLimit.requests.length, 1);
  const overLimit = await execute(args, {
    input: JSON.stringify(sized(256001)),
  });
  assert.equal(overLimit.exitCode, 2);
  assert.equal(overLimit.requests.length, 0);
});

test("large input and interactive stdin fail without issuing a request", async () => {
  const args = ["secret", "create", ...target, "--input", "-"];
  const large = await execute(args, { input: " ".repeat(1_048_577) });
  assert.equal(large.exitCode, 2);
  assert.equal(large.requests.length, 0);
  const tty = await execute(args, { isTTY: true });
  assert.equal(tty.exitCode, 2);
  assert.equal(tty.requests.length, 0);
});

test("bootstrap values and missing token/config are rejected with no network", async () => {
  for (const override of [
    { HEMLIG_ADMIN_TOKEN: "hmlb_TOKEN_SENTINEL" },
    { HEMLIG_ADMIN_TOKEN: undefined },
    { HEMLIG_ADMIN_URL: undefined },
    { HEMLIG_ENVIRONMENT: undefined },
  ]) {
    const result = await execute(["secret", "read", ...target], {
      env: { ...env, ...override },
    });
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
    assert.ok(!result.stderr.includes("TOKEN_SENTINEL"));
  }
});

test("token file overrides token env; input file is parsed without logging either", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hemlig-cli-test-"));
  try {
    const tokenPath = join(directory, "token");
    const inputPath = join(directory, "input.json");
    await writeFile(tokenPath, "  file.token.signature\n", { mode: 0o600 });
    await writeFile(inputPath, '{"metadata":{},"acl":[]}');
    const result = await execute(
      [
        "secret",
        "create",
        ...target,
        "--input",
        inputPath,
        "--token-file",
        tokenPath,
      ],
      { env: { ...env, HEMLIG_ADMIN_TOKEN: "hmlb_unused" } },
    );
    assert.equal(result.exitCode, 0);
    assert.equal(
      result.requests[0]?.headers?.authorization,
      "Bearer file.token.signature",
    );
    assert.ok(!result.stdout.includes("file.token.signature"));
    const missing = await execute([
      "secret",
      "read",
      ...target,
      "--token-file",
      join(directory, "absent"),
    ]);
    assert.equal(missing.exitCode, 9);
    assert.equal(missing.requests.length, 0);
    const envFile = await execute(["secret", "read", ...target], {
      env: { ...env, HEMLIG_ADMIN_TOKEN_FILE: tokenPath },
    });
    assert.equal(envFile.exitCode, 0);
    assert.equal(
      envFile.requests[0]?.headers?.authorization,
      "Bearer file.token.signature",
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("CLI flags override environment selection", async () => {
  const result = await execute([
    "--admin-url",
    "https://admin.other.test",
    "--environment",
    "staging",
    "secret",
    "read",
    ...target,
  ]);
  assert.equal(result.exitCode, 0);
  assert.equal(result.requests[0]?.url.origin, "https://admin.other.test");
  assert.equal(
    result.requests[0]?.url.searchParams.get("environment"),
    "staging",
  );
});

test("malformed API success is a protocol error without dumping its body", async () => {
  const result = await execute(["secret", "read", ...target], {
    body: { payload: "PAYLOAD_SENTINEL" },
  });
  assert.equal(result.exitCode, 7);
  assert.equal(result.stdout, "");
  assert.ok(!result.stderr.includes("PAYLOAD_SENTINEL"));
});

test("help and durable-key minting require no endpoint/token/environment", async () => {
  const help = await execute(["--help"], { env: {} });
  assert.equal(help.exitCode, 0);
  assert.equal(JSON.parse(help.stdout).exitCodes[6], "Stale revision (412)");
  const key = await execute(["idempotency-key"], { env: {} });
  assert.equal(key.exitCode, 0);
  assert.match(JSON.parse(key.stdout).idempotencyKey, /^[a-f0-9-]{36}$/);
  assert.equal(key.requests.length, 0);
});

test("output failure is a stable I/O error and a closed stderr never throws", async () => {
  let stderr = "";
  const exitCode = await runCli(["idempotency-key"], {
    stdout: async () => {
      throw Object.assign(new Error("OUTPUT_SENTINEL"), { code: "EPIPE" });
    },
    stderr: (text) => {
      stderr += text;
    },
  });
  assert.equal(exitCode, 9);
  assert.equal(JSON.parse(stderr).error.code, "output_io_error");
  assert.ok(!stderr.includes("OUTPUT_SENTINEL"));
  const closed = await runCli(["unsupported"], {
    stderr: async () => {
      throw Object.assign(new Error("closed"), { code: "EPIPE" });
    },
  });
  assert.equal(closed, 9);
});

async function processCli(
  args: string[],
  input = "",
  overrides: NodeJS.ProcessEnv = {},
) {
  const child = spawn(process.execPath, [join(__dirname, "main.js"), ...args], {
    env: { ...process.env, ...env, HEMLIG_ADMIN_TOKEN_FILE: "", ...overrides },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += String(chunk);
  });
  child.stderr.on("data", (chunk) => {
    stderr += String(chunk);
  });
  child.stdin.end(input);
  const exitCode = await new Promise<number | null>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  });
  return { exitCode, stdout, stderr };
}

test("installed bin source keeps a shebang; real process emits JSON help/errors and stable exits", async () => {
  const main = await readFile(join(__dirname, "main.js"), "utf8");
  assert.ok(main.startsWith("#!/usr/bin/env node"));
  const help = await processCli(["--help"]);
  assert.equal(help.exitCode, 0);
  assert.equal(help.stderr, "");
  assert.ok(JSON.parse(help.stdout).commands.includes("archive"));
  const error = await processCli(["--token", "TOKEN_SENTINEL"]);
  assert.equal(error.exitCode, 2);
  assert.equal(error.stdout, "");
  assert.ok(!error.stderr.includes("TOKEN_SENTINEL"));
  assert.equal(JSON.parse(error.stderr).error.exitCode, 2);
});

async function localServer(
  handler: (
    request: IncomingMessage,
    response: import("node:http").ServerResponse,
  ) => void,
  accept: (request: IncomingMessage) => boolean = (request) =>
    request.headers.authorization === `Bearer ${token}`,
) {
  // Only requests the test expects from the CLI reach the handler. Anything else that finds
  // the ephemeral port (on a shared CI or dev host, port scanners and health probes such as
  // a Go HTTP client doing `GET /`) gets a 404 and is not counted, so a call count means CLI
  // calls. By default that is the bearer token; a test that must count token-less requests
  // passes its own filter.
  const server = createServer((request, response) => {
    if (!accept(request)) {
      response.writeHead(404).end();
      return;
    }
    handler(request, response);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return {
    origin: `http://127.0.0.1:${address.port}`,
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      );
    },
  };
}

test("real process sends OIDC/If-Match/idempotency once and receives JSON receipt over local HTTP", async () => {
  const seen: {
    method?: string;
    url?: string;
    authorization?: string;
    ifMatch?: string;
    key?: string;
    body: string;
  }[] = [];
  const server = await localServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => {
      body += String(chunk);
    });
    request.on("end", () => {
      seen.push({
        method: request.method,
        url: request.url,
        authorization: request.headers.authorization,
        ifMatch: request.headers["if-match"] as string,
        key: request.headers["idempotency-key"] as string,
        body,
      });
      response.writeHead(200, {
        "content-type": "application/json",
        etag: '"ctl-next"',
      });
      response.end(JSON.stringify(control));
    });
  });
  try {
    const result = await processCli(
      [
        "secret",
        "update",
        ...target,
        "--input",
        "-",
        "--if-match",
        "ctl-existing",
        "--idempotency-key",
        "durable-operation",
      ],
      '{"acl":[]}',
      { HEMLIG_ADMIN_URL: server.origin, HEMLIG_ADMIN_TOKEN_FILE: undefined },
    );
    assert.equal(result.exitCode, 0, result.stderr);
    assert.equal(result.stderr, "");
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.authorization, `Bearer ${token}`);
    assert.equal(seen[0]?.ifMatch, '"ctl-existing"');
    assert.equal(seen[0]?.key, "durable-operation");
    assert.deepEqual(JSON.parse(seen[0]!.body), { acl: [] });
    assert.equal(JSON.parse(result.stdout).etag, "ctl-next");
  } finally {
    await server.close();
  }
});

test("real process refuses redirects instead of forwarding a bearer token", async () => {
  let destinationCalls = 0;
  // Count any request on the redirect target's unique path, with or without the token: a
  // CLI that followed the redirect and dropped the token must still be caught here.
  const redirectPath = `/redirect-target-${randomUUID()}`;
  const destination = await localServer(
    (_request, response) => {
      destinationCalls++;
      response.end(JSON.stringify(control));
    },
    (request) => request.url?.startsWith(redirectPath) === true,
  );
  const redirect = await localServer((_request, response) => {
    response.writeHead(307, {
      location: `${destination.origin}${redirectPath}`,
    });
    response.end();
  });
  try {
    const result = await processCli(["secret", "read", ...target], "", {
      HEMLIG_ADMIN_URL: redirect.origin,
      HEMLIG_ADMIN_TOKEN_FILE: undefined,
    });
    assert.equal(result.exitCode, 8);
    assert.equal(destinationCalls, 0);
    assert.equal(result.stdout, "");
    assert.ok(!result.stderr.includes(token));
  } finally {
    await redirect.close();
    await destination.close();
  }
});

test("real process bounds a stalled request and reports unknown mutation outcome", async () => {
  let calls = 0;
  const server = await localServer((_request, _response) => {
    calls++;
  });
  try {
    const result = await processCli(
      [
        "secret",
        "archive",
        ...target,
        "--if-match",
        "ctl-old",
        "--timeout-ms",
        // Long enough that a starved host still connects and sends before the budget ends.
        "2000",
        "--idempotency-key",
        "durable-operation",
      ],
      "",
      { HEMLIG_ADMIN_URL: server.origin, HEMLIG_ADMIN_TOKEN_FILE: undefined },
    );
    assert.equal(result.exitCode, 8);
    assert.equal(calls, 1);
    assert.equal(JSON.parse(result.stderr).error.outcome, "unknown");
    assert.equal(JSON.parse(result.stderr).idempotencyKey, "durable-operation");
  } finally {
    await server.close();
  }
});

const fpA = "41ab9c0d7e12" + "a".repeat(52);
const fpB = "41ab9c0d7e13" + "b".repeat(52);
const fpC = "9f2c11223344" + "c".repeat(52);
const identityPage = {
  consumerId: "payments-prod",
  environment: "production",
  generatedAt: "2026-01-01T00:00:00Z",
  apiIdentities: [fpA, fpB, fpC].map((apiFingerprint) => ({
    apiFingerprint,
    status: "ACTIVE",
    kind: "api",
    notBefore: "2026-01-01T00:00:00Z",
    notAfter: "2027-01-01T00:00:00Z",
  })),
};
const consumerEnv = {
  HEMLIG_ADMIN_URL: env.HEMLIG_ADMIN_URL,
  HEMLIG_ADMIN_TOKEN: token,
};
const consumerTarget = ["--consumer-id", "payments-prod"];

test("consumer set-source-ips sends exactly the requested replacement, including an empty list", async () => {
  for (const allowedSourceIps of [["192.0.2.10"], []]) {
    const result = await execute(
      ["consumer", "set-source-ips", ...consumerTarget, "--input", "-"],
      {
        env: consumerEnv,
        input: JSON.stringify({ allowedSourceIps }),
        body: { consumerId: "payments-prod", allowedSourceIps },
      },
    );
    assert.equal(result.exitCode, 0);
    assert.equal(result.requests[0]?.method, "PUT");
    assert.equal(result.requests[0]?.url.pathname, "/v1/admin/consumers/payments-prod/source-ips");
    assert.deepEqual(result.requests[0]?.body, { allowedSourceIps });
  }
});

/** Serves the identity list on GET and a revoked identity on DELETE. */
function identityTransport(requests: TransportRequest[]): HemligTransport {
  return {
    async request(request: TransportRequest) {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body:
          request.method === "DELETE"
            ? { consumerId: "payments-prod", status: "REVOKED" }
            : identityPage,
      };
    },
  };
}

test("consumer list sends the environment and cursor; get and identities need no environment", async () => {
  const list = await execute(["consumer", "list", "--cursor", "next-1"], {
    body: { consumers: [], generatedAt: "now" },
  });
  assert.equal(list.exitCode, 0);
  assert.equal(list.requests[0]!.method, "GET");
  assert.equal(list.requests[0]!.url.pathname, "/v1/admin/consumers");
  assert.equal(
    list.requests[0]!.url.searchParams.get("environment"),
    "production",
  );
  assert.equal(list.requests[0]!.url.searchParams.get("cursor"), "next-1");
  assert.equal(JSON.parse(list.stdout).data.consumers.length, 0);

  const noEnv = await execute(["consumer", "list"], { env: consumerEnv });
  assert.equal(noEnv.exitCode, 2);
  assert.equal(noEnv.requests.length, 0);

  const get = await execute(["consumer", "get", ...consumerTarget], {
    env: consumerEnv,
    body: { consumerId: "payments-prod" },
  });
  assert.equal(get.exitCode, 0);
  assert.equal(get.requests[0]!.method, "GET");
  assert.equal(
    get.requests[0]!.url.pathname,
    "/v1/admin/consumers/payments-prod",
  );
  assert.equal(get.requests[0]!.url.search, "");
  assert.equal(JSON.parse(get.stdout).idempotencyKey, undefined);

  // An option value that happens to be `pki` is a value, never the command group.
  const named = await execute(["--consumer-id", "pki", "consumer", "get"], {
    env: consumerEnv,
    body: { consumerId: "pki" },
  });
  assert.equal(named.exitCode, 0);
  assert.equal(named.requests[0]!.url.pathname, "/v1/admin/consumers/pki");

  const identities = await execute(
    ["consumer", "identities", ...consumerTarget, "--cursor", "c2"],
    { env: consumerEnv, body: identityPage },
  );
  assert.equal(identities.exitCode, 0);
  assert.equal(
    identities.requests[0]!.url.pathname,
    "/v1/admin/consumers/payments-prod/api-identities",
  );
  assert.equal(identities.requests[0]!.url.searchParams.get("cursor"), "c2");
});

test("revoke-identity with a full fingerprint deletes directly, with a minted idempotency key", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(
    [
      "consumer",
      "revoke-identity",
      ...consumerTarget,
      "--fingerprint",
      fpA.toUpperCase(),
    ],
    { env: consumerEnv, transport: identityTransport(requests) },
  );
  assert.equal(result.exitCode, 0);
  assert.equal(requests.length, 1);
  const request = requests[0]!;
  assert.equal(request.method, "DELETE");
  assert.equal(
    request.url.pathname,
    `/v1/admin/consumers/payments-prod/api-identities/${fpA}`,
  );
  const receipt = JSON.parse(result.stdout);
  assert.match(receipt.idempotencyKey, /^[a-f0-9-]{36}$/);
  assert.equal(request.headers?.["idempotency-key"], receipt.idempotencyKey);
  assert.equal(receipt.data.status, "REVOKED");
});

test("revoke-identity resolves a unique prefix, honoring an explicit idempotency key", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(
    [
      "consumer",
      "revoke-identity",
      ...consumerTarget,
      "--fingerprint",
      "9f2c11223344",
      "--idempotency-key",
      "operation-stable",
    ],
    { env: consumerEnv, transport: identityTransport(requests) },
  );
  assert.equal(result.exitCode, 0);
  assert.deepEqual(
    requests.map((r) => r.method),
    ["GET", "DELETE"],
  );
  assert.ok(requests[1]!.url.pathname.endsWith(`/api-identities/${fpC}`));
  assert.equal(requests[1]!.headers?.["idempotency-key"], "operation-stable");
  assert.equal(JSON.parse(result.stdout).idempotencyKey, "operation-stable");
});

test("revoke-identity with an ambiguous prefix exits 2, lists shortened candidates and sends no DELETE", async () => {
  const requests: TransportRequest[] = [];
  const shared = "5555aaaabbbb";
  const page = {
    ...identityPage,
    apiIdentities: [shared + "1".repeat(52), shared + "2".repeat(52)].map(
      (apiFingerprint) => ({
        apiFingerprint,
        status: "ACTIVE",
        kind: "api",
        notBefore: "x",
        notAfter: "y",
      }),
    ),
  };
  const result = await execute(
    ["consumer", "revoke-identity", ...consumerTarget, "--fingerprint", shared],
    {
      env: consumerEnv,
      transport: {
        async request(request: TransportRequest) {
          requests.push(request);
          return { status: 200, headers: {}, body: page };
        },
      },
    },
  );
  assert.equal(result.exitCode, 2);
  assert.equal(result.stdout, "");
  assert.deepEqual(
    requests.map((r) => r.method),
    ["GET"],
  );
  const error = JSON.parse(result.stderr);
  assert.equal(error.error.outcome, "not_sent");
  assert.match(error.error.message, /matches 2 identities/);
  assert.ok(error.error.message.includes(`${shared}1111`.slice(0, 16)));
  assert.ok(!error.error.message.includes("1".repeat(52)));
});

test("unknown prefix exits 2 with no DELETE", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(
    [
      "consumer",
      "revoke-identity",
      ...consumerTarget,
      "--fingerprint",
      "deadbeefdead",
    ],
    { env: consumerEnv, transport: identityTransport(requests) },
  );
  assert.equal(result.exitCode, 2);
  assert.deepEqual(
    requests.map((r) => r.method),
    ["GET"],
  );
  assert.match(JSON.parse(result.stderr).error.message, /No API identity/);
});

for (const fingerprint of [
  "41ab9c0d7e1",
  "xyz",
  "41ab9c0d7e12g",
  "a".repeat(65),
]) {
  test(`fingerprint ${fingerprint.length} chars is rejected before any request`, async () => {
    const result = await execute(
      [
        "consumer",
        "revoke-identity",
        ...consumerTarget,
        "--fingerprint",
        fingerprint,
      ],
      { env: consumerEnv },
    );
    assert.equal(result.exitCode, 2);
    assert.equal(result.requests.length, 0);
  });
}

test("consumer commands reject unsupported options and a missing consumer id", async () => {
  for (const args of [
    ["consumer", "get"],
    ["consumer", "get", ...consumerTarget, "--environment", "production"],
    ["consumer", "list", "--consumer-id", "payments-prod"],
    [
      "consumer",
      "get",
      ...consumerTarget,
      "--idempotency-key",
      "operation-stable",
    ],
    ["consumer", "revoke-identity", ...consumerTarget],
    ["consumer", "bogus"],
  ]) {
    const result = await execute(args, { env: consumerEnv });
    assert.equal(result.exitCode, 2, JSON.stringify(args));
    assert.equal(result.requests.length, 0);
  }
});

test("consumer 404 maps to exit 4 without leaking the remote message", async () => {
  const result = await execute(["consumer", "get", ...consumerTarget], {
    env: consumerEnv,
    status: 404,
    body: { error: { code: "not_found", message: "REMOTE_SENTINEL" } },
  });
  assert.equal(result.exitCode, 4);
  assert.equal(result.stdout, "");
  const error = JSON.parse(result.stderr).error;
  assert.equal(error.code, "not_found");
  assert.match(error.message, /Consumer/);
  assert.ok(!result.stderr.includes("REMOTE_SENTINEL"));
});

test("revoke-identity 404 maps to exit 4 and reports the rejected mutation", async () => {
  const result = await execute(
    ["consumer", "revoke-identity", ...consumerTarget, "--fingerprint", fpA],
    { env: consumerEnv, status: 404, body: {} },
  );
  assert.equal(result.exitCode, 4);
  assert.equal(JSON.parse(result.stderr).error.outcome, "rejected");
});

function pagedTransport(
  requests: TransportRequest[],
  pages: (cursor: string | null) => unknown,
): HemligTransport {
  return {
    async request(request: TransportRequest) {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body:
          request.method === "DELETE"
            ? { consumerId: "payments-prod", status: "REVOKED" }
            : pages(request.url.searchParams.get("cursor")),
      };
    },
  };
}

const revokeByPrefix = (prefix: string) => [
  "consumer",
  "revoke-identity",
  ...consumerTarget,
  "--fingerprint",
  prefix,
];

test("prefix resolution follows pages and finds a match on page 2", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(revokeByPrefix("9f2c11223344"), {
    env: consumerEnv,
    transport: pagedTransport(requests, (cursor) =>
      cursor === null
        ? {
            ...identityPage,
            apiIdentities: identityPage.apiIdentities.slice(0, 1),
            nextCursor: "page-2",
          }
        : {
            ...identityPage,
            apiIdentities: identityPage.apiIdentities.slice(2),
          },
    ),
  });
  assert.equal(result.exitCode, 0);
  assert.deepEqual(
    requests.map((r) => r.method),
    ["GET", "GET", "DELETE"],
  );
  assert.equal(requests[1]!.url.searchParams.get("cursor"), "page-2");
  assert.ok(requests[2]!.url.pathname.endsWith(fpC));
});

test("a repeated cursor fails closed with exit 7 and no DELETE", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(revokeByPrefix("9f2c11223344"), {
    env: consumerEnv,
    transport: pagedTransport(requests, () => ({
      ...identityPage,
      nextCursor: "same",
    })),
  });
  assert.equal(result.exitCode, 7);
  assert.equal(JSON.parse(result.stderr).error.code, "invalid_response");
  assert.match(result.stderr, /full 64-hex/);
  assert.ok(requests.every((r) => r.method === "GET"));
});

test("exceeding the page cap fails closed with exit 7 and no DELETE", async () => {
  const requests: TransportRequest[] = [];
  let n = 0;
  const result = await execute(revokeByPrefix("9f2c11223344"), {
    env: consumerEnv,
    transport: pagedTransport(requests, () => ({
      ...identityPage,
      apiIdentities: [],
      nextCursor: `cursor-${(n += 1)}`,
    })),
  });
  assert.equal(result.exitCode, 7);
  assert.equal(JSON.parse(result.stderr).error.outcome, "not_sent");
  assert.ok(requests.length >= 100);
  assert.ok(requests.every((r) => r.method === "GET"));
});

test("a malformed identity list is a protocol error (exit 7), not a network error", async () => {
  for (const body of [
    { consumerId: "x" },
    { apiIdentities: [{ status: "ACTIVE" }] },
  ]) {
    const requests: TransportRequest[] = [];
    const result = await execute(revokeByPrefix("9f2c11223344"), {
      env: consumerEnv,
      transport: pagedTransport(requests, () => body),
    });
    assert.equal(result.exitCode, 7);
    assert.equal(JSON.parse(result.stderr).error.code, "invalid_response");
    assert.ok(requests.every((r) => r.method === "GET"));
  }
});

test("a matched fingerprint that is not 64 hex is never sent to DELETE", async () => {
  const requests: TransportRequest[] = [];
  const result = await execute(revokeByPrefix("9f2c11223344"), {
    env: consumerEnv,
    transport: pagedTransport(requests, () => ({
      ...identityPage,
      apiIdentities: [
        { apiFingerprint: "9f2c11223344/../x", status: "ACTIVE" },
      ],
    })),
  });
  assert.equal(result.exitCode, 7);
  assert.ok(requests.every((r) => r.method === "GET"));
});

test("a too-short consumer id is rejected before any request", async () => {
  const result = await execute(["consumer", "get", "--consumer-id", "a"], {
    env: consumerEnv,
  });
  assert.equal(result.exitCode, 2);
  assert.equal(result.requests.length, 0);
});
