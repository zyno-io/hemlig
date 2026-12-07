import assert from "node:assert/strict";
import test from "node:test";
import {
  HemligClient,
  HemligError,
  type HemligTransport,
  type TransportRequest,
} from "./index";

test("agent synchronization passes opaque checkpoint and page cursors without bearer auth", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: { config: {}, snapshot: false, changes: [], syncCursor: "next" },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://api.example.test"),
    transport,
  );
  await client.syncAgent({ syncCursor: "checkpoint+/=" });
  await client.syncAgent({ cursor: "page+/=" });
  assert.equal(requests[0]?.url.pathname, "/v1/agent/sync");
  assert.equal(
    requests[0]?.url.searchParams.get("syncCursor"),
    "checkpoint+/=",
  );
  assert.equal(requests[1]?.url.searchParams.get("cursor"), "page+/=");
  assert.equal(requests[0]?.headers?.authorization, undefined);
});

test("admin payload write carries the ETag and idempotency key", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          secretId: "payments-api",
          controlVersionId: "ctl-next",
          payloadVersionId: "pay-next",
          environment: "prod",
          state: "ACTIVE",
          metadata: { description: "Payments API" },
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );

  await client.putAdminPayload(
    "token",
    "prod",
    "payments-api",
    "ctl-current",
    { API_TOKEN: { encoding: "utf8", value: "value" } },
    "stable-key",
  );

  assert.equal(requests.length, 1);
  const request = requests[0];
  assert.equal(request?.url.pathname, "/v1/admin/secrets/payments-api/payload");
  assert.equal(request?.url.searchParams.get("environment"), "prod");
  assert.equal(request?.headers?.authorization, "Bearer token");
  assert.equal(request?.headers?.["if-match"], '"ctl-current"');
  assert.equal(request?.headers?.["idempotency-key"], "stable-key");
});

test("conditional consumer reads return undefined for an unchanged secret", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return { status: 304, headers: { etag: "ctl-current" } };
    },
  };
  const client = new HemligClient(
    new URL("https://api.example.com"),
    transport,
  );

  const secret = await client.getConsumerSecret("payments-api", "ctl-current");

  assert.equal(secret, undefined);
  assert.equal(requests[0]?.headers?.["if-none-match"], '"ctl-current"');
});

test("administrator payload reads use the authenticated administrator route", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          secretId: "payments-api",
          controlVersionId: "ctl-current",
          payloadVersionId: "pay-current",
          payload: { API_TOKEN: { encoding: "utf8", value: "value" } },
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );

  const result = await client.getAdminSecretPayload(
    "token",
    "prod",
    "payments-api",
  );

  assert.equal(result.payload.API_TOKEN?.value, "value");
  assert.equal(
    requests[0]?.url.pathname,
    "/v1/admin/secrets/payments-api/payload",
  );
  assert.equal(requests[0]?.url.searchParams.get("environment"), "prod");
  assert.equal(requests[0]?.headers?.authorization, "Bearer token");
});

test("secret paths encode hierarchical IDs as one URL parameter", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          secretId: "payments/stripe/api-key",
          controlVersionId: "ctl-current",
          payloadVersionId: "pay-current",
          payload: {},
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );

  await client.getAdminSecretPayload(
    "token",
    "prod",
    "payments/stripe/api-key",
  );

  assert.equal(
    requests[0]?.url.pathname,
    "/v1/admin/secrets/payments%2Fstripe%2Fapi-key/payload",
  );
});

test("API identity revocation uses DELETE and requires a caller-provided idempotency key", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          consumerId: "payments-prod",
          environment: "prod",
          apiFingerprint: "a".repeat(64),
          status: "REVOKED",
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );

  await client.revokeApiIdentity(
    "token",
    "payments-prod",
    "a".repeat(64),
    "stable-key",
  );

  assert.equal(requests[0]?.method, "DELETE");
  assert.equal(
    requests[0]?.url.pathname,
    `/v1/admin/consumers/payments-prod/api-identities/${"a".repeat(64)}`,
  );
  assert.equal(requests[0]?.headers?.["idempotency-key"], "stable-key");
});

const retiredDetail = {
  consumerId: "payments-prod",
  environment: "prod",
  status: "RETIRED",
  subjectUri: "spiffe://hemlig/consumer/payments-prod",
  createdAt: "2026-01-01T00:00:00.000Z",
  retiredAt: "2026-02-01T00:00:00.000Z",
  retiredBy: { type: "admin", id: "a" },
  retiredReason: "decommissioned",
  activeApiIdentityCount: 0,
  revokedApiIdentityCount: 2,
};

test("consumer retire posts the reason with the idempotency key and returns the retired detail", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return { status: 200, headers: {}, body: retiredDetail };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  const result = await client.retireConsumer(
    "token",
    "payments-prod",
    { reason: "decommissioned" },
    "retire-key",
  );
  assert.equal(requests[0]?.method, "POST");
  assert.equal(
    requests[0]?.url.pathname,
    "/v1/admin/consumers/payments-prod/retire",
  );
  assert.deepEqual(requests[0]?.body, { reason: "decommissioned" });
  assert.equal(requests[0]?.headers?.["idempotency-key"], "retire-key");
  assert.equal(requests[0]?.headers?.authorization, "Bearer token");
  assert.equal(result.status, "RETIRED");
  assert.equal(result.revokedApiIdentityCount, 2);
  assert.equal(result.retiredReason, "decommissioned");
});

test("consumer retire surfaces a consumer_retired conflict", async () => {
  const transport: HemligTransport = {
    request: async () => ({
      status: 409,
      headers: {},
      body: {
        error: {
          code: "conflict",
          message: "retired",
          correlationId: "c",
          details: { reason: "consumer_retired" },
        },
      },
    }),
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  await assert.rejects(
    client.retireConsumer("token", "x-consumer", { reason: "r" }, "key"),
    (error: unknown) =>
      error instanceof HemligError &&
      error.status === 409 &&
      error.code === "conflict",
  );
});

test("consumer list serializes the status filter comma-separated and omits it when absent", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: { consumers: [], generatedAt: "2026-01-01T00:00:00.000Z" },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  await client.listConsumers("token", {
    environment: "prod",
    status: ["ACTIVE", "PENDING"],
  });
  await client.listConsumers("token", { environment: "prod", status: "RETIRED" });
  await client.listConsumers("token", { environment: "prod", status: [] });
  await client.listConsumers("token", { environment: "prod" });
  assert.equal(
    requests[0]?.url.searchParams.get("status"),
    "ACTIVE,PENDING",
  );
  assert.equal(requests[1]?.url.searchParams.get("status"), "RETIRED");
  assert.equal(requests[2]?.url.searchParams.has("status"), false);
  assert.equal(requests[3]?.url.searchParams.has("status"), false);
  assert.equal(requests[0]?.url.searchParams.get("environment"), "prod");
});

test("bootstrap redemption uses its one-use authorization scheme rather than bearer JWT", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 201,
        headers: {},
        body: {
          consumerId: "payments-agent",
          environment: "prod",
          rootFingerprint: "a".repeat(64),
          apiFingerprint: "b".repeat(64),
          apiCertificatePem: "certificate",
          status: "ACTIVE",
          grant: {
            grantId: "grant-payments",
            consumerId: "payments-agent",
            environment: "prod",
            capabilities: ["read"],
            secretGrants: [
              {
                secretId: "payments",
                secretUid: "sec-payments",
                permissions: ["read"],
              },
            ],
          },
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );

  await client.redeemBootstrap("hmlb_opaque", "csr");

  assert.equal(requests[0]?.url.pathname, "/v1/bootstrap/redeem");
  assert.equal(requests[0]?.headers?.authorization, "Bootstrap hmlb_opaque");
});

test("agent control and payload updates use only mTLS transport headers", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          secretId: "payments-api",
          environment: "prod",
          controlVersionId: "ctl-next",
          state: "ACTIVE",
          metadata: {},
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://api.example.com"),
    transport,
  );

  await client.getAgentControl("payments-api");
  await client.putAgentPayload(
    "payments-api",
    "ctl-current",
    { TOKEN: { encoding: "utf8", value: "value" } },
    "stable-key",
  );

  assert.equal(
    requests[0]?.url.pathname,
    "/v1/agent/secrets/payments-api/control",
  );
  assert.equal(requests[0]?.headers?.authorization, undefined);
  assert.equal(
    requests[1]?.url.pathname,
    "/v1/agent/secrets/payments-api/payload",
  );
  assert.equal(requests[1]?.headers?.["if-match"], '"ctl-current"');
});

test("agent identity rotation posts the CSR with an idempotency key and no authorization", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 201,
        headers: {},
        body: {
          consumerId: "agent-a",
          environment: "prod",
          rootFingerprint: "root",
          apiFingerprint: "new",
          apiCertificatePem: "pem",
          notBefore: "2026-01-01T00:00:00.000Z",
          notAfter: "2027-01-01T00:00:00.000Z",
          status: "ACTIVE",
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://api.example.test"),
    transport,
  );

  const rotation = await client.rotateAgentIdentity("CSR-PEM", "csr-hash-key");

  assert.equal(rotation.notAfter, "2027-01-01T00:00:00.000Z");
  assert.equal(requests[0]?.method, "POST");
  assert.equal(requests[0]?.url.pathname, "/v1/agent/identities/rotate");
  assert.equal(requests[0]?.headers?.["idempotency-key"], "csr-hash-key");
  assert.equal(requests[0]?.headers?.authorization, undefined);
  assert.deepEqual(requests[0]?.body, {
    apiCertificateSigningRequestPem: "CSR-PEM",
  });
});

test("agent identity rotation surfaces the server error code", async () => {
  const transport: HemligTransport = {
    request: async () => ({
      status: 409,
      headers: {},
      body: {
        error: {
          code: "identity_limit_reached",
          message: "too many",
          correlationId: "c",
        },
      },
    }),
  };
  const client = new HemligClient(
    new URL("https://api.example.test"),
    transport,
  );
  await assert.rejects(
    client.rotateAgentIdentity("CSR", "key-12345"),
    (error: unknown) =>
      error instanceof HemligError &&
      error.status === 409 &&
      error.code === "identity_limit_reached",
  );
});

test("PKI CA revoke posts the body with the idempotency key", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 200,
        headers: {},
        body: {
          ca: { caId: "ca-root-1", kind: "ROOT", status: "REVOKED" },
          changed: true,
          crlEntry: false,
          crlPublished: false,
          revokedCaIds: ["ca-int-1"],
          complete: true,
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  const result = await client.revokePkiCa(
    "token",
    "ca-root-1",
    { reason: "caCompromise", invalidityDate: "2026-01-01T00:00:00.000Z" },
    "idem-key-1",
  );
  assert.equal(requests[0]?.method, "POST");
  assert.equal(requests[0]?.url.pathname, "/v1/admin/pki/cas/ca-root-1/revoke");
  assert.equal(requests[0]?.headers?.["idempotency-key"], "idem-key-1");
  assert.deepEqual(requests[0]?.body, {
    reason: "caCompromise",
    invalidityDate: "2026-01-01T00:00:00.000Z",
  });
  assert.deepEqual(result.revokedCaIds, ["ca-int-1"]);
  assert.equal(result.complete, true);
});

test("PKI ROOT create serializes and the response needs no csrPem", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 201,
        headers: {},
        body: { caId: "ca-root-1", kind: "ROOT", status: "ACTIVE" },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  const created = await client.createPkiCa(
    "token",
    {
      environment: "prod",
      name: "root-1",
      kind: "ROOT",
      keyAlgorithm: "ECDSA_P384",
      subject: { commonName: "Root" },
      validitySeconds: 31536000,
    },
    "idem-key-2",
  );
  assert.equal(requests[0]?.url.pathname, "/v1/admin/pki/cas");
  assert.equal(
    (requests[0]?.body as { kind: string; validitySeconds: number }).kind,
    "ROOT",
  );
  assert.equal(created.csrPem, undefined);
});

test("PKI CA create passes requestedConstraints.pathLen through and reads the pathLen fields", async () => {
  const requests: TransportRequest[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      return {
        status: 201,
        headers: {},
        body: {
          caId: "ca-mid-1",
          kind: "INTERMEDIATE",
          status: "ACTIVE",
          pathLen: 1,
          ancestorCaIds: ["ca-root-1"],
          requestedConstraints: { pathLen: 1 },
        },
      };
    },
  };
  const client = new HemligClient(
    new URL("https://admin.example.com"),
    transport,
  );
  const created = await client.createPkiCa(
    "token",
    {
      environment: "prod",
      name: "mid-1",
      kind: "INTERMEDIATE",
      parentCaId: "ca-root-1",
      keyAlgorithm: "ECDSA_P384",
      subject: { commonName: "Mid" },
      requestedConstraints: { pathLen: 1 },
    },
    "idem-key-3",
  );
  assert.deepEqual(
    (requests[0]?.body as { requestedConstraints: unknown }).requestedConstraints,
    { pathLen: 1 },
  );
  assert.equal(created.pathLen, 1);
  assert.deepEqual(created.ancestorCaIds, ["ca-root-1"]);
  assert.equal(created.requestedConstraints.pathLen, 1);
});
