import { bearerFor, testExp } from "../auth/test-support";
import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import type { Application } from "../app";
import type { AppConfig } from "../aws/config";
import type { ConsumerRecord } from "../domain/types";
import { ApiError } from "../domain/errors";
import { errorResponse } from "../http/responses";
import { retireRevocationKey } from "../services/consumers";
import { consumerStatuses } from "../domain/types";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { parse as parseYaml } from "yaml";

jest.mock("./shared", () => ({ withErrorResponse: jest.fn() }));

/* eslint-disable @typescript-eslint/no-var-requires */
const { withErrorResponse } = jest.requireMock("./shared") as {
  withErrorResponse: jest.Mock;
};
import { handler } from "./admin";

const config: AppConfig = {
  region: "us-east-1",
  environmentName: "test",
  controlTableName: "control",
  workflowDueIndex: "workflow-due",
  retentionDueIndex: "retention-due",
  catalogPathIndex: "catalog-path",
  consumerDirectoryIndex: "consumer-directory",
  consumerIdentityIndex: "consumer-identity",
  secretRevisionIndex: "secret-revision",
  revisionBucketName: "revisions",
  truststoreBucketName: "truststores",
  truststoreKeyPrefix: "truststores",
  payloadKmsKeyArn: "arn:aws:kms:us-east-1:111122223333:key/test",
  auditBucketName: "audit",
  auditPrefix: "audit",
  deliveryApiCustomDomainName: "api.example.test",
  deliveryApiHostname: "api.example.test",
  iotEndpoint: "iot.example.test",
  iotNotificationPolicyName: "test-agent-notifications",
  iotNotificationTopicPrefix: "hemlig/test/consumers",
  adminJwtIssuer: "https://issuer.example.test",
  adminJwtAudience: "hemlig",
  adminActorSubjectClaim: "sub",
  maxPayloadBytes: 768000,
};

const buildEvent = (
  method: string,
  rawPath: string,
  headers: Record<string, string> = {},
  queryStringParameters?: Record<string, string>,
  requestBody?: unknown,
): APIGatewayProxyEventV2 =>
  ({
    ...(requestBody === undefined ? {} : { body: JSON.stringify(requestBody) }),
    rawPath,
    headers: {
      authorization: bearerFor({
        iss: config.adminJwtIssuer,
        aud: config.adminJwtAudience,
        sub: "admin-1",
      }),
      ...headers,
    },
    queryStringParameters,
    requestContext: {
      http: { method, sourceIp: "203.0.113.10" },
      requestId: "req-1",
      authorizer: {
        jwt: {
          claims: {
            iss: config.adminJwtIssuer,
            aud: config.adminJwtAudience,
            sub: "admin-1",
            exp: testExp,
          },
        },
      },
    },
  }) as unknown as APIGatewayProxyEventV2;


const actorId = "admin-1";
const fingerprintA = "a".repeat(64);
const fingerprintB = "b".repeat(64);

const consumer = (overrides: Partial<ConsumerRecord> = {}): ConsumerRecord =>
  ({
    pk: "CONSUMER#prod-east",
    sk: "PROFILE",
    consumerId: "prod-east",
    environment: "prod",
    subjectUri: "spiffe://hemlig/prod/prod-east",
    status: "ACTIVE",
    createdAt: "2026-01-01T00:00:00.000Z",
    createdBy: { type: "human", id: "owner" },
    ...overrides,
  }) as ConsumerRecord;

const revoked = (fingerprint: string, shouldWriteTerminalAudit = true) => ({
  followUpActor: { type: "human" as const, id: "admin-1" },
  followUpKey: retireRevocationKey("retire-key-1", fingerprint),
  consumerId: "prod-east",
  environment: "prod",
  rootFingerprint: "",
  apiFingerprint: fingerprint,
  status: "REVOKED" as const,
  shouldWriteTerminalAudit,
});

const setup = () => {
  const retiredRecord = consumer({
    status: "RETIRED",
    retiredAt: "2026-02-01T00:00:00.000Z",
    retiredBy: { type: "human", id: actorId },
    retiredReason: "decommissioned",
  });
  const retireConsumer = jest.fn(async (_input: unknown) => ({
    consumer: retiredRecord,
    revoked: [revoked(fingerprintA), revoked(fingerprintB)],
    revokedCount: 2,
    reapplyIot: [] as string[],
    shouldWriteTerminalAudit: true,
  }));
  const listConsumers = jest.fn(
    async (
      _environment: string,
      _key?: Record<string, string>,
      _statuses?: readonly string[],
    ) => ({
    consumers: [consumer()],
    nextCursor: undefined as string | undefined,
  }),
  );
  const getConsumer = jest.fn(async () => retiredRecord as ConsumerRecord | undefined);
  const revoke = jest.fn(async (_fingerprint: string) => undefined);
  const encode = jest.fn(async (_cursor: { scope: string }) => "opaque-cursor");
  const decode = jest.fn(async (_cursor: string, _scope: string) => ({
    lastEvaluatedKey: { pk: "x" },
  }));
  const audit = {
    write: jest.fn(async (event: Record<string, unknown>) => ({
      eventId: "evt-1",
      ...event,
    })),
  };
  const repository = {
    listConsumers,
    getConsumer,
    countActiveConsumerApiIdentities: jest.fn(async () => 0),
    getIssuer: jest.fn(async () => undefined),
    getAgentGrantForConsumer: jest.fn(async () => undefined),
    markAuditSucceeded: jest.fn(
      async (_actor: unknown, _key: string, _eventId: string) => undefined,
    ),
    setConsumerSourceIps: jest.fn(
      async (_consumerId: string, _ips: readonly string[]) => undefined,
    ),
  };
  const app = {
    config,
    repository,
    audit,
    cursors: { encode, decode },
    environments: { require: jest.fn(async () => undefined) },
    consumers: { retireConsumer },
    agentNotifications: { revoke },
  } as unknown as Application;
  withErrorResponse.mockImplementation(
    async (
      _event: APIGatewayProxyEventV2,
      action: (
        application: Application,
        correlationId: string,
        setAuditContext: (context: unknown) => void,
      ) => Promise<APIGatewayProxyStructuredResultV2>,
    ) => {
      try {
        return await action(app, "corr-1", () => undefined);
      } catch (error) {
        return errorResponse(error, "corr-1");
      }
    },
  );
  return {
    retiredRecord,
    retireConsumer,
    listConsumers,
    getConsumer,
    revoke,
    encode,
    decode,
    audit,
    repository,
  };
};

const retire = (
  body: unknown = { reason: "decommissioned" },
  headers: Record<string, string> = { "idempotency-key": "retire-key-1" },
) =>
  handler(
    buildEvent(
      "POST",
      "/v1/admin/consumers/prod-east/retire",
      headers,
      undefined,
      body,
    ),
  );

const parse = (response: APIGatewayProxyStructuredResultV2) =>
  JSON.parse(response.body as string) as Record<string, any>;

describe("POST /v1/admin/consumers/{consumerId}/retire", () => {
  it("retires, follows up every revoked identity, and audits reason and count", async () => {
    const { retireConsumer, revoke, audit, repository } = setup();

    const response = await retire();

    expect(response.statusCode).toBe(200);
    expect(retireConsumer).toHaveBeenCalledWith({
      consumerId: "prod-east",
      reason: "decommissioned",
      actor: expect.objectContaining({ id: actorId }),
      idempotencyKey: "retire-key-1",
    });
    const body = parse(response);
    expect(body).toMatchObject({
      consumerId: "prod-east",
      status: "RETIRED",
      retiredAt: "2026-02-01T00:00:00.000Z",
      retiredBy: { type: "human", id: actorId },
      retiredReason: "decommissioned",
      activeApiIdentityCount: 0,
      revokedApiIdentityCount: 2,
    });
    // Same IoT follow-up as the single-identity revoke route.
    expect(revoke.mock.calls).toEqual([[fingerprintA], [fingerprintB]]);
    const succeeded = audit.write.mock.calls
      .map(([event]) => event)
      .filter((event) => event.outcome === "succeeded");
    expect(succeeded).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          operation: `admindelete:/v1/admin/consumers/prod-east/api-identities/${fingerprintA}`,
          target: { consumerId: "prod-east", apiFingerprint: fingerprintA },
        }),
        expect.objectContaining({
          operation: "adminpost:/v1/admin/consumers/prod-east/retire",
          target: {
            consumerId: "prod-east",
            reason: "decommissioned",
            revokedApiIdentityCount: "2",
          },
        }),
      ]),
    );
    const markedKeys = repository.markAuditSucceeded.mock.calls.map(
      ([, key]) => key,
    );
    expect(markedKeys).toEqual([
      retireRevocationKey("retire-key-1", fingerprintA),
      retireRevocationKey("retire-key-1", fingerprintB),
      "retire-key-1",
    ]);
  });

  it("completes a half-finished follow-up under the request that created it", async () => {
    const { retireConsumer, repository } = setup();
    const original = { type: "human" as const, id: "admin-0" };
    retireConsumer.mockResolvedValue({
      consumer: consumer({ status: "RETIRED", retiredReason: "decommissioned" }),
      revoked: [
        {
          ...revoked(fingerprintA),
          followUpActor: original,
          followUpKey: retireRevocationKey("first-key-1", fingerprintA),
        },
      ],
      revokedCount: 1,
      reapplyIot: [],
      shouldWriteTerminalAudit: true,
    });

    expect((await retire()).statusCode).toBe(200);

    expect(repository.markAuditSucceeded).toHaveBeenCalledWith(
      original,
      retireRevocationKey("first-key-1", fingerprintA),
      "evt-1",
    );
  });

  it("re-applies IoT revocation for identities revoked by other means, without auditing them", async () => {
    const { retireConsumer, revoke, audit } = setup();
    retireConsumer.mockResolvedValue({
      consumer: consumer({ status: "RETIRED" }),
      revoked: [],
      revokedCount: 0,
      reapplyIot: [fingerprintB],
      shouldWriteTerminalAudit: false,
    });

    expect((await retire()).statusCode).toBe(200);

    expect(revoke).toHaveBeenCalledWith(fingerprintB);
    expect(
      audit.write.mock.calls.filter(([event]) => event.outcome === "succeeded"),
    ).toHaveLength(0);
  });

  it("replays idempotently: no second audit, IoT revocation still re-applied", async () => {
    const { retireConsumer, revoke, audit } = setup();
    retireConsumer.mockResolvedValue({
      consumer: consumer({ status: "RETIRED", retiredReason: "decommissioned" }),
      revoked: [revoked(fingerprintA, false)],
      revokedCount: 1,
      reapplyIot: [],
      shouldWriteTerminalAudit: false,
    });

    const response = await retire();

    expect(response.statusCode).toBe(200);
    expect(revoke).toHaveBeenCalledWith(fingerprintA);
    expect(
      audit.write.mock.calls.filter(
        ([event]) => event.outcome === "succeeded",
      ),
    ).toHaveLength(0);
  });

  it("requires a reason of at most 500 characters and an idempotency key", async () => {
    const { retireConsumer } = setup();
    retireConsumer.mockRejectedValue(
      new ApiError(400, "bad_request", "reason is required"),
    );

    expect((await retire({})).statusCode).toBe(400);
    expect((await retire({ reason: 5 })).statusCode).toBe(400);
    expect((await retire({ reason: "x" }, {})).statusCode).toBe(400);
    expect(
      (await retire({ reason: "x".repeat(501) })).statusCode,
    ).toBe(400);
  });

  it("returns 404 for an unknown consumer", async () => {
    const { retireConsumer } = setup();
    retireConsumer.mockRejectedValue(
      new ApiError(404, "not_found", "The requested consumer was not found."),
    );
    expect((await retire()).statusCode).toBe(404);
  });
});

describe("GET /v1/admin/consumers status filter", () => {
  const list = (status?: string, cursor?: string) =>
    handler(
      buildEvent("GET", "/v1/admin/consumers", {}, {
        environment: "prod",
        ...(status === undefined ? {} : { status }),
        ...(cursor === undefined ? {} : { cursor }),
      }),
    );

  it("passes no filter when the parameter is absent", async () => {
    const { listConsumers } = setup();
    expect((await list()).statusCode).toBe(200);
    expect(listConsumers).toHaveBeenCalledWith("prod", undefined, undefined);
  });

  it("parses comma-separated statuses into canonical order without duplicates", async () => {
    const { listConsumers } = setup();
    expect((await list("RETIRED,ACTIVE,RETIRED")).statusCode).toBe(200);
    expect(listConsumers).toHaveBeenCalledWith("prod", undefined, [
      "ACTIVE",
      "RETIRED",
    ]);
  });

  it.each(["", "ACTIVE,", "active", "ACTIVE,BOGUS", ","])(
    "rejects the invalid filter %j",
    async (status) => {
      const { listConsumers } = setup();
      const response = await list(status);
      expect(response.statusCode).toBe(400);
      expect(parse(response).error.code).toBe("bad_request");
      expect(listConsumers).not.toHaveBeenCalled();
    },
  );

  it("binds the cursor to the filter and keeps the unfiltered scope unchanged", async () => {
    const { listConsumers, encode, decode } = setup();
    listConsumers.mockResolvedValue({
      consumers: [],
      nextCursor: JSON.stringify({ pk: "k" }),
    });

    await list();
    await list("RETIRED");
    await list("ACTIVE,PENDING");
    await list("PENDING,ACTIVE");
    await list("ACTIVE", "some-cursor");

    const scopes = (encode.mock.calls as unknown as [{ scope: string }][]).map(
      ([cursor]) => cursor.scope,
    );
    expect(new Set(scopes).size).toBe(4);
    expect(scopes[2]).toBe(scopes[3]);
    expect(decode).toHaveBeenCalledWith("some-cursor", scopes[4]);
  });

  it("includes retired fields only for retired consumers", async () => {
    const { listConsumers } = setup();
    listConsumers.mockResolvedValue({
      consumers: [
        consumer(),
        consumer({
          consumerId: "gone",
          status: "RETIRED",
          retiredAt: "2026-02-01T00:00:00.000Z",
          retiredBy: { type: "human", id: actorId },
          retiredReason: "old",
        }),
      ],
      nextCursor: undefined,
    });

    const body = parse(await list());

    expect(body.consumers[0]).not.toHaveProperty("retiredAt");
    expect(body.consumers[1]).toMatchObject({
      status: "RETIRED",
      retiredAt: "2026-02-01T00:00:00.000Z",
      retiredReason: "old",
    });
  });
});

describe("source IP changes on a retired consumer", () => {
  const putSourceIps = (allowedSourceIps: string[]) =>
    handler(
      buildEvent(
        "PUT",
        "/v1/admin/consumers/prod-east/source-ips",
        {},
        undefined,
        { allowedSourceIps },
      ),
    );

  it.each([[[]], [["203.0.113.0/24"]]])(
    "refuses %j with 409 consumer_retired",
    async (ips) => {
      const { repository } = setup();
      const response = await putSourceIps(ips);
      expect(response.statusCode).toBe(409);
      expect(parse(response).error).toMatchObject({
        code: "conflict",
        details: { reason: "consumer_retired" },
      });
      expect(repository.setConsumerSourceIps).not.toHaveBeenCalled();
    },
  );

  it("still clears the allowlist of a live consumer", async () => {
    const { repository, getConsumer } = setup();
    getConsumer.mockResolvedValue(consumer());
    expect((await putSourceIps([])).statusCode).toBe(200);
    expect(repository.setConsumerSourceIps).toHaveBeenCalledWith("prod-east", []);
  });

  it("returns 404 for an unknown consumer", async () => {
    const { getConsumer } = setup();
    getConsumer.mockResolvedValue(undefined);
    expect((await putSourceIps([])).statusCode).toBe(404);
  });
});

// The documented contract must describe what the handler really returns.
describe("consumer retirement OpenAPI contract", () => {
  const document = parseYaml(
    readFileSync(join(__dirname, "../../openapi/consumer-secrets.yaml"), "utf8"),
  ) as {
    paths: Record<string, Record<string, any>>;
    components: { schemas: Record<string, any> };
  };
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  ajv.addSchema(document, "openapi.json");
  const validator = (name: string) =>
    ajv.compile({ $ref: `openapi.json#/components/schemas/${name}` });

  it("documents the retire route as an idempotent administrator mutation", () => {
    const route =
      document.paths["/v1/admin/consumers/{consumerId}/retire"]?.post;
    expect(route).toBeDefined();
    expect(route.security).toEqual([{ administratorJwt: [] }]);
    expect(route.parameters).toEqual(
      expect.arrayContaining([
        { $ref: "#/components/parameters/ConsumerId" },
        { $ref: "#/components/parameters/IdempotencyKey" },
      ]),
    );
    expect(Object.keys(route.responses)).toEqual(
      expect.arrayContaining(["200", "default"]),
    );
  });

  it("documents the status filter on the consumer list", () => {
    const parameters = document.paths["/v1/admin/consumers"]?.get
      .parameters as { name?: string; in?: string; required?: boolean }[];
    expect(parameters).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "status", in: "query", required: false }),
      ]),
    );
  });

  it("keeps the status enum in step with the code", () => {
    expect(document.components.schemas.ConsumerStatus.enum).toEqual([
      "PENDING",
      "ACTIVE",
      "FAILED",
      "RETIRED",
    ]);
    expect([...consumerStatuses].sort()).toEqual(
      [...document.components.schemas.ConsumerStatus.enum].sort(),
    );
  });

  it("lists the new error code", () => {
    const codes =
      document.components.schemas.ErrorEnvelope.properties.error.properties.code
        .enum as string[];
    expect(codes).toEqual(expect.arrayContaining(["consumer_retired"]));
  });

  it("validates the retire request body", () => {
    const valid = validator("RetireConsumerRequest");
    expect(valid({ reason: "x" })).toBe(true);
    expect(valid({ reason: "x".repeat(500) })).toBe(true);
    expect(valid({})).toBe(false);
    expect(valid({ reason: "" })).toBe(false);
    expect(valid({ reason: "x".repeat(501) })).toBe(false);
    expect(valid({ reason: "x", extra: 1 })).toBe(false);
  });

  it("validates the real retire, detail and list responses", async () => {
    setup();
    const retired = parse_(await retire());
    expect(validator("RetireConsumerResult")(retired)).toBe(true);
    expect(validator("ConsumerDetail")(retired)).toBe(true);
    const detail = parse_(
      await handler(buildEvent("GET", "/v1/admin/consumers/prod-east")),
    );
    expect(detail.status).toBe("RETIRED");
    expect(validator("ConsumerDetail")(detail)).toBe(true);
    const list = parse_(
      await handler(
        buildEvent("GET", "/v1/admin/consumers", {}, { environment: "prod" }),
      ),
    );
    expect(validator("ConsumerListPage")(list)).toBe(true);
  });

  it("validates the consumer_retired 409 against the error envelope", async () => {
    setup();
    const response = await handler(
      buildEvent(
        "PUT",
        "/v1/admin/consumers/prod-east/source-ips",
        {},
        undefined,
        { allowedSourceIps: [] },
      ),
    );
    expect(response.statusCode).toBe(409);
    expect(validator("ErrorEnvelope")(parse_(response))).toBe(true);
  });
});

const parse_ = (response: APIGatewayProxyStructuredResultV2) =>
  JSON.parse(response.body as string) as Record<string, any>;
