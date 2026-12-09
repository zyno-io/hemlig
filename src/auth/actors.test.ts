import type { APIGatewayProxyEventV2WithJWTAuthorizer } from "aws-lambda";
import type { AppConfig } from "../aws/config";
import { createHash } from "node:crypto";
import forge from "node-forge";
import type { ConsumerRecord, IdentityRecord } from "../domain/types";
import { markEdgeViewerAddress } from "../http/viewer-address";
import { consumerActorFromEvent, humanActorFromEvent } from "./actors";
import { adminJwtEvent } from "./test-support";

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
  payloadKmsKeyArn: "arn:aws:kms:us-east-1:000000000000:key/test",
  auditBucketName: "audit",
  auditPrefix: "audit",
  deliveryApiCustomDomainName: "api.example.test",
  deliveryApiHostname: "api.example.test",
  iotEndpoint: "iot.example.test",
  iotNotificationPolicyName: "test-agent-notifications",
  iotNotificationTopicPrefix: "hemlig/test/consumers",
  adminJwtIssuer: "https://issuer.example.test",
  adminJwtAudience: "hemlig-api",
  adminActorSubjectClaim: "sub",
  maxPayloadBytes: 256000,
};

const jwtEvent = (claims: Record<string, string | string[]>) => adminJwtEvent(claims);

describe("humanActorFromEvent", () => {
  beforeEach(() => {
    jest.spyOn(console, "warn").mockImplementation();
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it("accepts client_id when aud is absent, matching HTTP API JWT authorizers", () => {
    const actor = humanActorFromEvent(
      jwtEvent({
        iss: "https://issuer.example.test",
        client_id: "hemlig-api",
        sub: "external-subject",
      }),
      config,
    );
    expect(actor).toEqual({ type: "human", id: "external-subject" });
  });

  it("records an optional email only as an administrator display label", () => {
    const actor = humanActorFromEvent(
      jwtEvent({
        iss: "https://issuer.example.test",
        aud: "hemlig-api",
        sub: "external-subject",
        email: "admin@example.test",
      }),
      config,
    );

    expect(actor).toEqual({
      type: "human",
      id: "external-subject",
      email: "admin@example.test",
    });
  });

  it("uses aud in preference to client_id when both claims are present", () => {
    expect(() =>
      humanActorFromEvent(
        jwtEvent({
          iss: "https://issuer.example.test",
          aud: "another-api",
          client_id: "hemlig-api",
          sub: "external-subject",
        }),
        config,
      ),
    ).toThrow("does not satisfy");
  });

  it("requires the configured administrator scope in either standard claim", () => {
    const scoped = { ...config, adminJwtScope: "hemlig.admin" };
    expect(() =>
      humanActorFromEvent(
        jwtEvent({
          iss: "https://issuer.example.test",
          aud: "hemlig-api",
          sub: "external-subject",
        }),
        scoped,
      ),
    ).toThrow("does not satisfy");
    expect(
      humanActorFromEvent(
        jwtEvent({
          iss: "https://issuer.example.test",
          aud: "hemlig-api",
          sub: "external-subject",
          scp: "other hemlig.admin",
        }),
        scoped,
      ),
    ).toMatchObject({ id: "external-subject" });
  });

  it("requires the configured administrator role when one is set", () => {
    const roleScoped = { ...config, adminJwtRole: "Hemlig.Administrator" };
    expect(() =>
      humanActorFromEvent(
        jwtEvent({
          iss: "https://issuer.example.test",
          aud: "hemlig-api",
          sub: "external-subject",
        }),
        roleScoped,
      ),
    ).toThrow("does not satisfy");
    expect(
      humanActorFromEvent(
        jwtEvent({
          iss: "https://issuer.example.test",
          aud: "hemlig-api",
          sub: "external-subject",
          roles: ["Reader", "Hemlig.Administrator"],
        }),
        roleScoped,
      ),
    ).toMatchObject({ id: "external-subject" });
  });

  it("reads roles from the bearer, not the gateway's flattened rendering", () => {
    const roleScoped = { ...config, adminJwtRole: "Hemlig.Administrator" };
    const claims = {
      iss: "https://issuer.example.test",
      aud: "hemlig-api",
      sub: "external-subject",
    };
    // The gateway may render the array as a JSON or `[a b]` string; only the bearer's roles count.
    for (const flattened of ['["Hemlig.Administrator"]', "[Hemlig.Administrator]"]) {
      expect(
        humanActorFromEvent(
          adminJwtEvent(
            { ...claims, roles: flattened },
            { bearer: { ...claims, roles: ["Hemlig.Administrator"] } },
          ),
          roleScoped,
        ),
      ).toMatchObject({ id: "external-subject" });
    }
    // A flattened string in the bearer itself is one whole value, never split.
    expect(() =>
      humanActorFromEvent(
        jwtEvent({ ...claims, roles: "[Hemlig.Administrator]" }),
        roleScoped,
      ),
    ).toThrow("does not satisfy");
  });
});

describe("consumerActorFromEvent", () => {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = keys.publicKey;
  certificate.serialNumber = "01";
  certificate.validity.notBefore = new Date("2026-01-01T00:00:00Z");
  certificate.validity.notAfter = new Date("2027-01-01T00:00:00Z");
  certificate.setSubject([{ name: "commonName", value: "agent" }]);
  certificate.setIssuer([{ name: "commonName", value: "agent" }]);
  certificate.sign(keys.privateKey, forge.md.sha256.create());
  const pem = forge.pki.certificateToPem(certificate);
  const fingerprint = createHash("sha256")
    .update(
      Buffer.from(
        forge.asn1.toDer(forge.pki.certificateToAsn1(certificate)).getBytes(),
        "binary",
      ),
    )
    .digest("hex");
  const now = new Date("2026-06-01T00:00:00Z");
  // By default the event is marked as carrying a front-door vouched viewer
  // address, as it is when the request came through the edge.
  const event = (
    clientCertPem?: string,
    sourceIp = "203.0.113.10",
    edge = true,
  ): APIGatewayProxyEventV2WithJWTAuthorizer => {
    const built = {
      headers: { "x-forwarded-for": "192.0.2.10" },
      requestContext: {
        http: { sourceIp },
        authentication:
          clientCertPem === undefined ? undefined : { clientCert: { clientCertPem } },
      },
    } as unknown as APIGatewayProxyEventV2WithJWTAuthorizer;
    if (edge) {
      markEdgeViewerAddress(built);
    }
    return built;
  };
  const identity = (overrides: Partial<IdentityRecord> = {}): IdentityRecord => ({
    pk: `IDENTITY#${fingerprint}`,
    sk: "PROFILE",
    fingerprint,
    consumerId: "agent-a",
    environment: "prod",
    kind: "api",
    status: "ACTIVE",
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    certificatePem: "-----BEGIN CERTIFICATE-----stored-----END CERTIFICATE-----",
    rotatedTo: "successor-fingerprint",
    rotatedAt: "2026-03-01T00:00:00.000Z",
    identityConsumerPk: "CONSUMER#agent-a",
    identityConsumerSk: "IDENTITY#x",
    ...overrides,
  });
  const lookup = (record?: IdentityRecord, allowedSourceIps?: readonly string[]) => ({
    getIdentity: jest.fn(async () => record),
    getConsumer: jest.fn(async (): Promise<ConsumerRecord> => ({
      pk: "CONSUMER#agent-a",
      sk: "PROFILE",
      consumerId: "agent-a",
      environment: "prod",
      subjectUri: "spiffe://hemlig/consumer/agent-a",
      status: "ACTIVE",
      createdAt: "2026-01-01T00:00:00Z",
      createdBy: { type: "human", id: "owner" },
      allowedSourceIps,
    })),
  });

  it("returns the certificate-fingerprint actor for an active identity", async () => {
    await expect(
      consumerActorFromEvent(event(pem), lookup(identity()), now),
    ).resolves.toEqual({
      type: "consumer",
      id: fingerprint,
      consumerId: "agent-a",
      environment: "prod",
    });
  });

  it.each(["192.0.2.10", "::ffff:192.0.2.10", "2001:db8::10"])(
    "allows a gateway source IP of %s when it matches a configured CIDR",
    async (sourceIp) => {
      const records = lookup(identity(), ["192.0.2.0/24", "2001:db8::/64"]);
      await expect(consumerActorFromEvent(event(pem, sourceIp), records, now))
        .resolves.toMatchObject({ consumerId: "agent-a" });
    },
  );

  it.each(["203.0.113.10", "192.0.2.10, 203.0.113.10", ""])(
    "rejects a disallowed or invalid gateway IP even if X-Forwarded-For matches",
    async (sourceIp) => {
      const records = lookup(identity(), ["192.0.2.10/32"]);
      await expect(consumerActorFromEvent(event(pem, sourceIp), records, now))
        .rejects.toMatchObject({ statusCode: 403, code: "source_ip_not_allowed" });
    },
  );

  it.each(["10.0.0.5", "192.0.2.10", "::ffff:192.0.2.10"])(
    "refuses an allowlisted consumer on an unmarked event (legacy door or edge off), even for a matching %s",
    async (sourceIp) => {
      const records = lookup(identity(), ["10.0.0.0/8", "192.0.2.0/24"]);
      await expect(
        consumerActorFromEvent(event(pem, sourceIp, false), records, now),
      ).rejects.toMatchObject({ statusCode: 403, code: "source_ip_not_allowed" });
    },
  );

  it("refuses a copied event that lost the front-door marker", async () => {
    const records = lookup(identity(), ["192.0.2.0/24"]);
    const marked = event(pem, "192.0.2.10");
    const copy = { ...marked } as APIGatewayProxyEventV2WithJWTAuthorizer;
    await expect(consumerActorFromEvent(copy, records, now)).rejects.toMatchObject({
      code: "source_ip_not_allowed",
    });
  });

  it("does not need the marker when the consumer has no allowlist", async () => {
    await expect(
      consumerActorFromEvent(event(pem, "10.0.0.5", false), lookup(identity()), now),
    ).resolves.toMatchObject({ consumerId: "agent-a" });
    await expect(
      consumerActorFromEvent(event(pem, "10.0.0.5", false), lookup(identity(), []), now),
    ).resolves.toMatchObject({ consumerId: "agent-a" });
  });

  it("allows an active identity after its allowlist is cleared", async () => {
    const records = lookup(identity(), []);
    await expect(consumerActorFromEvent(event(pem), records, now))
      .resolves.toMatchObject({ consumerId: "agent-a" });
  });

  it.each([
    ["a missing certificate", event(), identity()],
    ["a malformed certificate", event("not a certificate"), identity()],
    ["an unknown identity", event(pem), undefined],
    ["a revoked identity", event(pem), identity({ status: "REVOKED" })],
    ["an expired identity", event(pem), identity({ notAfter: "2026-02-01T00:00:00.000Z" })],
  ])("rejects %s with identity_not_active", async (_name, request, record) => {
    await expect(
      consumerActorFromEvent(request, lookup(record), now),
    ).rejects.toMatchObject({ statusCode: 403, code: "identity_not_active" });
  });

  it.each([
    ["a revoked identity", identity({ status: "REVOKED" }), { consumerId: "agent-a", environment: "prod" }],
    ["an unknown identity", undefined, {}],
  ])("attaches the attributable actor for %s", async (_name, record, known) => {
    const error = await consumerActorFromEvent(event(pem), lookup(record), now).catch(
      (caught: unknown) => caught,
    );
    expect((error as { actor: unknown }).actor).toEqual({ type: "consumer", id: fingerprint, ...known });
  });

  it.each([
    ["a missing certificate", event()],
    ["a malformed certificate", event("not a certificate")],
  ])("attaches no actor for %s", async (_name, request) => {
    const error = await consumerActorFromEvent(request, lookup(identity()), now).catch(
      (caught: unknown) => caught,
    );
    expect(error).not.toHaveProperty("actor");
  });
  describe("a retired consumer", () => {
    const retiredLookup = (record?: IdentityRecord) => {
      const base = lookup(record);
      return {
        ...base,
        getConsumer: jest.fn(async () => ({
          ...(await base.getConsumer()),
          status: "RETIRED" as const,
        })),
      };
    };

    it("is rejected with consumer_retired even if an identity were still ACTIVE", async () => {
      const error = await consumerActorFromEvent(
        event(pem),
        retiredLookup(identity()),
        now,
      ).catch((caught: unknown) => caught);
      expect(error).toMatchObject({ statusCode: 403, code: "consumer_retired" });
      expect((error as { actor: unknown }).actor).toEqual({
        type: "consumer",
        id: fingerprint,
        consumerId: "agent-a",
        environment: "prod",
      });
    });

    it("names the cause for its revoked identities too", async () => {
      await expect(
        consumerActorFromEvent(
          event(pem),
          retiredLookup(identity({ status: "REVOKED" })),
          now,
        ),
      ).rejects.toMatchObject({ statusCode: 403, code: "consumer_retired" });
    });

    it("does not reveal retirement for an unknown certificate", async () => {
      await expect(
        consumerActorFromEvent(event(pem), retiredLookup(undefined), now),
      ).rejects.toMatchObject({ code: "identity_not_active" });
    });

    it("falls back to identity_not_active if the consumer lookup fails", async () => {
      const records = lookup(identity({ status: "REVOKED" }));
      records.getConsumer.mockRejectedValue(new Error("store down"));
      await expect(
        consumerActorFromEvent(event(pem), records, now),
      ).rejects.toMatchObject({ code: "identity_not_active" });
    });
  });
});
