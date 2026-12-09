import {
  GetCommand,
  PutCommand,
  QueryCommand,
  ScanCommand,
  TransactWriteCommand,
  UpdateCommand,
  type DynamoDBDocumentClient,
} from "@aws-sdk/lib-dynamodb";
import { GenerateDataKeyCommand, KMSClient } from "@aws-sdk/client-kms";
import { type AppConfig, maxPayloadBytesCeiling } from "../aws/config";
import { EnvelopeCrypto } from "../crypto/envelope";
import { parsePayload } from "../domain/validation";
import {
  catalogSk,
  DynamoRepository,
  type CompletedMutation,
  type PreparedMutation,
} from "./dynamo";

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
  maxPayloadBytes: 256000,
};

describe("opaque cursor storage", () => {
  const cursor = {
    token: "A".repeat(43),
    scope: "admin:actor:scope",
    lastEvaluatedKey: { pk: "SECRET#payments-api", sk: "HEAD" },
    expiresAt: "2026-08-23T00:15:00.000Z",
    ttl: 1_787_438_500,
  };

  it("stores bounded cursor state with a collision guard", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(repository.createCursor(cursor)).resolves.toBe(true);

    const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as PutCommand;
    expect(command.input).toEqual({
      TableName: "control",
      Item: {
        pk: `CURSOR#${cursor.token}`,
        sk: "STATE",
        scope: cursor.scope,
        lastEvaluatedKey: cursor.lastEvaluatedKey,
        expiresAt: cursor.expiresAt,
        ttl: cursor.ttl,
      },
      ConditionExpression: "attribute_not_exists(pk)",
    });
  });

  it("treats a token collision as retryable and decodes only valid stored state", async () => {
    const collision = new Error("conditional write failed");
    collision.name = "ConditionalCheckFailedException";
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValueOnce(collision)
        .mockResolvedValueOnce({
          Item: {
            pk: `CURSOR#${cursor.token}`,
            sk: "STATE",
            scope: cursor.scope,
            lastEvaluatedKey: cursor.lastEvaluatedKey,
            expiresAt: cursor.expiresAt,
            ttl: cursor.ttl,
          },
        }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(repository.createCursor(cursor)).resolves.toBe(false);
    await expect(repository.getCursor(cursor.token)).resolves.toEqual(cursor);

    const command = (dynamo.send as jest.Mock).mock.calls[1]?.[0] as GetCommand;
    expect(command.input).toEqual({
      TableName: "control",
      Key: { pk: `CURSOR#${cursor.token}`, sk: "STATE" },
      ConsistentRead: true,
    });
  });
});

describe("identity rejection audit limiter", () => {
  it("claims a per-fingerprint window through the table TTL attribute", async () => {
    jest.useFakeTimers().setSystemTime(new Date("2026-06-01T00:00:00Z"));
    try {
      const dynamo = {
        send: jest.fn().mockResolvedValue({}),
      } as unknown as DynamoDBDocumentClient;
      const repository = new DynamoRepository(dynamo, config);
      const now = Math.floor(Date.now() / 1000);

      await expect(
        repository.claimIdentityRejectionAudit("fp", 600),
      ).resolves.toBe(true);

      const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as PutCommand;
      expect(command.input).toEqual({
        TableName: "control",
        Item: {
          pk: "AUDIT_SUPPRESS#fp",
          sk: "IDENTITY_NOT_ACTIVE",
          ttl: now + 600,
        },
        ConditionExpression: "attribute_not_exists(pk) OR #ttl < :now",
        ExpressionAttributeNames: { "#ttl": "ttl" },
        ExpressionAttributeValues: { ":now": now },
      });
    } finally {
      jest.useRealTimers();
    }
  });

  it("returns false inside the window and rethrows other errors", async () => {
    const collision = new Error("conditional write failed");
    collision.name = "ConditionalCheckFailedException";
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValueOnce(collision)
        .mockRejectedValueOnce(new Error("throttled")),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(
      repository.claimIdentityRejectionAudit("fp", 600),
    ).resolves.toBe(false);
    await expect(
      repository.claimIdentityRejectionAudit("fp", 600),
    ).rejects.toThrow("throttled");
  });
});

describe("secret ID catalog index", () => {
  it("keys every secret under its parent ID path", () => {
    expect(catalogSk("payments/stripe/api-key")).toBe(
      "PATH#payments/stripe/SECRET#payments/stripe/api-key",
    );
    expect(catalogSk("root-secret")).toBe("PATH#_/SECRET#root-secret");
  });
});

describe("consumer secret grants", () => {
  it("lists only live ACL rows and refreshes their current control version", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Items: [
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#sec-live",
              consumerId: "prod-east",
              secretUid: "sec-live",
              secretId: "platform/database/postgres",
              environment: "prod",
              permissions: ["read"],
              controlVersionId: "ctl-prior",
              state: "ACTIVE",
              changeKind: "secret.changed",
            },
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#sec-revoked",
              consumerId: "prod-east",
              secretUid: "sec-revoked",
              secretId: "platform/database/retired",
              environment: "prod",
              permissions: [],
              controlVersionId: "ctl-retired",
              state: "REVOKED",
              changeKind: "secret.revoked",
            },
          ],
          LastEvaluatedKey: { pk: "CONSUMER#prod-east", sk: "next" },
        })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET#sec-live",
            sk: "HEAD",
            secretUid: "sec-live",
            secretId: "platform/database/postgres",
            environment: "prod",
            controlVersionId: "ctl-current",
            state: "ACTIVE",
          },
        }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(
      repository.listConsumerSecretGrants("prod-east", "prod"),
    ).resolves.toEqual({
      grants: [
        {
          secretUid: "sec-live",
          secretId: "platform/database/postgres",
          permissions: ["read"],
          controlVersionId: "ctl-current",
          state: "ACTIVE",
        },
      ],
      nextCursor: JSON.stringify({ pk: "CONSUMER#prod-east", sk: "next" }),
    });

    const query = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as QueryCommand;
    expect(query.input).toMatchObject({
      TableName: "control",
      KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
      ExpressionAttributeValues: {
        ":pk": "CONSUMER#prod-east",
        ":prefix": "SECRET#prod#",
      },
      Limit: 100,
      ConsistentRead: true,
    });
  });
});

describe("AgentGrant maintenance", () => {
  it("scans only AgentGrant profile records and preserves the Dynamo continuation key", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({
        Items: [
          {
            pk: "AGENT_GRANT#grant-prod-east",
            sk: "PROFILE",
            grantId: "grant-prod-east",
          },
        ],
        LastEvaluatedKey: { pk: "AGENT_GRANT#grant-prod-east", sk: "next" },
      }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const startKey = { pk: "AGENT_GRANT#grant-before", sk: "PROFILE" };

    await expect(repository.listAgentGrants(startKey)).resolves.toEqual({
      grants: [
        {
          pk: "AGENT_GRANT#grant-prod-east",
          sk: "PROFILE",
          grantId: "grant-prod-east",
        },
      ],
      nextKey: { pk: "AGENT_GRANT#grant-prod-east", sk: "next" },
    });

    const scan = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as ScanCommand;
    expect(scan.input).toEqual({
      TableName: "control",
      FilterExpression: "begins_with(pk, :agentGrantPrefix) AND sk = :profile",
      ExpressionAttributeValues: {
        ":agentGrantPrefix": "AGENT_GRANT#",
        ":profile": "PROFILE",
      },
      ExclusiveStartKey: startKey,
    });
  });
});

describe("notification outbox", () => {
  it("aliases the ttl attribute when marking a notification delivered", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(repository.markNotificationDelivered("event-1")).resolves.toBe(
      true,
    );

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as UpdateCommand;
    expect(command.input).toMatchObject({
      TableName: "control",
      Key: { pk: "NOTIFICATION#event-1", sk: "EVENT" },
      UpdateExpression:
        "SET #status = :delivered, deliveredAt = :deliveredAt, #ttl = :ttl",
      ConditionExpression: "#status = :pending",
      ExpressionAttributeNames: { "#status": "status", "#ttl": "ttl" },
    });
  });
});

describe("console management indexes", () => {
  it("uses separate records for the same secret ID in different environments", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const mutation = (environment: string): PreparedMutation => ({
      operationId: `op-${environment}`,
      idempotencyKey: `create-${environment}`,
      actor: { type: "human", id: "admin-1" },
      requestDigest: `digest-${environment}`,
      secretId: "shared-secret",
      secretUid: `sec-${environment}`,
      environment,
      control: {
        schemaVersion: 1,
        secretUid: `sec-${environment}`,
        secretId: "shared-secret",
        controlVersionId: `ctl-${environment}`,
        environment,
        state: "PENDING_VALUE",
        createdAt: "2026-08-24T00:00:00.000Z",
        createdBy: { type: "human", id: "admin-1" },
        metadata: {},
        acl: [],
      },
      controlKey: `secrets/sec-${environment}/control.json`,
      controlChecksumSha256: "checksum",
      controlBytes: Buffer.from("control"),
      expiresAt: "2026-08-24T00:10:00.000Z",
    });

    await repository.prepareMutation(mutation("dev"));
    await repository.prepareMutation(mutation("prod"));

    const heads = (dynamo.send as jest.Mock).mock.calls.map(([command]) => {
      const transaction = command as TransactWriteCommand;
      const items = transaction.input.TransactItems ?? [];
      return items
        .flatMap((item) =>
          item.Put?.Item === undefined ? [] : [item.Put.Item],
        )
        .find((item) => item.sk === "HEAD");
    });
    expect(heads).toEqual([
      expect.objectContaining({ pk: "SECRET#sec-dev" }),
      expect.objectContaining({ pk: "SECRET#sec-prod" }),
    ]);
    const lookups = (dynamo.send as jest.Mock).mock.calls.map(([command]) => {
      const transaction = command as TransactWriteCommand;
      const items = transaction.input.TransactItems ?? [];
      return items
        .flatMap((item) =>
          item.Put?.Item === undefined ? [] : [item.Put.Item],
        )
        .find((item) => item.sk === "LOOKUP");
    });
    expect(lookups).toEqual([
      expect.objectContaining({
        pk: "SECRET_NAME#dev#shared-secret",
        secretUid: "sec-dev",
      }),
      expect.objectContaining({
        pk: "SECRET_NAME#prod#shared-secret",
        secretUid: "sec-prod",
      }),
    ]);
  });

  it("does not rewrite unchanged consumer grants for a payload-only mutation", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const control = {
      schemaVersion: 1 as const,
      secretUid: "sec-payments",
      secretId: "payments-api",
      controlVersionId: "ctl-next",
      payloadVersionId: "pay-next",
      payloadKeyCount: 1,
      environment: "prod",
      state: "ACTIVE" as const,
      createdAt: "2026-08-23T00:00:00.000Z",
      createdBy: { type: "human" as const, id: "admin-1" },
      metadata: {},
      acl: [
        { consumerId: "prod-east", permissions: ["read"] as const },
        { consumerId: "prod-west", permissions: ["read"] as const },
      ],
    };
    const priorAccess = control.acl.map((grant) => ({
      pk: `CONSUMER#${grant.consumerId}`,
      sk: "SECRET#prod#sec-payments",
      consumerId: grant.consumerId,
      secretUid: "sec-payments",
      secretId: "payments-api",
      environment: "prod",
      permissions: ["read"] as const,
      controlVersionId: "ctl-prior",
      payloadVersionId: "pay-prior",
      state: "ACTIVE" as const,
      changeKind: "secret.changed" as const,
    }));
    const completed: CompletedMutation = {
      prepared: {
        operationId: "op-1",
        idempotencyKey: "payload-update-key",
        actor: { type: "human", id: "admin-1" },
        requestDigest: "digest",
        secretId: control.secretId,
        secretUid: "sec-payments",
        environment: control.environment,
        expectedControlVersionId: "ctl-prior",
        control,
        controlKey: "controls/payments-api/ctl-next.json",
        controlChecksumSha256: "checksum-control",
        controlBytes: Buffer.from("control"),
        payload: {
          revision: {
            schemaVersion: 1,
            secretUid: "sec-payments",
            secretId: control.secretId,
            payloadVersionId: "pay-next",
            environment: control.environment,
            createdAt: control.createdAt,
            createdBy: control.createdBy,
            payload: {
              algorithm: "AES-256-GCM",
              encryptedDataKey: "key",
              iv: "iv",
              tag: "tag",
              ciphertext: "ciphertext",
            },
          },
          key: "payloads/payments-api/pay-next.json",
          checksumSha256: "checksum-payload",
          bytes: Buffer.from("payload"),
        },
        expiresAt: "2026-08-23T00:10:00.000Z",
      },
      controlObject: {
        bucket: "revisions",
        key: "controls/payments-api/ctl-next.json",
        versionId: "control-version",
        checksumSha256: "checksum-control",
      },
      payloadObject: {
        bucket: "revisions",
        key: "payloads/payments-api/pay-next.json",
        versionId: "payload-version",
        checksumSha256: "checksum-payload",
      },
      priorHead: {
        pk: "SECRET#sec-payments",
        sk: "HEAD",
        secretUid: "sec-payments",
        secretId: "payments-api",
        environment: "prod",
        controlVersionId: "ctl-prior",
        payloadVersionId: "pay-prior",
        state: "ACTIVE",
      },
      priorAccess,
    };

    await repository.completeMutation(completed);

    const command = (dynamo.send as jest.Mock).mock.calls
      .map((call) => call[0])
      .find(
        (value) => value instanceof TransactWriteCommand,
      ) as TransactWriteCommand;
    const items = command.input.TransactItems ?? [];
    const putItems = items.flatMap((item) =>
      item.Put?.Item === undefined ? [] : [item.Put.Item],
    );
    expect(putItems).not.toEqual(
      expect.arrayContaining([
        expect.objectContaining({ pk: "CONSUMER#prod-east" }),
        expect.objectContaining({ pk: "CONSUMER#prod-west" }),
      ]),
    );
    expect(putItems).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          pk: expect.stringMatching(/^NOTIFICATION#/),
          consumerIds: ["prod-east", "prod-west"],
          kind: "secret.changed",
          controlVersionId: "ctl-next",
          payloadVersionId: "pay-next",
        }),
      ]),
    );
  });

  it("atomically replaces a full ACL and emits grouped grant and revocation hints", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Item: { epoch: "epoch", sequence: 5, ready: true },
        })
        .mockResolvedValueOnce({ Item: { syncSequence: 3 } })
        .mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const revokedConsumerIds = Array.from(
      { length: 40 },
      (_, index) => `old-${index}`,
    );
    const grantedConsumerIds = Array.from(
      { length: 40 },
      (_, index) => `new-${index}`,
    );
    const control = {
      schemaVersion: 1 as const,
      secretUid: "sec-payments",
      secretId: "payments-api",
      controlVersionId: "ctl-next",
      payloadVersionId: "pay-next",
      payloadKeyCount: 1,
      environment: "prod",
      state: "ACTIVE" as const,
      createdAt: "2026-08-23T00:00:00.000Z",
      createdBy: { type: "human" as const, id: "admin-1" },
      metadata: {},
      acl: grantedConsumerIds.map((consumerId) => ({
        consumerId,
        permissions: ["read"] as const,
      })),
    };
    const completed: CompletedMutation = {
      prepared: {
        operationId: "op-2",
        idempotencyKey: "acl-replacement-key",
        actor: { type: "human", id: "admin-1" },
        requestDigest: "digest",
        secretId: control.secretId,
        secretUid: "sec-payments",
        environment: control.environment,
        expectedControlVersionId: "ctl-prior",
        control,
        controlKey: "controls/payments-api/ctl-next.json",
        controlChecksumSha256: "checksum-control",
        controlBytes: Buffer.from("control"),
        payload: {
          revision: {
            schemaVersion: 1,
            secretUid: "sec-payments",
            secretId: control.secretId,
            payloadVersionId: "pay-next",
            environment: control.environment,
            createdAt: control.createdAt,
            createdBy: control.createdBy,
            payload: {
              algorithm: "AES-256-GCM",
              encryptedDataKey: "key",
              iv: "iv",
              tag: "tag",
              ciphertext: "ciphertext",
            },
          },
          key: "payloads/payments-api/pay-next.json",
          checksumSha256: "checksum-payload",
          bytes: Buffer.from("payload"),
        },
        expiresAt: "2026-08-23T00:10:00.000Z",
      },
      controlObject: {
        bucket: "revisions",
        key: "controls/payments-api/ctl-next.json",
        versionId: "control-version",
        checksumSha256: "checksum-control",
      },
      payloadObject: {
        bucket: "revisions",
        key: "payloads/payments-api/pay-next.json",
        versionId: "payload-version",
        checksumSha256: "checksum-payload",
      },
      priorHead: {
        pk: "SECRET#sec-payments",
        sk: "HEAD",
        secretUid: "sec-payments",
        secretId: "payments-api",
        environment: "prod",
        controlVersionId: "ctl-prior",
        payloadVersionId: "pay-prior",
        state: "ACTIVE",
      },
      priorAccess: revokedConsumerIds.map((consumerId) => ({
        pk: `CONSUMER#${consumerId}`,
        sk: "SECRET#prod#sec-payments",
        consumerId,
        secretUid: "sec-payments",
        secretId: "payments-api",
        environment: "prod",
        permissions: ["read"] as const,
        controlVersionId: "ctl-prior",
        payloadVersionId: "pay-prior",
        state: "ACTIVE" as const,
        changeKind: "secret.changed" as const,
      })),
    };

    await repository.completeMutation(completed);

    expect(dynamo.send).toHaveBeenCalledTimes(3);
    const command = (dynamo.send as jest.Mock).mock.calls
      .map((call) => call[0])
      .find(
        (value) => value instanceof TransactWriteCommand,
      ) as TransactWriteCommand;
    const items = command.input.TransactItems ?? [];
    const putItems = items.flatMap((item) =>
      item.Put?.Item === undefined ? [] : [item.Put.Item],
    );
    const accessItems = putItems.filter((item) =>
      String(item.pk).startsWith("CONSUMER#"),
    );
    const notifications = putItems.filter((item) =>
      String(item.pk).startsWith("NOTIFICATION#"),
    );

    expect(items).toHaveLength(90);
    expect(items.length).toBeLessThanOrEqual(100);
    expect(accessItems).toHaveLength(80);
    expect(accessItems).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          consumerId: grantedConsumerIds[0],
          permissions: ["read"],
          state: "ACTIVE",
          controlVersionId: "ctl-next",
          payloadVersionId: "pay-next",
        }),
        expect.objectContaining({
          consumerId: revokedConsumerIds[0],
          permissions: [],
          state: "REVOKED",
          controlVersionId: "ctl-next",
          payloadVersionId: "pay-next",
        }),
      ]),
    );
    expect(notifications).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          consumerIds: grantedConsumerIds,
          kind: "secret.changed",
          controlVersionId: "ctl-next",
          payloadVersionId: "pay-next",
        }),
        expect.objectContaining({
          consumerIds: revokedConsumerIds,
          kind: "secret.revoked",
          controlVersionId: "ctl-next",
        }),
      ]),
    );
    const revocation = notifications.find(
      (item) => item.kind === "secret.revoked",
    );
    expect(revocation).not.toHaveProperty("payloadVersionId");
  });

  it("hydrates listed access grants from each secret's current head", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Items: [
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#payments-api",
              consumerId: "prod-east",
              secretId: "payments-api",
              environment: "prod",
              permissions: ["read"],
              controlVersionId: "ctl-prior",
              payloadVersionId: "pay-prior",
              state: "ACTIVE",
              changeKind: "secret.changed",
            },
          ],
        })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET#prod#payments-api",
            sk: "HEAD",
            secretId: "payments-api",
            environment: "prod",
            controlVersionId: "ctl-current",
            payloadVersionId: "pay-current",
            state: "ACTIVE",
          },
        }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listAccess("prod-east", "prod");

    expect(page.changes).toEqual([
      expect.objectContaining({
        controlVersionId: "ctl-current",
        payloadVersionId: "pay-current",
      }),
    ]);
  });

  it("turns a still-stored grant into a revocation when its UID head is archived", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Items: [
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#sec-payments",
              consumerId: "prod-east",
              secretUid: "sec-payments",
              secretId: "payments-api",
              environment: "prod",
              permissions: ["read"],
              controlVersionId: "ctl-prior",
              payloadVersionId: "pay-prior",
              state: "ACTIVE",
              changeKind: "secret.changed",
            },
          ],
        })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET#sec-payments",
            sk: "HEAD",
            secretUid: "sec-payments",
            secretId: "payments-api",
            environment: "prod",
            controlVersionId: "ctl-archived",
            state: "ARCHIVED",
          },
        }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listAccess("prod-east", "prod");

    expect(page.changes).toEqual([
      expect.objectContaining({
        permissions: [],
        payloadVersionId: undefined,
        state: "REVOKED",
        changeKind: "secret.revoked",
      }),
    ]);
  });

  it("prefers the live UID over an archived revocation when a secret ID is reused", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Items: [
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#sec-archived",
              consumerId: "prod-east",
              secretUid: "sec-archived",
              secretId: "payments-api",
              environment: "prod",
              permissions: [],
              controlVersionId: "ctl-archived",
              state: "REVOKED",
              changeKind: "secret.revoked",
            },
            {
              pk: "CONSUMER#prod-east",
              sk: "SECRET#prod#sec-reused",
              consumerId: "prod-east",
              secretUid: "sec-reused",
              secretId: "payments-api",
              environment: "prod",
              permissions: ["read"],
              controlVersionId: "ctl-created",
              payloadVersionId: "pay-created",
              state: "ACTIVE",
              changeKind: "secret.changed",
            },
          ],
        })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET#sec-reused",
            sk: "HEAD",
            secretUid: "sec-reused",
            secretId: "payments-api",
            environment: "prod",
            controlVersionId: "ctl-current",
            payloadVersionId: "pay-current",
            state: "ACTIVE",
          },
        })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET_NAME#prod#payments-api",
            sk: "LOOKUP",
            secretUid: "sec-reused",
          },
        }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listAccess("prod-east", "prod");

    expect(page.changes).toEqual([
      expect.objectContaining({
        secretUid: "sec-reused",
        state: "ACTIVE",
        controlVersionId: "ctl-current",
        payloadVersionId: "pay-current",
      }),
    ]);
  });

  it("archives atomically by moving the catalog head, revoking grants, and deleting only its name lookup", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const control = {
      schemaVersion: 1 as const,
      secretUid: "sec-payments",
      secretId: "payments-api",
      controlVersionId: "ctl-archived",
      payloadVersionId: "pay-current",
      payloadKeyCount: 1,
      environment: "prod",
      state: "ARCHIVED" as const,
      createdAt: "2026-08-24T00:00:00.000Z",
      createdBy: { type: "human" as const, id: "admin-1" },
      metadata: { description: "old payments API" },
      acl: [],
    };
    const completed: CompletedMutation = {
      prepared: {
        operationId: "archive-op",
        idempotencyKey: "archive-payments-api",
        actor: { type: "human", id: "admin-1" },
        requestDigest: "digest",
        secretId: control.secretId,
        secretUid: control.secretUid,
        environment: control.environment,
        expectedControlVersionId: "ctl-current",
        archive: true,
        control,
        controlKey: "secrets/sec-payments/control/ctl-archived.json",
        controlChecksumSha256: "checksum",
        controlBytes: Buffer.from("control"),
        expiresAt: "2026-08-24T00:10:00.000Z",
      },
      controlObject: {
        bucket: "revisions",
        key: "secrets/sec-payments/control/ctl-archived.json",
        versionId: "control-version",
        checksumSha256: "checksum",
      },
      priorHead: {
        pk: "SECRET#sec-payments",
        sk: "HEAD",
        secretUid: "sec-payments",
        secretId: "payments-api",
        environment: "prod",
        controlVersionId: "ctl-current",
        payloadVersionId: "pay-current",
        state: "ACTIVE",
      },
      priorAccess: [
        {
          pk: "CONSUMER#prod-east",
          sk: "SECRET#prod#sec-payments",
          consumerId: "prod-east",
          secretUid: "sec-payments",
          secretId: "payments-api",
          environment: "prod",
          permissions: ["read"],
          controlVersionId: "ctl-current",
          payloadVersionId: "pay-current",
          state: "ACTIVE",
          changeKind: "secret.changed",
        },
      ],
    };

    await repository.completeMutation(completed);

    const command = (dynamo.send as jest.Mock).mock.calls
      .map((call) => call[0])
      .find(
        (value) => value instanceof TransactWriteCommand,
      ) as TransactWriteCommand;
    const items = command.input.TransactItems ?? [];
    expect(items).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          Update: expect.objectContaining({
            Key: { pk: "SECRET#sec-payments", sk: "HEAD" },
            ExpressionAttributeValues: expect.objectContaining({
              ":catalogPk": "ARCHIVED_CATALOG#prod",
              ":state": "ARCHIVED",
            }),
          }),
        }),
        expect.objectContaining({
          Delete: expect.objectContaining({
            Key: {
              pk: "SECRET_NAME#prod#payments-api",
              sk: "LOOKUP",
            },
            ConditionExpression: "secretUid = :secretUid",
            ExpressionAttributeValues: { ":secretUid": "sec-payments" },
          }),
        }),
        expect.objectContaining({
          Put: expect.objectContaining({
            Item: expect.objectContaining({
              pk: "CONSUMER#prod-east",
              permissions: [],
              state: "REVOKED",
              changeKind: "secret.revoked",
            }),
          }),
        }),
        expect.objectContaining({
          Put: expect.objectContaining({
            Item: expect.objectContaining({
              consumerIds: ["prod-east"],
              kind: "secret.revoked",
            }),
          }),
        }),
      ]),
    );
    expect(items).not.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          Put: expect.objectContaining({
            Item: expect.objectContaining({ kind: "secret.changed" }),
          }),
        }),
      ]),
    );
  });

  it("stores environment definitions in a bounded, dedicated registry", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    const environment = {
      pk: "SYSTEM#ENVIRONMENTS" as const,
      sk: "ENVIRONMENT#prod",
      name: "prod",
      createdAt: "2026-08-23T00:00:00.000Z",
      createdBy: { type: "human" as const, id: "admin-1" },
    };

    await repository.createEnvironment(environment);

    const command = (dynamo.send as jest.Mock).mock.calls
      .map((call) => call[0])
      .find(
        (value) => value instanceof TransactWriteCommand,
      ) as TransactWriteCommand;
    expect(command.input.TransactItems).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          Put: expect.objectContaining({
            Item: environment,
            ConditionExpression: "attribute_not_exists(pk)",
          }),
        }),
        expect.objectContaining({
          Update: expect.objectContaining({
            Key: { pk: "SYSTEM#ENVIRONMENTS", sk: "STATE" },
            ConditionExpression:
              "attribute_not_exists(environmentCount) OR environmentCount < :maximum",
          }),
        }),
      ]),
    );
  });

  it("reads only environment records from the dedicated registry", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({
        Items: [
          { pk: "SYSTEM#ENVIRONMENTS", sk: "ENVIRONMENT#prod", name: "prod" },
        ],
      }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await repository.listEnvironments();

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
      ExpressionAttributeValues: {
        ":pk": "SYSTEM#ENVIRONMENTS",
        ":prefix": "ENVIRONMENT#",
      },
      Limit: 101,
      ConsistentRead: true,
    });
  });

  it("requires an exact environment definition", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({
        Item: {
          pk: "SYSTEM#ENVIRONMENTS",
          sk: "ENVIRONMENT#prod",
          name: "prod",
        },
      }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await repository.requireEnvironment("prod");

    const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as GetCommand;
    expect(command.input).toMatchObject({
      Key: { pk: "SYSTEM#ENVIRONMENTS", sk: "ENVIRONMENT#prod" },
      ConsistentRead: true,
    });
  });

  it("queries the environment-scoped consumer directory", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({ Items: [] }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await repository.listConsumers("prod");

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      IndexName: "consumer-directory",
      KeyConditionExpression: "consumerDirectoryPk = :directory",
      ExpressionAttributeValues: { ":directory": "CONSUMERS#prod" },
      Limit: 100,
    });
  });

  it("returns newest-first revision history and marks an extra record as truncated", async () => {
    const revisions = Array.from({ length: 501 }, (_, index) => ({
      pk: "SECRET#sec-payments",
      sk: `CONTROL#ctl-${index}`,
      workflowState: "READY",
      serialized: {
        schemaVersion: 1,
        secretId: "payments-api",
        controlVersionId: `ctl-${index}`,
        environment: "prod",
        state: "ACTIVE",
        createdAt: "2026-08-22T00:00:00.000Z",
        createdBy: { type: "human", id: "admin" },
        metadata: { description: "Payments API" },
        acl: [],
      },
    }));
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({ Item: { secretUid: "sec-payments" } })
        .mockResolvedValueOnce({
          Item: {
            pk: "SECRET#sec-payments",
            sk: "HEAD",
            secretUid: "sec-payments",
            secretId: "payments-api",
            environment: "prod",
            controlVersionId: "ctl-current",
            state: "ACTIVE",
          },
        })
        .mockResolvedValueOnce({ Items: revisions }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listRecentControlRevisions(
      "prod",
      "payments-api",
    );

    const command = (dynamo.send as jest.Mock).mock
      .calls[2]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      IndexName: "secret-revision",
      KeyConditionExpression: "revisionPk = :secret",
      ExpressionAttributeValues: { ":secret": "SECRET#sec-payments" },
      Limit: 501,
      ScanIndexForward: false,
    });
    expect(page.revisions).toHaveLength(500);
    expect(page.truncated).toBe(true);
  });
});

describe("secret tree browsing", () => {
  const mockTreeDynamo = (
    secretItems: readonly Record<string, unknown>[],
  ): DynamoDBDocumentClient =>
    ({
      send: jest.fn(async () => ({ Items: secretItems })),
    }) as unknown as DynamoDBDocumentClient;

  it("groups descendants by immediate segment, counts recursively, and keeps unpathed secrets at the root", async () => {
    const items = [
      {
        secretId: "root-secret",
        environment: "prod",
        controlVersionId: "c1",
        state: "ACTIVE",
        metadata: {},
      },
      {
        secretId: "payments/paypal-key",
        environment: "prod",
        controlVersionId: "c2",
        state: "ACTIVE",
        metadata: {},
      },
      {
        secretId: "payments/stripe/stripe-key",
        environment: "prod",
        controlVersionId: "c3",
        state: "ACTIVE",
        metadata: {},
      },
      {
        secretId: "infra/aws/aws-key",
        environment: "prod",
        controlVersionId: "c4",
        state: "ACTIVE",
        metadata: {},
      },
    ];
    const dynamo = mockTreeDynamo(items);
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listSecretTree("prod", undefined);

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      IndexName: "catalog-path",
      KeyConditionExpression:
        "catalogPk = :catalogPk AND begins_with(catalogSk, :prefix)",
      FilterExpression: "#workflowState = :ready",
      ExpressionAttributeValues: {
        ":catalogPk": "CATALOG#prod",
        ":prefix": "PATH#",
        ":ready": "READY",
      },
      Limit: 501,
    });
    expect(dynamo.send).toHaveBeenCalledTimes(1);
    expect(page.truncated).toBe(false);
    expect(page.secrets.map((secret) => secret.secretId)).toEqual([
      "root-secret",
    ]);
    expect(page.folders).toEqual([
      { segment: "infra", path: "infra", secretCount: 1, kind: "derived" },
      {
        segment: "payments",
        path: "payments",
        secretCount: 2,
        kind: "derived",
      },
    ]);
  });

  it("uses the separate archive catalog partition only when explicitly requested", async () => {
    const dynamo = mockTreeDynamo([]);
    const repository = new DynamoRepository(dynamo, config);

    await repository.listSecretTree("prod", undefined, true);

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input.ExpressionAttributeValues).toMatchObject({
      ":catalogPk": "ARCHIVED_CATALOG#prod",
      ":prefix": "PATH#",
    });
  });

  it("returns only the exact-path secret and immediate child folders at a prefix", async () => {
    const items = [
      {
        secretId: "payments/paypal-key",
        environment: "prod",
        controlVersionId: "c1",
        state: "ACTIVE",
        metadata: {},
      },
      {
        secretId: "payments/stripe/stripe-key",
        environment: "prod",
        controlVersionId: "c2",
        state: "ACTIVE",
        metadata: {},
      },
      {
        secretId: "payments/stripe/live/stripe-live-key",
        environment: "prod",
        controlVersionId: "c3",
        state: "ACTIVE",
        metadata: {},
      },
    ];
    const dynamo = mockTreeDynamo(items);
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listSecretTree("prod", "payments");

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      ExpressionAttributeValues: {
        ":catalogPk": "CATALOG#prod",
        ":prefix": "PATH#payments/",
        ":ready": "READY",
      },
    });
    expect(page.secrets.map((secret) => secret.secretId)).toEqual([
      "payments/paypal-key",
    ]);
    expect(page.folders).toEqual([
      {
        segment: "stripe",
        path: "payments/stripe",
        secretCount: 2,
        kind: "derived",
      },
    ]);
  });

  it("caps the internal scan and reports truncated instead of returning a cursor", async () => {
    const items = Array.from({ length: 501 }, (_, index) => ({
      secretId: `secret-${String(index).padStart(4, "0")}`,
      environment: "prod",
      controlVersionId: `c${index}`,
      state: "ACTIVE",
      metadata: {},
    }));
    const dynamo = mockTreeDynamo(items);
    const repository = new DynamoRepository(dynamo, config);

    const page = await repository.listSecretTree("prod", undefined);

    expect(page.truncated).toBe(true);
    expect(page.secrets).toHaveLength(500);
  });
});

describe("secret catalog search", () => {
  it("matches a secretId substring case-insensitively and composes with pathPrefix and tags", async () => {
    const items = [
      {
        secretId: "stripe-live-key",
        environment: "prod",
        controlVersionId: "c1",
        state: "ACTIVE",
        metadata: { description: "unrelated" },
      },
      {
        secretId: "paypal-key",
        environment: "prod",
        controlVersionId: "c2",
        state: "ACTIVE",
        metadata: {},
      },
    ];
    const dynamo = {
      send: jest.fn().mockResolvedValue({ Items: items }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const result = await repository.searchSecrets(
      "prod",
      "payments",
      { owner: "payments" },
      "STRIPE",
    );

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input).toMatchObject({
      IndexName: "catalog-path",
      KeyConditionExpression:
        "catalogPk = :catalogPk AND begins_with(catalogSk, :pathPrefix)",
      FilterExpression:
        "#workflowState = :ready AND catalogTags.#tagKey0 = :tagValue0",
      ExpressionAttributeValues: {
        ":catalogPk": "CATALOG#prod",
        ":pathPrefix": "PATH#payments/",
        ":ready": "READY",
        ":tagValue0": "payments",
      },
      Limit: 501,
    });
    expect(result.secrets.map((secret) => secret.secretId)).toEqual([
      "stripe-live-key",
    ]);
    expect(result.truncated).toBe(false);
  });

  it("matches a metadata.description substring", async () => {
    const items = [
      {
        secretId: "database-credentials",
        environment: "prod",
        controlVersionId: "c1",
        state: "ACTIVE",
        metadata: { description: "Stripe webhook signing secret" },
      },
      {
        secretId: "other-secret",
        environment: "prod",
        controlVersionId: "c2",
        state: "ACTIVE",
        metadata: { description: "unrelated" },
      },
    ];
    const dynamo = {
      send: jest.fn().mockResolvedValue({ Items: items }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const result = await repository.searchSecrets(
      "prod",
      undefined,
      {},
      "webhook",
    );

    expect(result.secrets.map((secret) => secret.secretId)).toEqual([
      "database-credentials",
    ]);
  });

  it("searches archived records only when archived is explicitly true", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({ Items: [] }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await repository.searchSecrets("prod", undefined, {}, "legacy", true);

    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as QueryCommand;
    expect(command.input.ExpressionAttributeValues).toMatchObject({
      ":catalogPk": "ARCHIVED_CATALOG#prod",
      ":pathPrefix": "PATH#",
    });
  });

  it("caps the internal scan and reports truncated instead of returning a cursor", async () => {
    const items = Array.from({ length: 501 }, (_, index) => ({
      secretId: `stripe-secret-${String(index).padStart(4, "0")}`,
      environment: "prod",
      controlVersionId: `c${index}`,
      state: "ACTIVE",
      metadata: {},
    }));
    const dynamo = {
      send: jest.fn().mockResolvedValue({ Items: items }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    const result = await repository.searchSecrets(
      "prod",
      undefined,
      {},
      "stripe",
    );

    expect(result.truncated).toBe(true);
    expect(result.secrets).toHaveLength(500);
  });
});

describe("agent identity self-rotation write", () => {
  const identity = {
    fingerprint: "new",
    consumerId: "agent-a",
    environment: "prod",
    kind: "api" as const,
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    certificatePem: "pem",
  };
  const actor = { type: "consumer" as const, id: "caller" };
  const cancelled = (...codes: string[]): Error =>
    Object.assign(new Error("cancelled"), {
      name: "TransactionCanceledException",
      CancellationReasons: codes.map((Code) => ({ Code })),
    });

  it("adds a conditional predecessor update as the third item", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
      fingerprint: "caller",
      rotatedAt: "2026-06-01T00:00:00.000Z",
    });
    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as TransactWriteCommand;
    const items = command.input.TransactItems ?? [];
    // Item 4 is the check that the consumer is still ACTIVE (not retired).
    expect(items).toHaveLength(4);
    const update = items[2]?.Update;
    expect(update?.Key).toEqual({ pk: "IDENTITY#caller", sk: "PROFILE" });
    expect(update?.UpdateExpression).toBe(
      "SET rotatedTo = :successor, rotatedAt = :rotatedAt",
    );
    expect(update?.ConditionExpression).not.toContain(":replaceable");
    expect(update?.ExpressionAttributeValues).not.toHaveProperty(":replaceable");
    expect(update?.ExpressionAttributeValues).toMatchObject({
      ":successor": "new",
      ":consumerId": "agent-a",
    });
  });

  it("allows a replaceable successor only when one is supplied", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
      fingerprint: "caller",
      rotatedAt: "2026-06-01T00:00:00.000Z",
      replaceableSuccessor: "old-successor",
    });
    const update = (
      (dynamo.send as jest.Mock).mock.calls[0]?.[0] as TransactWriteCommand
    ).input.TransactItems?.[2]?.Update;
    expect(update?.ConditionExpression).toContain("rotatedTo = :replaceable");
    expect(update?.ExpressionAttributeValues).toMatchObject({
      ":replaceable": "old-successor",
    });
  });

  it("keeps the identity transaction minimal without a predecessor", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root");
    const command = (dynamo.send as jest.Mock).mock
      .calls[0]?.[0] as TransactWriteCommand;
    // Request record, identity, and the consumer-still-ACTIVE check.
    expect(command.input.TransactItems).toHaveLength(3);
  });

  it("maps a failed predecessor condition to identity_already_rotated", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValue(cancelled("None", "None", "ConditionalCheckFailed")),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
        fingerprint: "caller",
        rotatedAt: "2026-06-01T00:00:00.000Z",
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "identity_already_rotated" });
  });

  it("adds a consumer-profile lock item as the fourth transaction item", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
      fingerprint: "caller",
      rotatedAt: "2026-06-01T00:00:00.000Z",
      rotationLock: { expectedSeq: 2, recent: ["a", "b", "c"] },
    });
    const items = (
      (dynamo.send as jest.Mock).mock.calls[0]?.[0] as TransactWriteCommand
    ).input.TransactItems ?? [];
    expect(items).toHaveLength(4);
    const update = items[3]?.Update;
    expect(update?.Key).toEqual({ pk: "CONSUMER#agent-a", sk: "PROFILE" });
    expect(update?.UpdateExpression).toBe(
      "SET apiIdentityRotationSeq = :next, recentSelfRotatedApiFingerprints = :recent",
    );
    expect(update?.ConditionExpression).toBe(
      "#status = :active AND ((attribute_not_exists(apiIdentityRotationSeq) AND :seq = :zero) OR apiIdentityRotationSeq = :seq)",
    );
    expect(update?.ExpressionAttributeValues).toEqual({
      ":next": 3,
      ":recent": ["new", "a", "b"],
      ":seq": 2,
      ":zero": 0,
      ":active": "ACTIVE",
    });
  });

  it("starts a pre-existing consumer at sequence zero", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
      fingerprint: "caller",
      rotatedAt: "2026-06-01T00:00:00.000Z",
      rotationLock: { expectedSeq: 0, recent: [] },
    });
    const update = (
      (dynamo.send as jest.Mock).mock.calls[0]?.[0] as TransactWriteCommand
    ).input.TransactItems?.[3]?.Update;
    expect(update?.ExpressionAttributeValues).toMatchObject({
      ":next": 1,
      ":recent": ["new"],
      ":seq": 0,
      ":zero": 0,
    });
  });

  it("maps a failed consumer-lock condition to identity_rotation_conflict", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValue(
          cancelled("None", "None", "None", "ConditionalCheckFailed"),
        ),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
        fingerprint: "caller",
        rotatedAt: "2026-06-01T00:00:00.000Z",
        rotationLock: { expectedSeq: 0, recent: [] },
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "identity_rotation_conflict" });
  });

  it("maps TransactionConflict at any index to identity_rotation_conflict", async () => {
    for (const codes of [
      ["None", "TransactionConflict", "None", "None"],
      ["None", "None", "None", "TransactionConflict"],
    ]) {
      const dynamo = {
        send: jest.fn().mockRejectedValue(cancelled(...codes)),
      } as unknown as DynamoDBDocumentClient;
      const repository = new DynamoRepository(dynamo, config);
      await expect(
        repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
          fingerprint: "caller",
          rotatedAt: "2026-06-01T00:00:00.000Z",
          rotationLock: { expectedSeq: 0, recent: [] },
        }),
      ).rejects.toMatchObject({ code: "identity_rotation_conflict" });
    }
  });

  it("records a re-applied revocation with an idempotency-only put", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await repository.recordReappliedApiRevocation(
      actor,
      "key-12345",
      "digest",
      "agent-a",
      "fp",
    );
    const input = ((dynamo.send as jest.Mock).mock.calls[0]?.[0] as { input: Record<string, unknown> }).input;
    expect(input.ConditionExpression).toBe("attribute_not_exists(pk)");
    expect(input.Item).toMatchObject({
      operationType: "consumer.api.revoke",
      apiFingerprint: "fp",
      status: "READY",
    });
  });

  it("lists active API fingerprints across GSI pages", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockResolvedValueOnce({
          Items: [{ fingerprint: "a" }],
          LastEvaluatedKey: { pk: "x" },
        })
        .mockResolvedValueOnce({ Items: [{ fingerprint: "b" }] }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await expect(
      repository.listActiveConsumerApiFingerprints("agent-a"),
    ).resolves.toEqual(["a", "b"]);
  });

  it("keeps an idempotency-record collision as a generic conflict", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValue(cancelled("ConditionalCheckFailed", "None", "None")),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
        fingerprint: "caller",
        rotatedAt: "2026-06-01T00:00:00.000Z",
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "conflict" });
  });

  it("reports an indeterminate self-rotation write as retryable", async () => {
    const dynamo = {
      send: jest
        .fn()
        .mockRejectedValue(
          Object.assign(new Error("timed out"), { name: "TimeoutError" }),
        ),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);
    await expect(
      repository.createApiIdentity(actor, "key-12345", "digest", identity, "root", {
        fingerprint: "caller",
        rotatedAt: "2026-06-01T00:00:00.000Z",
      }),
    ).rejects.toMatchObject({ statusCode: 503, code: "service_unavailable" });
  });
});

describe("getIssuerRoot", () => {
  it("reads only the root certificate, strongly consistent, so the key envelope stays out of the hot path", async () => {
    const dynamo = {
      send: jest.fn().mockResolvedValue({
        Item: { rootCertificatePem: "-----BEGIN CERTIFICATE-----x-----END CERTIFICATE-----" },
      }),
    } as unknown as DynamoDBDocumentClient;
    const repository = new DynamoRepository(dynamo, config);

    await expect(repository.getIssuerRoot()).resolves.toEqual({
      rootCertificatePem: "-----BEGIN CERTIFICATE-----x-----END CERTIFICATE-----",
    });

    const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as GetCommand;
    expect(command.input).toEqual({
      TableName: "control",
      Key: { pk: "SYSTEM#ISSUER", sk: "PROFILE" },
      ConsistentRead: true,
      ProjectionExpression: "rootCertificatePem",
    });
  });

  it("returns undefined before an issuer exists", async () => {
    const dynamo = { send: jest.fn().mockResolvedValue({}) } as unknown as DynamoDBDocumentClient;
    await expect(new DynamoRepository(dynamo, config).getIssuerRoot()).resolves.toBeUndefined();
  });
});

describe("maximum payload size", () => {
  const dynamoItemBytes = (value: unknown): number => {
    if (typeof value === "string") return Buffer.byteLength(value, "utf8");
    if (typeof value === "number") return String(value).length;
    if (Array.isArray(value)) {
      return value.reduce((sum: number, item) => sum + dynamoItemBytes(item), 0);
    }
    if (typeof value === "object" && value !== null) {
      return Object.entries(value).reduce(
        (sum, [name, item]) =>
          sum + Buffer.byteLength(name, "utf8") + dynamoItemBytes(item),
        0,
      );
    }
    return 1;
  };

  it("keeps the payload workflow item small and free of ciphertext at the maximum payload size", async () => {
    const entry = { encoding: "utf8" as const, value: "" };
    const overhead = Buffer.byteLength(
      JSON.stringify({ PAYLOAD: entry }),
      "utf8",
    );
    entry.value = "x".repeat(maxPayloadBytesCeiling - overhead);
    const payload = parsePayload({ PAYLOAD: entry }, maxPayloadBytesCeiling);
    expect(Buffer.byteLength(JSON.stringify(payload), "utf8")).toBe(
      maxPayloadBytesCeiling,
    );
    const key = Buffer.alloc(32, 7);
    const kms = {
      send: jest.fn().mockImplementation(async (command: unknown) => {
        expect(command).toBeInstanceOf(GenerateDataKeyCommand);
        return { Plaintext: key, CiphertextBlob: Buffer.alloc(184, 1) };
      }),
    } as unknown as KMSClient;
    const secretId = `${"a".repeat(63)}/${"b".repeat(63)}/${"c".repeat(63)}/${"d".repeat(63)}`;
    const revision = await new EnvelopeCrypto(kms, config).encrypt(
      payload,
      {
        environment: "production",
        secretUid: "sec-00000000-0000-0000-0000-000000000000",
        secretId,
        payloadVersionId: "pay-00000000-0000-0000-0000-000000000000",
      },
      { type: "human", id: "operator-1" },
      "2026-08-22T00:00:00.000Z",
    );
    const dynamo = {
      send: jest.fn().mockResolvedValue({}),
    } as unknown as DynamoDBDocumentClient;
    await new DynamoRepository(dynamo, config).prepareMutation({
      operationId: "op-max",
      idempotencyKey: "max-payload",
      actor: { type: "human", id: "operator-1" },
      requestDigest: "digest",
      secretId,
      secretUid: revision.secretUid ?? "sec-uid",
      environment: "production",
      control: {
        schemaVersion: 1,
        secretUid: revision.secretUid ?? "sec-uid",
        secretId,
        controlVersionId: "ctl-max",
        payloadVersionId: revision.payloadVersionId,
        payloadKeyCount: 1,
        environment: "production",
        state: "ACTIVE",
        createdAt: revision.createdAt,
        createdBy: revision.createdBy,
        metadata: {},
        acl: [],
      },
      controlKey: "controls/max.json",
      controlChecksumSha256: "c".repeat(64),
      controlBytes: Buffer.from("control"),
      payload: {
        revision,
        key: `payloads/${secretId}/${revision.payloadVersionId}.json`,
        checksumSha256: "c".repeat(64),
        bytes: Buffer.from("payload"),
      },
      expiresAt: "2026-08-22T00:10:00.000Z",
    } as PreparedMutation);
    const command = (dynamo.send as jest.Mock).mock.calls
      .map((call) => call[0])
      .find((value) => value instanceof TransactWriteCommand) as TransactWriteCommand;
    const item = (command.input.TransactItems ?? [])
      .flatMap((entry) => (entry.Put?.Item === undefined ? [] : [entry.Put.Item]))
      .find((value) => String(value.sk).startsWith("PAYLOAD#"));
    expect(item).toBeDefined();
    // The ciphertext lives only in S3, so the row stays small however large
    // the payload is, far below DynamoDB's 400 KB item limit.
    expect(dynamoItemBytes(item)).toBeLessThan(5_000);
    expect(JSON.stringify(item)).not.toContain(revision.payload.ciphertext);
    expect(JSON.stringify(item)).not.toContain(revision.payload.encryptedDataKey);
    const serialized = (item as { serialized: Record<string, unknown> }).serialized;
    expect(serialized).not.toHaveProperty("payload");
    expect(serialized).toMatchObject({
      schemaVersion: 1,
      secretUid: revision.secretUid,
      secretId,
      payloadVersionId: revision.payloadVersionId,
      environment: "production",
      createdAt: revision.createdAt,
      createdBy: revision.createdBy,
    });
  });
});

describe("markRetentionDeleted", () => {
  const workflow = (sk: string) => ({
    pk: "SECRET#uid",
    sk,
    serialized: { secretId: "s" },
    workflowState: "READY" as const,
    operationId: "op",
    objectKey: "k",
    checksumSha256: "c",
    expiresAt: "2026-01-01T00:00:00.000Z",
  });
  const expressionFor = async (sk: string): Promise<string> => {
    const dynamo = { send: jest.fn().mockResolvedValue({}) } as unknown as DynamoDBDocumentClient;
    await new DynamoRepository(dynamo, config).markRetentionDeleted(workflow(sk));
    const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as UpdateCommand;
    expect(command.input.ConditionExpression).toBe("workflowState = :ready");
    return command.input.UpdateExpression ?? "";
  };

  it("removes inline ciphertext from a payload row as part of the retention update", async () => {
    expect(await expressionFor("PAYLOAD#pay-1")).toBe(
      "SET workflowState = :deleted REMOVE retentionDuePk, retentionDueSk, serialized.payload",
    );
  });

  it("leaves a control row's serialized document alone", async () => {
    expect(await expressionFor("CONTROL#ctl-1")).toBe(
      "SET workflowState = :deleted REMOVE retentionDuePk, retentionDueSk",
    );
  });
});

describe("markRetentionDeleted with the real repository", () => {
  const run = async (sk: string, serialized?: unknown): Promise<string> => {
    const dynamo = { send: jest.fn().mockResolvedValue({}) } as unknown as DynamoDBDocumentClient;
    await new DynamoRepository(dynamo, config).markRetentionDeleted({
      pk: "SECRET#uid",
      sk,
      workflowState: "READY",
      operationId: "op",
      objectKey: "k",
      checksumSha256: "c",
      expiresAt: "2026-01-01T00:00:00.000Z",
      ...(serialized === undefined ? {} : { serialized: serialized as object }),
    });
    const command = (dynamo.send as jest.Mock).mock.calls[0]?.[0] as UpdateCommand;
    return command.input.UpdateExpression ?? "";
  };
  const withRemove =
    "SET workflowState = :deleted REMOVE retentionDuePk, retentionDueSk, serialized.payload";
  const withoutRemove =
    "SET workflowState = :deleted REMOVE retentionDuePk, retentionDueSk";

  it("removes the payload from an old-shape item", async () => {
    expect(
      await run("PAYLOAD#p", { secretId: "s", payload: { ciphertext: "AAAA" } }),
    ).toBe(withRemove);
  });

  it("also removes it from a new-shape item, where the removal is a no-op", async () => {
    expect(await run("PAYLOAD#p", { secretId: "s", environment: "prod" })).toBe(withRemove);
  });

  it("omits the REMOVE when the row has no serialized map", async () => {
    expect(await run("PAYLOAD#p")).toBe(withoutRemove);
    expect(await run("PAYLOAD#p", "oops")).toBe(withoutRemove);
    expect(await run("PAYLOAD#p", ["x"])).toBe(withoutRemove);
  });
});
