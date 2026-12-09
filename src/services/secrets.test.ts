import type { AppConfig } from "../aws/config";
import type {
  AccessRecord,
  ControlRevision,
  HeadRecord,
  PayloadRevision,
} from "../domain/types";
import { SecretService } from "./secrets";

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

const head: HeadRecord = {
  pk: "SECRET#sec-database",
  sk: "HEAD",
  secretUid: "sec-database",
  secretId: "database-credentials",
  environment: "prod",
  controlVersionId: "ctl-current",
  controlObjectVersionId: "ctl-object-version",
  controlObjectKey: "secrets/sec-database/control/ctl-current.json",
  payloadVersionId: "pay-current",
  payloadKeyCount: 2,
  payloadObjectVersionId: "pay-object-version",
  payloadObjectKey: "secrets/sec-database/payload/pay-current.json",
  state: "ACTIVE",
};

const access: AccessRecord = {
  pk: "CONSUMER#prod-east",
  sk: "SECRET#prod#sec-database",
  consumerId: "prod-east",
  secretUid: "sec-database",
  secretId: "database-credentials",
  environment: "prod",
  permissions: ["read"],
  controlVersionId: "ctl-current",
  payloadVersionId: "pay-current",
  state: "ACTIVE",
  changeKind: "secret.changed",
};

const control: ControlRevision = {
  schemaVersion: 1,
  secretId: "database-credentials",
  controlVersionId: "ctl-current",
  payloadVersionId: "pay-current",
  payloadKeyCount: 2,
  environment: "prod",
  state: "ACTIVE",
  createdAt: "2026-08-22T00:00:00.000Z",
  createdBy: { type: "human", id: "admin" },
  metadata: { description: "database credentials" },
  acl: [{ consumerId: "prod-east", permissions: ["read"] }],
};

const payload: PayloadRevision = {
  schemaVersion: 1,
  secretId: "database-credentials",
  payloadVersionId: "pay-current",
  environment: "prod",
  createdAt: "2026-08-22T00:00:00.000Z",
  createdBy: { type: "human", id: "admin" },
  payload: {
    algorithm: "AES-256-GCM",
    encryptedDataKey: "key",
    iv: "iv",
    tag: "tag",
    ciphertext: "ciphertext",
  },
};

describe("SecretService.read", () => {
  it("does not authorize a denied grant", async () => {
    const repository = {
      getAccessAndHead: jest.fn().mockResolvedValue({
        access: { ...access, permissions: [] },
        head,
      }),
    };
    const objects = { getJson: jest.fn() };
    const crypto = { decrypt: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );
    const authorized = jest.fn().mockResolvedValue(undefined);

    await expect(
      service.read(
        "prod-east",
        "prod",
        "database-credentials",
        undefined,
        authorized,
      ),
    ).rejects.toMatchObject({ code: "forbidden" });

    expect(authorized).not.toHaveBeenCalled();
    expect(objects.getJson).not.toHaveBeenCalled();
    expect(crypto.decrypt).not.toHaveBeenCalled();
  });

  it("authorizes against the current head when a grant projection has an older payload pointer", async () => {
    const repository = {
      getAccessAndHead: jest.fn().mockResolvedValue({
        access: {
          ...access,
          controlVersionId: "ctl-prior",
          payloadVersionId: "pay-prior",
        },
        head,
      }),
    };
    const objects = {
      getJson: jest
        .fn()
        .mockResolvedValueOnce(control)
        .mockResolvedValueOnce(payload),
    };
    const crypto = {
      decrypt: jest.fn().mockResolvedValue({
        PASSWORD: { encoding: "utf8", value: "current-value" },
      }),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );

    await expect(
      service.read("prod-east", "prod", "database-credentials"),
    ).resolves.toMatchObject({
      controlVersionId: "ctl-current",
      payloadVersionId: "pay-current",
    });
    expect(crypto.decrypt).toHaveBeenCalledWith(payload);
  });

  it("fails closed when an immutable control document does not match the authorized head", async () => {
    const repository = {
      getAccessAndHead: jest.fn().mockResolvedValue({ access, head }),
    };
    const objects = {
      getJson: jest
        .fn()
        .mockResolvedValue({ ...control, secretId: "other-secret" }),
    };
    const crypto = { decrypt: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );
    const authorized = jest.fn().mockResolvedValue(undefined);

    await expect(
      service.read(
        "prod-east",
        "prod",
        "database-credentials",
        undefined,
        authorized,
      ),
    ).rejects.toMatchObject({ code: "service_unavailable" });

    expect(authorized).toHaveBeenCalledTimes(1);
    expect(crypto.decrypt).not.toHaveBeenCalled();
  });

  it("fails closed when an immutable payload document does not match the authorized head", async () => {
    const repository = {
      getAccessAndHead: jest.fn().mockResolvedValue({ access, head }),
    };
    const objects = {
      getJson: jest
        .fn()
        .mockResolvedValueOnce(control)
        .mockResolvedValueOnce({ ...payload, environment: "other" }),
    };
    const crypto = { decrypt: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );

    await expect(
      service.read("prod-east", "prod", "database-credentials"),
    ).rejects.toMatchObject({ code: "service_unavailable" });

    expect(crypto.decrypt).not.toHaveBeenCalled();
  });
});

describe("SecretService.read conditional hits", () => {
  it("returns notModified without invoking onAuthorized or reading the payload", async () => {
    const repository = {
      getAccessAndHead: jest.fn().mockResolvedValue({ access, head }),
    };
    const objects = { getJson: jest.fn() };
    const crypto = { decrypt: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );
    const authorized = jest.fn().mockResolvedValue(undefined);

    await expect(
      service.read(
        "prod-east",
        "prod",
        "database-credentials",
        head.controlVersionId,
        authorized,
      ),
    ).resolves.toMatchObject({ notModified: true });

    expect(authorized).not.toHaveBeenCalled();
    expect(objects.getJson).not.toHaveBeenCalled();
    expect(crypto.decrypt).not.toHaveBeenCalled();
  });
});

describe("SecretService.create", () => {
  it("rejects an environment that an administrator has not defined", async () => {
    const environments = {
      require: jest.fn().mockRejectedValue({ code: "not_found" }),
    };
    const service = new SecretService(
      {} as never,
      {} as never,
      {} as never,
      config,
      environments as never,
    );

    await expect(
      service.create({
        secretId: "staging-secret",
        environment: "staging",
        metadata: {},
        acl: [],
        actor: { type: "human", id: "admin" },
        idempotencyKey: "defined-environments-only",
      }),
    ).rejects.toMatchObject({ code: "not_found" });
    expect(environments.require).toHaveBeenCalledWith("staging");
  });

  const reservedCreate = (getHead: jest.Mock, secretId: string) => {
    const environments = { require: jest.fn().mockResolvedValue({}) };
    const service = new SecretService(
      { getHead } as never,
      {} as never,
      {} as never,
      config,
      environments as never,
    );
    return service.create({
      secretId,
      environment: "staging",
      metadata: {},
      acl: [],
      actor: { type: "human", id: "admin" },
      idempotencyKey: "reserved-id-check",
    });
  };

  it.each(["team/payload", "tree"])(
    "refuses a free reserved ID %s with 400",
    async (secretId) => {
      const getHead = jest.fn().mockResolvedValue(undefined);
      await expect(reservedCreate(getHead, secretId)).rejects.toMatchObject({
        statusCode: 400,
        code: "bad_request",
      });
      expect(getHead).toHaveBeenCalledWith("staging", secretId);
    },
  );

  it("returns 409 for a reserved ID that already exists, so adoption still works", async () => {
    const getHead = jest.fn().mockResolvedValue({ secretUid: "sec-existing" });
    await expect(reservedCreate(getHead, "team/payload")).rejects.toMatchObject(
      { statusCode: 409 },
    );
  });
});

describe("SecretService.readAdminPayload", () => {
  it("decrypts only the current immutable active payload", async () => {
    const repository = { requireHead: jest.fn().mockResolvedValue(head) };
    const objects = {
      getJson: jest
        .fn()
        .mockResolvedValueOnce(control)
        .mockResolvedValueOnce(payload),
    };
    const crypto = {
      decrypt: jest
        .fn()
        .mockResolvedValue({ PASSWORD: { encoding: "utf8", value: "value" } }),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );

    await expect(
      service.readAdminPayload("prod", "database-credentials"),
    ).resolves.toEqual({
      controlVersionId: "ctl-current",
      payloadVersionId: "pay-current",
      payload: { PASSWORD: { encoding: "utf8", value: "value" } },
    });

    expect(repository.requireHead).toHaveBeenCalledWith(
      "prod",
      "database-credentials",
    );
    expect(objects.getJson).toHaveBeenCalledTimes(2);
    expect(crypto.decrypt).toHaveBeenCalledWith(payload);
  });

  it("does not decrypt a secret without an active payload", async () => {
    const repository = {
      requireHead: jest
        .fn()
        .mockResolvedValue({ ...head, state: "PENDING_VALUE" }),
    };
    const objects = { getJson: jest.fn() };
    const crypto = { decrypt: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      crypto as never,
      config,
      {} as never,
    );

    await expect(
      service.readAdminPayload("prod", "database-credentials"),
    ).rejects.toMatchObject({
      code: "not_found",
    });
    expect(objects.getJson).not.toHaveBeenCalled();
    expect(crypto.decrypt).not.toHaveBeenCalled();
  });
});

describe("SecretService.update", () => {
  it("preserves the payload entry count across a metadata-only revision", async () => {
    let preparedControl: ControlRevision | undefined;
    const repository = {
      requireHead: jest.fn().mockResolvedValue(head),
      getConsumer: jest.fn().mockResolvedValue({
        status: "ACTIVE",
        environment: "prod",
      }),
      getAgentGrantForConsumer: jest.fn().mockResolvedValue(undefined),
      getAccess: jest.fn().mockResolvedValue(access),
      getIdempotency: jest.fn().mockResolvedValue(undefined),
      prepareMutation: jest
        .fn()
        .mockImplementation(
          async (prepared: { readonly control: ControlRevision }) => {
            preparedControl = prepared.control;
          },
        ),
      completeMutation: jest.fn().mockResolvedValue(undefined),
    };
    const objects = {
      getJson: jest.fn().mockResolvedValue(control),
      putImmutable: jest.fn().mockResolvedValue({
        bucket: "revisions",
        key: "control",
        versionId: "new-version",
        checksumSha256: "checksum",
      }),
      extendComplianceRetention: jest.fn().mockResolvedValue(undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await service.update({
      secretId: "database-credentials",
      environment: "prod",
      expectedControlVersionId: "ctl-current",
      metadata: { description: "renamed database credentials" },
      actor: { type: "human", id: "admin" },
      idempotencyKey: "metadata-count-inheritance",
    });

    expect(preparedControl?.payloadKeyCount).toBe(2);
  });

  it("preserves an AgentGrant-derived ACL row during an unrelated secret update", async () => {
    const repository = {
      requireHead: jest.fn().mockResolvedValue(head),
      getConsumer: jest.fn().mockResolvedValue({
        status: "ACTIVE",
        environment: "prod",
      }),
      getAgentGrantForConsumer: jest.fn().mockResolvedValue({
        grantId: "grant-prod-east",
      }),
      getAccess: jest.fn().mockResolvedValue(access),
      getIdempotency: jest.fn().mockResolvedValue(undefined),
      prepareMutation: jest.fn().mockResolvedValue(undefined),
      completeMutation: jest.fn().mockResolvedValue(undefined),
    };
    const objects = {
      getJson: jest.fn().mockResolvedValue(control),
      putImmutable: jest.fn().mockResolvedValue({
        bucket: "revisions",
        key: "control",
        versionId: "new-version",
        checksumSha256: "checksum",
      }),
      extendComplianceRetention: jest.fn().mockResolvedValue(undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await expect(
      service.update({
        secretId: "database-credentials",
        environment: "prod",
        expectedControlVersionId: "ctl-current",
        metadata: { description: "changed without ACL mutation" },
        actor: { type: "human", id: "admin" },
        idempotencyKey: "preserve-agent-projection",
      }),
    ).resolves.toMatchObject({
      controlVersionId: expect.stringMatching(/^ctl-/),
    });
  });

  const aclUpdateService = (
    prior: readonly { consumerId: string; permissions: ["read"] }[],
    agentIds: readonly string[],
  ) => {
    let prepared: ControlRevision | undefined;
    const repository = {
      requireHead: jest.fn().mockResolvedValue(head),
      getConsumer: jest
        .fn()
        .mockResolvedValue({ status: "ACTIVE", environment: "prod" }),
      getAgentGrantForConsumer: jest.fn(async (consumerId: string) =>
        agentIds.includes(consumerId) ? { grantId: "grant" } : undefined,
      ),
      getAccess: jest.fn().mockResolvedValue(access),
      getIdempotency: jest.fn().mockResolvedValue(undefined),
      prepareMutation: jest.fn(
        async (input: { readonly control: ControlRevision }) => {
          prepared = input.control;
        },
      ),
      completeMutation: jest.fn().mockResolvedValue(undefined),
    };
    const objects = {
      getJson: jest.fn().mockResolvedValue({ ...control, acl: prior }),
      putImmutable: jest.fn().mockResolvedValue({
        bucket: "revisions",
        key: "control",
        versionId: "new-version",
        checksumSha256: "checksum",
      }),
      extendComplianceRetention: jest.fn().mockResolvedValue(undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );
    return {
      repository,
      update: async (
        acl: readonly { consumerId: string; permissions: ["read"] }[],
        preserveAgentAcl = true,
      ) => {
        await service.update({
          secretId: "database-credentials",
          environment: "prod",
          expectedControlVersionId: "ctl-current",
          acl,
          preserveAgentAcl,
          actor: { type: "human", id: "admin" },
          idempotencyKey: "acl-update",
        });
        return prepared;
      },
    };
  };
  const row = (consumerId: string) => ({
    consumerId,
    permissions: ["read" as const] as ["read"],
  });

  it("keeps an AgentGrant-derived ACL row that an admin ACL replacement omits", async () => {
    const { update } = aclUpdateService(
      [row("human-a"), row("agent-a"), row("agent-b")],
      ["agent-a", "agent-b"],
    );

    const next = await update([row("human-b"), row("human-a")]);

    expect(next?.acl).toEqual([
      row("human-b"),
      row("human-a"),
      row("agent-a"),
      row("agent-b"),
    ]);
  });

  it("still refuses an admin write that changes or adds an AgentGrant-derived row", async () => {
    const changed = aclUpdateService([row("agent-a")], ["agent-a"]);
    await expect(
      changed.update([
        { consumerId: "agent-a", permissions: [] as unknown as ["read"] },
      ]),
    ).rejects.toMatchObject({ code: "conflict" });

    const added = aclUpdateService([row("human-a")], ["agent-new"]);
    await expect(
      added.update([row("human-a"), row("agent-new")]),
    ).rejects.toMatchObject({ code: "conflict" });
  });

  it("refuses an omitted AgentGrant-derived row unless preserveAgentAcl is set", async () => {
    const { update } = aclUpdateService(
      [row("human-a"), row("agent-a")],
      ["agent-a"],
    );

    await expect(update([row("human-a")], false)).rejects.toMatchObject({
      code: "conflict",
    });
  });

  it("rejects an oversized ACL change before taking the mutation lease", async () => {
    const agents = Array.from({ length: 13 }, (_, i) => `agent-${i}`);
    const prior = [
      ...Array.from({ length: 40 }, (_, i) => row(`old-${i}`)),
      ...agents.map(row),
    ];
    const { update, repository } = aclUpdateService(prior, agents);

    await expect(
      update(Array.from({ length: 40 }, (_, i) => row(`new-${i}`))),
    ).rejects.toMatchObject({ code: "bad_request" });
    expect(repository.prepareMutation).not.toHaveBeenCalled();
    expect(repository.completeMutation).not.toHaveBeenCalled();
  });

  it("accepts a change at the access-write bound", async () => {
    const agents = Array.from({ length: 10 }, (_, i) => `agent-${i}`);
    const prior = [
      ...Array.from({ length: 40 }, (_, i) => row(`old-${i}`)),
      ...agents.map(row),
    ];
    const { update } = aclUpdateService(prior, agents);

    const next = await update(
      Array.from({ length: 40 }, (_, i) => row(`new-${i}`)),
    );

    expect(next?.acl).toHaveLength(50);
  });
});

describe("SecretService.revokeConsumerSecretGrant", () => {
  it("never carries an agent row forward on an internal agent revoke", async () => {
    let preparedControl: ControlRevision | undefined;
    const currentControl: ControlRevision = {
      ...control,
      acl: [
        { consumerId: "prod-east", permissions: ["read"] },
        { consumerId: "agent-a", permissions: ["read"] },
      ],
    };
    const repository = {
      getConsumer: jest.fn(async () => ({
        consumerId: "agent-a",
        environment: "prod",
        status: "ACTIVE",
      })),
      getAgentGrantForConsumer: jest.fn(async () => ({ grantId: "grant" })),
      requireHead: jest.fn(async () => head),
      getAccess: jest.fn(async () => access),
      getIdempotency: jest.fn(async () => undefined),
      prepareMutation: jest.fn(
        async (prepared: { readonly control: ControlRevision }) => {
          preparedControl = prepared.control;
        },
      ),
      completeMutation: jest.fn(async () => undefined),
    };
    const objects = {
      getJson: jest.fn(async () => currentControl),
      putImmutable: jest.fn(async () => ({
        bucket: "revisions",
        key: "control",
        versionId: "new-version",
        checksumSha256: "checksum",
      })),
      extendComplianceRetention: jest.fn(async () => undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await service.revokeConsumerSecretGrant({
      consumerId: "agent-a",
      secretId: "database-credentials",
      actor: { type: "human", id: "admin" },
      idempotencyKey: "internal-agent-revoke",
      allowAgentAcl: true,
    });

    expect(preparedControl?.acl).toEqual([
      { consumerId: "prod-east", permissions: ["read"] },
    ]);
  });

  it("removes only the target consumer from the source ACL and emits a normal revision", async () => {
    let preparedControl: ControlRevision | undefined;
    const currentControl: ControlRevision = {
      ...control,
      acl: [
        { consumerId: "prod-east", permissions: ["read"] },
        { consumerId: "prod-west", permissions: ["read"] },
      ],
    };
    const repository = {
      getConsumer: jest.fn(async () => ({
        consumerId: "prod-east",
        environment: "prod",
        status: "ACTIVE",
      })),
      getAgentGrantForConsumer: jest.fn(async () => undefined),
      requireHead: jest.fn(async () => head),
      getAccess: jest.fn(async () => access),
      getIdempotency: jest.fn(async () => undefined),
      prepareMutation: jest.fn(
        async (prepared: { readonly control: ControlRevision }) => {
          preparedControl = prepared.control;
        },
      ),
      completeMutation: jest.fn(async () => undefined),
    };
    const objects = {
      getJson: jest.fn(async () => currentControl),
      putImmutable: jest.fn(async () => ({
        bucket: "revisions",
        key: "control",
        versionId: "new-version",
        checksumSha256: "checksum",
      })),
      extendComplianceRetention: jest.fn(async () => undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await service.revokeConsumerSecretGrant({
      consumerId: "prod-east",
      secretId: "database-credentials",
      actor: { type: "human", id: "admin" },
      idempotencyKey: "revoke-prod-east-database",
    });

    expect(preparedControl?.acl).toEqual([
      { consumerId: "prod-west", permissions: ["read"] },
    ]);
    expect(repository.requireHead).toHaveBeenCalledWith(
      "prod",
      "database-credentials",
    );
  });

  it("refuses a revoke when the consumer is absent from the secret ACL", async () => {
    const repository = {
      getConsumer: jest.fn(async () => ({
        consumerId: "prod-east",
        environment: "prod",
      })),
      getAgentGrantForConsumer: jest.fn(async () => undefined),
      requireHead: jest.fn(async () => head),
    };
    const objects = { getJson: jest.fn(async () => control) };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await expect(
      service.revokeConsumerSecretGrant({
        consumerId: "prod-west",
        secretId: "database-credentials",
        actor: { type: "human", id: "admin" },
        idempotencyKey: "revoke-prod-west-database",
      }),
    ).rejects.toMatchObject({ code: "not_found" });
  });

  it("refuses direct ACL revocation for an AgentGrant consumer", async () => {
    const repository = {
      getConsumer: jest.fn(async () => ({
        consumerId: "prod-east",
        environment: "prod",
        status: "ACTIVE",
      })),
      getAgentGrantForConsumer: jest.fn(async () => ({
        grantId: "grant-east",
      })),
    };
    const service = new SecretService(
      repository as never,
      {} as never,
      {} as never,
      config,
      {} as never,
    );

    await expect(
      service.revokeConsumerSecretGrant({
        consumerId: "prod-east",
        secretId: "database-credentials",
        actor: { type: "human", id: "admin" },
        idempotencyKey: "manual-agent-acl-revoke",
      }),
    ).rejects.toMatchObject({ code: "conflict" });
  });
});

describe("SecretService.reconcileAgentReadAccess", () => {
  it("removes ACL-only access and adds only missing canonical read targets", async () => {
    const repository = {
      listConsumerSecretGrants: jest.fn(async () => ({
        grants: [
          {
            secretUid: "sec-keep",
            secretId: "platform/keep",
            permissions: ["read"],
            controlVersionId: "ctl-keep",
            state: "ACTIVE",
          },
          {
            secretUid: "sec-extra",
            secretId: "platform/extra",
            permissions: ["read"],
            controlVersionId: "ctl-extra",
            state: "ACTIVE",
          },
        ],
      })),
    };
    const service = new SecretService(
      repository as never,
      {} as never,
      {} as never,
      config,
      {} as never,
    );
    const exposed = service as unknown as {
      revokeConsumerSecretGrant: jest.Mock;
      grantAgentConsumerReadAccess: jest.Mock;
    };
    exposed.revokeConsumerSecretGrant = jest.fn(async () => undefined);
    exposed.grantAgentConsumerReadAccess = jest.fn(async () => undefined);

    await service.reconcileAgentReadAccess({
      consumerId: "prod-east",
      environment: "prod",
      secretGrants: [
        {
          secretId: "platform/keep",
          secretUid: "sec-keep",
          permissions: ["read"],
        },
        {
          secretId: "platform/add",
          secretUid: "sec-add",
          permissions: ["read", "write"],
        },
        {
          secretId: "platform/write-only",
          secretUid: "sec-write-only",
          permissions: ["write"],
        },
      ],
      actor: { type: "system", id: "migration" },
    });

    expect(exposed.revokeConsumerSecretGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        consumerId: "prod-east",
        secretId: "platform/extra",
        allowAgentAcl: true,
      }),
    );
    expect(exposed.grantAgentConsumerReadAccess).toHaveBeenCalledWith({
      consumerId: "prod-east",
      environment: "prod",
      secretId: "platform/add",
      secretUid: "sec-add",
      actor: { type: "system", id: "migration" },
    });
    expect(exposed.grantAgentConsumerReadAccess).toHaveBeenCalledTimes(1);
  });
});

describe("SecretService.archive", () => {
  it("writes an archived control revision with no ACL and preserves the UID-backed payload history", async () => {
    let prepared:
      | {
          readonly archive?: true;
          readonly control: ControlRevision;
          readonly payload?: unknown;
          readonly controlKey: string;
        }
      | undefined;
    let completedPriorAccess: readonly AccessRecord[] | undefined;
    const repository = {
      requireHead: jest.fn().mockResolvedValue(head),
      getIdempotency: jest.fn().mockResolvedValue(undefined),
      getAccess: jest.fn().mockResolvedValue(access),
      prepareMutation: jest
        .fn()
        .mockImplementation(
          async (value: {
            readonly archive?: true;
            readonly control: ControlRevision;
            readonly payload?: unknown;
            readonly controlKey: string;
          }) => {
            prepared = value;
          },
        ),
      completeMutation: jest
        .fn()
        .mockImplementation(
          async (value: { readonly priorAccess: readonly AccessRecord[] }) => {
            completedPriorAccess = value.priorAccess;
          },
        ),
    };
    const objects = {
      getJson: jest.fn().mockResolvedValue(control),
      putImmutable: jest.fn().mockResolvedValue({
        bucket: "revisions",
        key: "secrets/sec-database/control/ctl-archived.json",
        versionId: "archived-control-version",
        checksumSha256: "checksum",
      }),
      extendComplianceRetention: jest.fn().mockResolvedValue(undefined),
    };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    const result = await service.archive({
      secretId: "database-credentials",
      environment: "prod",
      expectedControlVersionId: "ctl-current",
      actor: { type: "human", id: "admin" },
      idempotencyKey: "archive-database-credentials",
    });

    expect(result).toMatchObject({
      secretUid: "sec-database",
      secretId: "database-credentials",
      state: "ARCHIVED",
      payloadVersionId: "pay-current",
      payloadKeyCount: 2,
      acl: [],
    });
    expect(prepared).toMatchObject({
      archive: true,
      control: expect.objectContaining({
        secretUid: "sec-database",
        state: "ARCHIVED",
        acl: [],
      }),
      controlKey: expect.stringMatching(
        /^secrets\/sec-database\/control\/ctl-/,
      ),
      payload: undefined,
    });
    expect(completedPriorAccess).toEqual([access]);
    expect(objects.extendComplianceRetention).toHaveBeenCalledWith(
      expect.objectContaining({
        key: "secrets/sec-database/control/ctl-current.json",
      }),
      expect.any(Date),
    );
    expect(objects.extendComplianceRetention).toHaveBeenCalledWith(
      expect.objectContaining({
        key: "secrets/sec-database/payload/pay-current.json",
      }),
      expect.any(Date),
    );
  });

  it("requires the current ETag before it reads or archives the control revision", async () => {
    const repository = {
      requireHead: jest.fn().mockResolvedValue(head),
    };
    const objects = { getJson: jest.fn() };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await expect(
      service.archive({
        secretId: "database-credentials",
        environment: "prod",
        expectedControlVersionId: "ctl-stale",
        actor: { type: "human", id: "admin" },
        idempotencyKey: "archive-stale-version",
      }),
    ).rejects.toMatchObject({ code: "precondition_failed" });
    expect(objects.getJson).not.toHaveBeenCalled();
  });

  it("reads an archived control document by UID only in its own environment", async () => {
    const archivedHead = { ...head, state: "ARCHIVED" as const };
    const repository = {
      requireHeadBySecretUid: jest.fn().mockResolvedValue(archivedHead),
    };
    const objects = { getJson: jest.fn().mockResolvedValue(control) };
    const service = new SecretService(
      repository as never,
      objects as never,
      {} as never,
      config,
      {} as never,
    );

    await expect(
      service.getArchivedControlRevision("prod", "sec-database"),
    ).resolves.toMatchObject({ secretUid: "sec-database" });
    await expect(
      service.getArchivedControlRevision("other", "sec-database"),
    ).rejects.toMatchObject({ code: "not_found" });
  });
});
