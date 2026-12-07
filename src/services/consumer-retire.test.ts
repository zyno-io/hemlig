import type { ApiGatewayV2Client } from "@aws-sdk/client-apigatewayv2";
import type { AppConfig } from "../aws/config";
import type { Actor, ConsumerRecord, IdentityRecord } from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import type { ObjectStore } from "../repositories/object-store";
import { ConsumerService, retireRevocationKey } from "./consumers";
import type { EnvironmentService } from "./environments";
import type { IssuerService } from "./issuer";

const actor: Actor = { type: "human", id: "admin-1" };
const fingerprintOf = (n: number): string => String(n).repeat(64).slice(0, 64);

/**
 * A small stateful stand-in for the parts of the repository retirement uses,
 * so a retry after a partial failure runs against the state the first attempt
 * left behind.
 */
const fakeRepository = (
  initial: { consumer: Partial<ConsumerRecord>; identities: IdentityRecord[] },
  options: { pageSize?: number } = {},
) => {
  const state = {
    consumer: {
      pk: "CONSUMER#svc-one",
      sk: "PROFILE",
      consumerId: "svc-one",
      environment: "prod",
      subjectUri: "spiffe://x",
      status: "ACTIVE",
      createdAt: "2026-01-01T00:00:00.000Z",
      createdBy: actor,
      ...initial.consumer,
    } as ConsumerRecord,
    identities: new Map(initial.identities.map((i) => [i.fingerprint, i])),
    idempotency: new Map<string, Record<string, unknown>>(),
    failRevokeFor: undefined as string | undefined,
    retireCalls: 0,
  };
  const idemKey = (key: string): string => key;
  const repository = {
    getConsumer: jest.fn(async () => state.consumer),
    getIdempotency: jest.fn(async (_actor: Actor, key: string) =>
      state.idempotency.get(idemKey(key)),
    ),
    retireConsumer: jest.fn(
      async (input: {
        idempotencyKey: string;
        requestDigest: string;
        consumer: ConsumerRecord;
        reason: string;
        retiredAt: string;
        actor: Actor;
      }) => {
        state.retireCalls += 1;
        state.idempotency.set(idemKey(input.idempotencyKey), {
          requestDigest: input.requestDigest,
          operationType: "consumer.retire",
          status: "READY",
        });
        if (state.consumer.status !== "RETIRED") {
          state.consumer = {
            ...state.consumer,
            status: "RETIRED",
            retiredAt: input.retiredAt,
            retiredBy: input.actor,
            retiredReason: input.reason,
            retiredIdempotencyKey: input.idempotencyKey,
          };
        }
      },
    ),
    listConsumerApiIdentities: jest.fn(
      async (_consumerId: string, cursor?: Record<string, string>) => {
        const all = [...state.identities.values()].filter(
          (identity) => identity.kind === "api",
        );
        const size = options.pageSize ?? 100;
        const start = cursor === undefined ? 0 : Number(cursor.offset);
        const slice = all.slice(start, start + size);
        return {
          identities: slice,
          nextCursor:
            start + size < all.length
              ? JSON.stringify({ offset: String(start + size) })
              : undefined,
        };
      },
    ),
    getIdentity: jest.fn(async (fingerprint: string) =>
      state.identities.get(fingerprint),
    ),
    revokeApiIdentity: jest.fn(
      async (
        _actor: Actor,
        key: string,
        requestDigest: string,
        _consumerId: string,
        fingerprint: string,
      ) => {
        if (state.failRevokeFor === fingerprint) {
          throw new Error("simulated store failure");
        }
        const identity = state.identities.get(fingerprint) as IdentityRecord;
        state.identities.set(fingerprint, { ...identity, status: "REVOKED" });
        state.idempotency.set(key, {
          requestDigest,
          operationType: "consumer.api.revoke",
          status: "READY",
        });
      },
    ),
    recordReappliedApiRevocation: jest.fn(async () => undefined),
  };
  return { state, repository };
};

const identity = (
  n: number,
  status: IdentityRecord["status"] = "ACTIVE",
): IdentityRecord =>
  ({
    pk: `IDENTITY#${fingerprintOf(n)}`,
    sk: "PROFILE",
    fingerprint: fingerprintOf(n),
    consumerId: "svc-one",
    environment: "prod",
    kind: "api",
    status,
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2030-01-01T00:00:00.000Z",
  }) as unknown as IdentityRecord;

const serviceFor = (repository: unknown): ConsumerService =>
  new ConsumerService(
    repository as DynamoRepository,
    {} as ObjectStore,
    {} as ApiGatewayV2Client,
    {} as IssuerService,
    {} as AppConfig,
    { require: jest.fn() } as unknown as EnvironmentService,
  );

const retire = (
  service: ConsumerService,
  overrides: { reason?: string; idempotencyKey?: string } = {},
) =>
  service.retireConsumer({
    consumerId: "svc-one",
    reason: overrides.reason ?? "decommissioned",
    actor,
    idempotencyKey: overrides.idempotencyKey ?? "retire-key-1",
  });

describe("ConsumerService.retireConsumer", () => {
  it("retires the consumer and revokes every active identity", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1), identity(2), identity(3, "REVOKED")],
    });

    const result = await retire(serviceFor(repository));

    expect(result.consumer).toMatchObject({
      status: "RETIRED",
      retiredBy: actor,
      retiredReason: "decommissioned",
    });
    expect(result.consumer.retiredAt).toEqual(expect.any(String));
    expect(result.revoked.map((r) => r.apiFingerprint)).toEqual([
      fingerprintOf(1),
      fingerprintOf(2),
    ]);
    expect(result.shouldWriteTerminalAudit).toBe(true);
    expect(
      [...state.identities.values()].map((entry) => entry.status),
    ).toEqual(["REVOKED", "REVOKED", "REVOKED"]);
    // Every revocation goes through revokeApiIdentity under a derived key.
    expect(state.idempotency.has(retireRevocationKey("retire-key-1", fingerprintOf(1)))).toBe(true);
  });

  it("walks every page of identities", async () => {
    const { state, repository } = fakeRepository(
      { consumer: {}, identities: [1, 2, 3, 4, 5].map((n) => identity(n)) },
      { pageSize: 2 },
    );

    const result = await retire(serviceFor(repository));

    expect(result.revoked).toHaveLength(5);
    expect([...state.identities.values()].every((i) => i.status === "REVOKED")).toBe(true);
  });

  it("is idempotent for the same key and does not retire twice", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1)],
    });
    const service = serviceFor(repository);
    await retire(service);
    // Simulate the terminal audit having been written for both requests.
    for (const record of state.idempotency.values()) {
      record.status = "SUCCEEDED";
    }

    const again = await retire(service);

    expect(again.consumer.status).toBe("RETIRED");
    expect(again.revoked).toEqual([]);
    expect(again.shouldWriteTerminalAudit).toBe(false);
    expect(state.retireCalls).toBe(1);
  });

  it("returns the original record for a new key and keeps the first reason", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1)],
    });
    const service = serviceFor(repository);
    const first = await retire(service);
    for (const record of state.idempotency.values()) {
      record.status = "SUCCEEDED";
    }

    const second = await retire(service, {
      idempotencyKey: "retire-key-2",
      reason: "a different reason",
    });

    expect(second.consumer.retiredReason).toBe("decommissioned");
    expect(second.consumer.retiredAt).toBe(first.consumer.retiredAt);
    expect(second.revoked).toEqual([]);
    expect(second.shouldWriteTerminalAudit).toBe(true);
    expect(state.consumer.retiredReason).toBe("decommissioned");
  });

  it("rejects reusing an idempotency key for a different reason", async () => {
    const { repository } = fakeRepository({ consumer: {}, identities: [] });
    const service = serviceFor(repository);
    await retire(service);

    await expect(
      retire(service, { reason: "something else" }),
    ).rejects.toMatchObject({ statusCode: 409, code: "conflict" });
  });

  it("finishes the remaining revocations when re-run after a partial failure", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1), identity(2), identity(3)],
    });
    const service = serviceFor(repository);
    state.failRevokeFor = fingerprintOf(2);

    await expect(retire(service)).rejects.toThrow("simulated store failure");

    // The consumer is already retired and the first identity revoked.
    expect(state.consumer.status).toBe("RETIRED");
    expect(state.identities.get(fingerprintOf(1))?.status).toBe("REVOKED");
    expect(state.identities.get(fingerprintOf(2))?.status).toBe("ACTIVE");
    expect(state.identities.get(fingerprintOf(3))?.status).toBe("ACTIVE");

    state.failRevokeFor = undefined;
    const retry = await retire(service);

    expect([...state.identities.values()].map((i) => i.status)).toEqual([
      "REVOKED",
      "REVOKED",
      "REVOKED",
    ]);
    // The first identity was revoked in the store but its follow-up (IoT,
    // audit) never ran, so it is handed back for that follow-up again.
    expect(retry.revoked.map((r) => r.apiFingerprint)).toEqual([
      fingerprintOf(1),
      fingerprintOf(2),
      fingerprintOf(3),
    ]);
    expect(retry.revokedCount).toBe(3);
    expect(state.retireCalls).toBe(1);
  });

  it("finishes a half-followed-up retirement when re-run with a new key", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1), identity(2)],
    });
    const service = serviceFor(repository);
    // The first request revoked everything in the store, then died before the
    // IoT and audit follow-up: nothing was marked SUCCEEDED.
    await retire(service);

    const rerun = await retire(service, { idempotencyKey: "retire-key-2" });

    expect(rerun.revoked.map((r) => r.apiFingerprint)).toEqual([
      fingerprintOf(1),
      fingerprintOf(2),
    ]);
    // The follow-up is attributed to the request that created the record.
    expect(rerun.revoked.map((r) => r.followUpKey)).toEqual([
      retireRevocationKey("retire-key-1", fingerprintOf(1)),
      retireRevocationKey("retire-key-1", fingerprintOf(2)),
    ]);
    expect(rerun.revoked.every((r) => r.shouldWriteTerminalAudit)).toBe(true);
    expect(rerun.revokedCount).toBe(2);
    // The second call only recorded its request; the status flipped once.
    expect(state.retireCalls).toBe(2);
    expect(rerun.consumer.retiredIdempotencyKey).toBe("retire-key-1");

    // Once the follow-up is complete, a further re-run has nothing to redo.
    for (const record of state.idempotency.values()) {
      record.status = "SUCCEEDED";
    }
    const settled = await retire(service, { idempotencyKey: "retire-key-3" });
    expect(settled.revoked).toEqual([]);
    expect(settled.revokedCount).toBe(2);
  });

  it("finishes the follow-up across three runs with three different keys", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1), identity(2)],
    });
    const service = serviceFor(repository);
    // Run 1 flips the status, then fails before revoking identity 2.
    state.failRevokeFor = fingerprintOf(2);
    await expect(retire(service, { idempotencyKey: "retire-key-1" })).rejects.toThrow();
    state.failRevokeFor = undefined;
    // Run 2 revokes identity 2 in the store; its IoT/audit follow-up then
    // fails, so nothing is marked SUCCEEDED (the handler never got that far).
    const second = await retire(service, { idempotencyKey: "retire-key-2" });
    expect(second.revoked.map((r) => r.apiFingerprint)).toContain(fingerprintOf(2));

    // Run 3, with yet another key, must still hand identity 2 back.
    const third = await retire(service, { idempotencyKey: "retire-key-3" });

    expect(third.revoked.map((r) => r.apiFingerprint).sort()).toEqual([
      fingerprintOf(1),
      fingerprintOf(2),
    ]);
    // All follow-up is filed under the request that began the retirement.
    expect(
      third.revoked.every(
        (r) => r.followUpKey === retireRevocationKey("retire-key-1", r.apiFingerprint),
      ),
    ).toBe(true);
    expect(third.revokedCount).toBe(2);
  });

  it("re-applies IoT revocation for identities whose follow-up already succeeded", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1)],
    });
    const service = serviceFor(repository);
    const first = await retire(service);
    for (const r of first.revoked) {
      state.idempotency.set(r.followUpKey, { status: "SUCCEEDED" });
    }

    const again = await retire(service);

    expect(again.revoked).toEqual([]);
    expect(again.reapplyIot).toEqual([fingerprintOf(1)]);
  });

  it("re-applies IoT revocation for identities revoked by other means", async () => {
    const { repository } = fakeRepository({
      consumer: {},
      identities: [identity(1, "REVOKED")],
    });

    const result = await retire(serviceFor(repository));

    expect(result.revoked).toEqual([]);
    expect(result.reapplyIot).toEqual([fingerprintOf(1)]);
    expect(result.revokedCount).toBe(0);
  });

  it("revokes an identity the lagging index still shows as pending", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [identity(1)],
    });
    // The index says PENDING; the consistent read says ACTIVE.
    repository.listConsumerApiIdentities.mockResolvedValue({
      identities: [identity(1, "PENDING")],
      nextCursor: undefined,
    });

    const result = await retire(serviceFor(repository));

    expect(result.revoked.map((r) => r.apiFingerprint)).toEqual([
      fingerprintOf(1),
    ]);
    expect(state.identities.get(fingerprintOf(1))?.status).toBe("REVOKED");
  });

  it("finds a just self-rotated successor the index has not caught up with", async () => {
    const { state, repository } = fakeRepository({
      consumer: { recentSelfRotatedApiFingerprints: [fingerprintOf(2)] },
      identities: [identity(1), identity(2)],
    });
    // The index lists only the older identity.
    repository.listConsumerApiIdentities.mockResolvedValue({
      identities: [identity(1)],
      nextCursor: undefined,
    });

    const result = await retire(serviceFor(repository));

    expect(result.revoked.map((r) => r.apiFingerprint).sort()).toEqual([
      fingerprintOf(1),
      fingerprintOf(2),
    ]);
    expect(state.identities.get(fingerprintOf(2))?.status).toBe("REVOKED");
  });

  it("retires a pending consumer through the same path", async () => {
    const { state, repository } = fakeRepository({
      consumer: { status: "PENDING", pendingEnrollmentOperationId: "op-1" },
      identities: [identity(1, "PENDING")],
    });

    const result = await retire(serviceFor(repository));

    expect(result.consumer.status).toBe("RETIRED");
    // A pending identity is cancelled by the repository transaction, not revoked.
    expect(result.revoked).toEqual([]);
    expect(state.retireCalls).toBe(1);
    expect(repository.retireConsumer).toHaveBeenCalledWith(
      expect.objectContaining({
        consumer: expect.objectContaining({ status: "PENDING" }),
      }),
    );
  });

  it("validates the reason and the consumer", async () => {
    const { repository } = fakeRepository({ consumer: {}, identities: [] });
    const service = serviceFor(repository);

    await expect(retire(service, { reason: "" })).rejects.toMatchObject({
      statusCode: 400,
    });
    await expect(retire(service, { reason: "   " })).rejects.toMatchObject({
      statusCode: 400,
    });
    await expect(
      retire(service, { reason: "x".repeat(501) }),
    ).rejects.toMatchObject({ statusCode: 400 });
    await expect(
      retire(service, { reason: "x".repeat(500) }),
    ).resolves.toMatchObject({ consumer: { status: "RETIRED" } });

    repository.getConsumer.mockResolvedValueOnce(undefined as never);
    await expect(
      retire(service, { idempotencyKey: "retire-key-9" }),
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  it("re-reads and retries when the profile changed under it", async () => {
    const { state, repository } = fakeRepository({
      consumer: {},
      identities: [],
    });
    repository.retireConsumer.mockRejectedValueOnce(
      Object.assign(new Error("changed"), { statusCode: 409 }),
    );

    const result = await retire(serviceFor(repository));

    expect(result.consumer.status).toBe("RETIRED");
    expect(state.retireCalls).toBe(1);
    expect(repository.retireConsumer).toHaveBeenCalledTimes(2);
  });
});

describe("an enrollment cancelled by retirement", () => {
  const operation = {
    operationId: "op-1",
    consumerId: "svc-one",
    environment: "prod",
    workflowState: "PREPARED" as const,
    rootFingerprint: "root",
    apiFingerprint: "f".repeat(64),
    apiCertificatePem: "pem",
  };
  const setup = (afterLease: "FAILED" | "READY") => {
    const getEnrollment = jest
      .fn()
      .mockResolvedValueOnce(operation)
      .mockResolvedValue({ ...operation, workflowState: afterLease });
    const repository = {
      getEnrollment,
      acquireTruststoreLease: jest.fn(async () => undefined),
      releaseTruststoreLease: jest.fn(async () => undefined),
      getConsumer: jest.fn(async () => ({ status: "RETIRED" })),
      listTruststoreRoots: jest.fn(),
      getTruststoreState: jest.fn(),
    };
    return { repository, service: serviceFor(repository) };
  };

  it("stops with 409 consumer_retired and gives the truststore lease back", async () => {
    const { repository, service } = setup("FAILED");

    await expect(service.resume("op-1")).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });

    expect(repository.releaseTruststoreLease).toHaveBeenCalledWith("op-1");
    expect(repository.listTruststoreRoots).not.toHaveBeenCalled();
  });

  it("returns the result if another resume finished the enrollment first", async () => {
    const { repository, service } = setup("READY");

    await expect(service.resume("op-1")).resolves.toMatchObject({
      consumerId: "svc-one",
      status: "ACTIVE",
    });
    expect(repository.releaseTruststoreLease).toHaveBeenCalledWith("op-1");
  });
});

describe("a retired consumer cannot be changed", () => {
  const retiredConsumer = {
    status: "RETIRED",
    retiredAt: "2026-02-01T00:00:00.000Z",
  } as const;

  it("refuses identity rotation with a 409 consumer_retired", async () => {
    const { repository } = fakeRepository({
      consumer: retiredConsumer,
      identities: [],
    });

    await expect(
      serviceFor(repository).rotateApiIdentity({
        consumerId: "svc-one",
        apiCertificateSigningRequestPem: "CSR",
        actor,
        idempotencyKey: "rotate-key-1",
      }),
    ).rejects.toMatchObject({
      statusCode: 409,
      code: "conflict",
      details: { reason: "consumer_retired" },
    });
  });

  it("refuses to enroll the same consumer ID again, even on an idempotent replay", async () => {
    const { repository } = fakeRepository({
      consumer: retiredConsumer,
      identities: [],
    });
    const issuer = {
      certificateRequestFingerprint: jest.fn(() => "csr"),
      issuerFingerprint: jest.fn(async () => "root"),
      issueApiIdentity: jest.fn(),
    };
    const service = new ConsumerService(
      repository as unknown as DynamoRepository,
      {} as ObjectStore,
      {} as ApiGatewayV2Client,
      issuer as unknown as IssuerService,
      {} as AppConfig,
      { require: jest.fn() } as unknown as EnvironmentService,
    );

    await expect(
      service.enroll({
        consumerId: "svc-one",
        environment: "prod",
        apiCertificateSigningRequestPem: "CSR",
        actor,
        idempotencyKey: "enroll-key-1",
      }),
    ).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
  });
});
