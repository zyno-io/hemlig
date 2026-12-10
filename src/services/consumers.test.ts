import type { AppConfig } from "../aws/config";
import type {
  ConsumerRecord,
  EnrollmentRecord,
  IdentityRecord,
} from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import type { IssuerService } from "./issuer";
import type { EnvironmentService } from "./environments";
import { ConsumerService } from "./consumers";
import { sha256Hex, stableJson } from "../util/encoding";

describe("consumer certificate lifecycle idempotency", () => {
  it("rejects enrollment into an environment that an administrator has not defined", async () => {
    const environments = {
      require: jest.fn().mockRejectedValue({ code: "not_found" }),
    };
    const service = new ConsumerService(
      {} as DynamoRepository,
      {} as IssuerService,
      {} as AppConfig,
      environments as unknown as EnvironmentService,
    );

    await expect(
      service.enroll({
        consumerId: "staging-east",
        environment: "staging",
        apiCertificateSigningRequestPem: "CSR",
        actor: { type: "human", id: "admin" },
        idempotencyKey: "defined-environments-only",
      }),
    ).rejects.toMatchObject({ code: "not_found" });
    expect(environments.require).toHaveBeenCalledWith("staging");
  });

  it("recovers an active identity only when its certificate matches the submitted CSR", async () => {
    const repository = {
      getConsumer: jest.fn(async () => ({
        consumerId: "staging-agent",
        environment: "staging",
        status: "ACTIVE",
      })),
      listConsumerApiIdentities: jest.fn(async () => ({
        identities: [
          {
            fingerprint: "a".repeat(64),
            environment: "staging",
            status: "ACTIVE",
            certificatePem: "certificate",
          },
        ],
      })),
    } as unknown as DynamoRepository;
    const issuer = {
      certificateRequestMatchesCertificate: jest.fn(() => true),
      issuerFingerprint: jest.fn(async () => "root"),
    } as unknown as IssuerService;
    const service = new ConsumerService(
      repository,
      issuer,
      {} as AppConfig,
      {} as EnvironmentService,
    );

    const result = await service.recoverActiveIdentity({
      consumerId: "staging-agent",
      environment: "staging",
      apiCertificateSigningRequestPem: "CSR",
    });

    expect(result).toMatchObject({
      consumerId: "staging-agent",
      environment: "staging",
      rootFingerprint: "root",
      apiFingerprint: "a".repeat(64),
      apiCertificatePem: "certificate",
      status: "ACTIVE",
    });
    expect(issuer.certificateRequestMatchesCertificate).toHaveBeenCalledWith(
      "CSR",
      "certificate",
    );
  });

  it("returns the persisted winning leaf when concurrent CSR rotations race", async () => {
    const consumer: ConsumerRecord = {
      pk: "CONSUMER#prod-east",
      sk: "PROFILE",
      consumerId: "prod-east",
      environment: "prod",
      subjectUri: "spiffe://hemlig/consumer/prod-east",
      status: "ACTIVE",
      createdAt: "2026-08-22T00:00:00.000Z",
      createdBy: { type: "human", id: "operator" },
    };
    const winningIdentity: IdentityRecord = {
      pk: "IDENTITY#winner",
      sk: "PROFILE",
      fingerprint: "winner",
      consumerId: "prod-east",
      environment: "prod",
      kind: "api",
      status: "ACTIVE",
      notBefore: "2026-08-22T00:00:00.000Z",
      notAfter: "2027-08-22T00:00:00.000Z",
      certificatePem: "winning-certificate",
    };
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.api.rotate",
        consumerId: "prod-east",
        rootFingerprint: "root",
        csrFingerprint: "csr",
      }),
    );
    const repository = {
      getConsumer: jest.fn(async () => consumer),
      getIdempotency: jest
        .fn()
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce({
          requestDigest,
          operationType: "consumer.api.rotate",
          rootFingerprint: "root",
          apiFingerprint: "winner",
          status: "READY",
        }),
      createApiIdentity: jest.fn(async () => {
        throw new Error("conditional write lost");
      }),
      getIdentity: jest.fn(async () => winningIdentity),
    } as unknown as DynamoRepository;
    const issuer = {
      certificateRequestFingerprint: jest.fn(() => "csr"),
      issuerFingerprint: jest.fn(async () => "root"),
      issueApiIdentity: jest.fn(async () => ({
        rootFingerprint: "root",
        subjectUri: consumer.subjectUri,
        apiIdentity: {
          fingerprint: "loser",
          consumerId: "prod-east",
          environment: "prod",
          kind: "api",
          notBefore: "2026-08-22T00:00:00.000Z",
          notAfter: "2027-08-22T00:00:00.000Z",
          certificatePem: "losing-certificate",
        },
      })),
    } as unknown as IssuerService;
    const service = new ConsumerService(
      repository,
      issuer,
      {} as AppConfig,
      {} as EnvironmentService,
    );

    const result = await service.rotateApiIdentity({
      consumerId: "prod-east",
      apiCertificateSigningRequestPem: "CSR",
      actor: { type: "human", id: "operator" },
      idempotencyKey: "rotation-123",
    });

    expect(result).toMatchObject({
      rootFingerprint: "root",
      apiFingerprint: "winner",
      apiCertificatePem: "winning-certificate",
      status: "ACTIVE",
    });
  });

  it("resumes a matching pending enrollment when a replacement bootstrap capability arrives", async () => {
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.enroll",
        consumerId: "staging-agent",
        environment: "staging",
        rootFingerprint: "root",
        csrFingerprint: "csr",
      }),
    );
    const operation = {
      pk: "ENROLLMENT#operation-1",
      sk: "STATE" as const,
      operationId: "operation-1",
      operationType: "consumer.enroll" as const,
      consumerId: "staging-agent",
      environment: "staging",
      rootFingerprint: "root",
      apiFingerprint: "a".repeat(64),
      apiCertificatePem: "certificate",
      createdAt: "2026-08-24T00:00:00.000Z",
      workflowState: "PREPARED" as const,
      requestDigest,
      actor: { type: "system" as const, id: "bootstrap:grant-1" },
      idempotencyKey: "redeem-original",
    };
    const repository = {
      getConsumer: jest.fn(async () => ({ status: "PENDING" })),
      getIdempotency: jest.fn(async () => undefined),
      getPendingEnrollmentForConsumer: jest.fn(async () => operation),
      associateEnrollmentIdempotency: jest.fn(async () => undefined),
    } as unknown as DynamoRepository;
    const issuer = {
      certificateRequestFingerprint: jest.fn(() => "csr"),
      issuerFingerprint: jest.fn(async () => "root"),
      issueApiIdentity: jest.fn(),
    } as unknown as IssuerService;
    const environments = {
      require: jest.fn(async () => undefined),
    } as unknown as EnvironmentService;
    const service = new ConsumerService(
      repository,
      issuer,
      {} as AppConfig,
      environments,
    );
    const resume = jest.spyOn(service, "resume").mockResolvedValue({
      consumerId: "staging-agent",
      environment: "staging",
      rootFingerprint: "root",
      apiFingerprint: "a".repeat(64),
      apiCertificatePem: "certificate",
      status: "ACTIVE",
    });

    const result = await service.enroll({
      consumerId: "staging-agent",
      environment: "staging",
      apiCertificateSigningRequestPem: "CSR",
      actor: { type: "system", id: "bootstrap:grant-1" },
      idempotencyKey: "redeem-replacement",
    });

    expect(repository.associateEnrollmentIdempotency).toHaveBeenCalledWith(
      operation,
      { type: "system", id: "bootstrap:grant-1" },
      "redeem-replacement",
    );
    expect(resume).toHaveBeenCalledWith("operation-1");
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
    expect(result.result.apiCertificatePem).toBe("certificate");
  });
});

describe("agent self-rotation", () => {
  const consumer: ConsumerRecord = {
    pk: "CONSUMER#prod-east",
    sk: "PROFILE",
    consumerId: "prod-east",
    environment: "prod",
    subjectUri: "spiffe://hemlig/consumer/prod-east",
    status: "ACTIVE",
    createdAt: "2026-08-22T00:00:00.000Z",
    createdBy: { type: "human", id: "operator" },
  };
  const identityRecord = (
    fingerprint: string,
    overrides: Partial<IdentityRecord> = {},
  ): IdentityRecord => ({
    pk: `IDENTITY#${fingerprint}`,
    sk: "PROFILE",
    fingerprint,
    consumerId: "prod-east",
    environment: "prod",
    kind: "api",
    status: "ACTIVE",
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2999-01-01T00:00:00.000Z",
    certificatePem: `pem-${fingerprint}`,
    ...overrides,
  });
  const requestDigest = sha256Hex(
    stableJson({
      operationType: "consumer.api.rotate",
      consumerId: "prod-east",
      rootFingerprint: "root",
      csrFingerprint: "csr",
    }),
  );
  const actor = { type: "consumer" as const, id: "caller", consumerId: "prod-east" };
  const input = {
    consumerId: "prod-east",
    apiCertificateSigningRequestPem: "CSR",
    actor,
    idempotencyKey: "rotation-123",
    selfRotation: { callerFingerprint: "caller", maximumActiveIdentities: 3 },
  };
  const build = (
    repositoryOverrides: Record<string, unknown>,
  ): {
    service: ConsumerService;
    repository: Record<string, jest.Mock>;
    issuer: Record<string, jest.Mock>;
  } => {
    const repository = {
      getConsumer: jest.fn(async () => consumer),
      getIdempotency: jest.fn(async () => undefined),
      getIdentity: jest.fn(async () => undefined),
      listActiveConsumerApiFingerprints: jest.fn(async () => ["a"]),
      createApiIdentity: jest.fn(async () => undefined),
      ...repositoryOverrides,
    } as unknown as Record<string, jest.Mock>;
    const issuer = {
      certificateRequestFingerprint: jest.fn(() => "csr"),
      issuerFingerprint: jest.fn(async () => "root"),
      issueApiIdentity: jest.fn(async () => ({
        rootFingerprint: "root",
        subjectUri: consumer.subjectUri,
        apiIdentity: {
          fingerprint: "new",
          consumerId: "prod-east",
          environment: "prod",
          kind: "api",
          notBefore: "2026-08-22T00:00:00.000Z",
          notAfter: "2999-08-22T00:00:00.000Z",
          certificatePem: "pem-new",
        },
      })),
    } as unknown as Record<string, jest.Mock>;
    return {
      service: new ConsumerService(
        repository as unknown as DynamoRepository,
            issuer as unknown as IssuerService,
        {} as AppConfig,
        {} as EnvironmentService,
      ),
      repository,
      issuer,
    };
  };

  it("replays before any caller or cap lookup and reports validity", async () => {
    const { service, repository, issuer } = build({
      getIdempotency: jest.fn(async () => ({
        requestDigest,
        operationType: "consumer.api.rotate",
        rootFingerprint: "root",
        apiFingerprint: "new",
        status: "SUCCEEDED",
      })),
      getIdentity: jest.fn(async () => identityRecord("new")),
      listActiveConsumerApiFingerprints: jest.fn(async () => ["a"]),
    });
    const result = await service.rotateApiIdentity(input);
    expect(result).toMatchObject({
      apiFingerprint: "new",
      identityStatus: "ACTIVE",
      notAfter: "2999-01-01T00:00:00.000Z",
      shouldWriteTerminalAudit: false,
    });
    expect(repository.listActiveConsumerApiFingerprints).not.toHaveBeenCalled();
    expect(repository.getIdentity).toHaveBeenCalledTimes(1);
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
  });

  it("rejects an inactive or foreign caller identity", async () => {
    const { service, issuer } = build({
      getIdentity: jest.fn(async () =>
        identityRecord("caller", { status: "REVOKED" }),
      ),
    });
    await expect(service.rotateApiIdentity(input)).rejects.toMatchObject({
      code: "identity_not_active",
    });
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
  });

  it("rejects when the consumer is at the active identity cap", async () => {
    const { service, issuer, repository } = build({
      getIdentity: jest.fn(async () => identityRecord("caller")),
      listActiveConsumerApiFingerprints: jest.fn(async () => ["a", "b", "c"]),
    });
    await expect(service.rotateApiIdentity(input)).rejects.toMatchObject({
      statusCode: 409,
      code: "identity_limit_reached",
    });
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
    expect(repository.createApiIdentity).not.toHaveBeenCalled();
  });

  it("counts recent self-rotated identities the GSI has not caught up with", async () => {
    const { service, issuer, repository } = build({
      getConsumer: jest.fn(async () => ({
        ...consumer,
        apiIdentityRotationSeq: 4,
        recentSelfRotatedApiFingerprints: ["lagging", "revoked", "a"],
      })),
      getIdentity: jest.fn(async (fingerprint: string) =>
        fingerprint === "revoked"
          ? identityRecord("revoked", { status: "REVOKED" })
          : identityRecord(fingerprint),
      ),
      listActiveConsumerApiFingerprints: jest.fn(async () => ["a", "b"]),
    });
    await expect(service.rotateApiIdentity(input)).rejects.toMatchObject({
      code: "identity_limit_reached",
    });
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
    expect(repository.createApiIdentity).not.toHaveBeenCalled();
  });

  it("passes the observed sequence and recent fingerprints as the lock", async () => {
    const { service, repository } = build({
      getConsumer: jest.fn(async () => ({
        ...consumer,
        apiIdentityRotationSeq: 4,
        recentSelfRotatedApiFingerprints: ["x"],
      })),
      getIdentity: jest.fn(async (fingerprint: string) =>
        fingerprint === "x" ? undefined : identityRecord(fingerprint),
      ),
    });
    await service.rotateApiIdentity(input);
    expect(repository.createApiIdentity?.mock.calls[0]?.[5]).toMatchObject({
      rotationLock: { expectedSeq: 4, recent: ["x"] },
    });
  });

  it("treats a consumer without the sequence attribute as seq 0", async () => {
    const { service, repository } = build({
      getIdentity: jest.fn(async () => identityRecord("caller")),
    });
    await service.rotateApiIdentity(input);
    expect(repository.createApiIdentity?.mock.calls[0]?.[5]).toMatchObject({
      rotationLock: { expectedSeq: 0, recent: [] },
    });
  });

  it("rejects before KMS when the caller already has an active successor", async () => {
    const { service, issuer } = build({
      getIdentity: jest.fn(async (fingerprint: string) =>
        fingerprint === "caller"
          ? identityRecord("caller", { rotatedTo: "successor" })
          : identityRecord("successor"),
      ),
    });
    await expect(service.rotateApiIdentity(input)).rejects.toMatchObject({
      code: "identity_already_rotated",
    });
    expect(issuer.issueApiIdentity).not.toHaveBeenCalled();
  });

  it("allows replacing a revoked successor", async () => {
    const { service, repository } = build({
      getIdentity: jest.fn(async (fingerprint: string) =>
        fingerprint === "caller"
          ? identityRecord("caller", { rotatedTo: "successor" })
          : identityRecord("successor", { status: "REVOKED" }),
      ),
    });
    const result = await service.rotateApiIdentity(input);
    expect(result).toMatchObject({
      apiFingerprint: "new",
      identityStatus: "ACTIVE",
      notAfter: "2999-08-22T00:00:00.000Z",
    });
    expect(repository.createApiIdentity).toHaveBeenCalledWith(
      actor,
      "rotation-123",
      requestDigest,
      expect.objectContaining({ fingerprint: "new" }),
      "root",
      expect.objectContaining({
        fingerprint: "caller",
        replaceableSuccessor: "successor",
      }),
      undefined,
    );
  });

  it("does not count or link a predecessor on the administrator path", async () => {
    const { service, repository } = build({});
    const { selfRotation: _ignored, ...adminInput } = input;
    await service.rotateApiIdentity({
      ...adminInput,
      actor: { type: "human", id: "operator" },
    });
    expect(repository.listActiveConsumerApiFingerprints).not.toHaveBeenCalled();
    expect(repository.getIdentity).not.toHaveBeenCalled();
    expect(repository.createApiIdentity?.mock.calls[0]?.[5]).toBeUndefined();
    // The administrator path records the new fingerprint on the profile.
    expect(repository.createApiIdentity?.mock.calls[0]?.[6]).toMatchObject({
      expectedSeq: expect.any(Number),
    });
  });

  describe("revokeApiIdentity of an already revoked identity", () => {
    const revokeInput = {
      consumerId: "prod-east",
      apiFingerprint: "a".repeat(64),
      actor: { type: "human" as const, id: "operator" },
      idempotencyKey: "revoke-1234",
    };

    it("records the key without the status transition and reports a terminal audit", async () => {
      const { service, repository } = build({
        getIdentity: jest.fn(async () =>
          identityRecord("a".repeat(64), { status: "REVOKED" }),
        ),
        recordReappliedApiRevocation: jest.fn(async () => undefined),
        revokeApiIdentity: jest.fn(async () => undefined),
      });
      const result = await service.revokeApiIdentity(revokeInput);
      expect(result).toMatchObject({
        status: "REVOKED",
        shouldWriteTerminalAudit: true,
      });
      expect(repository.recordReappliedApiRevocation).toHaveBeenCalledTimes(1);
      expect(repository.revokeApiIdentity).not.toHaveBeenCalled();
    });
  });
});

describe("resume", () => {
  const prepared = (
    workflowState: EnrollmentRecord["workflowState"],
  ): EnrollmentRecord => ({
    pk: "ENROLLMENT#operation-next",
    sk: "STATE",
    operationId: "operation-next",
    operationType: "consumer.enroll",
    consumerId: "prod-west",
    environment: "prod",
    rootFingerprint: "root-current",
    apiFingerprint: "a".repeat(64),
    apiCertificatePem: "certificate",
    createdAt: "2026-08-24T00:00:00.000Z",
    workflowState,
    requestDigest: "request-digest",
    actor: { type: "human", id: "admin" },
    idempotencyKey: "enrollment-next",
  });
  const active = {
    consumerId: "prod-west",
    environment: "prod",
    rootFingerprint: "root-current",
    apiFingerprint: "a".repeat(64),
    apiCertificatePem: "certificate",
    status: "ACTIVE",
  };
  const build = (repository: Record<string, unknown>) =>
    new ConsumerService(
      repository as unknown as DynamoRepository,
      {} as IssuerService,
      {} as AppConfig,
      {} as EnvironmentService,
    );

  it("throws not_found for an unknown enrollment", async () => {
    const service = build({ getEnrollment: jest.fn(async () => undefined) });
    await expect(service.resume("missing")).rejects.toMatchObject({
      code: "not_found",
    });
  });

  it("returns the active result for a READY enrollment without completing it", async () => {
    const completeEnrollment = jest.fn();
    const service = build({
      getEnrollment: jest.fn(async () => prepared("READY")),
      completeEnrollment,
    });
    await expect(service.resume("operation-next")).resolves.toEqual(active);
    expect(completeEnrollment).not.toHaveBeenCalled();
  });

  it("reports a FAILED enrollment as enrollment_failed when its consumer is not retired", async () => {
    const service = build({
      getEnrollment: jest.fn(async () => prepared("FAILED")),
      getConsumer: jest.fn(async () => ({ status: "PENDING" })),
    });
    await expect(service.resume("operation-next")).rejects.toMatchObject({
      code: "enrollment_failed",
      message: expect.stringContaining("failed or was cancelled"),
    });
  });

  it("reports a FAILED enrollment of a retired consumer as a consumer_retired conflict", async () => {
    const service = build({
      getEnrollment: jest.fn(async () => prepared("FAILED")),
      getConsumer: jest.fn(async () => ({ status: "RETIRED" })),
    });
    await expect(service.resume("operation-next")).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });
  });

  it("completes a PREPARED enrollment with no API Gateway or S3 dependency", async () => {
    const operation = prepared("PREPARED");
    const completeEnrollment = jest.fn(async () => active);
    const service = build({
      getEnrollment: jest.fn(async () => operation),
      completeEnrollment,
    });
    await expect(service.resume("operation-next")).resolves.toEqual(active);
    expect(completeEnrollment).toHaveBeenCalledWith(operation);
  });

  it("returns the active result when completion fails but the enrollment is READY", async () => {
    const getEnrollment = jest
      .fn()
      .mockResolvedValueOnce(prepared("PREPARED"))
      .mockResolvedValueOnce(prepared("READY"));
    const service = build({
      getEnrollment,
      completeEnrollment: jest.fn(async () => {
        throw new Error("transaction canceled");
      }),
    });
    await expect(service.resume("operation-next")).resolves.toEqual(active);
  });

  it("reports a retirement that fails the enrollment during completion", async () => {
    const getEnrollment = jest
      .fn()
      .mockResolvedValueOnce(prepared("PREPARED"))
      .mockResolvedValueOnce(prepared("FAILED"));
    const service = build({
      getEnrollment,
      completeEnrollment: jest.fn(async () => {
        throw new Error("transaction canceled");
      }),
      getConsumer: jest.fn(async () => ({ status: "RETIRED" })),
    });
    await expect(service.resume("operation-next")).rejects.toMatchObject({
      statusCode: 409,
      details: { reason: "consumer_retired" },
    });
  });

  it("rethrows a completion error when the enrollment is still PREPARED", async () => {
    const getEnrollment = jest.fn(async () => prepared("PREPARED"));
    const service = build({
      getEnrollment,
      completeEnrollment: jest.fn(async () => {
        throw new Error("boom");
      }),
    });
    await expect(service.resume("operation-next")).rejects.toThrow("boom");
  });
});
