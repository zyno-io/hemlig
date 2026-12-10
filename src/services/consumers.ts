import type { AppConfig } from "../aws/config";
import {
  badRequest,
  conflict,
  consumerRetired,
  enrollmentFailed,
  identityAlreadyRotated,
  identityLimitReached,
  identityNotActive,
  notFound,
} from "../domain/errors";
import type {
  Actor,
  ConsumerProvisioningResult,
  ConsumerRecord,
  EnrollmentRecord,
  IdentityRecord,
} from "../domain/types";
import { assertIdentifier } from "../domain/validation";
import type {
  ApiIdentityRotationLock,
  DynamoRepository,
  PreparedEnrollment,
} from "../repositories/dynamo";
import { IssuerService } from "./issuer";
import type { EnvironmentService } from "./environments";
import { isoNow, newId, sha256Hex, stableJson } from "../util/encoding";

const fingerprint = /^[a-f0-9]{64}$/;

export interface EnrollmentInput {
  readonly consumerId: string;
  readonly environment: string;
  readonly apiCertificateSigningRequestPem: string;
  readonly actor: Actor;
  readonly idempotencyKey: string;
}

export interface ApiIdentityInput {
  readonly consumerId: string;
  readonly apiCertificateSigningRequestPem: string;
  readonly actor: Actor;
  readonly idempotencyKey: string;
  /** Set only for agent self-rotation; the admin route never passes it. */
  readonly selfRotation?: {
    readonly callerFingerprint: string;
    readonly maximumActiveIdentities: number;
  };
}

export interface ActiveIdentityRecoveryInput {
  readonly consumerId: string;
  readonly environment: string;
  readonly apiCertificateSigningRequestPem: string;
}

export interface RevocationInput {
  readonly consumerId: string;
  readonly apiFingerprint: string;
  readonly actor: Actor;
  readonly idempotencyKey: string;
}

export interface RetireConsumerInput {
  readonly consumerId: string;
  readonly reason: string;
  readonly actor: Actor;
  readonly idempotencyKey: string;
}

/** One identity the retirement handled, with the request its audit belongs to. */
export interface RetiredIdentity extends ApiIdentityResult {
  readonly followUpActor: Actor;
  readonly followUpKey: string;
}

export interface RetireConsumerResult {
  readonly consumer: ConsumerRecord;
  /**
   * Identities needing the follow-up that a single revocation gets (IoT
   * certificate, audit): those revoked now, and any an earlier attempt
   * revoked in the store but never finished. Applying it again is harmless.
   */
  readonly revoked: readonly RetiredIdentity[];
  /**
   * Fingerprints revoked earlier by other means whose IoT certificate is
   * revoked again as a precaution. No audit record is written for them.
   */
  readonly reapplyIot: readonly string[];
  /**
   * Identities revoked by this retirement, cumulative across every attempt
   * (not just this request), for the audit event and the response.
   */
  readonly revokedCount: number;
  /** True until the terminal audit event for this request has been written. */
  readonly shouldWriteTerminalAudit: boolean;
}

export const maximumRetireReasonLength = 500;

/** Idempotency key for revoking one identity as part of a retirement. */
export const retireRevocationKey = (
  idempotencyKey: string,
  apiFingerprint: string,
): string => `${idempotencyKey}:retire:${apiFingerprint.slice(0, 16)}`;

export interface ConsumerOperationResult {
  readonly result: ConsumerProvisioningResult;
  readonly shouldWriteTerminalAudit: boolean;
}

export interface ApiIdentityResult {
  readonly consumerId: string;
  readonly environment: string;
  readonly rootFingerprint: string;
  readonly apiFingerprint: string;
  readonly apiCertificatePem?: string;
  readonly status: "ACTIVE" | "REVOKED";
  readonly notBefore?: string;
  readonly notAfter?: string;
  readonly identityStatus?: IdentityRecord["status"];
  readonly shouldWriteTerminalAudit: boolean;
}

export class ConsumerService {
  public constructor(
    private readonly repository: DynamoRepository,
    private readonly issuer: IssuerService,
    private readonly config: AppConfig,
    private readonly environments: EnvironmentService,
  ) {}

  public async enroll(input: EnrollmentInput): Promise<ConsumerOperationResult> {
    assertIdentifier(input.consumerId, "consumerId");
    await this.environments.require(input.environment);
    return this.startOrResume(input);
  }

  public async rotateApiIdentity(
    input: ApiIdentityInput,
  ): Promise<ApiIdentityResult> {
    assertIdentifier(input.consumerId, "consumerId");
    const consumer = await this.repository.getConsumer(input.consumerId);
    if (consumer?.status === "RETIRED") {
      throw consumerRetired();
    }
    if (consumer === undefined || consumer.status !== "ACTIVE") {
      throw notFound("The requested active consumer was not found.");
    }
    const csrFingerprint = this.issuer.certificateRequestFingerprint(
      input.apiCertificateSigningRequestPem,
    );
    const rootFingerprint = await this.issuer.issuerFingerprint();
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.api.rotate",
        consumerId: input.consumerId,
        rootFingerprint,
        csrFingerprint,
      }),
    );
    const prior = await this.repository.getIdempotency(
      input.actor,
      input.idempotencyKey,
    );
    if (prior !== undefined) {
      return this.idempotentApiIdentityResult(
        prior,
        requestDigest,
        input.consumerId,
        consumer.environment,
      );
    }
    let predecessor:
      | {
          fingerprint: string;
          rotatedAt: string;
          replaceableSuccessor?: string;
          rotationLock?: ApiIdentityRotationLock;
        }
      | undefined;
    if (input.selfRotation !== undefined) {
      const callerFingerprint = input.selfRotation.callerFingerprint;
      const now = isoNow();
      const caller = await this.repository.getIdentity(callerFingerprint);
      if (
        caller === undefined ||
        caller.consumerId !== input.consumerId ||
        caller.kind !== "api" ||
        caller.status !== "ACTIVE" ||
        caller.notAfter <= now
      ) {
        throw identityNotActive();
      }
      let replaceableSuccessor: string | undefined;
      if (caller.rotatedTo !== undefined) {
        const successor = await this.repository.getIdentity(caller.rotatedTo);
        if (
          successor !== undefined &&
          successor.status === "ACTIVE" &&
          successor.notAfter > now
        ) {
          throw identityAlreadyRotated(
            "This identity has already been rotated to an active successor.",
          );
        }
        replaceableSuccessor = caller.rotatedTo;
      }
      const seq = consumer.apiIdentityRotationSeq ?? 0;
      const recent = consumer.recentSelfRotatedApiFingerprints ?? [];
      const activeFingerprints = new Set(
        await this.repository.listActiveConsumerApiFingerprints(
          input.consumerId,
        ),
      );
      // The GSI is eventually consistent; recently self-rotated identities
      // are re-read consistently so they always count toward the cap.
      for (const fingerprint of recent) {
        if (activeFingerprints.has(fingerprint)) continue;
        const identity = await this.repository.getIdentity(fingerprint);
        if (
          identity !== undefined &&
          identity.consumerId === input.consumerId &&
          identity.kind === "api" &&
          identity.status === "ACTIVE" &&
          identity.notAfter > now
        ) {
          activeFingerprints.add(fingerprint);
        }
      }
      const active = activeFingerprints.size;
      if (active >= input.selfRotation.maximumActiveIdentities) {
        throw identityLimitReached(
          `The consumer already has ${active} active API identities (maximum ${input.selfRotation.maximumActiveIdentities}). Revoke unused identities with DELETE /v1/admin/consumers/{consumerId}/api-identities/{apiFingerprint}.`,
        );
      }
      predecessor = {
        fingerprint: callerFingerprint,
        rotatedAt: now,
        rotationLock: { expectedSeq: seq, recent },
        ...(replaceableSuccessor === undefined ? {} : { replaceableSuccessor }),
      };
    }
    const issued = await this.issuer.issueApiIdentity(
      input.consumerId,
      consumer.environment,
      input.apiCertificateSigningRequestPem,
    );
    try {
      await this.repository.createApiIdentity(
        input.actor,
        input.idempotencyKey,
        requestDigest,
        issued.apiIdentity,
        issued.rootFingerprint,
        predecessor,
        predecessor === undefined
          ? {
              expectedSeq: consumer.apiIdentityRotationSeq ?? 0,
              recent: consumer.recentSelfRotatedApiFingerprints ?? [],
            }
          : undefined,
      );
    } catch (error) {
      const winner = await this.repository.getIdempotency(
        input.actor,
        input.idempotencyKey,
      );
      if (winner === undefined) {
        throw error;
      }
      return this.idempotentApiIdentityResult(
        winner,
        requestDigest,
        input.consumerId,
        consumer.environment,
      );
    }
    return {
      consumerId: input.consumerId,
      environment: consumer.environment,
      rootFingerprint: issued.rootFingerprint,
      apiFingerprint: issued.apiIdentity.fingerprint,
      apiCertificatePem: issued.apiIdentity.certificatePem,
      status: "ACTIVE",
      notBefore: issued.apiIdentity.notBefore,
      notAfter: issued.apiIdentity.notAfter,
      identityStatus: "ACTIVE",
      shouldWriteTerminalAudit: true,
    };
  }

  /**
   * Recovers the public certificate from an already-active first enrollment.
   * The CSR is proof that the caller owns the corresponding private key; a
   * pending agent grant may use this after its original one-use capability
   * expired before it completed (for example, a retried bootstrap).
   */
  public async recoverActiveIdentity(
    input: ActiveIdentityRecoveryInput,
  ): Promise<ConsumerProvisioningResult | undefined> {
    assertIdentifier(input.consumerId, "consumerId");
    const consumer = await this.repository.getConsumer(input.consumerId);
    if (consumer === undefined || consumer.status !== "ACTIVE") {
      return undefined;
    }
    if (consumer.environment !== input.environment) {
      throw conflict("The active consumer belongs to a different environment.");
    }
    const page = await this.repository.listConsumerApiIdentities(
      input.consumerId,
    );
    const identity = page.identities.find(
      (candidate) =>
        candidate.status === "ACTIVE" &&
        candidate.environment === input.environment &&
        candidate.certificatePem !== undefined &&
        this.issuer.certificateRequestMatchesCertificate(
          input.apiCertificateSigningRequestPem,
          candidate.certificatePem,
        ),
    );
    if (identity?.certificatePem === undefined) {
      throw conflict(
        "The active consumer does not have an identity for this certificate request.",
      );
    }
    return {
      consumerId: consumer.consumerId,
      environment: consumer.environment,
      rootFingerprint: await this.issuer.issuerFingerprint(),
      apiFingerprint: identity.fingerprint,
      apiCertificatePem: identity.certificatePem,
      status: "ACTIVE",
    };
  }

  public async revokeApiIdentity(
    input: RevocationInput,
  ): Promise<ApiIdentityResult> {
    assertIdentifier(input.consumerId, "consumerId");
    assertFingerprint(input.apiFingerprint, "apiFingerprint");
    const identity = await this.repository.getIdentity(input.apiFingerprint);
    if (
      identity === undefined ||
      identity.consumerId !== input.consumerId ||
      identity.kind !== "api"
    ) {
      throw notFound("The requested consumer API identity was not found.");
    }
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.api.revoke",
        consumerId: input.consumerId,
        apiFingerprint: input.apiFingerprint,
      }),
    );
    const prior = await this.repository.getIdempotency(
      input.actor,
      input.idempotencyKey,
    );
    if (prior !== undefined) {
      assertIdempotency(prior, requestDigest, "consumer.api.revoke");
      return {
        consumerId: input.consumerId,
        environment: identity.environment,
        rootFingerprint: "",
        apiFingerprint: input.apiFingerprint,
        status: "REVOKED",
        shouldWriteTerminalAudit: prior.status !== "SUCCEEDED",
      };
    }
    if (identity.status === "REVOKED") {
      // The identity was revoked earlier (possibly before its IoT certificate
      // could be revoked). Record this request's idempotency key without the
      // status transition so the caller can re-apply the IoT revocation and
      // the terminal audit/replay semantics stay intact.
      await this.repository.recordReappliedApiRevocation(
        input.actor,
        input.idempotencyKey,
        requestDigest,
        input.consumerId,
        input.apiFingerprint,
      );
      return {
        consumerId: input.consumerId,
        environment: identity.environment,
        rootFingerprint: "",
        apiFingerprint: input.apiFingerprint,
        status: "REVOKED",
        shouldWriteTerminalAudit: true,
      };
    }
    await this.repository.revokeApiIdentity(
      input.actor,
      input.idempotencyKey,
      requestDigest,
      input.consumerId,
      input.apiFingerprint,
    );
    return {
      consumerId: input.consumerId,
      environment: identity.environment,
      rootFingerprint: "",
      apiFingerprint: input.apiFingerprint,
      status: "REVOKED",
      shouldWriteTerminalAudit: true,
    };
  }

  /**
   * Retires a consumer: terminal, idempotent and safe to re-run.
   *
   * The profile flips to RETIRED first, which immediately stops authentication
   * and every consumer-scoped mutation. Each remaining ACTIVE API identity is
   * then revoked through revokeApiIdentity with a key derived from the
   * request's, so a retry after a partial failure finishes the rest: it finds
   * the still-ACTIVE identities, and, for the same idempotency key, any
   * identity revoked in the store but not yet fully followed up.
   */
  public async retireConsumer(
    input: RetireConsumerInput,
  ): Promise<RetireConsumerResult> {
    assertIdentifier(input.consumerId, "consumerId");
    if (
      typeof input.reason !== "string" ||
      input.reason.trim().length === 0 ||
      input.reason.length > maximumRetireReasonLength
    ) {
      throw badRequest(
        `reason is required and must be at most ${maximumRetireReasonLength} characters.`,
      );
    }
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.retire",
        consumerId: input.consumerId,
        reason: input.reason,
      }),
    );
    let shouldWriteTerminalAudit = true;
    let consumer: ConsumerRecord | undefined;
    for (let attempt = 0; ; attempt += 1) {
      consumer = await this.repository.getConsumer(input.consumerId);
      if (consumer === undefined) {
        throw notFound("The requested consumer was not found.");
      }
      const prior = await this.repository.getIdempotency(
        input.actor,
        input.idempotencyKey,
      );
      if (prior !== undefined) {
        assertIdempotency(prior, requestDigest, "consumer.retire");
        shouldWriteTerminalAudit = prior.status !== "SUCCEEDED";
        break;
      }
      try {
        await this.repository.retireConsumer({
          actor: input.actor,
          idempotencyKey: input.idempotencyKey,
          requestDigest,
          consumer,
          reason: input.reason,
          retiredAt: isoNow(),
        });
      } catch (error) {
        // The profile changed (or a same-key request raced) since the read;
        // look again rather than fail a retirement that can still succeed.
        if (attempt < 2) {
          continue;
        }
        throw error;
      }
      consumer = await this.repository.getConsumer(input.consumerId);
      break;
    }
    if (consumer === undefined || consumer.status !== "RETIRED") {
      throw conflict("The consumer could not be retired; retry the request.");
    }
    // Every follow-up record belongs to the request that retired the consumer,
    // whichever request later does the work, so any re-run finds it. The
    // profile stores that request's actor and key.
    const owner: { actor: Actor; key: string } = {
      actor: consumer.retiredBy ?? input.actor,
      key: consumer.retiredIdempotencyKey ?? input.idempotencyKey,
    };
    const revoked: RetiredIdentity[] = [];
    const reapplyIot: string[] = [];
    let revokedCount = 0;
    const seen = new Set<string>();
    const now = isoNow();
    const finish = async (
      identity: IdentityRecord,
      followUpKey: string,
    ): Promise<void> => {
      revoked.push({
        ...(await this.revokeApiIdentity({
          consumerId: input.consumerId,
          apiFingerprint: identity.fingerprint,
          actor: owner.actor,
          idempotencyKey: followUpKey,
        })),
        followUpActor: owner.actor,
        followUpKey,
      });
    };
    const handle = async (listed: IdentityRecord): Promise<void> => {
      if (seen.has(listed.fingerprint)) {
        return;
      }
      seen.add(listed.fingerprint);
      // The consumer-identity index is eventually consistent, so anything that
      // might be live is read again consistently before deciding.
      const identity =
        listed.status === "ACTIVE" || listed.status === "PENDING"
          ? ((await this.repository.getIdentity(listed.fingerprint)) ?? listed)
          : listed;
      if (identity.kind !== "api" || identity.consumerId !== input.consumerId) {
        return;
      }
      const followUpKey = retireRevocationKey(owner.key, identity.fingerprint);
      if (identity.status === "ACTIVE") {
        await finish(identity, followUpKey);
        revokedCount += 1;
        return;
      }
      if (identity.status !== "REVOKED") {
        return;
      }
      const record = await this.repository.getIdempotency(
        owner.actor,
        followUpKey,
      );
      if (record === undefined) {
        // Revoked some other way (for example the single-identity route). Its
        // IoT certificate may still be live, so apply that part again; it is
        // idempotent and an unknown certificate counts as revoked.
        if (identity.notAfter > now) {
          reapplyIot.push(identity.fingerprint);
        }
        return;
      }
      revokedCount += 1;
      if (record.status !== "SUCCEEDED") {
        await finish(identity, followUpKey);
      } else if (identity.notAfter > now) {
        // A straggler registered in IoT after this retirement's revoke ran
        // would otherwise stay live; the call is idempotent.
        reapplyIot.push(identity.fingerprint);
      }
    };
    let cursor: Record<string, string> | undefined;
    do {
      const page = await this.repository.listConsumerApiIdentities(
        input.consumerId,
        cursor,
      );
      for (const identity of page.identities) {
        await handle(identity);
      }
      cursor =
        page.nextCursor === undefined
          ? undefined
          : (JSON.parse(page.nextCursor) as Record<string, string>);
    } while (cursor !== undefined);
    // Recent self-rotations are on the profile, which is read consistently,
    // so a successor the index has not caught up with is still found.
    for (const fingerprint of consumer.recentSelfRotatedApiFingerprints ?? []) {
      const identity = await this.repository.getIdentity(fingerprint);
      if (identity !== undefined) {
        await handle(identity);
      }
    }
    return {
      consumer,
      revoked,
      reapplyIot,
      revokedCount,
      shouldWriteTerminalAudit,
    };
  }

  public async resume(operationId: string): Promise<ConsumerProvisioningResult> {
    const operation = await this.repository.getEnrollment(operationId);
    if (operation === undefined) {
      throw notFound("The requested enrollment operation was not found.");
    }
    if (operation.workflowState === "READY") {
      return activeResult(operation);
    }
    if (operation.workflowState === "FAILED") {
      throw await this.cancelledEnrollmentError(operation.consumerId);
    }
    try {
      return await this.repository.completeEnrollment(operation);
    } catch (error) {
      const latest = await this.repository.getEnrollment(operation.operationId);
      if (latest?.workflowState === "READY") {
        return activeResult(latest);
      }
      if (latest?.workflowState === "FAILED") {
        throw await this.cancelledEnrollmentError(operation.consumerId);
      }
      throw error;
    }
  }

  /** Why an enrollment is FAILED: its consumer was retired, or it failed or was cancelled. */
  private async cancelledEnrollmentError(consumerId: string): Promise<Error> {
    return (await this.repository.getConsumer(consumerId))?.status === "RETIRED"
      ? consumerRetired(
          "This consumer was retired while its enrollment was in progress.",
        )
      : enrollmentFailed(
          "The enrollment failed or was cancelled. Submit a new enrollment with a new idempotency key.",
        );
  }

  private async startOrResume(
    input: EnrollmentInput,
  ): Promise<ConsumerOperationResult> {
    // A retired consumer ID is reserved for good, even for an idempotent
    // replay of an enrollment that completed before the retirement.
    if (
      (await this.repository.getConsumer(input.consumerId))?.status ===
      "RETIRED"
    ) {
      throw consumerRetired(
        "This consumer ID belongs to a retired consumer and cannot be enrolled again. Choose a new consumer ID.",
      );
    }
    const csrFingerprint = this.issuer.certificateRequestFingerprint(
      input.apiCertificateSigningRequestPem,
    );
    const rootFingerprint = await this.issuer.issuerFingerprint();
    const requestDigest = sha256Hex(
      stableJson({
        operationType: "consumer.enroll",
        consumerId: input.consumerId,
        environment: input.environment,
        rootFingerprint,
        csrFingerprint,
      }),
    );
    const prior = await this.repository.getIdempotency(
      input.actor,
      input.idempotencyKey,
    );
    if (prior !== undefined) {
      assertIdempotency(prior, requestDigest, "consumer.enroll");
      const operationId = stringField(prior, "operationId");
      const result = await this.resume(operationId);
      return { result, shouldWriteTerminalAudit: prior.status !== "SUCCEEDED" };
    }
    const pending = await this.repository.getPendingEnrollmentForConsumer(
      input.consumerId,
    );
    if (pending !== undefined) {
      if (
        pending.operationType !== "consumer.enroll" ||
        pending.consumerId !== input.consumerId ||
        pending.environment !== input.environment ||
        pending.requestDigest !== requestDigest ||
        pending.workflowState !== "PREPARED"
      ) {
        throw conflict(
          "The existing pending consumer enrollment does not match this certificate request.",
        );
      }
      try {
        await this.repository.associateEnrollmentIdempotency(
          pending,
          input.actor,
          input.idempotencyKey,
        );
      } catch (error) {
        const winner = await this.repository.getIdempotency(
          input.actor,
          input.idempotencyKey,
        );
        if (winner === undefined) {
          throw error;
        }
        assertIdempotency(winner, requestDigest, "consumer.enroll");
        const winnerOperationId = stringField(winner, "operationId");
        const result = await this.resume(winnerOperationId);
        return {
          result,
          shouldWriteTerminalAudit: winner.status !== "SUCCEEDED",
        };
      }
      const result = await this.resume(pending.operationId);
      return { result, shouldWriteTerminalAudit: true };
    }
    const issued = await this.issuer.issueApiIdentity(
      input.consumerId,
      input.environment,
      input.apiCertificateSigningRequestPem,
    );
    const now = isoNow();
    const operationId = newId();
    const prepared: PreparedEnrollment = {
      operationId,
      operationType: "consumer.enroll",
      idempotencyKey: input.idempotencyKey,
      actor: input.actor,
      requestDigest,
      consumerId: input.consumerId,
      environment: input.environment,
      subjectUri: issued.subjectUri,
      rootFingerprint: issued.rootFingerprint,
      apiIdentity: issued.apiIdentity,
      createdAt: now,
      expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    };
    try {
      await this.repository.startEnrollment(prepared);
    } catch (error) {
      const winner = await this.repository.getIdempotency(
        input.actor,
        input.idempotencyKey,
      );
      if (winner === undefined) {
        throw error;
      }
      assertIdempotency(winner, requestDigest, "consumer.enroll");
      const winnerOperationId = stringField(winner, "operationId");
      const result = await this.resume(winnerOperationId);
      return {
        result,
        shouldWriteTerminalAudit: winner.status !== "SUCCEEDED",
      };
    }
    const result = await this.resume(operationId);
    return { result, shouldWriteTerminalAudit: true };
  }

  private async idempotentApiIdentityResult(
    record: Record<string, unknown>,
    requestDigest: string,
    consumerId: string,
    environment: string,
  ): Promise<ApiIdentityResult> {
    assertIdempotency(record, requestDigest, "consumer.api.rotate");
    const apiFingerprint = stringField(record, "apiFingerprint");
    const rootFingerprint = stringField(record, "rootFingerprint");
    const identity = await this.repository.getIdentity(apiFingerprint);
    if (identity?.certificatePem === undefined) {
      throw conflict("The idempotent API identity record is incomplete.");
    }
    return {
      consumerId,
      environment,
      rootFingerprint,
      apiFingerprint,
      apiCertificatePem: identity.certificatePem,
      status: "ACTIVE",
      notBefore: identity.notBefore,
      notAfter: identity.notAfter,
      identityStatus: identity.status,
      shouldWriteTerminalAudit: record.status !== "SUCCEEDED",
    };
  }
}

const assertIdempotency = (
  record: Record<string, unknown>,
  requestDigest: string,
  operationType: string,
): void => {
  if (
    record.requestDigest !== requestDigest ||
    record.operationType !== operationType
  ) {
    throw conflict(
      "This idempotency key has already been used for a different operation.",
    );
  }
};

const stringField = (record: Record<string, unknown>, name: string): string => {
  const value = record[name];
  if (typeof value !== "string" || value.length === 0) {
    throw conflict("The idempotency record is incomplete.");
  }
  return value;
};

const assertFingerprint = (value: string, field: string): void => {
  if (!fingerprint.test(value)) {
    throw badRequest(
      `${field} must be a lowercase SHA-256 certificate fingerprint.`,
    );
  }
};

const activeResult = (
  operation: EnrollmentRecord,
): ConsumerProvisioningResult => ({
  consumerId: operation.consumerId,
  environment: operation.environment,
  rootFingerprint: operation.rootFingerprint,
  apiFingerprint: operation.apiFingerprint,
  apiCertificatePem: operation.apiCertificatePem,
  status: "ACTIVE",
});
