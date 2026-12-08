import {
  GetDomainNameCommand,
  UpdateDomainNameCommand,
  type ApiGatewayV2Client,
} from "@aws-sdk/client-apigatewayv2";
import {
  isSupportedIdentityCertificate,
  parseIdentityRootPem,
} from "../auth/identity-chain";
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
  serviceUnavailable,
} from "../domain/errors";
import type {
  Actor,
  ConsumerProvisioningResult,
  ConsumerRecord,
  EnrollmentRecord,
  IdentityRecord,
  ObjectReference,
  TruststoreRootRecord,
} from "../domain/types";
import { assertIdentifier } from "../domain/validation";
import type {
  ApiIdentityRotationLock,
  DynamoRepository,
  PreparedEnrollment,
  TruststoreStateRecord,
} from "../repositories/dynamo";
import type { ObjectStore } from "../repositories/object-store";
import { IssuerService } from "./issuer";
import type { EnvironmentService } from "./environments";
import { isoNow, newId, sha256Hex, stableJson } from "../util/encoding";

const fingerprint = /^[a-f0-9]{64}$/;
const maximumTruststoreCertificates = 1_000;
const maximumTruststoreBytes = 1_048_576;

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
    private readonly objects: ObjectStore,
    private readonly apiGateway: ApiGatewayV2Client,
    private readonly issuer: IssuerService,
    private readonly config: AppConfig,
    private readonly environments: EnvironmentService,
  ) {}

  public async enroll(input: EnrollmentInput): Promise<ConsumerOperationResult> {
    assertIdentifier(input.consumerId, "consumerId");
    await this.environments.require(input.environment);
    return this.startOrResume(input);
  }

  /**
   * Reattaches the current version-pinned truststore after an API custom-domain
   * replacement. It is a no-op before the first enrollment and when the domain
   * already points at the recorded immutable bundle.
   */
  public async reconcileTruststore(): Promise<void> {
    const state = await this.repository.getTruststoreState();
    if (
      state?.currentTruststoreKey === undefined ||
      state.currentTruststoreVersionId === undefined
    ) {
      return;
    }
    await this.publishTruststore({
      key: state.currentTruststoreKey,
      versionId: state.currentTruststoreVersionId,
    });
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
   * expired during external truststore propagation.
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
      throw enrollmentFailed(
        "The enrollment truststore publication was rejected. Repair the issuer or truststore configuration before submitting a new enrollment.",
      );
    }
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    await this.repository.acquireTruststoreLease(
      operation.operationId,
      expiresAt,
    );
    // A retirement can cancel this enrollment while it waits for the lease.
    // Re-read it so a cancelled operation neither publishes a truststore nor
    // keeps the shared lease.
    const current = await this.repository.getEnrollment(operation.operationId);
    if (current !== undefined && current.workflowState !== "PREPARED") {
      await this.repository.releaseTruststoreLease(operation.operationId);
      if (current.workflowState === "READY") {
        return activeResult(current);
      }
      throw await this.cancelledEnrollmentError(operation.consumerId);
    }
    const [roots, truststoreState] = await Promise.all([
      this.repository.listTruststoreRoots(operation.operationId),
      this.repository.getTruststoreState(),
    ]);
    if (
      !roots.some(
        (root) =>
          root.fingerprint === operation.rootFingerprint &&
          root.status === "ACTIVE",
      )
    ) {
      throw conflict(
        "The Hemlig issuing root is not available in the truststore.",
      );
    }
    const rootFingerprints = roots.map((root) => root.fingerprint).sort();
    if (roots.length > maximumTruststoreCertificates) {
      throw badRequest(
        `The truststore cannot contain more than ${maximumTruststoreCertificates} certificates.`,
      );
    }
    const currentTruststore = currentTruststoreForRoots(
      truststoreState,
      rootFingerprints,
      this.config.truststoreBucketName,
    );
    const truststore =
      currentTruststore ??
      (await this.createTruststoreBundle(operation, roots, rootFingerprints));
    try {
      await this.publishTruststore(truststore);
    } catch (error) {
      if (error instanceof TruststoreRejectedError) {
        await this.rollbackRejectedTruststore(operation);
      }
      throw error;
    }
    try {
      return await this.repository.completeEnrollment(
        operation,
        truststore,
        rootFingerprints,
      );
    } catch (error) {
      const latest = await this.repository.getEnrollment(operation.operationId);
      if (latest?.workflowState === "READY") {
        return activeResult(latest);
      }
      if (latest?.workflowState === "FAILED") {
        await this.repository.releaseTruststoreLease(operation.operationId);
        throw await this.cancelledEnrollmentError(operation.consumerId);
      }
      throw error;
    }
  }

  /** Why a PREPARED enrollment turned FAILED under us: retirement, or a rejected truststore. */
  private async cancelledEnrollmentError(consumerId: string): Promise<Error> {
    return (await this.repository.getConsumer(consumerId))?.status === "RETIRED"
      ? consumerRetired(
          "This consumer was retired while its enrollment was in progress.",
        )
      : enrollmentFailed("The enrollment was cancelled.");
  }

  private async createTruststoreBundle(
    operation: EnrollmentRecord,
    roots: readonly TruststoreRootRecord[],
    rootFingerprints: readonly string[],
  ): Promise<ObjectReference> {
    // API Gateway's truststore cannot verify keys outside the identity
    // predicate (ML-DSA, Ed25519, small RSA), so such a root would silently
    // lock consumers out. Refuse it here, as the front door's verifier would.
    for (const root of roots) {
      const parsed = parseIdentityRootPem(root.certificatePem);
      if (parsed === undefined || !isSupportedIdentityCertificate(parsed)) {
        throw badRequest(
          "The truststore contains a root with an unsupported key or signature algorithm.",
        );
      }
    }
    const truststorePem =
      [...roots]
        .sort((left, right) =>
          left.fingerprint.localeCompare(right.fingerprint),
        )
        .map((root) => root.certificatePem.trim())
        .join("\n") + "\n";
    const truststoreBytes = Buffer.from(truststorePem, "utf8");
    if (truststoreBytes.length > maximumTruststoreBytes) {
      throw badRequest(
        "The truststore PEM bundle exceeds API Gateway's 1 MiB limit.",
      );
    }
    const truststore = await this.objects.putImmutableOrGet(
      this.config.truststoreBucketName,
      truststoreKey(this.config.truststoreKeyPrefix, operation.operationId),
      truststoreBytes,
      "application/x-pem-file",
    );
    await this.repository.recordTruststoreBundle(
      operation.operationId,
      truststore,
      rootFingerprints,
    );
    return truststore;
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

  private async publishTruststore(truststore: {
    readonly key: string;
    readonly versionId: string;
  }): Promise<void> {
    const uri = `s3://${this.config.truststoreBucketName}/${truststore.key}`;
    const current = await this.apiGateway.send(
      new GetDomainNameCommand({
        DomainName: this.config.deliveryApiCustomDomainName,
      }),
    );
    if (
      !truststoreMatches(current, uri, truststore.versionId) &&
      !truststoreUpdateInProgress(current)
    ) {
      try {
        await this.apiGateway.send(
          new UpdateDomainNameCommand({
            DomainName: this.config.deliveryApiCustomDomainName,
            MutualTlsAuthentication: {
              TruststoreUri: uri,
              TruststoreVersion: truststore.versionId,
            },
          }),
        );
      } catch (error) {
        if (retryableTruststoreUpdateError(error)) {
          // Usually transient (a just-written bundle), but a persistent
          // failure here means mTLS is never attached, so make it visible.
          console.warn("Truststore update not accepted; will retry", {
            name: (error as { name?: unknown }).name,
            message: String((error as { message?: unknown }).message ?? "").slice(0, 300),
          });
          throw serviceUnavailable(
            "API Gateway has not accepted the new truststore version yet.",
          );
        }
        throw error;
      }
    }
    // Keep a failed candidate plus its rollback comfortably inside API
    // Gateway's synchronous Lambda integration window. Longer propagation
    // is resumed by the scheduled recovery worker using the same object.
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const observed = await this.apiGateway.send(
        new GetDomainNameCommand({
          DomainName: this.config.deliveryApiCustomDomainName,
        }),
      );
      if (
        truststoreMatches(observed, uri, truststore.versionId) &&
        (observed.MutualTlsAuthentication?.TruststoreWarnings?.length ?? 0) > 0
      ) {
        throw new TruststoreRejectedError();
      }
      if (truststoreIsAvailable(observed, uri, truststore.versionId)) {
        return;
      }
      if (attempt < 3) {
        await delay(500 * 2 ** attempt);
      }
    }
    throw serviceUnavailable(
      "API Gateway has not confirmed an available truststore version.",
    );
  }

  private async rollbackRejectedTruststore(
    operation: EnrollmentRecord,
  ): Promise<void> {
    const state = await this.repository.getTruststoreState();
    if (
      state?.currentTruststoreKey !== undefined &&
      state.currentTruststoreVersionId !== undefined
    ) {
      await this.publishTruststore({
        key: state.currentTruststoreKey,
        versionId: state.currentTruststoreVersionId,
      });
    }
    await this.repository.failEnrollment(operation);
  }
}

const truststoreKey = (prefix: string, operationId: string): string =>
  `${prefix.replace(/\/$/, "")}/bundles/${operationId}.pem`;

/**
 * A leaf enrollment cannot change which CA roots API Gateway trusts. Reuse the
 * pinned immutable bundle when it already represents the active root set, but
 * still call publishTruststore() to verify that API Gateway has that exact
 * version attached before activating the new identity.
 */
const currentTruststoreForRoots = (
  state: TruststoreStateRecord | undefined,
  rootFingerprints: readonly string[],
  bucket: string,
): ObjectReference | undefined => {
  if (
    state?.currentTruststoreKey === undefined ||
    state.currentTruststoreVersionId === undefined ||
    state.currentTruststoreChecksumSha256 === undefined ||
    state.currentRootFingerprints === undefined ||
    !sameRootFingerprints(state.currentRootFingerprints, rootFingerprints)
  ) {
    return undefined;
  }
  return {
    bucket,
    key: state.currentTruststoreKey,
    versionId: state.currentTruststoreVersionId,
    checksumSha256: state.currentTruststoreChecksumSha256,
  };
};

const sameRootFingerprints = (
  left: readonly string[],
  right: readonly string[],
): boolean => {
  if (left.length !== right.length) {
    return false;
  }
  const sortedLeft = [...left].sort();
  const sortedRight = [...right].sort();
  return sortedLeft.every(
    (fingerprint, index) => fingerprint === sortedRight[index],
  );
};

const retryableTruststoreUpdateError = (error: unknown): boolean =>
  typeof error === "object" &&
  error !== null &&
  "name" in error &&
  (error.name === "BadRequestException" ||
    error.name === "ConflictException" ||
    error.name === "TooManyRequestsException");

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

const truststoreIsAvailable = (
  domain: {
    readonly MutualTlsAuthentication?: {
      readonly TruststoreUri?: string;
      readonly TruststoreVersion?: string;
      readonly TruststoreWarnings?: readonly string[];
    };
    readonly DomainNameConfigurations?: readonly {
      readonly DomainNameStatus?: string;
    }[];
  },
  uri: string,
  versionId: string,
): boolean => {
  const configurations = domain.DomainNameConfigurations ?? [];
  const authentication = domain.MutualTlsAuthentication;
  return (
    truststoreMatches(domain, uri, versionId) &&
    (authentication?.TruststoreWarnings?.length ?? 0) === 0 &&
    configurations.length > 0 &&
    configurations.every(
      (configuration) => configuration.DomainNameStatus === "AVAILABLE",
    )
  );
};

const truststoreMatches = (
  domain: {
    readonly MutualTlsAuthentication?: {
      readonly TruststoreUri?: string;
      readonly TruststoreVersion?: string;
    };
  },
  uri: string,
  versionId: string,
): boolean => {
  const authentication = domain.MutualTlsAuthentication;
  return (
    authentication?.TruststoreUri === uri &&
    authentication?.TruststoreVersion === versionId
  );
};

const truststoreUpdateInProgress = (domain: {
  readonly DomainNameConfigurations?: readonly {
    readonly DomainNameStatus?: string;
  }[];
}): boolean =>
  (domain.DomainNameConfigurations ?? []).some(
    (configuration) => configuration.DomainNameStatus === "UPDATING",
  );

const delay = async (milliseconds: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });

class TruststoreRejectedError extends Error {
  public constructor() {
    super("API Gateway rejected the truststore certificate bundle.");
  }
}
