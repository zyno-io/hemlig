import type { Handler } from "aws-lambda";
import { secretIdentityFromPk } from "../repositories/dynamo";
import { isoNow } from "../util/encoding";
import { getApplication } from "./shared";

export const handler: Handler = async (): Promise<void> => {
  const app = getApplication();
  const expired = await app.repository.listExpiredPrepared(isoNow());
  const byOperation = new Map<string, typeof expired>();
  for (const workflow of expired) {
    const group = byOperation.get(workflow.operationId) ?? [];
    group.push(workflow);
    byOperation.set(workflow.operationId, group);
  }
  for (const [operationId, workflows] of byOperation) {
    const workflow = workflows[0];
    if (workflow === undefined) {
      continue;
    }
    if (workflow.workflowKind === "consumer.enrollment") {
      try {
        const result = await app.consumers.resume(operationId);
        const enrollment = await app.repository.getEnrollment(operationId);
        if (enrollment !== undefined) {
          const idempotency = await app.repository.getIdempotency(
            enrollment.actor,
            enrollment.idempotencyKey,
          );
          if (idempotency?.status !== "SUCCEEDED") {
            const auditEvent = await app.audit.write({
              correlationId: operationId,
              outcome: "succeeded",
              actor: enrollment.actor,
              operation: enrollment.operationType,
              target: {
                consumerId: result.consumerId,
                rootFingerprint: result.rootFingerprint,
                apiFingerprint: result.apiFingerprint,
              },
            });
            await app.repository.markAuditSucceeded(
              enrollment.actor,
              enrollment.idempotencyKey,
              auditEvent.eventId,
            );
          }
        }
      } catch {
        // An interrupted enrollment gets one recovery attempt to complete;
        // if that fails, it is failed so it cannot stay PREPARED forever.
        const enrollment = await app.repository.getEnrollment(operationId);
        if (enrollment?.workflowState === "PREPARED") {
          try {
            await app.repository.failEnrollment(enrollment);
          } catch {
            // A concurrent completion wins. In either case,
            // avoid masking the recovery audit event below.
          }
        }
        await app.audit.write({
          correlationId: operationId,
          outcome: "failed",
          actor: { type: "system", id: "recovery" },
          operation: "consumer.enrollment.recovery",
          target: { operationId },
          reasonCode: "enrollment_expired",
        });
      }
      continue;
    }
    const retryResults = await Promise.all(
      workflows.map((item) => app.repository.markRetryable(item)),
    );
    if (!retryResults.some(Boolean)) {
      continue;
    }
    const identity = secretIdentityFromPk(workflow.pk);
    if (identity === undefined) {
      continue;
    }
    const head = await app.repository.getHeadBySecretUid(identity.secretUid);
    if (head === undefined) {
      continue;
    }
    const { environment, secretId } = head;
    const abortedCreate = await app.repository.abortPreparedCreate(
      environment,
      secretId,
      identity.secretUid,
      operationId,
    );
    if (!abortedCreate) {
      const releasedLease = await app.repository.releaseLease(
        identity.secretUid,
        operationId,
      );
      if (!releasedLease) {
        continue;
      }
    }
    await app.audit.write({
      correlationId: operationId,
      outcome: "failed",
      actor: { type: "system", id: "recovery" },
      operation: "workflow.recovery",
      target: { environment, secretId },
      reasonCode: "prepared_workflow_expired",
    });
  }
};
