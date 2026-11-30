import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { consumerActorFromEvent, type IdentityLookup } from "../auth/actors";
import { IdentityRejectedError } from "../domain/errors";
import type { Actor } from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import type { RequestAuditContext } from "./request";

/** The slice of an application this module needs; a PKI application satisfies it too. */
interface ConsumerActorApp {
  readonly repository: IdentityLookup &
    Pick<DynamoRepository, "claimIdentityRejectionAudit" | "claimAuditSuppression">;
}

/** One rejected-identity event per fingerprint per window; see the repository. */
const identityRejectionAuditWindowSeconds = 10 * 60;

/**
 * Resolves the consumer actor and sets a provisional audit context at once, so
 * a later failure is recorded. A rejected certificate that parsed is audited
 * with its fingerprint and reason; the original
 * error then propagates unchanged.
 */
export const resolveConsumerActor = async (
  event: APIGatewayProxyEventV2,
  app: ConsumerActorApp,
  operation: string,
  setAuditContext: (context: RequestAuditContext) => void,
): Promise<Actor> => {
  const sourceIp = event.requestContext.http.sourceIp;
  let actor: Actor;
  try {
    actor = await consumerActorFromEvent(event, app.repository);
  } catch (error) {
    if (
      error instanceof IdentityRejectedError &&
      (await mayAuditRejection(app, error))
    ) {
      setAuditContext({
        actor: error.actor,
        operation,
        sourceIp,
        reasonCode: error.code,
      });
    }
    throw error;
  }
  setAuditContext({ actor, operation, sourceIp });
  return actor;
};

// Fails open: if the limiter itself errors, the event is still recorded.
const mayAuditRejection = async (
  app: ConsumerActorApp,
  error: IdentityRejectedError,
): Promise<boolean> => {
  try {
    if (error.code === "source_ip_not_allowed") {
      return await app.repository.claimAuditSuppression(
        error.actor.id,
        "SOURCE_IP_NOT_ALLOWED",
        identityRejectionAuditWindowSeconds,
      );
    }
    return await app.repository.claimIdentityRejectionAudit(
      error.actor.id,
      identityRejectionAuditWindowSeconds,
    );
  } catch {
    return true;
  }
};
