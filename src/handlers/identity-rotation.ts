import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { badRequest, invalidCsr } from "../domain/errors";
import { isObject } from "../domain/validation";
import { json, parseJsonBody } from "../http/responses";
import { humanOperation } from "../services/operations";
import { resolveConsumerActor } from "./consumer-actor";
import { loadFrontDoorConfig } from "../aws/config";
import { identityRootTrust, withFrontDoor } from "../http/front-door";
import { getApplication, withErrorResponse } from "./shared";

/**
 * Isolated from the generic consumer handler so that only this function holds
 * issuer-CA decrypt and IoT registration permissions.
 */
const handleIdentityRotation = async (
  event: APIGatewayProxyEventV2,
): Promise<APIGatewayProxyStructuredResultV2> =>
  withErrorResponse(event, async (app, correlationId, setAuditContext) => {
    if (
      event.requestContext.http.method !== "POST" ||
      event.rawPath !== "/v1/agent/identities/rotate"
    ) {
      throw badRequest("The requested identity route is not supported.");
    }
    const operation = "agent.identity.rotate";
    const sourceIp = event.requestContext.http.sourceIp;
    const actor = await resolveConsumerActor(
      event,
      app,
      operation,
      setAuditContext,
    );
    await app.audit.write({
      correlationId,
      outcome: "attempted",
      actor,
      operation,
      sourceIp,
    });
    const key = requireIdempotencyKey(event.headers["idempotency-key"]);
    const body = parseJsonBody(event.body);
    if (
      !isObject(body) ||
      typeof body.apiCertificateSigningRequestPem !== "string"
    ) {
      throw badRequest("apiCertificateSigningRequestPem is required.");
    }
    if (body.apiCertificateSigningRequestPem.length > 16_384) {
      throw invalidCsr("apiCertificateSigningRequestPem is too large.");
    }
    const callerCertificatePem =
      event.requestContext.authentication?.clientCert?.clientCertPem;
    if (callerCertificatePem === undefined) {
      throw badRequest("A client certificate is required.");
    }
    const result = await app.agentIdentities.rotate({
      actor,
      callerCertificatePem,
      apiCertificateSigningRequestPem: body.apiCertificateSigningRequestPem,
      idempotencyKey: key,
      onAuthorized: async () => {
        await app.audit.write({
          correlationId,
          outcome: "authorized",
          actor,
          operation,
          sourceIp,
        });
      },
    });
    const response = (): APIGatewayProxyStructuredResultV2 =>
      json(201, {
        consumerId: result.consumerId,
        environment: result.environment,
        rootFingerprint: result.rootFingerprint,
        apiFingerprint: result.apiFingerprint,
        apiCertificatePem: result.apiCertificatePem,
        notBefore: result.notBefore,
        notAfter: result.notAfter,
        status: result.status,
      });
    if (!result.shouldWriteTerminalAudit) {
      return response();
    }
    return humanOperation(
      app,
      actor,
      key,
      correlationId,
      operation,
      sourceIp,
      { consumerId: result.consumerId, apiFingerprint: result.apiFingerprint },
      response,
    );
  });

const requireIdempotencyKey = (value: string | undefined): string => {
  if (value === undefined || value.length < 8 || value.length > 128) {
    throw badRequest(
      "Idempotency-Key is required and must be 8-128 characters.",
    );
  }
  return value;
};

export const handler = withFrontDoor(
  "consumer",
  handleIdentityRotation,
  loadFrontDoorConfig,
  identityRootTrust(() => getApplication().repository.getIssuerRoot()),
);
