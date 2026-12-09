import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyEventV2WithJWTAuthorizer,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { humanActorFromEvent } from "../auth/actors";
import { parseAllowedSourceIps } from "../domain/consumer-source-ips";
import { ApiError, badRequest, consumerRetired, notFound } from "../domain/errors";
import { consumerStatuses } from "../domain/types";
import type {
  AgentGrantRecord,
  ConsumerRecord,
  ConsumerStatus,
  EnvironmentRecord,
  Grant,
  HeadRecord,
  IdentityRecord,
  IssuerRecord,
} from "../domain/types";
import {
  adminSecretCollectionSegments,
  isObject,
  parseCatalogPathPrefix,
  parseCatalogSearchQuery,
  parseCatalogTagFilters,
  parseGrants,
  parseMetadata,
  parsePayload,
  type SecretRouteSuffix,
} from "../domain/validation";
import { empty, errorResponse, json, parseJsonBody } from "../http/responses";
import type { TruststoreStateRecord } from "../repositories/dynamo";
import { retireRevocationKey } from "../services/consumers";
import { provisionAndVerify } from "../services/agent-notifications";
import { humanOperation } from "../services/operations";
import { IssuerService } from "../services/issuer";
import { isoNow, sha256Hex, stableJson } from "../util/encoding";
import { loadApiEdgeMode } from "../aws/config";
import { withFrontDoor } from "../http/front-door";
import { withErrorResponse } from "./shared";

const handleAdmin = async (
  event: APIGatewayProxyEventV2,
): Promise<APIGatewayProxyStructuredResultV2> => {
  // API Gateway routes preflight around the JWT-authorized $default route.
  // It adds configured CORS headers itself; this avoids creating audit evidence
  // for a browser capability check rather than an administrator operation.
  if (event.requestContext.http.method === "OPTIONS") {
    return empty(204);
  }
  return withErrorResponse(
    event,
    async (app, correlationId, setAuditContext) => {
      const jwtEvent = event as APIGatewayProxyEventV2WithJWTAuthorizer;
      const actor = humanActorFromEvent(jwtEvent, app.config);
      const operation = `admin${event.requestContext.http.method.toLowerCase()}:${event.rawPath}`;
      setAuditContext({
        actor,
        operation,
        sourceIp: event.requestContext.http.sourceIp,
      });
      await app.audit.write({
        correlationId,
        outcome: "attempted",
        actor,
        operation,
        sourceIp: event.requestContext.http.sourceIp,
      });
      await app.audit.write({
        correlationId,
        outcome: "authorized",
        actor,
        operation,
        sourceIp: event.requestContext.http.sourceIp,
      });
      if (
        event.requestContext.http.method === "GET" &&
        event.rawPath === "/v1/admin/environments"
      ) {
        const environments = await app.environments.list();
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          environments: environments.map((environment) =>
            environmentResponse(environment),
          ),
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "POST" &&
        event.rawPath === "/v1/admin/environments"
      ) {
        const body = parseObjectBody(event.body);
        const environment = await app.environments.create({
          name: requiredString(body, "name"),
          actor,
        });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { environment: environment.name },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(201, environmentResponse(environment));
      }
      if (
        event.requestContext.http.method === "GET" &&
        event.rawPath === "/v1/admin/secrets"
      ) {
        const environment = requireQueryString(event, "environment");
        await app.environments.require(environment);
        const pathPrefix = parseCatalogPathPrefix(
          event.queryStringParameters?.pathPrefix,
        );
        const tags = parseCatalogTagFilters(event.queryStringParameters?.tags);
        const q = parseCatalogSearchQuery(event.queryStringParameters?.q);
        const archived = parseArchivedQuery(
          event.queryStringParameters?.archived,
        );
        if (q !== undefined) {
          // The plain catalog page below applies its filters (workflowState,
          // tags) after a bounded read, so a page can come back empty while
          // nextCursor is still set -- the caller has to keep chasing cursors
          // to learn whether there are really no results. That is tolerable
          // for browsing but wrong for search, where "no matches" must be
          // trustworthy on the first response. So a search paginates
          // internally up to the same bounded cap as the tree route and
          // returns one complete-or-truncated answer instead of a cursor.
          const results = await app.repository.searchSecrets(
            environment,
            pathPrefix,
            tags,
            q,
            archived,
          );
          await app.audit.write({
            correlationId,
            outcome: "succeeded",
            actor,
            operation,
            sourceIp: event.requestContext.http.sourceIp,
          });
          return json(200, {
            secrets: results.secrets.map((secret) =>
              secretCatalogEntry(secret),
            ),
            truncated: results.truncated,
            generatedAt: isoNow(),
          });
        }
        const rawCursor = event.queryStringParameters?.cursor;
        const cursorScope = `admin:${actor.id}:${sha256Hex(stableJson({ environment, pathPrefix, tags, archived }))}`;
        const decoded =
          rawCursor === undefined
            ? undefined
            : await app.cursors.decode(rawCursor, cursorScope);
        const page = await app.repository.listSecrets(
          environment,
          pathPrefix,
          tags,
          decoded?.lastEvaluatedKey,
          archived,
        );
        const nextCursor =
          page.nextCursor === undefined
            ? undefined
            : await app.cursors.encode({
                scope: cursorScope,
                lastEvaluatedKey: JSON.parse(page.nextCursor) as Record<
                  string,
                  string
                >,
                expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
              });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          secrets: page.secrets.map((secret) => secretCatalogEntry(secret)),
          nextCursor,
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "POST" &&
        event.rawPath === "/v1/admin/secrets"
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const control = await app.secrets.create({
          secretId: requiredString(body, "secretId"),
          environment: requiredString(body, "environment"),
          metadata: parseMetadata(body.metadata),
          acl: parseGrants(body.acl),
          actor,
          idempotencyKey: key,
        });
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            environment: control.environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          () => json(201, control, { etag: control.controlVersionId }),
        );
      }
      // Every admin request writes three audit objects into a seven-year Object
      // Lock Compliance archive, so letting the console browse a subtree one
      // folder at a time -- one request per folder opened -- would multiply
      // that archive write for no operational benefit. This route paginates
      // the catalog-path GSI internally instead and returns one bounded,
      // complete-or-truncated tree page.
      if (
        event.requestContext.http.method === "GET" &&
        event.rawPath ===
          `/v1/admin/secrets/${adminSecretCollectionSegments[0]}`
      ) {
        const environment = requireQueryString(event, "environment");
        await app.environments.require(environment);
        const pathPrefix = parseCatalogPathPrefix(
          event.queryStringParameters?.pathPrefix,
        );
        const archived = parseArchivedQuery(
          event.queryStringParameters?.archived,
        );
        const tree = await app.repository.listSecretTree(
          environment,
          pathPrefix,
          archived,
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          environment,
          ...(pathPrefix === undefined ? {} : { pathPrefix }),
          ...(archived ? { archived: true } : {}),
          folders: tree.folders,
          secrets: tree.secrets.map((secret) => secretCatalogEntry(secret)),
          truncated: tree.truncated,
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "POST" &&
        event.rawPath === "/v1/admin/agent-grants"
      ) {
        const body = parseObjectBody(event.body);
        const grant = await app.agentGrants.create({
          consumerId: requiredString(body, "consumerId"),
          environment: requiredString(body, "environment"),
          capabilities: body.capabilities,
          secretGrants: body.secretGrants,
          ...(body.displayName === undefined
            ? {}
            : { displayName: body.displayName }),
          actor,
        });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { grantId: grant.grantId, consumerId: grant.consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(201, agentGrantResponse(grant));
      }
      const agentGrantMatch =
        /^\/v1\/admin\/agent-grants\/(grant-[a-z0-9-]{3,80})$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "PUT" &&
        agentGrantMatch !== null
      ) {
        const body = parseObjectBody(event.body);
        const grant = await app.agentGrants.update(
          agentGrantMatch[1] as string,
          {
            capabilities: body.capabilities,
            secretGrants: body.secretGrants,
            ...(body.displayName === undefined
              ? {}
              : { displayName: body.displayName }),
            actor,
          },
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { grantId: grant.grantId, consumerId: grant.consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, agentGrantResponse(grant));
      }
      const bootstrapCapabilityMatch =
        /^\/v1\/admin\/agent-grants\/(grant-[a-z0-9-]{3,80})\/bootstrap-capabilities$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "POST" &&
        bootstrapCapabilityMatch !== null
      ) {
        const capability = await app.agentGrants.issueBootstrapCapability(
          bootstrapCapabilityMatch[1] as string,
          actor,
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { grantId: capability.grantId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        // This is the only response that contains the bootstrap capability.
        return json(201, capability);
      }
      if (
        event.requestContext.http.method === "GET" &&
        event.rawPath === "/v1/admin/consumers"
      ) {
        const environment = requireQueryString(event, "environment");
        await app.environments.require(environment);
        const statuses = parseConsumerStatusFilter(
          event.queryStringParameters?.status,
        );
        const rawCursor = event.queryStringParameters?.cursor;
        // Only a filtered listing binds the cursor to its filter, so cursors
        // issued without one keep their original scope.
        const cursorScope = `admin:consumers:${actor.id}:${sha256Hex(stableJson(statuses === undefined ? { environment } : { environment, statuses }))}`;
        const decoded =
          rawCursor === undefined
            ? undefined
            : await app.cursors.decode(rawCursor, cursorScope);
        const page = await app.repository.listConsumers(
          environment,
          decoded?.lastEvaluatedKey,
          statuses,
        );
        const nextCursor =
          page.nextCursor === undefined
            ? undefined
            : await app.cursors.encode({
                scope: cursorScope,
                lastEvaluatedKey: JSON.parse(page.nextCursor) as Record<
                  string,
                  string
                >,
                expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
              });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          consumers: page.consumers.map((consumer) =>
            consumerSummary(consumer),
          ),
          nextCursor,
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "POST" &&
        event.rawPath === "/v1/admin/consumers"
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const enrollment = await app.consumers.enroll({
          consumerId: requiredString(body, "consumerId"),
          environment: requiredString(body, "environment"),
          apiCertificateSigningRequestPem: requiredString(
            body,
            "apiCertificateSigningRequestPem",
          ),
          actor,
          idempotencyKey: key,
        });
        const response = () => json(201, enrollment.result);
        return enrollment.shouldWriteTerminalAudit
          ? humanOperation(
              app,
              actor,
              key,
              correlationId,
              operation,
              event.requestContext.http.sourceIp,
              {
                consumerId: enrollment.result.consumerId,
                rootFingerprint: enrollment.result.rootFingerprint,
                apiFingerprint: enrollment.result.apiFingerprint,
              },
              response,
            )
          : response();
      }
      if (
        event.requestContext.http.method === "GET" &&
        event.rawPath === "/v1/admin/issuer"
      ) {
        const [issuer, truststore] = await Promise.all([
          app.repository.getIssuer(),
          app.repository.getTruststoreState(),
        ]);
        if (issuer === undefined) {
          throw notFound(
            "The Hemlig issuing root does not exist until the first consumer is enrolled.",
          );
        }
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { rootFingerprint: issuer.fingerprint },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, issuerStatusResponse(issuer, truststore));
      }
      if (
        event.requestContext.http.method === "POST" &&
        event.rawPath === "/v1/admin/issuer"
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        // The issuing root is otherwise created lazily inside the first
        // enrollment. Operators need to provision it deliberately so the
        // truststore anchor exists and can be distributed before anyone
        // enrolls. ensureIssuer() shares getOrCreateIssuer() with that lazy
        // path, so the two can never diverge, and creation is already
        // race-safe -- no additional lock is needed to call this repeatedly
        // or concurrently.
        const issuerService = new IssuerService(
          app.repository,
          app.clients.kms,
          app.config,
        );
        const [{ issuer, created }, truststore] = await Promise.all([
          issuerService.ensureIssuer(),
          app.repository.getTruststoreState(),
        ]);
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            rootFingerprint: issuer.fingerprint,
          },
          () =>
            json(created ? 201 : 200, issuerStatusResponse(issuer, truststore)),
        );
      }
      const consumerMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})$/.exec(event.rawPath);
      if (
        event.requestContext.http.method === "GET" &&
        consumerMatch !== null
      ) {
        const consumerId = consumerMatch[1] as string;
        const consumer = await app.repository.getConsumer(consumerId);
        if (consumer === undefined) {
          throw notFound("The requested consumer was not found.");
        }
        const [activeApiIdentityCount, issuer, agentGrant] = await Promise.all([
          app.repository.countActiveConsumerApiIdentities(consumerId),
          app.repository.getIssuer(),
          app.repository.getAgentGrantForConsumer(consumerId),
        ]);
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(
          200,
          consumerDetail(consumer, activeApiIdentityCount, issuer, agentGrant),
        );
      }
      const consumerRetireMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})\/retire$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "POST" &&
        consumerRetireMatch !== null
      ) {
        const consumerId = consumerRetireMatch[1] as string;
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const reason = requiredString(body, "reason");
        const retirement = await app.consumers.retireConsumer({
          consumerId,
          reason,
          actor,
          idempotencyKey: key,
        });
        // Each revocation gets the follow-up the single-identity route gives
        // it: the IoT certificate is revoked (idempotently, also on a replay)
        // and the revocation is audited under its own derived key.
        for (const identity of retirement.revoked) {
          await app.agentNotifications.revoke(identity.apiFingerprint);
          if (identity.shouldWriteTerminalAudit) {
            const auditEvent = await app.audit.write({
              correlationId,
              outcome: "succeeded",
              actor,
              operation:
                "admindelete:" +
                `/v1/admin/consumers/${consumerId}/api-identities/${identity.apiFingerprint}`,
              target: { consumerId, apiFingerprint: identity.apiFingerprint },
              sourceIp: event.requestContext.http.sourceIp,
            });
            // The record being completed may belong to the request that began
            // the retirement, not this one.
            await app.repository.markAuditSucceeded(
              identity.followUpActor,
              identity.followUpKey,
              auditEvent.eventId,
            );
          }
        }
        for (const fingerprint of retirement.reapplyIot) {
          await app.agentNotifications.revoke(fingerprint);
        }
        const [issuer, agentGrant] = await Promise.all([
          app.repository.getIssuer(),
          app.repository.getAgentGrantForConsumer(consumerId),
        ]);
        const response = () =>
          json(200, {
            // Every identity was read and revoked consistently above; the
            // count index can lag, so report the settled value.
            ...consumerDetail(retirement.consumer, 0, issuer, agentGrant),
            revokedApiIdentityCount: retirement.revokedCount,
          });
        return retirement.shouldWriteTerminalAudit
          ? humanOperation(
              app,
              actor,
              key,
              correlationId,
              operation,
              event.requestContext.http.sourceIp,
              {
                consumerId,
                reason,
                revokedApiIdentityCount: String(retirement.revokedCount),
              },
              response,
            )
          : response();
      }
      const consumerSourceIpsMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})\/source-ips$/.exec(event.rawPath);
      if (
        event.requestContext.http.method === "PUT" &&
        consumerSourceIpsMatch !== null
      ) {
        const consumerId = consumerSourceIpsMatch[1] as string;
        const body = parseObjectBody(event.body);
        const allowedSourceIps = parseAllowedSourceIps(body.allowedSourceIps);
        const current = await app.repository.getConsumer(consumerId);
        if (current === undefined) {
          throw notFound("The requested consumer was not found.");
        }
        // Retirement is terminal: even clearing the allowlist is refused.
        if (current.status === "RETIRED") {
          throw consumerRetired();
        }
        // Without the edge, API Gateway reports an internal address as
        // requestContext.http.sourceIp on the mTLS consumer domain, so an
        // allowlist could never match and would lock the consumer out. With the
        // edge on (parallel or primary), the front door supplies the viewer
        // address from CloudFront-Viewer-Address and allowlists are evaluated.
        const deliveryEdge = loadApiEdgeMode();
        if (allowedSourceIps.length > 0 && deliveryEdge === "off") {
          throw new ApiError(
            409,
            "conflict",
            "Source IP allowlists are not available yet: the consumer API cannot see client addresses until it moves behind CloudFront. Only an empty list (clear) is accepted.",
            "source_ip_allowlist_unavailable",
            { details: { reason: "source_ip_allowlist_unavailable" } },
          );
        }
        await app.repository.setConsumerSourceIps(consumerId, allowedSourceIps);
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, { consumerId, allowedSourceIps, deliveryEdge });
      }
      const consumerGrantsMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})\/grants$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "GET" &&
        consumerGrantsMatch !== null
      ) {
        const consumerId = consumerGrantsMatch[1] as string;
        const consumer = await app.repository.getConsumer(consumerId);
        if (consumer === undefined) {
          throw notFound("The requested consumer was not found.");
        }
        const rawCursor = event.queryStringParameters?.cursor;
        const cursorScope = `admin:consumer-grants:${actor.id}:${consumerId}`;
        const decoded =
          rawCursor === undefined
            ? undefined
            : await app.cursors.decode(rawCursor, cursorScope);
        const page = await app.repository.listConsumerSecretGrants(
          consumerId,
          consumer.environment,
          decoded?.lastEvaluatedKey,
        );
        const nextCursor =
          page.nextCursor === undefined
            ? undefined
            : await app.cursors.encode({
                scope: cursorScope,
                lastEvaluatedKey: JSON.parse(page.nextCursor) as Record<
                  string,
                  string
                >,
                expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
              });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          consumerId,
          environment: consumer.environment,
          grants: page.grants,
          nextCursor,
          generatedAt: isoNow(),
        });
      }
      const consumerGrantTarget = consumerGrantTargetFromPath(
        decodeRequestPath(event.rawPath),
      );
      if (
        event.requestContext.http.method === "DELETE" &&
        consumerGrantTarget !== undefined
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        setAuditContext({
          actor,
          operation,
          target: consumerGrantTarget,
          sourceIp: event.requestContext.http.sourceIp,
        });
        const control = await app.secrets.revokeConsumerSecretGrant({
          ...consumerGrantTarget,
          actor,
          idempotencyKey: key,
        });
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            consumerId: consumerGrantTarget.consumerId,
            environment: control.environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          () => json(200, control, { etag: control.controlVersionId }),
        );
      }
      const apiIdentityMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})\/api-identities$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "GET" &&
        apiIdentityMatch !== null
      ) {
        const consumerId = apiIdentityMatch[1] as string;
        const consumer = await app.repository.getConsumer(consumerId);
        if (consumer === undefined) {
          throw notFound("The requested consumer was not found.");
        }
        const rawCursor = event.queryStringParameters?.cursor;
        const cursorScope = `admin:consumer-identities:${actor.id}:${consumerId}`;
        const decoded =
          rawCursor === undefined
            ? undefined
            : await app.cursors.decode(rawCursor, cursorScope);
        const [page, issuer] = await Promise.all([
          app.repository.listConsumerApiIdentities(
            consumerId,
            decoded?.lastEvaluatedKey,
          ),
          app.repository.getIssuer(),
        ]);
        const nextCursor =
          page.nextCursor === undefined
            ? undefined
            : await app.cursors.encode({
                scope: cursorScope,
                lastEvaluatedKey: JSON.parse(page.nextCursor) as Record<
                  string,
                  string
                >,
                expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
              });
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: { consumerId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          consumerId,
          environment: consumer.environment,
          ...(issuer === undefined
            ? {}
            : { rootFingerprint: issuer.fingerprint }),
          apiIdentities: page.identities.map((identity) =>
            apiIdentityDetail(identity),
          ),
          nextCursor,
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "POST" &&
        apiIdentityMatch !== null
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const identity = await app.consumers.rotateApiIdentity({
          consumerId: apiIdentityMatch[1] as string,
          apiCertificateSigningRequestPem: requiredString(
            body,
            "apiCertificateSigningRequestPem",
          ),
          actor,
          idempotencyKey: key,
        });
        // Idempotent: a replay re-registers a leaf whose first provisioning
        // may have failed, so a retry with the same key repairs IoT.
        const grant = await app.repository.getAgentGrantForConsumer(
          identity.consumerId,
        );
        if (
          grant?.status === "ACTIVE" &&
          identity.apiCertificatePem !== undefined &&
          identity.identityStatus === "ACTIVE"
        ) {
          await provisionAndVerify(app.agentNotifications, app.repository, {
            consumerId: identity.consumerId,
            certificateFingerprint: identity.apiFingerprint,
            certificatePem: identity.apiCertificatePem,
          });
        }
        const response = () => json(201, apiIdentityResponse(identity));
        return identity.shouldWriteTerminalAudit
          ? humanOperation(
              app,
              actor,
              key,
              correlationId,
              operation,
              event.requestContext.http.sourceIp,
              {
                consumerId: identity.consumerId,
                apiFingerprint: identity.apiFingerprint,
              },
              response,
            )
          : response();
      }
      const revokeMatch =
        /^\/v1\/admin\/consumers\/([a-z][a-z0-9-]{2,63})\/api-identities\/([a-f0-9]{64})$/.exec(
          event.rawPath,
        );
      if (
        event.requestContext.http.method === "DELETE" &&
        revokeMatch !== null
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const identity = await app.consumers.revokeApiIdentity({
          consumerId: revokeMatch[1] as string,
          apiFingerprint: revokeMatch[2] as string,
          actor,
          idempotencyKey: key,
        });
        // Also on replay; revoking is idempotent and a never-registered
        // certificate (non-agent consumer) counts as already revoked.
        await app.agentNotifications.revoke(identity.apiFingerprint);
        const response = () => json(200, apiIdentityResponse(identity));
        return identity.shouldWriteTerminalAudit
          ? humanOperation(
              app,
              actor,
              key,
              correlationId,
              operation,
              event.requestContext.http.sourceIp,
              {
                consumerId: identity.consumerId,
                apiFingerprint: identity.apiFingerprint,
              },
              response,
            )
          : response();
      }
      const decodedPath = decodeRequestPath(event.rawPath);
      const archivedSecretMatch = new RegExp(
        "^/v1/admin/archived-secrets/(sec-[a-z0-9-]{3,127})$",
      ).exec(decodedPath);
      if (
        event.requestContext.http.method === "GET" &&
        archivedSecretMatch !== null
      ) {
        const environment = requireQueryString(event, "environment");
        const control = await app.secrets.getArchivedControlRevision(
          environment,
          archivedSecretMatch[1] as string,
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: {
            environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, control, { etag: control.controlVersionId });
      }
      const secretMatch = new RegExp(
        `^/v1/admin/secrets/(${secretIdRoutePart})$`,
      ).exec(decodedPath);
      // Do not capture a suffix route with the general secret-ID expression:
      // its slash segments are otherwise greedy and would make `payload` or
      // `revisions` part of the secret ID. Extract the fixed terminal suffix
      // first, then validate the remaining ID independently.
      const revisionSecretId = secretIdFromSuffixedPath(
        decodedPath,
        "revisions",
      );
      const payloadSecretId = secretIdFromSuffixedPath(decodedPath, "payload");
      const archiveSecretId = secretIdFromSuffixedPath(decodedPath, "archive");
      if (
        event.requestContext.http.method === "POST" &&
        archiveSecretId !== undefined
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const environment = requireQueryString(event, "environment");
        setAuditContext({
          actor,
          operation,
          target: { environment, secretId: archiveSecretId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        const control = await app.secrets.archive({
          secretId: archiveSecretId,
          environment,
          expectedControlVersionId: requireIfMatch(event.headers["if-match"]),
          actor,
          idempotencyKey: key,
        });
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            environment: control.environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          () => json(200, control, { etag: control.controlVersionId }),
        );
      }
      if (
        event.requestContext.http.method === "GET" &&
        revisionSecretId !== undefined
      ) {
        const secretId = revisionSecretId;
        const environment = requireQueryString(event, "environment");
        const current = await app.secrets.getControlRevision(
          environment,
          secretId,
        );
        const history = await app.repository.listRecentControlRevisions(
          environment,
          secretId,
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: {
            environment,
            secretId,
            controlVersionId: current.controlVersionId,
          },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, {
          secretId,
          revisions: history.revisions.map((workflow) => ({
            controlVersionId: workflow.serialized.controlVersionId,
            payloadVersionId: workflow.serialized.payloadVersionId,
            payloadKeyCount: workflow.serialized.payloadKeyCount,
            createdAt: workflow.serialized.createdAt,
            createdBy: workflow.serialized.createdBy,
            isCurrent:
              workflow.serialized.controlVersionId === current.controlVersionId,
            // A revision is retrievable only once its immutable object was
            // committed. Prepared, retryable, failed, and retention-deleted
            // workflow rows remain useful history but have no available body.
            objectAvailable: workflow.workflowState === "READY",
          })),
          truncated: history.truncated,
          generatedAt: isoNow(),
        });
      }
      if (
        event.requestContext.http.method === "GET" &&
        secretMatch !== null &&
        payloadSecretId === undefined &&
        revisionSecretId === undefined &&
        archiveSecretId === undefined
      ) {
        const environment = requireQueryString(event, "environment");
        const control = await app.secrets.getControlRevision(
          environment,
          secretMatch[1] as string,
        );
        // Resolve before the success audit so a lookup failure is a clean
        // failure rather than a failed response after a recorded success.
        const response = await withAgentManaged(app, control);
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: {
            environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(200, response, { etag: control.controlVersionId });
      }
      if (
        event.requestContext.http.method === "GET" &&
        payloadSecretId !== undefined
      ) {
        const secretId = payloadSecretId;
        const environment = requireQueryString(event, "environment");
        setAuditContext({
          actor,
          operation,
          target: { environment, secretId },
          permission: "read",
          sourceIp: event.requestContext.http.sourceIp,
        });
        const payload = await app.secrets.readAdminPayload(
          environment,
          secretId,
        );
        await app.audit.write({
          correlationId,
          outcome: "succeeded",
          actor,
          operation,
          target: {
            environment,
            secretId,
            controlVersionId: payload.controlVersionId,
            payloadVersionId: payload.payloadVersionId,
          },
          permission: "read",
          sourceIp: event.requestContext.http.sourceIp,
        });
        return json(
          200,
          {
            secretId,
            controlVersionId: payload.controlVersionId,
            payloadVersionId: payload.payloadVersionId,
            payload: payload.payload,
          },
          { etag: payload.controlVersionId },
        );
      }
      if (
        event.requestContext.http.method === "PUT" &&
        secretMatch !== null &&
        payloadSecretId === undefined &&
        revisionSecretId === undefined &&
        archiveSecretId === undefined
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const environment = requireQueryString(event, "environment");
        const secretId = secretMatch[1] as string;
        setAuditContext({
          actor,
          operation,
          target: { environment, secretId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        const control = await app.secrets.update({
          secretId,
          environment,
          expectedControlVersionId: requireIfMatch(event.headers["if-match"]),
          metadata:
            body.metadata === undefined
              ? undefined
              : parseMetadata(body.metadata),
          acl: body.acl === undefined ? undefined : parseGrants(body.acl),
          preserveAgentAcl: parseOptionalBoolean(
            body.preserveAgentAcl,
            "preserveAgentAcl",
          ),
          actor,
          idempotencyKey: key,
        });
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            environment: control.environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
          },
          () => json(200, control, { etag: control.controlVersionId }),
        );
      }
      if (
        event.requestContext.http.method === "PUT" &&
        payloadSecretId !== undefined
      ) {
        const key = requireIdempotencyKey(event.headers["idempotency-key"]);
        const body = parseObjectBody(event.body);
        const environment = requireQueryString(event, "environment");
        const secretId = payloadSecretId;
        setAuditContext({
          actor,
          operation,
          target: { environment, secretId },
          sourceIp: event.requestContext.http.sourceIp,
        });
        const control = await app.secrets.update({
          secretId,
          environment,
          expectedControlVersionId: requireIfMatch(event.headers["if-match"]),
          payload: parsePayload(body.payload, app.config.maxPayloadBytes),
          actor,
          idempotencyKey: key,
        });
        return await humanOperation(
          app,
          actor,
          key,
          correlationId,
          operation,
          event.requestContext.http.sourceIp,
          {
            environment: control.environment,
            secretId: control.secretId,
            controlVersionId: control.controlVersionId,
            payloadVersionId: control.payloadVersionId ?? "",
          },
          () => json(200, control, { etag: control.controlVersionId }),
        );
      }
      throw badRequest(
        "The requested administrative route is not supported by this handler.",
      );
    },
  );
};

export const handler = withFrontDoor("admin", handleAdmin);

/**
 * Adds the read-only `agentManagedConsumerIds` field: ACL consumers that have
 * an AgentGrant. Their rows are server-managed, so admin clients (such as the
 * Pulumi provider) must preserve them when writing an ACL.
 */
const withAgentManaged = async <T extends { readonly acl?: readonly Grant[] }>(
  app: {
    readonly repository: {
      getAgentGrantForConsumer(
        consumerId: string,
      ): Promise<AgentGrantRecord | undefined>;
    };
  },
  control: T,
): Promise<T & { readonly agentManagedConsumerIds: string[] }> => {
  const consumerIds = [
    ...new Set((control.acl ?? []).map((grant) => grant.consumerId)),
  ];
  const grants = await Promise.all(
    consumerIds.map((id) => app.repository.getAgentGrantForConsumer(id)),
  );
  return {
    ...control,
    agentManagedConsumerIds: consumerIds.filter(
      (_id, index) => grants[index] !== undefined,
    ),
  };
};

const parseOptionalBoolean = (
  value: unknown,
  name: string,
): boolean | undefined => {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "boolean") {
    throw badRequest(`${name} must be a boolean.`);
  }
  return value;
};

const parseObjectBody = (body: string | undefined): Record<string, unknown> => {
  const parsed = parseJsonBody(body);
  if (!isObject(parsed)) {
    throw badRequest("The request body must be a JSON object.");
  }
  return parsed;
};

const requiredString = (
  body: Record<string, unknown>,
  name: string,
): string => {
  const value = body[name];
  if (typeof value !== "string" || value.length === 0) {
    throw badRequest(`${name} is required.`);
  }
  return value;
};

const secretIdRoutePart = "[a-z][a-z0-9-]{2,63}(?:/[a-z][a-z0-9-]{2,63})*";

const secretIdFromSuffixedPath = (
  decodedPath: string,
  segment: SecretRouteSuffix,
): string | undefined => {
  const suffix = `/${segment}`;
  const prefix = "/v1/admin/secrets/";
  if (!decodedPath.startsWith(prefix) || !decodedPath.endsWith(suffix)) {
    return undefined;
  }
  const secretId = decodedPath.slice(prefix.length, -suffix.length);
  return new RegExp(`^${secretIdRoutePart}$`).test(secretId)
    ? secretId
    : undefined;
};

const consumerGrantTargetFromPath = (
  decodedPath: string,
): { readonly consumerId: string; readonly secretId: string } | undefined => {
  const match = new RegExp(
    `^/v1/admin/consumers/([a-z][a-z0-9-]{2,63})/grants/(${secretIdRoutePart})$`,
  ).exec(decodedPath);
  return match === null
    ? undefined
    : { consumerId: match[1] as string, secretId: match[2] as string };
};

const parseArchivedQuery = (value: string | undefined): boolean => {
  if (value === undefined || value === "false") {
    return false;
  }
  if (value === "true") {
    return true;
  }
  throw badRequest("archived must be true or false.");
};

const decodeRequestPath = (value: string): string => {
  try {
    return decodeURIComponent(value);
  } catch {
    throw badRequest("The request path is not valid URL encoding.");
  }
};

const requireQueryString = (
  event: APIGatewayProxyEventV2,
  name: string,
): string => {
  const value = event.queryStringParameters?.[name];
  if (value === undefined || value.length === 0 || value.length > 128) {
    throw badRequest(`${name} is required and must be at most 128 characters.`);
  }
  return value;
};

const requireIdempotencyKey = (value: string | undefined): string => {
  if (value === undefined || value.length < 8 || value.length > 128) {
    throw badRequest(
      "Idempotency-Key is required and must be 8-128 characters.",
    );
  }
  return value;
};

const requireIfMatch = (value: string | undefined): string => {
  if (value === undefined || value.length === 0) {
    throw badRequest("If-Match is required.");
  }
  return value.replaceAll('"', "");
};

const apiIdentityResponse = (identity: {
  readonly consumerId: string;
  readonly environment: string;
  readonly rootFingerprint: string;
  readonly apiFingerprint: string;
  readonly apiCertificatePem?: string;
  readonly status: "ACTIVE" | "REVOKED";
}): Record<string, string> => ({
  consumerId: identity.consumerId,
  environment: identity.environment,
  rootFingerprint: identity.rootFingerprint,
  apiFingerprint: identity.apiFingerprint,
  ...(identity.apiCertificatePem === undefined
    ? {}
    : { apiCertificatePem: identity.apiCertificatePem }),
  status: identity.status,
});

const consumerSummary = (consumer: ConsumerRecord): Record<string, unknown> => ({
  consumerId: consumer.consumerId,
  environment: consumer.environment,
  status: consumer.status,
  subjectUri: consumer.subjectUri,
  createdAt: consumer.createdAt,
  ...(consumer.status === "RETIRED"
    ? {
        ...(consumer.retiredAt === undefined
          ? {}
          : { retiredAt: consumer.retiredAt }),
        ...(consumer.retiredBy === undefined
          ? {}
          : { retiredBy: consumer.retiredBy }),
        ...(consumer.retiredReason === undefined
          ? {}
          : { retiredReason: consumer.retiredReason }),
      }
    : {}),
});

const consumerDetail = (
  consumer: ConsumerRecord,
  activeApiIdentityCount: number,
  issuer: IssuerRecord | undefined,
  agentGrant: AgentGrantRecord | undefined,
): Record<string, unknown> => ({
  ...consumerSummary(consumer),
  ...(consumer.allowedSourceIps?.length
    ? { allowedSourceIps: consumer.allowedSourceIps }
    : {}),
  createdBy: consumer.createdBy,
  deliveryEdge: loadApiEdgeMode(),
  activeApiIdentityCount,
  ...(issuer === undefined ? {} : { rootFingerprint: issuer.fingerprint }),
  ...(agentGrant === undefined
    ? {}
    : { agentGrant: agentGrantResponse(agentGrant) }),
});

/**
 * Parses `?status=ACTIVE,PENDING`: a comma-separated, case-sensitive list of
 * consumer statuses. Absent means no filter; an empty or unknown entry is
 * rejected rather than silently ignored so a typo cannot hide consumers.
 */
const parseConsumerStatusFilter = (
  raw: string | undefined,
): readonly ConsumerStatus[] | undefined => {
  if (raw === undefined) {
    return undefined;
  }
  const requested = raw.split(",");
  const statuses = new Set<ConsumerStatus>();
  for (const value of requested) {
    const status = consumerStatuses.find((candidate) => candidate === value);
    if (status === undefined) {
      throw badRequest(
        `status must be a comma-separated list of ${consumerStatuses.join(", ")}.`,
      );
    }
    statuses.add(status);
  }
  return consumerStatuses.filter((status) => statuses.has(status));
};

const apiIdentityDetail = (
  identity: IdentityRecord,
): Record<string, string> => ({
  apiFingerprint: identity.fingerprint,
  status: identity.status,
  kind: identity.kind,
  notBefore: identity.notBefore,
  notAfter: identity.notAfter,
  ...(identity.certificatePem === undefined
    ? {}
    : { apiCertificatePem: identity.certificatePem }),
});

const secretCatalogEntry = (secret: HeadRecord): Record<string, unknown> => ({
  secretUid: secret.secretUid,
  secretId: secret.secretId,
  environment: secret.environment,
  controlVersionId: secret.controlVersionId,
  payloadVersionId: secret.payloadVersionId,
  payloadKeyCount: secret.payloadKeyCount,
  state: secret.state,
  metadata: secret.metadata,
  updatedAt: secret.updatedAt,
});

const environmentResponse = (
  environment: EnvironmentRecord,
): Record<string, unknown> => ({
  name: environment.name,
  createdAt: environment.createdAt,
  createdBy: environment.createdBy,
});

const agentGrantResponse = (
  grant: AgentGrantRecord,
): Record<string, unknown> => ({
  grantId: grant.grantId,
  consumerId: grant.consumerId,
  environment: grant.environment,
  capabilities: grant.capabilities,
  secretGrants: grant.secretGrants,
  ...(grant.displayName === undefined
    ? {}
    : { displayName: grant.displayName }),
  status: grant.status,
  createdAt: grant.createdAt,
  createdBy: grant.createdBy,
  ...(grant.activatedAt === undefined
    ? {}
    : { activatedAt: grant.activatedAt }),
  ...(grant.activatedFingerprint === undefined
    ? {}
    : { activatedFingerprint: grant.activatedFingerprint }),
});

// An explicit field allowlist -- not a delete-key -- is what keeps
// encryptedPrivateKey out of every issuer response. The lazy GET and the
// deliberate POST both funnel through this one mapping so they can never
// diverge on what is safe to return.
const issuerStatusResponse = (
  issuer: IssuerRecord,
  truststore: TruststoreStateRecord | undefined,
): Record<string, unknown> => ({
  rootFingerprint: issuer.fingerprint,
  rootCertificatePem: issuer.rootCertificatePem,
  notBefore: issuer.notBefore,
  notAfter: issuer.notAfter,
  createdAt: issuer.createdAt,
  ...(truststore?.currentTruststoreKey === undefined ||
  truststore.currentTruststoreVersionId === undefined
    ? {}
    : {
        truststore: {
          objectKey: truststore.currentTruststoreKey,
          versionId: truststore.currentTruststoreVersionId,
          anchorCount: truststore.currentRootFingerprints?.length ?? 0,
        },
      }),
});
