import { assertRoleClaim } from "../auth/admin-token";
import { badRequest } from "../domain/errors";
import {
  parseKmsCaKeysEnv,
  type KmsCaKeysConfig,
} from "../pki/kms-keys-config";
import type {
  FrontDoorConfig,
  FrontDoorMode,
  FrontDoorPlane,
} from "../http/front-door";

export interface AppConfig {
  readonly region: string;
  /** Stable deployment name used in the Hemlig issuing-root subject. */
  readonly environmentName: string;
  readonly controlTableName: string;
  readonly workflowDueIndex: string;
  readonly retentionDueIndex: string;
  readonly catalogPathIndex: string;
  readonly consumerDirectoryIndex: string;
  readonly consumerIdentityIndex: string;
  readonly secretRevisionIndex: string;
  readonly revisionBucketName: string;
  readonly truststoreBucketName: string;
  readonly truststoreKeyPrefix: string;
  readonly payloadKmsKeyArn: string;
  readonly auditBucketName: string;
  readonly auditPrefix: string;
  readonly deliveryApiCustomDomainName: string;
  readonly deliveryApiHostname: string;
  /** Account-specific AWS IoT Data-ATS endpoint for agent change hints. */
  readonly iotEndpoint: string;
  /** Shared IoT policy attached only to Hemlig agent certificates. */
  readonly iotNotificationPolicyName: string;
  /** Prefix below which each agent receives its own private topic. */
  readonly iotNotificationTopicPrefix: string;
  readonly adminJwtIssuer: string;
  readonly adminJwtAudience: string;
  readonly adminActorSubjectClaim: string;
  /** Required only when the deployment enables a browser console origin. */
  readonly adminJwtScope?: string;
  /** Optional IdP application role required in addition to the OAuth scope. */
  readonly adminJwtRole?: string;
  /** Claim name, or an RFC 6901 JSON Pointer starting with `/`, holding the role values. Unset reads `roles`. */
  readonly adminRoleClaim?: string;
  readonly adminActorTenantClaim?: string;
  readonly adminExpectedTenantId?: string;
  /** Present on the PKI Lambdas only. */
  readonly pkiDirectoryIndex?: string;
  readonly pkiBucketName?: string;
  /** Optional IdP roles additionally required by PKI admin operations (Phase 3). */
  readonly adminPkiCaRole?: string;
  readonly adminPkiOperatorRole?: string;
  /** Additionally required to create CAs and to change a ROOT. Unset means no extra requirement. */
  readonly adminPkiRootRole?: string;
  readonly maxPayloadBytes: number;
  readonly awsEndpointUrl?: string;
}

/**
 * Largest payload the server accepts, in bytes of serialized JSON. The
 * encrypted revision lives only in S3, so DynamoDB's 400 KB item limit no
 * longer constrains it. The cap is a conservative bound kept from when the
 * revision was also stored in a DynamoDB item, and it may be raised later.
 */
export const maxPayloadBytesCeiling = 256_000;

/**
 * The pre-cap ceiling. A value up to it is clamped to maxPayloadBytesCeiling
 * rather than refused, so new code paired with an old MAX_PAYLOAD_BYTES during
 * a deploy or rollback still starts.
 */
const legacyMaxPayloadBytes = 768_000;

export const loadConfig = (
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig => {
  const configuredMaxPayloadBytes = Number.parseInt(
    environment.MAX_PAYLOAD_BYTES ?? String(maxPayloadBytesCeiling),
    10,
  );
  if (
    !Number.isSafeInteger(configuredMaxPayloadBytes) ||
    configuredMaxPayloadBytes <= 0 ||
    configuredMaxPayloadBytes > legacyMaxPayloadBytes
  ) {
    throw badRequest(
      `MAX_PAYLOAD_BYTES must be an integer between 1 and ${legacyMaxPayloadBytes}; values above ${maxPayloadBytesCeiling} are clamped to it.`,
    );
  }
  const maxPayloadBytes = Math.min(
    configuredMaxPayloadBytes,
    maxPayloadBytesCeiling,
  );
  return {
    region: environment.AWS_REGION ?? "us-east-1",
    environmentName: required(environment, "HEMLIG_ENVIRONMENT"),
    controlTableName: required(environment, "CONTROL_TABLE_NAME"),
    workflowDueIndex: required(environment, "WORKFLOW_DUE_INDEX"),
    retentionDueIndex: required(environment, "RETENTION_DUE_INDEX"),
    catalogPathIndex: required(environment, "CATALOG_PATH_INDEX"),
    consumerDirectoryIndex: required(environment, "CONSUMER_DIRECTORY_INDEX"),
    consumerIdentityIndex: required(environment, "CONSUMER_IDENTITY_INDEX"),
    secretRevisionIndex: required(environment, "SECRET_REVISION_INDEX"),
    revisionBucketName: required(environment, "REVISION_BUCKET_NAME"),
    truststoreBucketName: required(environment, "TRUSTSTORE_BUCKET_NAME"),
    truststoreKeyPrefix: required(environment, "TRUSTSTORE_KEY_PREFIX"),
    payloadKmsKeyArn: required(environment, "PAYLOAD_KMS_KEY_ARN"),
    auditBucketName: required(environment, "AUDIT_BUCKET_NAME"),
    auditPrefix: required(environment, "AUDIT_PREFIX"),
    deliveryApiCustomDomainName: required(
      environment,
      "DELIVERY_API_CUSTOM_DOMAIN_NAME",
    ),
    deliveryApiHostname: required(environment, "DELIVERY_API_HOSTNAME"),
    iotEndpoint: required(environment, "IOT_ENDPOINT"),
    iotNotificationPolicyName: required(
      environment,
      "IOT_NOTIFICATION_POLICY_NAME",
    ),
    iotNotificationTopicPrefix: required(
      environment,
      "IOT_NOTIFICATION_TOPIC_PREFIX",
    ),
    adminJwtIssuer: required(environment, "ADMIN_JWT_ISSUER"),
    adminJwtAudience: required(environment, "ADMIN_JWT_AUDIENCE"),
    adminActorSubjectClaim: required(environment, "ADMIN_ACTOR_SUBJECT_CLAIM"),
    adminJwtScope: optional(environment, "ADMIN_JWT_SCOPE"),
    adminJwtRole: optional(environment, "ADMIN_JWT_ROLE"),
    adminRoleClaim: optionalRoleClaim(environment),
    adminActorTenantClaim: optional(environment, "ADMIN_ACTOR_TENANT_CLAIM"),
    adminExpectedTenantId: optional(environment, "ADMIN_EXPECTED_TENANT_ID"),
    pkiDirectoryIndex: optional(environment, "PKI_DIRECTORY_INDEX"),
    pkiBucketName: optional(environment, "PKI_BUCKET_NAME"),
    adminPkiCaRole: optional(environment, "ADMIN_PKI_CA_ROLE"),
    adminPkiOperatorRole: optional(environment, "ADMIN_PKI_OPERATOR_ROLE"),
    adminPkiRootRole: optional(environment, "ADMIN_PKI_ROOT_ROLE"),
    maxPayloadBytes,
    awsEndpointUrl: optional(environment, "AWS_ENDPOINT_URL"),
  };
};

const FRONT_DOOR_VARIABLES: Record<
  FrontDoorPlane,
  { mode: string; legacy: string; origin: string }
> = {
  admin: {
    mode: "ADMIN_EDGE_MODE",
    legacy: "ADMIN_LEGACY_FQDN",
    origin: "ADMIN_ORIGIN_FQDN",
  },
  consumer: {
    mode: "API_EDGE_MODE",
    legacy: "API_LEGACY_FQDN",
    origin: "API_ORIGIN_FQDN",
  },
};

/**
 * The consumer plane's edge mode for code outside the front door (the admin
 * API reports it and gates source IP allowlists on it). Unset is "off".
 */
export const loadApiEdgeMode = (
  environment: NodeJS.ProcessEnv = process.env,
): FrontDoorMode => {
  const mode = optional(environment, "API_EDGE_MODE");
  if (mode === undefined || mode === "off") {
    return "off";
  }
  if (mode !== "parallel" && mode !== "primary") {
    throw new Error("API_EDGE_MODE must be off, parallel or primary.");
  }
  return mode;
};

/**
 * The plane's front-door settings. An unset mode variable is "off", which is
 * every deployment that has not opted into the edge. A set mode with anything
 * else missing or malformed throws, so a broken edge fails closed.
 */
export const loadFrontDoorConfig = (
  plane: FrontDoorPlane,
  environment: NodeJS.ProcessEnv = process.env,
): FrontDoorConfig => {
  const names = FRONT_DOOR_VARIABLES[plane];
  const mode = optional(environment, names.mode);
  if (mode === undefined || mode === "off") {
    return { mode: "off", legacyDomains: [], edgeCertSha256: [] };
  }
  if (mode !== "parallel" && mode !== "primary") {
    throw new Error(`${names.mode} must be off, parallel or primary.`);
  }
  const fingerprints = required(environment, "EDGE_CLIENT_CERT_SHA256")
    .split(",")
    .map((value) => value.trim().toLowerCase());
  if (
    fingerprints.length > 4 ||
    fingerprints.some((value) => !/^[0-9a-f]{64}$/.test(value))
  ) {
    throw new Error(
      "EDGE_CLIENT_CERT_SHA256 must list one to four SHA-256 hex fingerprints.",
    );
  }
  return {
    mode,
    legacyDomains: [required(environment, names.legacy).toLowerCase()],
    originDomain: required(environment, names.origin).toLowerCase(),
    edgeCertSha256: fingerprints,
  };
};

export interface PkiConfig extends AppConfig {
  readonly pkiDirectoryIndex: string;
  readonly pkiBucketName: string;
  /** KMS CA keys declared by the deployment; empty (and both variables absent) unless KMS custody is configured. */
  readonly pkiKmsCaKeys: KmsCaKeysConfig;
}

export const loadPkiConfig = (
  environment: NodeJS.ProcessEnv = process.env,
): PkiConfig => ({
  ...loadConfig(environment),
  pkiDirectoryIndex: required(environment, "PKI_DIRECTORY_INDEX"),
  pkiBucketName: required(environment, "PKI_BUCKET_NAME"),
  // Both variables or neither; a malformed value throws here, at cold start.
  pkiKmsCaKeys: parseKmsCaKeysEnv(
    optional(environment, "PKI_KMS_KEY_ARN_PREFIX"),
    optional(environment, "PKI_KMS_CA_KEYS"),
  ),
});

const optionalRoleClaim = (environment: NodeJS.ProcessEnv): string | undefined => {
  const claim = optional(environment, "ADMIN_ROLE_CLAIM")?.trim();
  if (claim !== undefined) {
    assertRoleClaim(claim);
    // A claim with no role to look for would enforce nothing: refuse it.
    if (optional(environment, "ADMIN_JWT_ROLE") === undefined) {
      throw new Error("ADMIN_ROLE_CLAIM requires ADMIN_JWT_ROLE.");
    }
  }
  return claim;
};

const required = (environment: NodeJS.ProcessEnv, name: string): string => {
  const value = environment[name];
  if (value === undefined || value.trim().length === 0) {
    throw new Error(`${name} is required.`);
  }
  return value;
};

const optional = (
  environment: NodeJS.ProcessEnv,
  name: string,
): string | undefined => {
  const value = environment[name];
  return value === undefined || value.trim().length === 0 ? undefined : value;
};
