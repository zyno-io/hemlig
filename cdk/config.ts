import {
  collapse,
  normaliseOidcExtras,
  splitContextList,
  type StringOrList,
} from "./oidc";

/**
 * How a plane's CloudFront edge is deployed. "primary" is the only mode: the
 * edge is mandatory and adminFqdn and apiFqdn always resolve to CloudFront.
 */
export type EdgeMode = "primary";

/** AWS KMS key specs a CA key may use. Ed25519, secp256k1, P-521 and RSA 2048 are refused (see assertPkiKmsCaKeys). */
export type PkiKmsCaKeySpec =
  | "ECC_NIST_P256"
  | "ECC_NIST_P384"
  | "RSA_3072"
  | "RSA_4096"
  | "ML_DSA_44"
  | "ML_DSA_65"
  | "ML_DSA_87";

export interface PkiKmsCaKey {
  /** 3-32 chars, ^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$. Stable: the logical ID and alias derive from it. Never rename. */
  readonly name: string;
  /** Immutable: CloudFormation refuses a KeySpec change on an existing key. To change it, add a new entry under a new name. */
  readonly keySpec: PkiKmsCaKeySpec;
  /** "leaves" (default): CAs that issue leaves; pki-issuer may sign. "cas": ROOT and CA-issuing INTERMEDIATE; pki-issuer may not. */
  readonly use?: "leaves" | "cas";
  /** Adopt an existing key in this account and Region (no mrk-). The stack grants it but never owns its policy or lifecycle. */
  readonly keyArn?: string;
}

/**
 * What a HemligStack prop accepts. Unset means "primary". "off" and "parallel"
 * are retired: the CDK refuses them at synth (see assertEdgeConfig). They stay
 * in the type only so the refusal can name them.
 */
export type EdgeModeInput = EdgeMode | RetiredEdgeMode;

/** @deprecated Retired in Hemlig v0.6.0; synth refuses both. */
export type RetiredEdgeMode = "off" | "parallel";

export const EDGE_MODES: readonly EdgeMode[] = ["primary"];

const RETIRED_EDGE_MODES: readonly string[] = ["off", "parallel"];

/** The upgrade guide section that explains the retired modes and the bridge path. */
export const RETIRED_EDGE_MODE_DOC =
  "docs/operations/upgrades.md#retire-the-legacy-api-gateway-domains";

const retiredEdgeModeMessage = (
  plane: "adminEdge" | "apiEdge",
  value: string,
  source: "prop" | "context",
): string =>
  `${source === "context" ? "context " : ""}${plane} "${value}" is no longer supported: since Hemlig v0.6.0 the ${
    plane === "adminEdge" ? "admin API" : "consumer API"
  } is served only through CloudFront. On v0.5.0, move ${plane} to "parallel" and then "primary" before upgrading. See ${RETIRED_EDGE_MODE_DOC}.`;

export interface DeploymentConfig {
  readonly environmentName: string;
  readonly adminFqdn: string;
  /** Public mTLS secret-delivery API endpoint. */
  readonly apiFqdn: string;
  /** Exact HTTPS console origin at this zone, when browser access is enabled. */
  readonly consoleFqdn?: string;
  /** ACM certificate ARN in us-east-1 for the console distribution. */
  readonly consoleCertificateArn?: string;
  readonly zoneDomain: string;
  readonly oidcIssuer: string;
  /**
   * Exact access-token `aud`. Defaults to oidcClientId (one app registration),
   * which then requires oidcAdminScope. Set it for a split API and console app
   * or an API-only deployment without oidcClientId. A list (1-8 values; a
   * comma-separated string in CDK context) accepts any of them: the gateway
   * gets the array and the Lambdas the comma-joined `ADMIN_JWT_AUDIENCE`.
   */
  readonly oidcAudience?: StringOrList;
  readonly oidcSubjectClaim: string;
  /** Required administrator OAuth scope when the console origin is enabled. */
  readonly oidcAdminScope?: string;
  /**
   * Resource-qualified OAuth scope requested by the console SPA, for example
   * `api://<application-id>/hemlig.admin` on Microsoft Entra. This differs
   * from oidcAdminScope, the short value enforced from the access token's
   * `scp` claim by API Gateway. Defaults, when oidcAdminScope and
   * oidcClientId are set, to `api://<audience>/<oidcAdminScope>` on Microsoft
   * Entra issuers and to oidcAdminScope as-is on any other issuer.
   */
  readonly oidcConsoleAccessScope?: string;
  /**
   * Optional external IdP role required by the Lambda after JWT validation.
   * A list (comma-separated string in CDK context) means any-of. A value may
   * contain spaces ("Hemlig Admins") but not a comma. Same for the two PKI roles.
   */
  readonly oidcAdminRole?: StringOrList;
  /** Optional IdP role additionally required for PKI CA lifecycle and root CRL upload. */
  readonly oidcPkiCaAdminRole?: StringOrList;
  /** Optional IdP role additionally required for grants, admin issuance, revocation and CRL force-publish. */
  readonly oidcPkiOperatorRole?: StringOrList;
  /**
   * Optional IdP role additionally required to create CAs (any kind, under any parent) and to update, retire, revoke
   * or destroy the key of a ROOT. Unset means no extra requirement, as before; set it in production. Passed as
   * `ADMIN_PKI_ROOT_ROLE`.
   */
  readonly oidcPkiRootAdminRole?: StringOrList;
  /**
   * Where the bearer carries roles: a top-level claim name, or an RFC 6901 JSON
   * Pointer such as `/realm_access/roles`. Unset reads `roles`, then `role`.
   * Requires oidcAdminRole. Passed to the Lambdas as `ADMIN_ROLE_CLAIM`.
   */
  readonly oidcRoleClaim?: string;
  /**
   * Extra authorize-request query parameters the console adds, for example
   * Auth0's `{ audience: "https://api.example.com" }`. Up to 8 keys matching
   * `^[a-z_]{1,64}$`; protocol-owned keys (client_id, scope, state, ...) are refused.
   */
  readonly oidcAuthorizeParams?: Readonly<Record<string, string>>;
  /**
   * Extra HTTPS origins (up to 4) added to the console CSP `connect-src` and
   * `frame-src`, for providers whose token endpoint is not on the issuer's
   * origin (Cognito's hosted-UI domain, for example).
   */
  readonly oidcProviderOrigins?: readonly string[];
  /** Stage throttle on POST /v1/pki/{proxy+} (requests/s). Default 20. */
  readonly pkiIssuanceRateLimit?: number;
  /** Stage burst on POST /v1/pki/{proxy+}. Default 40. */
  readonly pkiIssuanceBurstLimit?: number;
  /**
   * AWS KMS keys that hold CA private keys (opt-in per CA; WRAPPED custody stays the default). At most 10. Each key
   * costs about $1/month. Keys the stack creates are RETAINed when an entry is removed: delete them by hand.
   */
  readonly pkiKmsCaKeys?: readonly PkiKmsCaKey[];
  /** KMS Sign requests/s allowed for the configured key families. Set only after raising the AWS Service Quota. */
  readonly pkiKmsSignRateQuota?: number;
  /** OAuth client id the console SPA authenticates as; required when consoleFqdn is configured. */
  readonly oidcClientId?: string;
  /**
   * ACM certificate ARN in us-east-1 that the admin edge distribution serves
   * to viewers. Required. It must cover adminFqdn (a distribution alias) and
   * the admin canary FQDN when one is set. It may be the console certificate
   * when its SANs cover them.
   */
  readonly edgeCertificateArn?: string;
  /**
   * Bump to rotate the edge client certificate (a new one-shot CA and leaf, with
   * the previous CA kept in the origin truststore for the overlap). Default 1.
   */
  readonly edgeCertificateGeneration?: number;
  /**
   * Admin API behind CloudFront. Mandatory and primary-only: adminFqdn is a
   * distribution alias and its DNS record points at CloudFront. Unset means
   * "primary". "off" and "parallel" are retired and the CDK refuses them at
   * synth; see docs/operations/upgrades.md#retire-the-legacy-api-gateway-domains.
   */
  readonly adminEdge?: EdgeModeInput;
  /** Optional canary hostname for the admin edge, an extra distribution alias for rotation checks. */
  readonly adminCanaryFqdn?: string;
  /**
   * Required. Edge-only API Gateway origin name for the admin plane, in the
   * zone and distinct from every other name. Its mTLS truststore holds only
   * the edge CA.
   */
  readonly adminOriginFqdn?: string;
  /**
   * ACM certificate ARN in us-east-1 that the consumer API edge distribution
   * serves to viewers. Defaults to edgeCertificateArn. It must cover apiFqdn and
   * the API canary FQDN when one is set.
   */
  readonly apiEdgeCertificateArn?: string;
  /**
   * Bump to rotate the consumer plane's edge client certificate. It is a
   * separate certificate and CA from the admin plane's; rotating one never
   * touches the other. Default 1.
   */
  readonly apiEdgeCertificateGeneration?: number;
  /**
   * Consumer API behind CloudFront, with passthrough viewer mTLS. Mandatory and
   * primary-only, like adminEdge: apiFqdn points at CloudFront. Unset means
   * "primary"; "off" and "parallel" are refused at synth.
   */
  readonly apiEdge?: EdgeModeInput;
  /** Optional canary hostname for the consumer edge, an extra distribution alias for rotation checks. */
  readonly apiCanaryFqdn?: string;
  /**
   * Required. Edge-only API Gateway origin name for the consumer plane, in the
   * zone and distinct from every other name. Its mTLS truststore holds only the
   * consumer plane's edge CA.
   */
  readonly apiOriginFqdn?: string;
  /**
   * Default stage throttle on the consumer API (requests/s). Default 100.
   */
  readonly apiRateLimit?: number;
  /** Default stage burst on the consumer API. Default 200. */
  readonly apiBurstLimit?: number;
  readonly existingHostedZoneId?: string;
  /** Existing Hemlig application CMK to adopt instead of creating a new key. */
  readonly existingApplicationKeyArn?: string;
  /**
   * CDK bootstrap qualifier to reuse for the optional sibling console-certificate
   * stack. Supply this whenever the parent stack uses a non-default synthesizer.
   */
  readonly bootstrapQualifier?: string;
  /**
   * Turn on AWS X-Ray active tracing for every Lambda function. Off by default:
   * the functions carry no X-Ray instrumentation beyond the invoke segment, and
   * stored traces can be the largest line on a small deployment's bill.
   * Errors are still visible through CloudWatch Logs and Lambda metrics.
   */
  readonly tracing?: boolean;
}

/** Entra cloud hosts whose resource-qualified scopes take the `api://<app>/<scope>` form. */
const ENTRA_ISSUER_HOSTS: ReadonlySet<string> = new Set([
  "login.microsoftonline.com",
  "login.microsoftonline.us",
  "login.chinacloudapi.cn",
]);

const isEntraIssuer = (issuer: string): boolean => {
  try {
    return ENTRA_ISSUER_HOSTS.has(new URL(issuer).hostname.toLowerCase());
  } catch {
    return false;
  }
};

/** The console scope derived for one app: `api://<audience>/<scope>` on Entra, the bare scope elsewhere. */
export const deriveConsoleAccessScope = (
  issuer: string,
  audience: string,
  adminScope: string,
): string => (isEntraIssuer(issuer) ? `api://${audience}/${adminScope}` : adminScope);

/** The OIDC fields that resolveOidcDefaults fills in. */
export interface OidcDefaultsInput {
  readonly oidcIssuer: string;
  readonly oidcAudience?: StringOrList;
  readonly oidcClientId?: string;
  readonly oidcAdminScope?: string;
  readonly oidcConsoleAccessScope?: string;
  readonly oidcAdminRole?: StringOrList;
  readonly oidcPkiCaAdminRole?: StringOrList;
  readonly oidcPkiOperatorRole?: StringOrList;
  readonly oidcPkiRootAdminRole?: StringOrList;
  readonly oidcRoleClaim?: string;
  readonly oidcAuthorizeParams?: Readonly<Record<string, string>>;
  readonly oidcProviderOrigins?: readonly string[];
}

const present = (value: string | undefined): string | undefined =>
  value === undefined || value.trim() === "" ? undefined : value;

/**
 * Applies the one-app OIDC defaults, so a deployment names its client ID once:
 * `oidcAudience` defaults to `oidcClientId`, and `oidcConsoleAccessScope` is
 * derived from `oidcAdminScope` (see deriveConsoleAccessScope). Explicit values
 * always win. A derived audience requires `oidcAdminScope`: with one app an ID
 * token carries the same `aud`, and the `scp` check is what rejects it.
 * HemligStack applies this to its props; deploymentConfigFromContext applies
 * the same rules with context-named errors.
 */
export const resolveOidcDefaults = <T extends OidcDefaultsInput>(
  config: T,
): T & { readonly oidcAudience: StringOrList } => {
  // A blank value that was set (an unset variable, say) must not quietly become
  // the client ID: that could point a split-app deployment at the wrong app.
  for (const [name, value] of [
    ["oidcAudience", config.oidcAudience],
    ["oidcConsoleAccessScope", config.oidcConsoleAccessScope],
  ] as const) {
    if (typeof value === "string" && present(value) === undefined) {
      throw new Error(`${name} must not be blank; omit it to use the default.`);
    }
  }
  const extras = normaliseOidcExtras(
    {
      ...config,
      oidcClientId: present(config.oidcClientId),
      oidcAdminScope: present(config.oidcAdminScope),
    },
    "",
  );
  const explicitAudience = extras.audiences;
  const clientId = present(config.oidcClientId);
  const adminScope = present(config.oidcAdminScope);
  const audiences = explicitAudience ?? (clientId === undefined ? undefined : [clientId]);
  if (audiences === undefined) {
    throw new Error(
      "set oidcClientId (or oidcAudience for an API-only deployment without the console)",
    );
  }
  if (explicitAudience === undefined && adminScope === undefined) {
    throw new Error(
      "oidcAdminScope is required when oidcAudience is omitted (it defaults to oidcClientId, and the scope check is what rejects ID tokens issued to the same app).",
    );
  }
  const consoleAccessScope =
    present(config.oidcConsoleAccessScope) ??
    (adminScope !== undefined && clientId !== undefined
      ? deriveConsoleAccessScope(config.oidcIssuer, audiences[0] as string, adminScope)
      : undefined);
  return {
    ...config,
    oidcAudience: collapse(audiences),
    ...(extras.adminRoles === undefined ? {} : { oidcAdminRole: collapse(extras.adminRoles) }),
    ...(extras.pkiCaRoles === undefined ? {} : { oidcPkiCaAdminRole: collapse(extras.pkiCaRoles) }),
    ...(extras.pkiOperatorRoles === undefined
      ? {}
      : { oidcPkiOperatorRole: collapse(extras.pkiOperatorRoles) }),
    ...(extras.pkiRootAdminRoles === undefined
      ? {}
      : { oidcPkiRootAdminRole: collapse(extras.pkiRootAdminRoles) }),
    ...(extras.authorizeParams === undefined ? {} : { oidcAuthorizeParams: extras.authorizeParams }),
    ...(extras.providerOrigins.length === 0 ? {} : { oidcProviderOrigins: extras.providerOrigins }),
    ...(consoleAccessScope === undefined ? {} : { oidcConsoleAccessScope: consoleAccessScope }),
  };
};

export const DEFAULT_PKI_ISSUANCE_RATE_LIMIT = 20;
export const DEFAULT_PKI_ISSUANCE_BURST_LIMIT = 40;

export const MAX_PKI_KMS_CA_KEYS = 10;

/**
 * Default AWS KMS Sign quotas (requests/s, per account and Region, shared with Verify and other workloads), by
 * key family. These are the conservative floor for the Regions that still have the lower defaults: the current
 * "Request quotas" page lists 1,000 for RSA, ECC and ML-DSA, but its shared-quota section still says 500 (RSA) and
 * 300 (ECC) in some Regions. Raise the Service Quota and set pkiKmsSignRateQuota to use a higher limit.
 * Source: https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html
 * ("Request quotas for each AWS KMS API operation" and "Shared quotas for cryptographic operations").
 */
export const PKI_KMS_SIGN_QUOTA_DEFAULTS = {
  ECC: 300,
  RSA: 500,
  "ML-DSA": 1000,
} as const;

export type PkiKmsKeyFamily = keyof typeof PKI_KMS_SIGN_QUOTA_DEFAULTS;

export const kmsKeyFamily = (spec: PkiKmsCaKeySpec): PkiKmsKeyFamily =>
  spec.startsWith("ECC_") ? "ECC" : spec.startsWith("RSA_") ? "RSA" : "ML-DSA";

const PKI_KMS_KEY_SPECS: readonly string[] = [
  "ECC_NIST_P256",
  "ECC_NIST_P384",
  "RSA_3072",
  "RSA_4096",
  "ML_DSA_44",
  "ML_DSA_65",
  "ML_DSA_87",
];

const REFUSED_KMS_SPECS: Readonly<Record<string, string>> = {
  ECC_NIST_EDWARDS25519:
    "Ed25519 signs only raw messages of up to 4,096 bytes, and CRLs are larger",
  ECC_SECG_P256K1: "secp256k1 is not a supported CA algorithm",
  ECC_NIST_P521: "P-521 is not a supported CA algorithm",
  RSA_2048: "RSA 2048 is below the minimum for a CA key",
};

const KMS_KEY_NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
const KMS_KEY_ARN =
  /^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The key's effective use ("leaves" unless declared otherwise). */
export const kmsKeyUse = (key: PkiKmsCaKey): "leaves" | "cas" =>
  key.use ?? "leaves";

export const assertPkiKmsCaKeys = (
  keys: readonly PkiKmsCaKey[] | undefined,
): void => {
  if (keys === undefined || keys.length === 0) {
    return;
  }
  if (keys.length > MAX_PKI_KMS_CA_KEYS) {
    throw new Error(
      `pkiKmsCaKeys may declare at most ${MAX_PKI_KMS_CA_KEYS} keys.`,
    );
  }
  const names = new Set<string>();
  // The runtime parser rejects a repeated key ID, so dedupe on the UUID, not the whole ARN.
  const keyIds = new Set<string>();
  keys.forEach((key, index) => {
    const where = `pkiKmsCaKeys[${index}]`;
    if (typeof key !== "object" || key === null || Array.isArray(key)) {
      throw new Error(`${where} must be an object.`);
    }
    const unknown = Object.keys(key).filter(
      (name) => !["name", "keySpec", "use", "keyArn"].includes(name),
    );
    if (unknown.length > 0) {
      throw new Error(`${where} has unknown properties: ${unknown.join(", ")}.`);
    }
    if (
      typeof key.name !== "string" ||
      key.name.length < 3 ||
      key.name.length > 32 ||
      !KMS_KEY_NAME.test(key.name)
    ) {
      throw new Error(
        `${where}.name must be 3-32 characters matching ^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$.`,
      );
    }
    if (names.has(key.name)) {
      throw new Error(`pkiKmsCaKeys declares the name "${key.name}" twice.`);
    }
    names.add(key.name);
    if (!PKI_KMS_KEY_SPECS.includes(key.keySpec)) {
      const reason = REFUSED_KMS_SPECS[key.keySpec as string];
      throw new Error(
        `${where}.keySpec must be one of ${PKI_KMS_KEY_SPECS.join(", ")}${
          reason === undefined ? "" : ` (${String(key.keySpec)} is refused: ${reason})`
        }.`,
      );
    }
    if (key.use !== undefined && key.use !== "leaves" && key.use !== "cas") {
      throw new Error(`${where}.use must be "leaves" or "cas".`);
    }
    if (key.keyArn !== undefined) {
      // Multi-Region keys (mrk-) never match: the key ID must be a UUID.
      if (typeof key.keyArn !== "string" || !KMS_KEY_ARN.test(key.keyArn)) {
        throw new Error(
          `${where}.keyArn must be a complete single-Region KMS key ARN (multi-Region mrk- keys are refused).`,
        );
      }
      const keyId = key.keyArn.slice(key.keyArn.lastIndexOf("/") + 1);
      if (keyIds.has(keyId)) {
        throw new Error(
          `pkiKmsCaKeys adopts the key ID in ${where} twice (the same key ID in another Region or partition is still the same key ID to Hemlig).`,
        );
      }
      keyIds.add(keyId);
    }
  });
};

/** The effective KMS Sign ceiling for the configured keys, or undefined when none are configured. */
export const pkiKmsSignCeiling = (
  keys: readonly PkiKmsCaKey[] | undefined,
  quotaOverride: number | undefined,
): { limit: number; label: string } | undefined => {
  if (keys === undefined || keys.length === 0) {
    return undefined;
  }
  if (quotaOverride !== undefined) {
    return { limit: quotaOverride, label: "pkiKmsSignRateQuota" };
  }
  let best: PkiKmsKeyFamily | undefined;
  for (const key of keys) {
    const family = kmsKeyFamily(key.keySpec);
    if (
      best === undefined ||
      PKI_KMS_SIGN_QUOTA_DEFAULTS[family] < PKI_KMS_SIGN_QUOTA_DEFAULTS[best]
    ) {
      best = family;
    }
  }
  return {
    limit: PKI_KMS_SIGN_QUOTA_DEFAULTS[best as PkiKmsKeyFamily],
    label: `the KMS signing quota for ${best as string} keys`,
  };
};

export const assertPkiKmsSignRateQuota = (value: number | undefined): void => {
  if (
    value !== undefined &&
    (!Number.isInteger(value) || value < 1 || value > 100_000)
  ) {
    throw new Error("pkiKmsSignRateQuota must be an integer from 1 to 100000.");
  }
};

export const assertPkiIssuanceThrottle = (
  rate: number,
  burst: number,
  kms?: {
    readonly keys?: readonly PkiKmsCaKey[];
    readonly quota?: number;
  },
): void => {
  if (!Number.isInteger(rate) || rate < 1 || rate > 5000) {
    throw new Error("pkiIssuanceRateLimit must be an integer from 1 to 5000.");
  }
  if (!Number.isInteger(burst) || burst < 1 || burst > 5000) {
    throw new Error("pkiIssuanceBurstLimit must be an integer from 1 to 5000.");
  }
  if (burst < rate) {
    throw new Error(
      "pkiIssuanceBurstLimit must be at least pkiIssuanceRateLimit.",
    );
  }
  const ceiling = pkiKmsSignCeiling(kms?.keys, kms?.quota);
  if (ceiling !== undefined && rate > ceiling.limit) {
    throw new Error(
      kms?.quota !== undefined
        ? `pkiIssuanceRateLimit (${rate}) exceeds pkiKmsSignRateQuota (${ceiling.limit}/s). Raise the Service Quota and pkiKmsSignRateQuota, or lower the limit.`
        : `pkiIssuanceRateLimit (${rate}) exceeds ${ceiling.label} (${ceiling.limit}/s per account and Region). Raise the Service Quota and set pkiKmsSignRateQuota, or lower the limit.`,
    );
  }
};

export const DEFAULT_API_RATE_LIMIT = 100;
export const DEFAULT_API_BURST_LIMIT = 200;

export const assertApiThrottle = (rate: number, burst: number): void => {
  if (!Number.isInteger(rate) || rate < 1 || rate > 5000) {
    throw new Error("apiRateLimit must be an integer from 1 to 5000.");
  }
  if (!Number.isInteger(burst) || burst < 1 || burst > 5000) {
    throw new Error("apiBurstLimit must be an integer from 1 to 5000.");
  }
  if (burst < rate) {
    throw new Error("apiBurstLimit must be at least apiRateLimit.");
  }
};

export const DEFAULT_EDGE_CERTIFICATE_GENERATION = 1;
const MAX_EDGE_CERTIFICATE_GENERATION = 1000;

/** The edge-related fields of a deployment, as validated by assertEdgeConfig. */
export interface EdgeConfigInput {
  readonly adminFqdn: string;
  readonly apiFqdn: string;
  readonly consoleFqdn?: string;
  readonly zoneDomain: string;
  readonly edgeCertificateArn?: string;
  readonly edgeCertificateGeneration?: number;
  readonly adminEdge?: EdgeModeInput;
  readonly adminCanaryFqdn?: string;
  readonly adminOriginFqdn?: string;
  readonly apiEdgeCertificateArn?: string;
  readonly apiEdgeCertificateGeneration?: number;
  readonly apiEdge?: EdgeModeInput;
  readonly apiCanaryFqdn?: string;
  readonly apiOriginFqdn?: string;
  readonly apiRateLimit?: number;
  readonly apiBurstLimit?: number;
}

/**
 * Shared by the CDK-context path and HemligStack, so a library installer gets the
 * same synth-time errors. The edge is mandatory: unset adminEdge and apiEdge mean
 * "primary", the retired "off" and "parallel" are refused, and the viewer
 * certificate and both origin FQDNs are always required.
 */
export const assertEdgeConfig = (config: EdgeConfigInput): void => {
  const { adminEdge, edgeCertificateArn, adminCanaryFqdn, adminOriginFqdn } =
    config;
  if (adminEdge !== undefined && adminEdge !== "primary") {
    throw new Error(
      RETIRED_EDGE_MODES.includes(adminEdge)
        ? retiredEdgeModeMessage("adminEdge", adminEdge, "prop")
        : 'adminEdge must be "primary" (the only supported mode).',
    );
  }
  if (
    config.edgeCertificateGeneration !== undefined &&
    (!Number.isInteger(config.edgeCertificateGeneration) ||
      config.edgeCertificateGeneration < 1 ||
      config.edgeCertificateGeneration > MAX_EDGE_CERTIFICATE_GENERATION)
  ) {
    throw new Error(
      `edgeCertificateGeneration must be an integer from 1 to ${MAX_EDGE_CERTIFICATE_GENERATION}.`,
    );
  }
  if (
    edgeCertificateArn !== undefined &&
    !isUsEast1CertificateArn(edgeCertificateArn)
  ) {
    throw new Error(
      "edgeCertificateArn must be an ACM certificate ARN in us-east-1, because CloudFront only accepts certificates from that region.",
    );
  }
  const { apiEdge, apiEdgeCertificateArn, apiCanaryFqdn, apiOriginFqdn } =
    config;
  if (apiEdge !== undefined && apiEdge !== "primary") {
    throw new Error(
      RETIRED_EDGE_MODES.includes(apiEdge)
        ? retiredEdgeModeMessage("apiEdge", apiEdge, "prop")
        : 'apiEdge must be "primary" (the only supported mode).',
    );
  }
  if (
    config.apiEdgeCertificateGeneration !== undefined &&
    (!Number.isInteger(config.apiEdgeCertificateGeneration) ||
      config.apiEdgeCertificateGeneration < 1 ||
      config.apiEdgeCertificateGeneration > MAX_EDGE_CERTIFICATE_GENERATION)
  ) {
    throw new Error(
      `apiEdgeCertificateGeneration must be an integer from 1 to ${MAX_EDGE_CERTIFICATE_GENERATION}.`,
    );
  }
  if (
    apiEdgeCertificateArn !== undefined &&
    !isUsEast1CertificateArn(apiEdgeCertificateArn)
  ) {
    throw new Error(
      "apiEdgeCertificateArn must be an ACM certificate ARN in us-east-1, because CloudFront only accepts certificates from that region.",
    );
  }
  for (const [name, value] of [
    ["adminCanaryFqdn", adminCanaryFqdn],
    ["adminOriginFqdn", adminOriginFqdn],
    ["apiCanaryFqdn", apiCanaryFqdn],
    ["apiOriginFqdn", apiOriginFqdn],
  ] as const) {
    if (value === undefined) {
      continue;
    }
    if (!isFqdn(value)) {
      throw new Error(`${name} must be a lowercase FQDN.`);
    }
    if (!isInZone(value, config.zoneDomain)) {
      throw new Error(`${name} must be within zoneDomain.`);
    }
  }
  if (config.apiRateLimit !== undefined || config.apiBurstLimit !== undefined) {
    assertApiThrottle(
      config.apiRateLimit ?? DEFAULT_API_RATE_LIMIT,
      config.apiBurstLimit ?? DEFAULT_API_BURST_LIMIT,
    );
  }
  assertAdminEdgeConfig(config);
  assertApiEdgeConfig(config);
};

const assertAdminEdgeConfig = (config: EdgeConfigInput): void => {
  const { edgeCertificateArn, adminCanaryFqdn, adminOriginFqdn } = config;
  if (edgeCertificateArn === undefined) {
    throw new Error("edgeCertificateArn is required.");
  }
  if (adminOriginFqdn === undefined) {
    throw new Error("adminOriginFqdn is required.");
  }
  const names = [
    config.adminFqdn,
    config.apiFqdn,
    adminOriginFqdn,
    ...(config.consoleFqdn === undefined ? [] : [config.consoleFqdn]),
    ...(adminCanaryFqdn === undefined ? [] : [adminCanaryFqdn]),
  ];
  if (new Set(names).size !== names.length) {
    throw new Error(
      "adminFqdn, apiFqdn, consoleFqdn, adminCanaryFqdn, and adminOriginFqdn must all be different.",
    );
  }
};

const assertApiEdgeConfig = (config: EdgeConfigInput): void => {
  const { apiOriginFqdn } = config;
  if (
    (config.apiEdgeCertificateArn ?? config.edgeCertificateArn) === undefined
  ) {
    throw new Error(
      "apiEdgeCertificateArn (or edgeCertificateArn) is required.",
    );
  }
  if (apiOriginFqdn === undefined) {
    throw new Error("apiOriginFqdn is required.");
  }
  // Every configured name: the origin and canary names must not collide with
  // any of them.
  const names = [
    config.adminFqdn,
    config.apiFqdn,
    apiOriginFqdn,
    ...[
      config.consoleFqdn,
      config.adminCanaryFqdn,
      config.adminOriginFqdn,
      config.apiCanaryFqdn,
    ].filter((name): name is string => name !== undefined),
  ];
  if (new Set(names).size !== names.length) {
    throw new Error(
      "adminFqdn, apiFqdn, consoleFqdn, adminCanaryFqdn, adminOriginFqdn, apiCanaryFqdn, and apiOriginFqdn must all be different.",
    );
  }
};

/** The edge fields once assertEdgeConfig has passed: nothing optional that the stack requires. */
export interface ResolvedEdgeConfig {
  readonly adminEdgeMode: EdgeMode;
  readonly apiEdgeMode: EdgeMode;
  readonly adminViewerCertificateArn: string;
  readonly apiViewerCertificateArn: string;
  readonly adminOriginFqdn: string;
  readonly apiOriginFqdn: string;
  readonly adminCanaryFqdn?: string;
  readonly apiCanaryFqdn?: string;
}

/** Validate and resolve the edge fields. Throws exactly what assertEdgeConfig throws. */
export const resolveEdgeConfig = (
  config: EdgeConfigInput,
): ResolvedEdgeConfig => {
  assertEdgeConfig(config);
  const adminViewerCertificateArn = config.edgeCertificateArn;
  const apiViewerCertificateArn =
    config.apiEdgeCertificateArn ?? config.edgeCertificateArn;
  if (
    adminViewerCertificateArn === undefined ||
    apiViewerCertificateArn === undefined ||
    config.adminOriginFqdn === undefined ||
    config.apiOriginFqdn === undefined
  ) {
    // Unreachable: assertEdgeConfig requires all four.
    throw new Error("The edge configuration is incomplete.");
  }
  return {
    adminEdgeMode: "primary",
    apiEdgeMode: "primary",
    adminViewerCertificateArn,
    apiViewerCertificateArn,
    adminOriginFqdn: config.adminOriginFqdn,
    apiOriginFqdn: config.apiOriginFqdn,
    ...(config.adminCanaryFqdn === undefined
      ? {}
      : { adminCanaryFqdn: config.adminCanaryFqdn }),
    ...(config.apiCanaryFqdn === undefined
      ? {}
      : { apiCanaryFqdn: config.apiCanaryFqdn }),
  };
};

export const deploymentConfigFromContext = (context: {
  tryGetContext(name: string): unknown;
}): DeploymentConfig => {
  const environmentName = (
    optionalContext(context, "environment") ?? "dev"
  ).toLowerCase();
  const adminFqdn = requiredContext(context, "adminFqdn").toLowerCase();
  const apiFqdn = requiredContext(context, "apiFqdn").toLowerCase();
  const consoleFqdn = optionalContext(context, "consoleFqdn")?.toLowerCase();
  const consoleCertificateArn = optionalContext(
    context,
    "consoleCertificateArn",
  );
  const zoneDomain = requiredContext(context, "zoneDomain").toLowerCase();
  const oidcIssuer = requiredContext(context, "oidcIssuer");
  const oidcSubjectClaim =
    optionalContext(context, "oidcSubjectClaim") ?? "sub";
  const oidcAdminScope = optionalContext(context, "oidcAdminScope");
  const explicitConsoleAccessScope = optionalContext(
    context,
    "oidcConsoleAccessScope",
  );
  const rawAdminRole = splitContextList("oidcAdminRole", context.tryGetContext("oidcAdminRole"));
  const rawPkiCaAdminRole = splitContextList("oidcPkiCaAdminRole", context.tryGetContext("oidcPkiCaAdminRole"));
  const rawPkiOperatorRole = splitContextList("oidcPkiOperatorRole", context.tryGetContext("oidcPkiOperatorRole"));
  const rawPkiRootAdminRole = splitContextList("oidcPkiRootAdminRole", context.tryGetContext("oidcPkiRootAdminRole"));
  const oidcRoleClaim = optionalContext(context, "oidcRoleClaim");
  const rawAuthorizeParams = objectContext(context, "oidcAuthorizeParams");
  const rawProviderOrigins = splitContextList("oidcProviderOrigins", context.tryGetContext("oidcProviderOrigins"));
  const pkiIssuanceRateLimit = optionalIntegerContext(
    context,
    "pkiIssuanceRateLimit",
  );
  const pkiIssuanceBurstLimit = optionalIntegerContext(
    context,
    "pkiIssuanceBurstLimit",
  );
  const pkiKmsCaKeys = arrayContext<PkiKmsCaKey>(context, "pkiKmsCaKeys");
  const pkiKmsSignRateQuota = optionalIntegerContext(
    context,
    "pkiKmsSignRateQuota",
  );
  const oidcClientId = optionalContext(context, "oidcClientId");
  const rawAudience = splitContextList("oidcAudience", context.tryGetContext("oidcAudience"));
  const extras = normaliseOidcExtras(
    {
      ...(rawAudience === undefined ? {} : { oidcAudience: rawAudience }),
      ...(oidcClientId === undefined ? {} : { oidcClientId }),
      ...(oidcAdminScope === undefined ? {} : { oidcAdminScope }),
      ...(rawAdminRole === undefined ? {} : { oidcAdminRole: rawAdminRole }),
      ...(rawPkiCaAdminRole === undefined
        ? {}
        : { oidcPkiCaAdminRole: rawPkiCaAdminRole }),
      ...(rawPkiOperatorRole === undefined
        ? {}
        : { oidcPkiOperatorRole: rawPkiOperatorRole }),
      ...(rawPkiRootAdminRole === undefined
        ? {}
        : { oidcPkiRootAdminRole: rawPkiRootAdminRole }),
      ...(oidcRoleClaim === undefined ? {} : { oidcRoleClaim }),
      ...(rawAuthorizeParams === undefined
        ? {}
        : { oidcAuthorizeParams: rawAuthorizeParams }),
      ...(rawProviderOrigins === undefined
        ? {}
        : { oidcProviderOrigins: rawProviderOrigins }),
    },
    "context ",
  );
  const explicitAudience = extras.audiences;
  const audiences =
    explicitAudience ?? (oidcClientId === undefined ? undefined : [oidcClientId]);
  if (audiences === undefined) {
    throw new Error(
      "set oidcClientId (or oidcAudience for an API-only deployment without the console)",
    );
  }
  const oidcConsoleAccessScope =
    explicitConsoleAccessScope ??
    (oidcAdminScope !== undefined && oidcClientId !== undefined
      ? deriveConsoleAccessScope(oidcIssuer, audiences[0] as string, oidcAdminScope)
      : undefined);
  const oidcAudience = collapse(audiences);
  const oidcAdminRole = extras.adminRoles && collapse(extras.adminRoles);
  const oidcPkiCaAdminRole = extras.pkiCaRoles && collapse(extras.pkiCaRoles);
  const oidcPkiOperatorRole =
    extras.pkiOperatorRoles && collapse(extras.pkiOperatorRoles);
  const oidcPkiRootAdminRole =
    extras.pkiRootAdminRoles && collapse(extras.pkiRootAdminRoles);
  const existingHostedZoneId = optionalContext(context, "existingHostedZoneId");
  const existingApplicationKeyArn = optionalContext(
    context,
    "existingApplicationKeyArn",
  );
  const bootstrapQualifier = optionalContext(context, "bootstrapQualifier");
  const edgeCertificateArn = optionalContext(context, "edgeCertificateArn");
  const edgeCertificateGeneration = optionalIntegerContext(
    context,
    "edgeCertificateGeneration",
  );
  const adminEdgeContext = optionalContext(context, "adminEdge")?.toLowerCase();
  if (
    adminEdgeContext !== undefined &&
    RETIRED_EDGE_MODES.includes(adminEdgeContext)
  ) {
    throw new Error(
      retiredEdgeModeMessage("adminEdge", adminEdgeContext, "context"),
    );
  }
  if (
    adminEdgeContext !== undefined &&
    !(EDGE_MODES as readonly string[]).includes(adminEdgeContext)
  ) {
    throw new Error('context adminEdge must be "primary" (the only supported mode).');
  }
  const adminEdge = adminEdgeContext as EdgeMode | undefined;
  const adminCanaryFqdn = optionalContext(
    context,
    "adminCanaryFqdn",
  )?.toLowerCase();
  const adminOriginFqdn = optionalContext(
    context,
    "adminOriginFqdn",
  )?.toLowerCase();
  const apiEdgeCertificateArn = optionalContext(
    context,
    "apiEdgeCertificateArn",
  );
  const apiEdgeCertificateGeneration = optionalIntegerContext(
    context,
    "apiEdgeCertificateGeneration",
  );
  const apiEdgeContext = optionalContext(context, "apiEdge")?.toLowerCase();
  if (
    apiEdgeContext !== undefined &&
    RETIRED_EDGE_MODES.includes(apiEdgeContext)
  ) {
    throw new Error(
      retiredEdgeModeMessage("apiEdge", apiEdgeContext, "context"),
    );
  }
  if (
    apiEdgeContext !== undefined &&
    !(EDGE_MODES as readonly string[]).includes(apiEdgeContext)
  ) {
    throw new Error('context apiEdge must be "primary" (the only supported mode).');
  }
  const apiEdge = apiEdgeContext as EdgeMode | undefined;
  const apiCanaryFqdn = optionalContext(
    context,
    "apiCanaryFqdn",
  )?.toLowerCase();
  const apiOriginFqdn = optionalContext(
    context,
    "apiOriginFqdn",
  )?.toLowerCase();
  const apiRateLimit = optionalIntegerContext(context, "apiRateLimit");
  const apiBurstLimit = optionalIntegerContext(context, "apiBurstLimit");
  const tracingContext = context.tryGetContext("tracing");
  if (
    tracingContext !== undefined &&
    tracingContext !== true &&
    tracingContext !== false &&
    tracingContext !== "true" &&
    tracingContext !== "false"
  ) {
    throw new Error('context tracing must be "true" or "false".');
  }
  const tracing = tracingContext === true || tracingContext === "true";
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(environmentName)) {
    throw new Error("context environment must match ^[a-z][a-z0-9-]{1,31}$");
  }
  for (const [name, value] of Object.entries({
    adminFqdn,
    apiFqdn,
    zoneDomain,
    consoleFqdn,
  })) {
    if (value === undefined) {
      continue;
    }
    if (!isFqdn(value)) {
      throw new Error(`context ${name} must be a lowercase FQDN.`);
    }
  }
  const configuredFqdns =
    consoleFqdn === undefined
      ? [adminFqdn, apiFqdn]
      : [adminFqdn, apiFqdn, consoleFqdn];
  if (new Set(configuredFqdns).size !== configuredFqdns.length) {
    throw new Error("adminFqdn, apiFqdn, and consoleFqdn must be different.");
  }
  if (
    !isInZone(adminFqdn, zoneDomain) ||
    !isInZone(apiFqdn, zoneDomain) ||
    (consoleFqdn !== undefined && !isInZone(consoleFqdn, zoneDomain))
  ) {
    throw new Error(
      "adminFqdn, apiFqdn, and consoleFqdn must be within zoneDomain.",
    );
  }
  if (!isHttpsUrl(oidcIssuer)) {
    throw new Error("context oidcIssuer must be an HTTPS issuer URL.");
  }
  // Audience length and shape: normaliseOidcExtras. An audience derived from
  // oidcClientId is held to the same limit.
  if (explicitAudience === undefined) {
    normaliseOidcExtras({ oidcAudience: audiences }, "context ");
  }
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(oidcSubjectClaim)) {
    throw new Error("context oidcSubjectClaim is not a valid JWT claim name.");
  }
  // With one app, an Entra ID token has aud == client ID. The scp check is what
  // rejects it, so a derived audience must come with an enforced admin scope.
  if (explicitAudience === undefined && oidcAdminScope === undefined) {
    throw new Error(
      "context oidcAdminScope is required when oidcAudience is omitted (it defaults to oidcClientId, and the scope check is what rejects ID tokens issued to the same app).",
    );
  }
  if (consoleFqdn !== undefined && oidcAdminScope === undefined) {
    throw new Error(
      "context oidcAdminScope is required when consoleFqdn is configured.",
    );
  }
  if (consoleFqdn !== undefined && oidcClientId === undefined) {
    throw new Error(
      "context oidcClientId is required when consoleFqdn is configured.",
    );
  }
  if (consoleFqdn !== undefined && oidcConsoleAccessScope === undefined) {
    throw new Error(
      "context oidcConsoleAccessScope is required when consoleFqdn is configured.",
    );
  }
  if (
    oidcAdminScope !== undefined &&
    !/^[A-Za-z0-9._:/-]{1,256}$/.test(oidcAdminScope)
  ) {
    throw new Error("context oidcAdminScope must be one OAuth scope token.");
  }
  if (
    oidcConsoleAccessScope !== undefined &&
    !/^[A-Za-z0-9._:/-]{1,256}$/.test(oidcConsoleAccessScope)
  ) {
    throw new Error(
      "context oidcConsoleAccessScope must be one OAuth scope token.",
    );
  }
  assertPkiKmsCaKeys(pkiKmsCaKeys);
  assertPkiKmsSignRateQuota(pkiKmsSignRateQuota);
  assertPkiIssuanceThrottle(
    pkiIssuanceRateLimit ?? DEFAULT_PKI_ISSUANCE_RATE_LIMIT,
    pkiIssuanceBurstLimit ?? DEFAULT_PKI_ISSUANCE_BURST_LIMIT,
    { keys: pkiKmsCaKeys, quota: pkiKmsSignRateQuota },
  );
  if (consoleCertificateArn !== undefined && consoleFqdn === undefined) {
    throw new Error(
      "context consoleCertificateArn must not be supplied unless consoleFqdn is configured.",
    );
  }
  if (
    bootstrapQualifier !== undefined &&
    !/^[a-z0-9]{1,10}$/.test(bootstrapQualifier)
  ) {
    throw new Error(
      "context bootstrapQualifier must contain 1-10 lowercase letters or digits.",
    );
  }
  if (
    existingApplicationKeyArn !== undefined &&
    !/^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-f-]{36}$/.test(
      existingApplicationKeyArn,
    )
  ) {
    throw new Error(
      "context existingApplicationKeyArn must be a complete KMS key ARN.",
    );
  }
  // CloudFront only accepts certificates issued in us-east-1, regardless of which
  // region the rest of the stack deploys to.
  if (
    consoleCertificateArn !== undefined &&
    !isUsEast1CertificateArn(consoleCertificateArn)
  ) {
    throw new Error(
      "context consoleCertificateArn must be an ACM certificate ARN in us-east-1, because CloudFront only accepts certificates from that region.",
    );
  }
  assertEdgeConfig({
    adminFqdn,
    apiFqdn,
    consoleFqdn,
    zoneDomain,
    edgeCertificateArn,
    edgeCertificateGeneration,
    adminEdge,
    adminCanaryFqdn,
    adminOriginFqdn,
    apiEdgeCertificateArn,
    apiEdgeCertificateGeneration,
    apiEdge,
    apiCanaryFqdn,
    apiOriginFqdn,
    apiRateLimit,
    apiBurstLimit,
  });
  return {
    environmentName,
    adminFqdn,
    apiFqdn,
    ...(consoleFqdn === undefined ? {} : { consoleFqdn }),
    ...(consoleCertificateArn === undefined ? {} : { consoleCertificateArn }),
    zoneDomain,
    oidcIssuer,
    oidcAudience,
    oidcSubjectClaim,
    ...(oidcAdminScope === undefined ? {} : { oidcAdminScope }),
    ...(oidcConsoleAccessScope === undefined ? {} : { oidcConsoleAccessScope }),
    ...(oidcAdminRole === undefined ? {} : { oidcAdminRole }),
    ...(oidcPkiCaAdminRole === undefined ? {} : { oidcPkiCaAdminRole }),
    ...(oidcPkiOperatorRole === undefined ? {} : { oidcPkiOperatorRole }),
    ...(oidcPkiRootAdminRole === undefined ? {} : { oidcPkiRootAdminRole }),
    ...(oidcRoleClaim === undefined ? {} : { oidcRoleClaim }),
    ...(extras.authorizeParams === undefined
      ? {}
      : { oidcAuthorizeParams: extras.authorizeParams }),
    ...(extras.providerOrigins.length === 0
      ? {}
      : { oidcProviderOrigins: extras.providerOrigins }),
    ...(pkiIssuanceRateLimit === undefined ? {} : { pkiIssuanceRateLimit }),
    ...(pkiIssuanceBurstLimit === undefined ? {} : { pkiIssuanceBurstLimit }),
    ...(pkiKmsCaKeys === undefined || pkiKmsCaKeys.length === 0
      ? {}
      : { pkiKmsCaKeys }),
    ...(pkiKmsSignRateQuota === undefined ? {} : { pkiKmsSignRateQuota }),
    ...(oidcClientId === undefined ? {} : { oidcClientId }),
    ...(existingHostedZoneId === undefined ? {} : { existingHostedZoneId }),
    ...(existingApplicationKeyArn === undefined
      ? {}
      : { existingApplicationKeyArn }),
    ...(bootstrapQualifier === undefined ? {} : { bootstrapQualifier }),
    ...(edgeCertificateArn === undefined ? {} : { edgeCertificateArn }),
    ...(edgeCertificateGeneration === undefined
      ? {}
      : { edgeCertificateGeneration }),
    ...(adminEdge === undefined ? {} : { adminEdge }),
    ...(adminCanaryFqdn === undefined ? {} : { adminCanaryFqdn }),
    ...(adminOriginFqdn === undefined ? {} : { adminOriginFqdn }),
    ...(apiEdgeCertificateArn === undefined ? {} : { apiEdgeCertificateArn }),
    ...(apiEdgeCertificateGeneration === undefined
      ? {}
      : { apiEdgeCertificateGeneration }),
    ...(apiEdge === undefined ? {} : { apiEdge }),
    ...(apiCanaryFqdn === undefined ? {} : { apiCanaryFqdn }),
    ...(apiOriginFqdn === undefined ? {} : { apiOriginFqdn }),
    ...(apiRateLimit === undefined ? {} : { apiRateLimit }),
    ...(apiBurstLimit === undefined ? {} : { apiBurstLimit }),
    ...(tracing ? { tracing } : {}),
  };
};

/**
 * CloudFront only accepts ACM certificates issued in us-east-1. Exported so both
 * the CDK-context path (above) and library installers constructing HemligStack
 * directly (cdk/stack.ts) reject a wrong-region ARN at synth time rather than
 * discovering it as a CloudFormation deployment failure.
 */
export const isUsEast1CertificateArn = (value: string): boolean =>
  /^arn:aws[a-zA-Z-]*:acm:us-east-1:\d{12}:certificate\/[0-9a-f-]{36}$/.test(
    value,
  );

const requiredContext = (
  context: { tryGetContext(name: string): unknown },
  name: string,
): string => {
  const value = optionalContext(context, name);
  if (value === undefined) {
    throw new Error(`Missing CDK context value: ${name}`);
  }
  return value;
};

const optionalContext = (
  context: { tryGetContext(name: string): unknown },
  name: string,
): string | undefined => {
  const value = context.tryGetContext(name);
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : undefined;
};

/** An object context value, or a JSON object string (`-c oidcAuthorizeParams='{"audience":"x"}'`). */
const objectContext = (
  context: { tryGetContext(name: string): unknown },
  name: string,
): Record<string, string> | undefined => {
  let value = context.tryGetContext(name);
  if (typeof value === "string") {
    if (value.trim() === "") {
      return undefined;
    }
    try {
      value = JSON.parse(value);
    } catch {
      throw new Error(`context ${name} must be a JSON object.`);
    }
  }
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`context ${name} must be a JSON object.`);
  }
  return value as Record<string, string>;
};

/** A JSON array context value, or a JSON array string (`-c pkiKmsCaKeys='[{"name":"x","keySpec":"ML_DSA_65"}]'`). */
const arrayContext = <T>(
  context: { tryGetContext(name: string): unknown },
  name: string,
): readonly T[] | undefined => {
  let value = context.tryGetContext(name);
  if (typeof value === "string") {
    if (value.trim() === "") {
      return undefined;
    }
    try {
      value = JSON.parse(value);
    } catch {
      throw new Error(`context ${name} must be a JSON array.`);
    }
  }
  if (value === undefined || value === null) {
    return undefined;
  }
  if (!Array.isArray(value)) {
    throw new Error(`context ${name} must be a JSON array.`);
  }
  return value as T[];
};

const optionalIntegerContext = (
  context: { tryGetContext(name: string): unknown },
  name: string,
): number | undefined => {
  const value = context.tryGetContext(name);
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) {
    return value;
  }
  if (typeof value === "string" && /^[0-9]{1,6}$/.test(value.trim())) {
    const parsed = Number(value.trim());
    if (parsed > 0) {
      return parsed;
    }
  }
  throw new Error(`context ${name} must be a positive integer.`);
};

const isFqdn = (value: string): boolean =>
  value.length <= 253 &&
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
    value,
  );

const isInZone = (fqdn: string, zone: string): boolean =>
  fqdn === zone || fqdn.endsWith(`.${zone}`);

const isHttpsUrl = (value: string): boolean => {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
};
