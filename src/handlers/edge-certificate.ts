import {
  X509Certificate,
  createHash,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";
import {
  ACMClient,
  DeleteCertificateCommand,
  GetCertificateCommand,
  ImportCertificateCommand,
  ListTagsForCertificateCommand,
} from "@aws-sdk/client-acm";
import {
  ApiGatewayV2Client,
  GetDomainNameCommand,
  type GetDomainNameResponse,
} from "@aws-sdk/client-apigatewayv2";
import {
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import type { CloudFormationCustomResourceEvent } from "aws-lambda";
import {
  assembleCertificate,
  buildLeafTbs,
  buildRootTbs,
  generateSerial,
  parseCertificate,
  verifyCertificateSignature,
} from "../pki/asn1/certificate";
import { EKU } from "../pki/asn1/extensions";
import { encodeName } from "../pki/asn1/names";
import { toPem } from "../pki/asn1/pem";
import { pkcs8Signer } from "../pki/signer";

/**
 * Deploy-time custom resources behind origin mTLS (decision D4). This Lambda
 * serves three types: the certificate (below), the truststore reader and the
 * origin-ready waiter (see readTruststore and waitForOrigin).
 *
 * It generates a one-shot ECDSA P-256 CA, signs one `clientAuth` leaf with it,
 * throws the CA key away, and imports the leaf and its key into ACM in
 * us-east-1, where CloudFront presents it to the edge-only API Gateway domain.
 *
 * It relies on CloudFormation's own replacement semantics and keeps no history.
 * A rotation (any change to the properties, including lowering the counter)
 * mints a NEW certificate and returns its ARN as the new physical ID. The
 * truststore bundle for it, `edge/<certificate id>.pem`, holds the new CA and
 * the previous CA (read from the old certificate's chain in ACM), so the origin
 * trusts both while the distribution still presents the old one. CloudFormation
 * then deletes the old ARN only after the whole update has succeeded, and on a
 * rollback deletes the NEW ARN while every dependent reverts to its old values:
 * the old attributes and the old truststore object version still exist.
 *
 * CloudFormation does NOT call a replaced resource on rollback: the physical ID
 * (Ref) reverts to the old certificate with no provider call, while the
 * resource's Fn::GetAtt attributes keep the failed mint's response. Nothing
 * downstream may therefore read this resource's attributes. The ARN comes from
 * Ref, and the bundle key, version and fingerprints come from a second,
 * in-place-updated custom resource (readTruststore) that CloudFormation does
 * roll back with its old properties.
 *
 * An Update whose properties digest to what the held certificate's bundle
 * object recorded at mint time is a no-op. It happens when the resource's own
 * Update failed, so CloudFormation rolls it back with the old properties and
 * the old physical ID: it mints nothing, reads nothing from ACM and cannot
 * fail on a gone certificate.
 *
 * Delete removes exactly the ARN it is given, after checking its tags, and
 * retries a refusal for a certificate still in use for about 90 seconds.
 *
 * Invariant: this CA is never added to TRUSTSTORE#ROOTS, and no identity root
 * is ever written here.
 */

/**
 * The second custom resource this Lambda serves (see readTruststore). The CDK
 * app uses the same literal in cdk/edge.ts.
 */
export const TRUSTSTORE_READER_TYPE = "Custom::HemligEdgeTruststore";
/** The certificate resource's type, also spelled out in cdk/edge.ts. */
export const EDGE_CERTIFICATE_TYPE = "Custom::HemligEdgeCertificate";
/** The reader's physical ID never changes, so CloudFormation updates it in place and rolls it back. */
export const TRUSTSTORE_READER_ID = "hemlig-edge-truststore";

/**
 * The third: a waiter that returns once the origin domain is AVAILABLE
 * (see waitForOrigin). The CDK app makes two of them, one ordered before the
 * domain and one after it. Spelled out in cdk/edge.ts.
 */
export const ORIGIN_READY_TYPE = "Custom::HemligEdgeOriginReady";
/** Constant, so CloudFormation updates the waiter in place and rolls it back. */
export const ORIGIN_READY_ID = "hemlig-edge-origin-ready";
/** The before-domain waiter's constant ID (property Role "before-domain"). */
export const ORIGIN_IDLE_ID = "hemlig-edge-origin-idle";

const PREFIX_PATTERN = /^[a-z][a-z0-9_-]*(?:\/[a-z0-9_-]+)*$/;
const ACM_REGION = "us-east-1";
const VALIDITY_YEARS = 5;
const BACKDATE_MS = 5 * 60 * 1000;
const PURPOSE_TAG = "hemlig:purpose";
const ENVIRONMENT_TAG = "hemlig:environment";
const GENERATION_TAG = "hemlig:generation";
export const EDGE_CLIENT_PURPOSE = "edge-client";
const COMMON_NAME = "2.5.4.3";
const ORGANIZATION = "2.5.4.10";

export interface EdgeCertificateProperties {
  readonly Generation: string;
  readonly TruststoreBucket: string;
  readonly TruststoreKeyPrefix: string;
  readonly EnvironmentName: string;
  /** The edge-only origin domain; the leaf carries `edge-client.<it>` as its DNS SAN. */
  readonly OriginFqdn: string;
}

export interface EdgeCertificateData {
  [key: string]: string;
  CertificateArn: string;
  TruststoreKey: string;
  TruststoreVersion: string;
  /** SHA-256 of the current leaf. */
  LeafSha256: string;
  /** Current, then previous leaf (while the previous generation's CA is still trusted). */
  ClientCertSha256List: string;
}

export interface EdgeCertificateResult {
  readonly PhysicalResourceId: string;
  readonly Data: EdgeCertificateData;
}

export interface EdgeCertificateDeps {
  readonly acm: ACMClient;
  readonly s3: S3Client;
  /** API Gateway in the stack's region (the origin domain), not ACM's. */
  readonly apigw: ApiGatewayV2Client;
  readonly now: () => Date;
  /** Waits between refused cleanup deletes; tests inject an instant one. */
  readonly sleep?: (milliseconds: number) => Promise<void>;
  /** Origin-ready poll interval; defaults to 10 s. Tests inject 0. */
  readonly originPollIntervalMs?: number;
  /** Origin-ready total budget; defaults to 8 minutes. Tests inject a small one. */
  readonly originBudgetMs?: number;
  /** Clock for the origin-ready budget; defaults to Date.now. Tests inject fake time. */
  readonly nowMs?: () => number;
}

const ORIGIN_POLL_INTERVAL_MS = 10_000;
const ORIGIN_BUDGET_MS = 8 * 60 * 1000;
/** Consecutive AVAILABLE polls that end the wait. */
const ORIGIN_AVAILABLE_POLLS = 2;

/** Waits between attempts to delete a certificate ACM still reports as in use (about 90 s in all). */
const IN_USE_RETRY_DELAYS_MS = [5_000, 10_000, 15_000, 20_000, 40_000];

const parseProperties = (raw: unknown): EdgeCertificateProperties => {
  const value = raw as Partial<Record<keyof EdgeCertificateProperties, unknown>>;
  const text = (name: keyof EdgeCertificateProperties): string => {
    const field = value[name];
    if (typeof field !== "string" || field.length === 0) {
      throw new Error(`${name} is required.`);
    }
    return field;
  };
  const generation = text("Generation");
  if (!/^[1-9][0-9]{0,3}$/.test(generation)) {
    throw new Error("Generation must be a positive integer.");
  }
  const prefix = text("TruststoreKeyPrefix");
  if (!PREFIX_PATTERN.test(prefix)) {
    throw new Error("TruststoreKeyPrefix is not a safe object key prefix.");
  }
  const environment = text("EnvironmentName");
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(environment)) {
    throw new Error("EnvironmentName is not a valid Hemlig environment name.");
  }
  const fqdn = text("OriginFqdn");
  if (!/^(?=.{1,200}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(fqdn)) {
    throw new Error("OriginFqdn is not a valid domain name.");
  }
  return {
    Generation: generation,
    TruststoreBucket: text("TruststoreBucket"),
    TruststoreKeyPrefix: prefix,
    EnvironmentName: environment,
    OriginFqdn: fqdn,
  };
};

interface Material {
  readonly caPem: string;
  readonly leafPem: string;
  readonly leafKeyPem: string;
  readonly leafSha256: string;
}

const MAX_COMMON_NAME = 64;

/**
 * A rotated bundle holds the new and the previous CA, and API Gateway refuses a
 * truststore with two certificates of the same subject, so every mint gets a
 * subject of its own: a random token after the readable name, as long as the
 * 64-character common name allows (at most 12, at least 7 hex characters).
 * Existing single-CA bundles from before the token carry the bare name, which
 * can never equal a tokened one. `token` is only for tests.
 */
export const caCommonNameFor = (
  environmentName: string,
  token: string = randomBytes(6).toString("hex"),
): string => {
  const base = `Hemlig edge origin CA (${environmentName})`;
  const room = MAX_COMMON_NAME - base.length - 1;
  const suffix = token.slice(0, Math.max(room, 0));
  return suffix === "" ? base : `${base} ${suffix}`;
};

/**
 * Generates the CA and leaf in memory. The CA's PKCS#8 bytes are zeroed before
 * this returns, and nothing but the leaf key leaves the function.
 */
export const generateEdgeMaterial = async (
  environmentName: string,
  originFqdn: string,
  now: Date,
  caToken?: string,
): Promise<Material> => {
  const notBefore = new Date(now.getTime() - BACKDATE_MS);
  const notAfter = new Date(now.getTime());
  notAfter.setUTCFullYear(notAfter.getUTCFullYear() + VALIDITY_YEARS);

  const ca = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const caPkcs8 = ca.privateKey.export({ type: "pkcs8", format: "der" });
  try {
    const caSpki = ca.publicKey.export({ type: "spki", format: "der" });
    const caSubject = encodeName([
      { oid: ORGANIZATION, value: "Hemlig", kind: "utf8" },
      {
        oid: COMMON_NAME,
        value: caCommonNameFor(environmentName, caToken),
        kind: "utf8",
      },
    ]);
    const rootTbs = buildRootTbs({
      algorithm: "ECDSA_P256",
      serial: generateSerial(),
      notBefore,
      notAfter,
      subjectDer: caSubject,
      spkiDer: caSpki,
      pathLen: 0,
    });
    const signer = pkcs8Signer("ECDSA_P256", caPkcs8);
    const caDer = assembleCertificate(
      rootTbs.tbs,
      rootTbs.signatureAlgorithm,
      await signer.sign(rootTbs.tbs),
    );
    const parsedCa = parseCertificate(caDer);

    const leaf = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const leafSpki = leaf.publicKey.export({ type: "spki", format: "der" });
    const leafTbs = buildLeafTbs({
      issuer: parsedCa,
      serial: generateSerial(),
      notBefore,
      notAfter,
      subjectDer: encodeName([
        { oid: ORGANIZATION, value: "Hemlig", kind: "utf8" },
        {
          oid: COMMON_NAME,
          value: `Hemlig edge origin client (${environmentName})`,
          kind: "utf8",
        },
      ]),
      spkiDer: leafSpki,
      keyUsage: ["digitalSignature"],
      extendedKeyUsage: [EKU.clientAuth],
      // A DNS name keeps ACM's import validation (which expects a server-style
      // identity on some paths) satisfied; the clientAuth EKU is unchanged.
      san: { dns: [`edge-client.${originFqdn}`] },
      subjectEmpty: false,
    });
    const leafDer = assembleCertificate(
      leafTbs.tbs,
      leafTbs.signatureAlgorithm,
      await signer.sign(leafTbs.tbs),
    );
    if (!verifyCertificateSignature(parseCertificate(leafDer), caSpki)) {
      throw new Error("The edge certificate did not verify under its CA.");
    }
    return {
      caPem: toPem(caDer, "CERTIFICATE"),
      leafPem: toPem(leafDer, "CERTIFICATE"),
      leafKeyPem: leaf.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
      leafSha256: createHash("sha256").update(leafDer).digest("hex"),
    };
  } finally {
    caPkcs8.fill(0);
  }
};

const errorName = (error: unknown): string =>
  typeof error === "object" && error !== null
    ? String((error as { name?: string }).name ?? "")
    : "";

/** Throttling, 5xx and network errors: worth another poll. Everything else is final. */
const isRetryable = (error: unknown): boolean => {
  const name = errorName(error);
  const status = (error as { $metadata?: { httpStatusCode?: number } } | null)
    ?.$metadata?.httpStatusCode;
  const code = String((error as { code?: string } | null)?.code ?? "");
  return (
    /Throttl|TooManyRequests|RequestLimitExceeded|TimeoutError|ServiceUnavailable|InternalFailure|InternalServerError/.test(
      name,
    ) ||
    status === 429 ||
    (status !== undefined && status >= 500) ||
    /^(ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENOTFOUND|EPIPE)$/.test(code) ||
    (error as { $retryable?: unknown } | null)?.$retryable !== undefined
  );
};

const isNotFound = (error: unknown): boolean =>
  errorName(error) === "ResourceNotFoundException";

const certificateArnPattern =
  /^arn:aws[a-zA-Z-]*:acm:us-east-1:\d{12}:certificate\/[0-9a-f-]{36}$/;

const bundleKeyFor = (
  location: Pick<EdgeCertificateProperties, "TruststoreKeyPrefix">,
  certificateArn: string,
): string =>
  `${location.TruststoreKeyPrefix}/${certificateArn.slice(certificateArn.lastIndexOf("/") + 1)}.pem`;

const sha256Of = (pem: string): string =>
  createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");

/**
 * A digest of the five inputs, stored in the bundle object at mint time. An
 * Update whose properties digest to what the certificate it already holds was
 * minted from is a no-op: that is exactly what CloudFormation's rollback of a
 * failed rotation sends (old properties, old physical ID), and it must never
 * mint a certificate or fail.
 */
const inputsDigest = (properties: EdgeCertificateProperties): string =>
  createHash("sha256")
    .update(
      JSON.stringify([
        properties.Generation,
        properties.TruststoreBucket,
        properties.TruststoreKeyPrefix,
        properties.EnvironmentName,
        properties.OriginFqdn,
      ]),
    )
    .digest("hex");

interface Previous {
  readonly chainPem: string;
  readonly leafSha256: string;
}

export class EdgeCertificateProvisioner {
  public constructor(private readonly deps: EdgeCertificateDeps) {}

  public async handle(
    event: CloudFormationCustomResourceEvent,
  ): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> {
    if (event.ResourceType === TRUSTSTORE_READER_TYPE) {
      return this.readTruststore(event);
    }
    if (event.ResourceType === ORIGIN_READY_TYPE) {
      return this.waitForOrigin(event);
    }
    if (event.ResourceType !== EDGE_CERTIFICATE_TYPE) {
      // Never mint for a resource this Lambda does not know. A Delete of one
      // has nothing of ours to remove.
      if (event.RequestType === "Delete") {
        return { PhysicalResourceId: event.PhysicalResourceId };
      }
      throw new Error(
        `Unknown custom resource type ${String(event.ResourceType)}; expected ${EDGE_CERTIFICATE_TYPE}, ${TRUSTSTORE_READER_TYPE} or ${ORIGIN_READY_TYPE}.`,
      );
    }
    switch (event.RequestType) {
      case "Create":
        return this.rotate(parseProperties(event.ResourceProperties), undefined);
      case "Update": {
        const properties = parseProperties(event.ResourceProperties);
        // Judged by the certificate the stack holds, not by the old properties:
        // see inputsDigest.
        return (
          (await this.reportIfCurrent(properties, event.PhysicalResourceId)) ??
          this.rotate(properties, event.PhysicalResourceId)
        );
      }
      case "Delete":
        return this.remove(event.ResourceProperties, event.PhysicalResourceId);
    }
  }

  /**
   * The truststore reader: for the certificate it is given (a Ref, so always
   * the stack's current one), the bundle's key, version and fingerprints. It is
   * updated in place with a constant physical ID, so CloudFormation sends it a
   * rollback Update with the old properties and its attributes always follow
   * the certificate the stack actually holds. Fails closed when the object
   * cannot be read, like an Update of the certificate. Delete does nothing.
   */
  private async readTruststore(
    event: CloudFormationCustomResourceEvent,
  ): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> {
    if (event.RequestType === "Delete") {
      // Echo the ID CloudFormation sends: after a failed Create it is a
      // generated one, and the Provider framework fails a Delete that returns
      // a different physical ID.
      return { PhysicalResourceId: event.PhysicalResourceId };
    }
    const raw = event.ResourceProperties as Record<string, unknown>;
    const certificateArn = raw.CertificateArn;
    if (typeof certificateArn !== "string" || !certificateArnPattern.test(certificateArn)) {
      throw new Error("CertificateArn is not an ACM certificate ARN in us-east-1.");
    }
    const bucket = raw.TruststoreBucket;
    const prefix = raw.TruststoreKeyPrefix;
    if (
      typeof bucket !== "string" ||
      bucket.length === 0 ||
      typeof prefix !== "string" ||
      !PREFIX_PATTERN.test(prefix)
    ) {
      throw new Error("TruststoreBucket or TruststoreKeyPrefix is invalid.");
    }
    const location = { TruststoreBucket: bucket, TruststoreKeyPrefix: prefix };
    const key = bundleKeyFor(location, certificateArn);
    const head = await this.headBundle(location, key);
    const leaf = head.Metadata?.["leaf-sha256"];
    if (head.VersionId === undefined || leaf === undefined) {
      throw new Error(`The truststore object ${key} has no version or fingerprint.`);
    }
    const result = this.result(
      certificateArn,
      key,
      head.VersionId,
      leaf,
      head.Metadata?.["previous-leaf-sha256"],
    );
    return { ...result, PhysicalResourceId: TRUSTSTORE_READER_ID };
  }

  /**
   * The origin waiter. Every change to the origin domain's truststore leaves
   * the domain UPDATING, during which API Gateway refuses client certificates
   * (about a minute) and rejects further updates with "There is already an
   * update in progress for the domain". CloudFormation marks the domain's
   * update complete at once. The CDK app therefore makes two waiters of this
   * type, because a CloudFormation UPDATE rollback follows the SAME dependency
   * order as the forward update (only cleanup deletes run in reverse):
   *
   * - Role "before-domain" (the domain depends on it): forward, it runs while
   *   the domain is idle and returns after two quick polls. On a rollback it is
   *   reverted BEFORE the domain, so it waits out the in-flight forward
   *   truststore update and the domain's revert then never collides with it.
   *   The domain does not exist yet on a fresh stack, so NotFound counts as
   *   ready for this role only.
   * - Role "after-domain" (the distribution depends on it): forward, it holds
   *   the deployment until the domain is AVAILABLE again, so CloudFront
   *   switches only then. On a rollback it is reverted after the domain, so it
   *   waits out the revert before the distribution reverts.
   *
   * It deliberately does NOT compare the truststore version in its properties
   * with the domain: on a rollback CloudFormation calls Update with the OLD
   * properties while the domain still shows the forward update, and the waiter
   * must just wait for whatever is in flight to finish. TruststoreUri and
   * TruststoreVersion exist only so the resource is updated whenever the
   * truststore changes. Each role has its own constant physical ID so
   * CloudFormation updates it in place. Create and Update poll; Delete does
   * nothing and echoes the ID it is given.
   *
   * Done when every domain configuration is AVAILABLE on two consecutive
   * polls (the status can flicker right after an update is accepted).
   * Throttling, 5xx and network errors are retried within the budget; any
   * other error (AccessDenied, a 4xx) fails at once.
   */
  private async waitForOrigin(
    event: CloudFormationCustomResourceEvent,
  ): Promise<{ PhysicalResourceId: string; Data?: { DomainNameStatus: string } }> {
    if (event.RequestType === "Delete") {
      return { PhysicalResourceId: event.PhysicalResourceId };
    }
    const properties = event.ResourceProperties as {
      DomainName?: unknown;
      Role?: unknown;
    };
    const domainName = properties.DomainName;
    if (typeof domainName !== "string" || domainName.length === 0) {
      throw new Error("DomainName is required.");
    }
    const beforeDomain = properties.Role === "before-domain";
    if (
      properties.Role !== undefined &&
      properties.Role !== "before-domain" &&
      properties.Role !== "after-domain"
    ) {
      throw new Error("Role must be before-domain or after-domain.");
    }
    const physicalId = beforeDomain ? ORIGIN_IDLE_ID : ORIGIN_READY_ID;
    const sleep =
      this.deps.sleep ??
      ((milliseconds: number) =>
        new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));
    const clock = this.deps.nowMs ?? Date.now;
    const interval = this.deps.originPollIntervalMs ?? ORIGIN_POLL_INTERVAL_MS;
    const budget = this.deps.originBudgetMs ?? ORIGIN_BUDGET_MS;
    const deadline = clock() + budget;
    let streak = 0;
    let lastStatus = "unknown";
    let lastMessage = "none";
    let lastError = "none";
    for (;;) {
      let response: GetDomainNameResponse | undefined;
      try {
        response = await this.deps.apigw.send(
          new GetDomainNameCommand({ DomainName: domainName }),
        );
      } catch (error) {
        if (beforeDomain && errorName(error) === "NotFoundException") {
          // A fresh stack: the domain is created after this resource.
          return {
            PhysicalResourceId: physicalId,
            Data: { DomainNameStatus: "AVAILABLE" },
          };
        }
        if (!isRetryable(error)) {
          throw error;
        }
        lastError = `${errorName(error)}: ${error instanceof Error ? error.message : String(error)}`;
        streak = 0;
        response = undefined;
      }
      if (response === undefined) {
        if (clock() + interval >= deadline) {
          throw new Error(
            `The origin domain ${domainName} could not be read within ${String(Math.round(budget / 1000))} seconds (last error ${lastError}). Wait until aws apigatewayv2 get-domain-name shows AVAILABLE, then retry or continue the rollback.`,
          );
        }
        await sleep(interval);
        continue;
      }
      const configurations =
        response.DomainNameConfigurations ?? [];
      const unavailable = configurations.find(
        (configuration) => configuration.DomainNameStatus !== "AVAILABLE",
      );
      const available = configurations.length > 0 && unavailable === undefined;
      lastStatus =
        unavailable?.DomainNameStatus ??
        configurations[0]?.DomainNameStatus ??
        "no configuration";
      lastMessage =
        (unavailable ?? configurations[0])?.DomainNameStatusMessage ?? "none";
      streak = available ? streak + 1 : 0;
      if (streak >= ORIGIN_AVAILABLE_POLLS) {
        return {
          PhysicalResourceId: physicalId,
          Data: { DomainNameStatus: "AVAILABLE" },
        };
      }
      if (clock() + interval >= deadline) {
        throw new Error(
          `The origin domain ${domainName} was not AVAILABLE within ${String(Math.round(budget / 1000))} seconds (last status ${lastStatus}, message: ${lastMessage}). Wait until aws apigatewayv2 get-domain-name shows AVAILABLE, then retry or continue the rollback.`,
        );
      }
      await sleep(interval);
    }
  }

  /** HeadObject that fails closed: a missing object (a 403 without ListBucket) cannot be told from a denial. */
  private async headBundle(
    location: Pick<EdgeCertificateProperties, "TruststoreBucket">,
    key: string,
  ): Promise<{ VersionId?: string; Metadata?: Record<string, string> }> {
    try {
      return await this.deps.s3.send(
        new HeadObjectCommand({ Bucket: location.TruststoreBucket, Key: key }),
      );
    } catch (error) {
      const status = (error as { $metadata?: { httpStatusCode?: number } } | null)
        ?.$metadata?.httpStatusCode;
      throw new Error(
        `The truststore object ${key} is missing or could not be read (${errorName(error)}, HTTP ${String(status ?? "unknown")}); the stack keeps the certificate it has until the object is restored. Never delete edge/ objects by hand, and the truststore bucket or key prefix cannot be changed in place.`,
      );
    }
  }

  /**
   * The same ARN and the same attributes, read back from the bundle object and
   * without any ACM call, when that object records exactly these inputs.
   * Undefined when it records other inputs (a rotation). Throws when it cannot
   * be read at all, including when it is missing.
   */
  private async reportIfCurrent(
    properties: EdgeCertificateProperties,
    certificateArn: string,
  ): Promise<EdgeCertificateResult | undefined> {
    if (!certificateArnPattern.test(certificateArn)) {
      return undefined;
    }
    const key = bundleKeyFor(properties, certificateArn);
    // Fails closed: guessing a rotation from a failed read could let
    // CloudFormation delete the live certificate.
    const head = await this.headBundle(properties, key);
    const leaf = head.Metadata?.["leaf-sha256"];
    if (
      head.Metadata?.["inputs-sha256"] !== inputsDigest(properties) ||
      head.VersionId === undefined ||
      leaf === undefined
    ) {
      return undefined;
    }
    return this.result(
      certificateArn,
      key,
      head.VersionId,
      leaf,
      head.Metadata?.["previous-leaf-sha256"],
    );
  }

  /** Create, or a rotation: mint a new certificate and trust it together with the one it replaces. */
  private async rotate(
    properties: EdgeCertificateProperties,
    previousArn: string | undefined,
  ): Promise<EdgeCertificateResult> {
    // Everything that can fail on the old side happens before anything is minted.
    const previous =
      previousArn === undefined
        ? undefined
        : await this.loadPrevious(properties, previousArn);
    const material = await generateEdgeMaterial(
      properties.EnvironmentName,
      properties.OriginFqdn,
      this.deps.now(),
    );
    const certificateArn = await this.importCertificate(properties, material);
    const key = bundleKeyFor(properties, certificateArn);
    try {
      const put = await this.deps.s3.send(
        new PutObjectCommand({
          Bucket: properties.TruststoreBucket,
          Key: key,
          // The previous CA stays trusted until the next rotation drops it.
          Body: material.caPem + (previous?.chainPem ?? ""),
          ContentType: "application/x-pem-file",
          Metadata: {
            "leaf-sha256": material.leafSha256,
            "inputs-sha256": inputsDigest(properties),
            ...(previous === undefined
              ? {}
              : { "previous-leaf-sha256": previous.leafSha256 }),
          },
        }),
      );
      if (put.VersionId === undefined) {
        throw new Error("S3 did not return a truststore object version ID.");
      }
      return this.result(
        certificateArn,
        key,
        put.VersionId,
        material.leafSha256,
        previous?.leafSha256,
      );
    } catch (error) {
      // Nothing trusts this certificate yet: do not leave it behind.
      await this.deleteChecked(certificateArn, properties.EnvironmentName, false);
      throw error;
    }
  }

  /**
   * The certificate being replaced: its CA (the chain ACM holds) and its leaf
   * fingerprint. A certificate that is gone, foreign or unreadable fails the
   * update: the overlap must never be dropped silently.
   */
  private async loadPrevious(
    properties: EdgeCertificateProperties,
    certificateArn: string,
  ): Promise<Previous> {
    if (!certificateArnPattern.test(certificateArn)) {
      throw new Error(
        "The previous edge certificate ID is not an ACM certificate ARN, so its CA cannot be kept trusted.",
      );
    }
    const owned = await this.ownership(certificateArn, properties.EnvironmentName);
    if (owned !== "ours") {
      throw new Error(
        owned === "gone"
          ? `The previous edge certificate ${certificateArn} no longer exists, so its CA cannot be kept trusted during the rotation.`
          : `The previous certificate ${certificateArn} is not this environment's edge client certificate.`,
      );
    }
    const response = await this.deps.acm.send(
      new GetCertificateCommand({ CertificateArn: certificateArn }),
    );
    if (response.Certificate === undefined || response.CertificateChain === undefined) {
      throw new Error(
        `ACM returned no certificate chain for ${certificateArn}, so its CA cannot be kept trusted.`,
      );
    }
    return {
      chainPem: response.CertificateChain.endsWith("\n")
        ? response.CertificateChain
        : `${response.CertificateChain}\n`,
      leafSha256: sha256Of(response.Certificate),
    };
  }

  /** Reads the tags without a tag condition, so a missing certificate is never mistaken for a denial. */
  private async ownership(
    certificateArn: string,
    environmentName: string,
  ): Promise<"ours" | "foreign" | "gone"> {
    try {
      const response = await this.deps.acm.send(
        new ListTagsForCertificateCommand({ CertificateArn: certificateArn }),
      );
      const tags = new Map((response.Tags ?? []).map((tag) => [tag.Key, tag.Value]));
      return tags.get(PURPOSE_TAG) === EDGE_CLIENT_PURPOSE &&
        tags.get(ENVIRONMENT_TAG) === environmentName
        ? "ours"
        : "foreign";
    } catch (error) {
      if (isNotFound(error)) {
        return "gone";
      }
      throw error;
    }
  }

  private async importCertificate(
    properties: EdgeCertificateProperties,
    material: Material,
  ): Promise<string> {
    const response = await this.deps.acm.send(
      new ImportCertificateCommand({
        Certificate: Buffer.from(material.leafPem),
        PrivateKey: Buffer.from(material.leafKeyPem),
        CertificateChain: Buffer.from(material.caPem),
        Tags: [
          { Key: PURPOSE_TAG, Value: EDGE_CLIENT_PURPOSE },
          { Key: ENVIRONMENT_TAG, Value: properties.EnvironmentName },
          { Key: GENERATION_TAG, Value: properties.Generation },
        ],
      }),
    );
    if (response.CertificateArn === undefined) {
      throw new Error("ACM did not return a certificate ARN.");
    }
    return response.CertificateArn;
  }

  private result(
    certificateArn: string,
    truststoreKey: string,
    truststoreVersion: string,
    leafSha256: string,
    previousLeafSha256: string | undefined,
  ): EdgeCertificateResult {
    return {
      PhysicalResourceId: certificateArn,
      Data: {
        CertificateArn: certificateArn,
        TruststoreKey: truststoreKey,
        TruststoreVersion: truststoreVersion,
        LeafSha256: leafSha256,
        ClientCertSha256List: [leafSha256, previousLeafSha256]
          .filter((value): value is string => value !== undefined)
          .join(","),
      },
    };
  }

  /**
   * Deletes exactly the certificate it is given, after its tags prove it is
   * this environment's. Gone is success, a foreign certificate is skipped, and
   * a refusal (for example still attached to a distribution) is logged and
   * succeeds: neither cleanup nor a rollback may fail the stack.
   */
  private async remove(
    raw: unknown,
    physicalId: string,
  ): Promise<{ PhysicalResourceId: string }> {
    const environment = (raw as { EnvironmentName?: unknown } | undefined)
      ?.EnvironmentName;
    if (
      certificateArnPattern.test(physicalId) &&
      typeof environment === "string" &&
      /^[a-z][a-z0-9-]{1,31}$/.test(environment)
    ) {
      await this.deleteChecked(physicalId, environment, true);
    }
    return { PhysicalResourceId: physicalId };
  }

  private async deleteChecked(
    certificateArn: string,
    environmentName: string,
    retryWhileInUse: boolean,
  ): Promise<void> {
    const sleep =
      this.deps.sleep ??
      ((milliseconds: number) =>
        new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));
    try {
      const owned = await this.ownership(certificateArn, environmentName);
      if (owned === "gone") {
        return;
      }
      if (owned === "foreign") {
        console.warn("Hemlig did not delete a certificate it does not own", {
          certificateArn,
        });
        return;
      }
      for (let attempt = 0; ; attempt += 1) {
        try {
          await this.deps.acm.send(
            new DeleteCertificateCommand({ CertificateArn: certificateArn }),
          );
          return;
        } catch (error) {
          const delay = IN_USE_RETRY_DELAYS_MS[attempt];
          if (
            errorName(error) !== "ResourceInUseException" ||
            !retryWhileInUse ||
            delay === undefined
          ) {
            throw error;
          }
          // The distribution can still be finishing its switch to the new certificate.
          await sleep(delay);
        }
      }
    } catch (error) {
      if (isNotFound(error)) {
        return;
      }
      // Succeed anyway: neither cleanup nor a rollback may fail the stack. The
      // certificate is leaked; troubleshooting.md has the cleanup command.
      console.warn(
        "Hemlig could not delete an edge certificate and left it in ACM; delete it by hand if the stack no longer uses it",
        { certificateArn, name: errorName(error) },
      );
    }
  }
}

export const handler = async (
  event: CloudFormationCustomResourceEvent,
): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> =>
  new EdgeCertificateProvisioner({
    acm: new ACMClient({ region: ACM_REGION }),
    s3: new S3Client({}),
    // The stack's region, where the origin domain lives; ACM_REGION is only for certificates.
    apigw: new ApiGatewayV2Client({}),
    now: () => new Date(),
  }).handle(event);
