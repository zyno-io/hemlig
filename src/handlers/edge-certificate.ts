import { createHash, generateKeyPairSync } from "node:crypto";
import {
  ACMClient,
  DeleteCertificateCommand,
  ImportCertificateCommand,
  ListCertificatesCommand,
  ListTagsForCertificateCommand,
} from "@aws-sdk/client-acm";
import {
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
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
 * Deploy-time custom resource behind origin mTLS (decision D4).
 *
 * It generates a one-shot ECDSA P-256 CA, signs one `clientAuth` leaf with it,
 * throws the CA key away, and imports the leaf and its key into ACM in
 * us-east-1, where CloudFront presents it to the edge-only API Gateway domain.
 * The CA certificate goes to the (versioned) truststore bucket under `edge/`;
 * that object is the origin domain's entire truststore.
 *
 * Every generation is its own ACM certificate (its own ARN), so a move never
 * changes what the live distribution presents until CloudFormation updates the
 * distribution, after the origin truststore and the Lambdas already trust both
 * sides. That holds in BOTH directions: on any move to another generation, the
 * target's bundle is written as a new object version holding the target's CA
 * and the departed generation's CA, and both fingerprints are reported. The
 * departed generation's certificate is never deleted in that invocation; only
 * certificates older than both are. A move back to a generation whose
 * certificate was already retired is refused: the operator raises the
 * generation instead. A bundle records its certificate ARN, so a rollback
 * reuses the tagged certificate rather than minting a CA. The physical ID is
 * stable, so CloudFormation never sends a cleanup Delete for a live
 * certificate.
 *
 * Object existence is decided by ListObjectsV2 on the exact key (the role's
 * ListBucket grant is prefix-conditioned). Any 403 on a read is a real denial
 * and fails the deploy: it is never read as "missing".
 *
 * Invariant: this CA is never added to TRUSTSTORE#ROOTS, and no identity root
 * is ever written here.
 */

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
  readonly now: () => Date;
}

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
  if (!/^[a-z][a-z0-9_-]*(?:\/[a-z0-9_-]+)*$/.test(prefix)) {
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

type KeyLocation = Pick<EdgeCertificateProperties, "TruststoreKeyPrefix">;
const caKey = (location: KeyLocation, generation: string) =>
  `${location.TruststoreKeyPrefix}/${generation}-ca.pem`;
const bundleKey = (location: KeyLocation, generation: string) =>
  `${location.TruststoreKeyPrefix}/${generation}.pem`;

interface Material {
  readonly caPem: string;
  readonly leafPem: string;
  readonly leafKeyPem: string;
  readonly leafSha256: string;
}

/**
 * Generates the CA and leaf in memory. The CA's PKCS#8 bytes are zeroed before
 * this returns, and nothing but the leaf key leaves the function.
 */
export const generateEdgeMaterial = async (
  environmentName: string,
  originFqdn: string,
  now: Date,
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
        value: `Hemlig edge origin CA (${environmentName})`,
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

interface Existing {
  readonly certificateArn: string;
  readonly leafSha256: string;
  readonly previousCertificateArn?: string;
  readonly previousLeafSha256?: string;
  readonly versionId: string;
}

interface Departed extends Existing {
  readonly caPem: string;
}

const errorName = (error: unknown): string =>
  typeof error === "object" && error !== null
    ? String((error as { name?: string }).name ?? "")
    : "";

const statusOf = (error: unknown): number | undefined =>
  typeof error === "object" && error !== null
    ? (error as { $metadata?: { httpStatusCode?: number } }).$metadata
        ?.httpStatusCode
    : undefined;

const isNotFound = (error: unknown): boolean =>
  ["NotFound", "NoSuchKey", "ResourceNotFoundException"].includes(
    errorName(error),
  ) || statusOf(error) === 404;

/** ACM answers AccessDeniedException when the tag condition on the role does not match. */
const isDenied = (error: unknown): boolean =>
  ["AccessDenied", "AccessDeniedException", "Forbidden"].includes(
    errorName(error),
  ) || statusOf(error) === 403;

const certificateArnPattern =
  /^arn:aws[a-zA-Z-]*:acm:us-east-1:\d{12}:certificate\/[0-9a-f-]{36}$/;

export const edgePhysicalId = (environmentName: string): string =>
  `hemlig-edge-client-${environmentName}`;

export class EdgeCertificateProvisioner {
  public constructor(private readonly deps: EdgeCertificateDeps) {}

  public async handle(
    event: CloudFormationCustomResourceEvent,
  ): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> {
    switch (event.RequestType) {
      case "Create":
        return this.provision(parseProperties(event.ResourceProperties), undefined);
      case "Update":
        return this.provision(
          parseProperties(event.ResourceProperties),
          parseProperties(event.OldResourceProperties),
        );
      case "Delete":
        return this.remove(event.ResourceProperties, event.PhysicalResourceId);
    }
  }

  private async provision(
    properties: EdgeCertificateProperties,
    old: EdgeCertificateProperties | undefined,
  ): Promise<EdgeCertificateResult> {
    const moving = old !== undefined && old.Generation !== properties.Generation;
    // The generation being left stays trusted and alive, whichever way we go.
    const departed = moving ? await this.departed(old) : undefined;
    const reused = await this.reuse(properties);
    let current: Existing;
    if (reused !== undefined) {
      current =
        departed === undefined
          ? reused
          : await this.writeBundle(
              properties,
              await this.readCa(properties, properties.Generation),
              reused.certificateArn,
              reused.leafSha256,
              departed,
            );
    } else if (moving && Number(properties.Generation) < Number(old.Generation)) {
      throw new Error(
        `Generation ${properties.Generation} was retired: its certificate no longer exists, so the stack cannot move back to it. Set edgeCertificateGeneration above ${old.Generation} instead.`,
      );
    } else {
      current = await this.issue(properties, departed);
    }
    if (moving) {
      await this.retire(properties, old, current);
    }
    return this.result(properties, current);
  }

  /** The generation's own bundle, if it exists and its certificate is ours. */
  private async reuse(
    properties: EdgeCertificateProperties,
  ): Promise<Existing | undefined> {
    const found = await this.read(properties, properties.Generation);
    if (
      found === undefined ||
      !(await this.ownsCertificate(
        found.certificateArn,
        properties.EnvironmentName,
        properties.Generation,
        true,
      ))
    ) {
      return undefined;
    }
    return found;
  }

  /** ListObjectsV2 on the exact key: the one existence check a prefix-scoped ListBucket grant covers. */
  private async exists(bucket: string, key: string): Promise<boolean> {
    const listing = await this.deps.s3.send(
      new ListObjectsV2Command({ Bucket: bucket, Prefix: key, MaxKeys: 1 }),
    );
    return (listing.Contents ?? []).some((object) => object.Key === key);
  }

  private async read(
    location: Pick<
      EdgeCertificateProperties,
      "TruststoreBucket" | "TruststoreKeyPrefix"
    >,
    generation: string,
  ): Promise<Existing | undefined> {
    const key = bundleKey(location, generation);
    if (!(await this.exists(location.TruststoreBucket, key))) {
      return undefined;
    }
    let head;
    try {
      head = await this.deps.s3.send(
        new HeadObjectCommand({ Bucket: location.TruststoreBucket, Key: key }),
      );
    } catch (error) {
      if (isNotFound(error)) {
        return undefined;
      }
      throw error;
    }
    const meta = head.Metadata ?? {};
    const certificateArn = meta["certificate-arn"];
    const leafSha256 = meta["leaf-sha256"];
    if (
      head.VersionId === undefined ||
      certificateArn === undefined ||
      leafSha256 === undefined ||
      !certificateArnPattern.test(certificateArn)
    ) {
      return undefined;
    }
    const previousArn = meta["previous-certificate-arn"];
    return {
      certificateArn,
      leafSha256,
      versionId: head.VersionId,
      ...(previousArn !== undefined && certificateArnPattern.test(previousArn)
        ? { previousCertificateArn: previousArn }
        : {}),
      ...(meta["previous-leaf-sha256"] === undefined
        ? {}
        : { previousLeafSha256: meta["previous-leaf-sha256"] }),
    };
  }

  private async readCa(
    location: Pick<
      EdgeCertificateProperties,
      "TruststoreBucket" | "TruststoreKeyPrefix"
    >,
    generation: string,
  ): Promise<string> {
    const ca = await this.deps.s3.send(
      new GetObjectCommand({
        Bucket: location.TruststoreBucket,
        Key: caKey(location, generation),
      }),
    );
    const caPem = await ca.Body?.transformToString();
    if (caPem === undefined) {
      throw new Error(`The CA object for generation ${generation} is empty.`);
    }
    return caPem;
  }

  /** The generation being left: its certificate, fingerprint and CA. */
  private async departed(
    old: EdgeCertificateProperties,
  ): Promise<Departed | undefined> {
    const found = await this.read(old, old.Generation);
    return found === undefined
      ? undefined
      : { ...found, caPem: await this.readCa(old, old.Generation) };
  }

  /**
   * True only for a certificate this stack imported for this environment (and
   * generation). A tag mismatch or a missing certificate is false. A denied
   * ListTags means the role's tag condition did not match: with `strict` that
   * is a failure (the caller needs the answer), otherwise it reads as "not ours".
   */
  private async ownsCertificate(
    certificateArn: string,
    environmentName: string,
    generation: string | undefined,
    strict: boolean,
  ): Promise<boolean> {
    if (!certificateArnPattern.test(certificateArn)) {
      return false;
    }
    try {
      const response = await this.deps.acm.send(
        new ListTagsForCertificateCommand({ CertificateArn: certificateArn }),
      );
      const tags = new Map(
        (response.Tags ?? []).map((tag) => [tag.Key, tag.Value]),
      );
      return (
        tags.get(PURPOSE_TAG) === EDGE_CLIENT_PURPOSE &&
        tags.get(ENVIRONMENT_TAG) === environmentName &&
        (generation === undefined || tags.get(GENERATION_TAG) === generation)
      );
    } catch (error) {
      if (isNotFound(error)) {
        return false;
      }
      if (isDenied(error) && !strict) {
        console.warn("Hemlig skipped a certificate it may not read", {
          name: errorName(error),
        });
        return false;
      }
      throw error;
    }
  }

  private async issue(
    properties: EdgeCertificateProperties,
    departed: Departed | undefined,
  ): Promise<Existing> {
    const material = await generateEdgeMaterial(
      properties.EnvironmentName,
      properties.OriginFqdn,
      this.deps.now(),
    );
    // Objects first, then the certificate, then the bundle that names it: a
    // failure leaves at most unused objects, never a certificate that nothing
    // trusts, and the just-imported certificate is deleted again on failure.
    await this.deps.s3.send(
      new PutObjectCommand({
        Bucket: properties.TruststoreBucket,
        Key: caKey(properties, properties.Generation),
        Body: material.caPem,
        ContentType: "application/x-pem-file",
      }),
    );
    const certificateArn = await this.importCertificate(properties, material);
    try {
      return await this.writeBundle(
        properties,
        material.caPem,
        certificateArn,
        material.leafSha256,
        departed,
      );
    } catch (error) {
      await this.deleteOwned(certificateArn, properties.EnvironmentName);
      throw error;
    }
  }

  /** A new object version: the target's CA first, then the departed generation's. */
  private async writeBundle(
    properties: EdgeCertificateProperties,
    caPem: string,
    certificateArn: string,
    leafSha256: string,
    departed: Departed | undefined,
  ): Promise<Existing> {
    const put = await this.deps.s3.send(
      new PutObjectCommand({
        Bucket: properties.TruststoreBucket,
        Key: bundleKey(properties, properties.Generation),
        Body: caPem + (departed?.caPem ?? ""),
        ContentType: "application/x-pem-file",
        Metadata: {
          "certificate-arn": certificateArn,
          "leaf-sha256": leafSha256,
          ...(departed === undefined
            ? {}
            : {
                "previous-certificate-arn": departed.certificateArn,
                "previous-leaf-sha256": departed.leafSha256,
              }),
        },
      }),
    );
    if (put.VersionId === undefined) {
      throw new Error("S3 did not return a truststore object version ID.");
    }
    return {
      certificateArn,
      leafSha256,
      versionId: put.VersionId,
      ...(departed === undefined
        ? {}
        : {
            previousCertificateArn: departed.certificateArn,
            previousLeafSha256: departed.leafSha256,
          }),
    };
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

  /**
   * Deletes certificates older than both the target and the departed
   * generation: whatever the departed bundle trusted besides those two. The
   * departed generation's own certificate is never deleted here, because the
   * distribution still presents it until CloudFormation updates it.
   */
  private async retire(
    properties: EdgeCertificateProperties,
    old: EdgeCertificateProperties,
    current: Existing,
  ): Promise<void> {
    const kept = new Set([
      current.certificateArn,
      ...(current.previousCertificateArn === undefined
        ? []
        : [current.previousCertificateArn]),
    ]);
    const held = await this.read(old, old.Generation);
    for (const arn of [held?.certificateArn, held?.previousCertificateArn]) {
      if (arn !== undefined && !kept.has(arn)) {
        await this.deleteOwned(arn, properties.EnvironmentName);
      }
    }
  }

  /** Deletes a certificate only after its tags prove it is this environment's edge client. */
  private async deleteOwned(
    certificateArn: string,
    environmentName: string,
  ): Promise<void> {
    try {
      if (
        !(await this.ownsCertificate(
          certificateArn,
          environmentName,
          undefined,
          false,
        ))
      ) {
        console.warn("Hemlig did not delete a certificate it does not own");
        return;
      }
      await this.deps.acm.send(
        new DeleteCertificateCommand({ CertificateArn: certificateArn }),
      );
    } catch (error) {
      // Still attached to a distribution, or already gone: neither may block a
      // deploy. An unused imported certificate costs nothing.
      console.warn("Hemlig could not delete an edge certificate", {
        name: errorName(error),
      });
    }
  }

  private result(
    properties: EdgeCertificateProperties,
    current: Existing,
  ): EdgeCertificateResult {
    return {
      PhysicalResourceId: edgePhysicalId(properties.EnvironmentName),
      Data: {
        CertificateArn: current.certificateArn,
        TruststoreKey: bundleKey(properties, properties.Generation),
        TruststoreVersion: current.versionId,
        LeafSha256: current.leafSha256,
        ClientCertSha256List: [current.leafSha256, current.previousLeafSha256]
          .filter((value): value is string => value !== undefined)
          .join(","),
      },
    };
  }

  /**
   * Stack deletion. The bucket may already be emptied, so certificates are
   * found in ACM by their tags, not through the bundle. ListCertificates has no
   * resource-level scope; the tag check runs before every delete.
   */
  private async remove(
    raw: unknown,
    physicalId: string,
  ): Promise<{ PhysicalResourceId: string }> {
    const environment = (raw as { EnvironmentName?: unknown } | undefined)
      ?.EnvironmentName;
    if (
      typeof environment !== "string" ||
      !/^[a-z][a-z0-9-]{1,31}$/.test(environment)
    ) {
      console.warn("Hemlig could not clean up the edge certificates: no environment");
      return { PhysicalResourceId: physicalId };
    }
    try {
      let next: string | undefined;
      do {
        const page = await this.deps.acm.send(
          new ListCertificatesCommand({
            ...(next === undefined ? {} : { NextToken: next }),
          }),
        );
        for (const summary of page.CertificateSummaryList ?? []) {
          if (summary.CertificateArn !== undefined) {
            await this.deleteOwnedQuietly(summary.CertificateArn, environment);
          }
        }
        next = page.NextToken;
      } while (next !== undefined);
    } catch (error) {
      console.warn("Hemlig could not list the edge certificates", {
        name: errorName(error),
      });
    }
    return { PhysicalResourceId: physicalId };
  }

  /** Listing returns every certificate in the account: others are skipped without a warning. */
  private async deleteOwnedQuietly(
    certificateArn: string,
    environmentName: string,
  ): Promise<void> {
    try {
      if (
        !(await this.ownsCertificateSilently(certificateArn, environmentName))
      ) {
        return;
      }
      await this.deps.acm.send(
        new DeleteCertificateCommand({ CertificateArn: certificateArn }),
      );
    } catch (error) {
      console.warn("Hemlig could not delete an edge certificate", {
        name: errorName(error),
      });
    }
  }

  private async ownsCertificateSilently(
    certificateArn: string,
    environmentName: string,
  ): Promise<boolean> {
    try {
      return await this.ownsCertificate(
        certificateArn,
        environmentName,
        undefined,
        true,
      );
    } catch (error) {
      if (isDenied(error)) {
        return false;
      }
      throw error;
    }
  }
}

export const handler = async (
  event: CloudFormationCustomResourceEvent,
): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> =>
  new EdgeCertificateProvisioner({
    acm: new ACMClient({ region: ACM_REGION }),
    s3: new S3Client({}),
    now: () => new Date(),
  }).handle(event);
