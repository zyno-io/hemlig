import { createHash, generateKeyPairSync } from "node:crypto";
import {
  ACMClient,
  DeleteCertificateCommand,
  ImportCertificateCommand,
  ListTagsForCertificateCommand,
} from "@aws-sdk/client-acm";
import {
  GetObjectCommand,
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
 * Deploy-time custom resource behind origin mTLS (decision D4).
 *
 * It generates a one-shot ECDSA P-256 CA, signs one `clientAuth` leaf with it,
 * throws the CA key away, and imports the leaf and its key into ACM in
 * us-east-1, where CloudFront presents it to the edge-only API Gateway domain.
 * The CA certificate goes to the (versioned) truststore bucket under `edge/`;
 * that object is the origin domain's entire truststore.
 *
 * Every generation is its own ACM certificate (its own ARN), so a rotation
 * never changes what the live distribution presents until CloudFormation
 * updates the distribution, after the origin truststore and the Lambdas already
 * trust the new leaf. The bundle object of a generation records its
 * certificate ARN, so a CloudFormation rollback to generation g reuses that
 * certificate instead of minting another. The current and the previous
 * generation are kept; an older one is deleted when a rotation supersedes it.
 * The physical ID is stable, so CloudFormation never sends a cleanup Delete
 * for a certificate that is still the rollback target.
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

const isNotFound = (error: unknown): boolean => {
  if (typeof error !== "object" || error === null) {
    return false;
  }
  const { name, $metadata } = error as {
    name?: string;
    $metadata?: { httpStatusCode?: number };
  };
  return (
    ["NotFound", "NoSuchKey", "NoSuchBucket", "ResourceNotFoundException"].includes(
      name ?? "",
    ) || $metadata?.httpStatusCode === 404
  );
};

/**
 * Without s3:ListBucket, S3 answers a missing key with 403 instead of 404. The
 * role holds ListBucket for the `edge/` prefix, but a read that is denied must
 * never abort a deploy: it reads as "nothing there", and the PutObject that
 * follows fails loudly if the role really cannot write.
 */
const isDenied = (error: unknown): boolean => {
  if (typeof error !== "object" || error === null) {
    return false;
  }
  const { name, $metadata } = error as {
    name?: string;
    $metadata?: { httpStatusCode?: number };
  };
  return (
    ["AccessDenied", "Forbidden", "AccessDeniedException"].includes(name ?? "") ||
    $metadata?.httpStatusCode === 403
  );
};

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
    // A rollback to a generation that still has its certificate restores it.
    const reused = await this.reuse(properties);
    if (reused !== undefined) {
      await this.retire(properties, old, reused);
      return this.result(properties, reused);
    }
    const forward =
      old !== undefined &&
      old.TruststoreBucket === properties.TruststoreBucket &&
      old.TruststoreKeyPrefix === properties.TruststoreKeyPrefix &&
      Number(old.Generation) < Number(properties.Generation);
    const issued = await this.issue(
      properties,
      forward ? await this.previous(old) : undefined,
    );
    await this.retire(properties, old, issued);
    return this.result(properties, issued);
  }

  /** The generation's own bundle, if it still exists and its certificate is ours. */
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
      ))
    ) {
      return undefined;
    }
    return found;
  }

  private async read(
    properties: Pick<
      EdgeCertificateProperties,
      "TruststoreBucket" | "TruststoreKeyPrefix"
    >,
    generation: string,
  ): Promise<Existing | undefined> {
    try {
      const head = await this.deps.s3.send(
        new HeadObjectCommand({
          Bucket: properties.TruststoreBucket,
          Key: bundleKey(properties, generation),
        }),
      );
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
    } catch (error) {
      if (isNotFound(error) || isDenied(error)) {
        return undefined;
      }
      throw error;
    }
  }

  private async previous(
    old: EdgeCertificateProperties,
  ): Promise<(Existing & { caPem: string }) | undefined> {
    const found = await this.read(old, old.Generation);
    if (found === undefined) {
      return undefined;
    }
    try {
      const ca = await this.deps.s3.send(
        new GetObjectCommand({
          Bucket: old.TruststoreBucket,
          Key: caKey(old, old.Generation),
        }),
      );
      const caPem = await ca.Body?.transformToString();
      return caPem === undefined ? undefined : { ...found, caPem };
    } catch (error) {
      if (isNotFound(error) || isDenied(error)) {
        return undefined;
      }
      throw error;
    }
  }

  /** True only for a certificate this stack imported for this environment (and generation). */
  private async ownsCertificate(
    certificateArn: string,
    environmentName: string,
    generation?: string,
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
      // Gone, or the tag condition on the role denied it: not ours to touch.
      if (isNotFound(error) || isDenied(error)) {
        return false;
      }
      throw error;
    }
  }

  private async issue(
    properties: EdgeCertificateProperties,
    previous: (Existing & { caPem: string }) | undefined,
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
      const metadata: Record<string, string> = {
        "certificate-arn": certificateArn,
        "leaf-sha256": material.leafSha256,
        ...(previous === undefined
          ? {}
          : {
              "previous-certificate-arn": previous.certificateArn,
              "previous-leaf-sha256": previous.leafSha256,
            }),
      };
      const put = await this.deps.s3.send(
        new PutObjectCommand({
          Bucket: properties.TruststoreBucket,
          Key: bundleKey(properties, properties.Generation),
          // The previous CA stays trusted until the next rotation drops it.
          Body: material.caPem + (previous?.caPem ?? ""),
          ContentType: "application/x-pem-file",
          Metadata: metadata,
        }),
      );
      if (put.VersionId === undefined) {
        throw new Error("S3 did not return a truststore object version ID.");
      }
      return {
        certificateArn,
        leafSha256: material.leafSha256,
        versionId: put.VersionId,
        ...(previous === undefined
          ? {}
          : {
              previousCertificateArn: previous.certificateArn,
              previousLeafSha256: previous.leafSha256,
            }),
      };
    } catch (error) {
      await this.deleteOwned(certificateArn, properties.EnvironmentName);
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

  /**
   * Deletes what the new current generation no longer needs: the generations the
   * previous deployment held that are neither the new current nor its previous.
   * This is what a rotation supersedes and what a rollback abandons.
   */
  private async retire(
    properties: EdgeCertificateProperties,
    old: EdgeCertificateProperties | undefined,
    current: Existing,
  ): Promise<void> {
    if (old === undefined || old.Generation === properties.Generation) {
      return;
    }
    const kept = new Set([
      current.certificateArn,
      ...(current.previousCertificateArn === undefined
        ? []
        : [current.previousCertificateArn]),
    ]);
    const held = await this.read(old, old.Generation);
    if (held === undefined) {
      return;
    }
    for (const arn of [held.certificateArn, held.previousCertificateArn]) {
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
      if (!(await this.ownsCertificate(certificateArn, environmentName))) {
        console.warn("Hemlig refused to delete a certificate it does not own");
        return;
      }
      await this.deps.acm.send(
        new DeleteCertificateCommand({ CertificateArn: certificateArn }),
      );
    } catch (error) {
      // Still attached to a distribution, or already gone: neither may block a
      // deploy. An unused imported certificate costs nothing.
      console.warn("Hemlig could not delete an edge certificate", {
        name: error instanceof Error ? error.name : typeof error,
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

  private async remove(
    raw: unknown,
    physicalId: string,
  ): Promise<{ PhysicalResourceId: string }> {
    // A failed Create can leave properties that never validated: nothing to do.
    try {
      const properties = parseProperties(raw);
      const found = await this.read(properties, properties.Generation);
      for (const arn of [found?.certificateArn, found?.previousCertificateArn]) {
        if (arn !== undefined) {
          await this.deleteOwned(arn, properties.EnvironmentName);
        }
      }
    } catch (error) {
      console.warn("Hemlig could not clean up the edge certificate", {
        name: error instanceof Error ? error.name : typeof error,
      });
    }
    return { PhysicalResourceId: physicalId };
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
