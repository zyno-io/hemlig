import { createHash, generateKeyPairSync } from "node:crypto";
import {
  ACMClient,
  DeleteCertificateCommand,
  ImportCertificateCommand,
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
 * Invariant: this CA is never added to TRUSTSTORE#ROOTS, and no identity root
 * is ever written here.
 */

const ACM_REGION = "us-east-1";
const VALIDITY_YEARS = 5;
const BACKDATE_MS = 5 * 60 * 1000;
const COMMON_NAME = "2.5.4.3";
const ORGANIZATION = "2.5.4.10";

export interface EdgeCertificateProperties {
  readonly Generation: string;
  readonly TruststoreBucket: string;
  readonly TruststoreKeyPrefix: string;
  readonly EnvironmentName: string;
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
  return {
    Generation: generation,
    TruststoreBucket: text("TruststoreBucket"),
    TruststoreKeyPrefix: prefix,
    EnvironmentName: environment,
  };
};

const caKey = (properties: EdgeCertificateProperties, generation: string) =>
  `${properties.TruststoreKeyPrefix}/${generation}-ca.pem`;
const bundleKey = (
  properties: EdgeCertificateProperties,
  generation: string,
) => `${properties.TruststoreKeyPrefix}/${generation}.pem`;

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
      san: {},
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

interface Previous {
  readonly caPem: string;
  readonly leafSha256: string;
}

const isNotFound = (error: unknown): boolean =>
  typeof error === "object" &&
  error !== null &&
  ["NotFound", "NoSuchKey", "NoSuchBucket", "ResourceNotFoundException"].includes(
    (error as { name?: string }).name ?? "",
  );

const certificateArnPattern =
  /^arn:aws[a-zA-Z-]*:acm:us-east-1:\d{12}:certificate\/[0-9a-f-]{36}$/;

export class EdgeCertificateProvisioner {
  public constructor(private readonly deps: EdgeCertificateDeps) {}

  public async handle(
    event: CloudFormationCustomResourceEvent,
  ): Promise<EdgeCertificateResult | { PhysicalResourceId: string }> {
    switch (event.RequestType) {
      case "Create":
        return this.issue(parseProperties(event.ResourceProperties), undefined);
      case "Update":
        return this.update(
          parseProperties(event.ResourceProperties),
          parseProperties(event.OldResourceProperties),
          event.PhysicalResourceId,
        );
      case "Delete":
        return this.remove(event.PhysicalResourceId);
    }
  }

  private async update(
    properties: EdgeCertificateProperties,
    old: EdgeCertificateProperties,
    physicalId: string,
  ): Promise<EdgeCertificateResult> {
    const sameLocation =
      old.Generation === properties.Generation &&
      old.TruststoreBucket === properties.TruststoreBucket &&
      old.TruststoreKeyPrefix === properties.TruststoreKeyPrefix &&
      old.EnvironmentName === properties.EnvironmentName;
    if (sameLocation && certificateArnPattern.test(physicalId)) {
      // Nothing that determines the certificate changed: report what exists.
      const existing = await this.existing(properties, physicalId);
      if (existing !== undefined) {
        return existing;
      }
    }
    return this.issue(
      properties,
      old.Generation === properties.Generation
        ? undefined
        : await this.previous(old),
      certificateArnPattern.test(physicalId) ? physicalId : undefined,
    );
  }

  private async existing(
    properties: EdgeCertificateProperties,
    certificateArn: string,
  ): Promise<EdgeCertificateResult | undefined> {
    const key = bundleKey(properties, properties.Generation);
    try {
      const head = await this.deps.s3.send(
        new HeadObjectCommand({ Bucket: properties.TruststoreBucket, Key: key }),
      );
      const leaf = head.Metadata?.["leaf-sha256"];
      if (head.VersionId === undefined || leaf === undefined) {
        return undefined;
      }
      return this.result(certificateArn, key, head.VersionId, leaf, head.Metadata?.["previous-leaf-sha256"]);
    } catch (error) {
      if (isNotFound(error)) {
        return undefined;
      }
      throw error;
    }
  }

  private async previous(
    old: EdgeCertificateProperties,
  ): Promise<Previous | undefined> {
    try {
      const [ca, head] = await Promise.all([
        this.deps.s3.send(
          new GetObjectCommand({
            Bucket: old.TruststoreBucket,
            Key: caKey(old, old.Generation),
          }),
        ),
        this.deps.s3.send(
          new HeadObjectCommand({
            Bucket: old.TruststoreBucket,
            Key: bundleKey(old, old.Generation),
          }),
        ),
      ]);
      const leaf = head.Metadata?.["leaf-sha256"];
      const caPem = await ca.Body?.transformToString();
      return leaf === undefined || caPem === undefined
        ? undefined
        : { caPem, leafSha256: leaf };
    } catch (error) {
      if (isNotFound(error)) {
        return undefined;
      }
      throw error;
    }
  }

  private async issue(
    properties: EdgeCertificateProperties,
    previous: Previous | undefined,
    reimportArn?: string,
  ): Promise<EdgeCertificateResult> {
    const material = await generateEdgeMaterial(
      properties.EnvironmentName,
      this.deps.now(),
    );
    // The truststore object goes first: a failure after this point leaves only
    // an unused object, never a certificate that nothing trusts.
    const own = caKey(properties, properties.Generation);
    const bundle = bundleKey(properties, properties.Generation);
    await this.deps.s3.send(
      new PutObjectCommand({
        Bucket: properties.TruststoreBucket,
        Key: own,
        Body: material.caPem,
        ContentType: "application/x-pem-file",
      }),
    );
    const bundlePut = await this.deps.s3.send(
      new PutObjectCommand({
        Bucket: properties.TruststoreBucket,
        Key: bundle,
        // The previous CA stays trusted until the next rotation drops it.
        Body: material.caPem + (previous?.caPem ?? ""),
        ContentType: "application/x-pem-file",
        Metadata: {
          "leaf-sha256": material.leafSha256,
          ...(previous === undefined
            ? {}
            : { "previous-leaf-sha256": previous.leafSha256 }),
        },
      }),
    );
    if (bundlePut.VersionId === undefined) {
      throw new Error("S3 did not return a truststore object version ID.");
    }
    const certificateArn = await this.importCertificate(
      properties,
      material,
      reimportArn,
    );
    return this.result(
      certificateArn,
      bundle,
      bundlePut.VersionId,
      material.leafSha256,
      previous?.leafSha256,
    );
  }

  private async importCertificate(
    properties: EdgeCertificateProperties,
    material: Material,
    reimportArn: string | undefined,
  ): Promise<string> {
    const common = {
      Certificate: Buffer.from(material.leafPem),
      PrivateKey: Buffer.from(material.leafKeyPem),
      CertificateChain: Buffer.from(material.caPem),
    };
    if (reimportArn !== undefined) {
      try {
        // Re-importing keeps the ARN, so the distribution never changes.
        await this.deps.acm.send(
          new ImportCertificateCommand({ ...common, CertificateArn: reimportArn }),
        );
        return reimportArn;
      } catch (error) {
        if (!isNotFound(error)) {
          throw error;
        }
      }
    }
    const response = await this.deps.acm.send(
      new ImportCertificateCommand({
        ...common,
        Tags: [
          { Key: "hemlig:environment", Value: properties.EnvironmentName },
          { Key: "hemlig:purpose", Value: "edge-origin-client" },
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

  private async remove(
    physicalId: string,
  ): Promise<{ PhysicalResourceId: string }> {
    // A failed Create reports a framework-generated ID, not an ARN.
    if (certificateArnPattern.test(physicalId)) {
      try {
        await this.deps.acm.send(
          new DeleteCertificateCommand({ CertificateArn: physicalId }),
        );
      } catch (error) {
        // Still attached to a distribution that is being deleted, or already
        // gone: neither should block stack deletion. An unused imported
        // certificate costs nothing.
        console.warn("Hemlig could not delete the edge certificate", {
          name: error instanceof Error ? error.name : typeof error,
        });
      }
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
