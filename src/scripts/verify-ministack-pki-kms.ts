import {
  createHash,
  createPublicKey,
  randomBytes,
  randomUUID,
  verify,
} from "node:crypto";
import {
  CreateKeyCommand,
  DescribeKeyCommand,
  GetPublicKeyCommand,
  SignCommand,
  type KMSClient,
} from "@aws-sdk/client-kms";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";
import { ApiError } from "../domain/errors";
import type { Actor } from "../domain/types";
import { mlDsaAvailable } from "../pki/algorithm-support";
import { verifySignature } from "../pki/asn1/algorithms";
import { parseCertificate } from "../pki/asn1/certificate";
import { parseCrl, verifyCrlSignature } from "../pki/asn1/crl";
import { parseRawCsr } from "../pki/asn1/csr";
import { canonicalSerialHex } from "../pki/asn1/der";
import { fromPem } from "../pki/asn1/pem";
import { CaService } from "../pki/ca-service";
import { CapacityService } from "../pki/capacity-service";
import { CertificateService } from "../pki/certificate-service";
import { CrlService } from "../pki/crl-service";
import { GrantService } from "../pki/grant-service";
import { IssuanceService } from "../pki/issuance-service";
import {
  parseKmsCaKeysEnv,
  type KmsCaKeysConfig,
} from "../pki/kms-keys-config";
import { mlDsaExternalMu, mlDsaRawPublicKey } from "../pki/ml-dsa-mu";
import { createSignerFor } from "../pki/signer-factory";
import type { PkiServiceDeps } from "../pki/service-types";
import type { CaRecord, KmsCaKeySpec } from "../pki/types";
import { DynamoCursorStore } from "../repositories/cursor-store";
import { DynamoRepository } from "../repositories/dynamo";
import { ObjectStore } from "../repositories/object-store";
import { PkiRepository } from "../repositories/pki";
import { CursorService } from "../services/cursor";
import { makeLeafCsr } from "./pki-fixtures";
import type { PkiLifecycleOptions } from "./verify-ministack-pki-lifecycle";

/**
 * KMS custody for CA keys (P8) against MiniStack. Each key family is first probed with raw SDK calls only (CreateKey,
 * GetPublicKey, Sign, a `node:crypto` verify), so a Hemlig bug can never look like missing emulator support. EC must
 * be supported on the pinned image or the run fails; ML-DSA prints a notice and skips when unsupported. The EC leg
 * then runs through the real services, where the binding checks, `createSignerFor` and the signer's local verify are
 * hard failures: an EXTERNAL_INTERMEDIATE CSR, a WRAPPED ROOT with a KMS INTERMEDIATE, a leaf, its revocation, the
 * CRL, then CA revoke and destroy-key.
 */
const check = (condition: boolean, message: string): void => {
  if (!condition) {
    throw new Error(`PKI KMS verification failed: ${message}`);
  }
};

const notice = (message: string): void => {
  process.stdout.write(
    process.env.GITHUB_ACTIONS === undefined
      ? `PKI notice: ${message}\n`
      : `::warning::${message}\n`,
  );
};

export interface KmsProbeResult {
  readonly spec: KmsCaKeySpec;
  readonly supported: boolean;
  /** Why the family is unsupported (the stage and the error name). */
  readonly reason?: string;
}

const failure = (stage: string, error: unknown): string => {
  const name = error instanceof Error ? error.name : "Error";
  const message = error instanceof Error ? error.message : String(error);
  const status =
    error instanceof ApiError ? ` ${error.statusCode} ${error.code}` : "";
  return `${stage}: ${name}${status} ${message}`.slice(0, 200);
};

/** The key ARN prefix (`arn:...:key/`) and the key ID of an ARN. */
const splitArn = (arn: string): { prefix: string; keyId: string } => {
  const at = arn.lastIndexOf("key/");
  check(at > 0, `unexpected key ARN ${arn}`);
  return { prefix: arn.slice(0, at + 4), keyId: arn.slice(at + 4) };
};

const createKey = async (
  kms: KMSClient,
  spec: KmsCaKeySpec,
): Promise<string> => {
  const out = await kms.send(
    new CreateKeyCommand({
      KeySpec: spec,
      KeyUsage: "SIGN_VERIFY",
      Description: `Hemlig MiniStack ${spec}`,
    }),
  );
  const arn = out.KeyMetadata?.Arn;
  check(arn !== undefined, `CreateKey(${spec}) returned no ARN`);
  return arn as string;
};

const declare = (
  arn: string,
  entries: { name: string; arn: string; spec: KmsCaKeySpec; use: string }[],
): KmsCaKeysConfig =>
  parseKmsCaKeysEnv(
    splitArn(arn).prefix,
    entries
      .map(
        (entry) =>
          `${entry.name}=${splitArn(entry.arn).keyId}:${entry.spec}:${entry.use}:stack`,
      )
      .join(","),
  );

/**
 * Probes one key family with raw SDK calls only: CreateKey, GetPublicKey, a Sign over a digest (or the external mu for
 * ML-DSA) and a `node:crypto` verify of the result. It never touches Hemlig code, so a Hemlig bug cannot show up as
 * "unsupported". Never throws.
 */
export const probeKmsFamily = async (
  kms: KMSClient,
  spec: KmsCaKeySpec,
): Promise<KmsProbeResult> => {
  const pq = spec.startsWith("ML_DSA_");
  if (pq && !mlDsaAvailable()) {
    return {
      spec,
      supported: false,
      reason: "this Node build has no ML-DSA",
    };
  }
  let stage = "CreateKey";
  try {
    const arn = await createKey(kms, spec);
    stage = "GetPublicKey";
    const spki = (await kms.send(new GetPublicKeyCommand({ KeyId: arn })))
      .PublicKey;
    check(spki !== undefined, "GetPublicKey returned no public key");
    const publicKey = createPublicKey({
      key: Buffer.from(spki as Uint8Array),
      format: "der",
      type: "spki",
    });
    const message = randomBytes(300);
    stage = "Sign";
    if (pq) {
      const mu = mlDsaExternalMu(
        mlDsaRawPublicKey(Buffer.from(spki as Uint8Array)),
        message,
      );
      const out = await kms.send(
        new SignCommand({
          KeyId: arn,
          Message: mu,
          MessageType: "EXTERNAL_MU",
          SigningAlgorithm: "ML_DSA_SHAKE_256",
        }),
      );
      stage = "verify";
      check(
        out.Signature !== undefined &&
          verify(null, message, publicKey, Buffer.from(out.Signature)),
        "the external-mu signature does not verify",
      );
    } else {
      const out = await kms.send(
        new SignCommand({
          KeyId: arn,
          Message: createHash("sha256").update(message).digest(),
          MessageType: "DIGEST",
          SigningAlgorithm: "ECDSA_SHA_256",
        }),
      );
      stage = "verify";
      check(
        out.Signature !== undefined &&
          verify(
            "sha256",
            message,
            { key: publicKey, dsaEncoding: "der" },
            Buffer.from(out.Signature),
          ),
        "the digest signature does not verify",
      );
    }
    return { spec, supported: true };
  } catch (error) {
    return { spec, supported: false, reason: failure(stage, error) };
  }
};

const day = 86_400_000;

export const verifyPkiKmsOnMiniStack = async (
  options: PkiLifecycleOptions,
): Promise<void> => {
  const ec = await probeKmsFamily(options.kms, "ECC_NIST_P256");
  const pq = await probeKmsFamily(options.kms, "ML_DSA_65");
  for (const [label, probe] of [
    ["EC", ec],
    ["ML-DSA", pq],
  ] as const) {
    process.stdout.write(
      probe.supported
        ? `PKI KMS probe: ${label} supported (${probe.spec}).\n`
        : `PKI KMS probe: ${label} unsupported (${probe.spec}): ${probe.reason}\n`,
    );
  }
  // The MiniStack image is pinned and supports EC. An unsupported EC probe is a regression, or an image bump that
  // needs attention, so it fails CI. Only ML-DSA is notice-and-skip.
  check(
    ec.supported,
    `the EC probe failed on the pinned MiniStack image (${ec.reason})`,
  );
  if (!pq.supported) {
    notice(
      "KMS custody (ML-DSA) skipped: MiniStack has no asymmetric ML-DSA; covered by unit tests, the OpenSSL mu check and Gate PKI-KMS.",
    );
  }
  await ecLeg(options);
  process.stdout.write(
    `PKI KMS custody: EC leg passed, ML-DSA ${pq.supported ? "supported (probe only)" : "unsupported (skipped)"}.\n`,
  );
};

const ecLeg = async (options: PkiLifecycleOptions): Promise<void> => {
  const { table } = options;
  const doc = DynamoDBDocumentClient.from(options.dynamo, {
    marshallOptions: { removeUndefinedValues: true },
  });
  const suffix = randomBytes(4).toString("hex");
  const environment = `ministack-kms-${suffix}`;
  const admin: Actor = { type: "human", id: `kms-admin-${suffix}` };
  const idem = (): string => `idem-${randomUUID()}`;
  const done = (name: string): void => {
    process.stdout.write(`PKI KMS ok: ${name}\n`);
  };

  // Two declared keys: one for the INTERMEDIATE and one for the EXTERNAL_INTERMEDIATE. Any failure from here on,
  // including the binding checks and the signer's local verify, is a hard failure.
  const probeArn = await createKey(options.kms, "ECC_NIST_P256");
  const secondArn = await createKey(options.kms, "ECC_NIST_P256");
  const kmsCaKeys = declare(probeArn, [
    { name: "ms-int", arn: probeArn, spec: "ECC_NIST_P256", use: "leaves" },
    { name: "ms-ext", arn: secondArn, spec: "ECC_NIST_P256", use: "leaves" },
  ]);
  const config = { ...options.config, pkiKmsCaKeys: kmsCaKeys };

  await doc.send(
    new PutCommand({
      TableName: table,
      Item: {
        pk: "SYSTEM#ENVIRONMENTS",
        sk: `ENVIRONMENT#${environment}`,
        name: environment,
        createdAt: new Date().toISOString(),
        createdBy: { type: "system", id: "ministack-verify" },
      },
    }),
  );

  const pki = new PkiRepository(doc, {
    tableName: table,
    directoryIndex: config.pkiDirectoryIndex,
    sleep: async () => undefined,
  });
  const deps: PkiServiceDeps = {
    pki,
    repository: new DynamoRepository(doc, config),
    objects: new ObjectStore(options.s3),
    signerFor: createSignerFor({
      kms: options.kms,
      applicationKeyArn: options.keyArn,
      kmsCaKeys,
    }),
    kms: options.kms,
    cursors: new CursorService(
      new DynamoCursorStore(doc, table, "PKI_CURSOR#"),
    ),
    config,
    now: () => new Date(),
    emit: () => undefined,
  };
  const crls = new CrlService(deps, async () => undefined);
  const capacity = new CapacityService(pki);
  const cas = new CaService(deps, crls);
  const grants = new GrantService(deps);
  const issuance = new IssuanceService(deps, capacity);
  const certificates = new CertificateService(deps, crls);

  const reload = async (caId: string): Promise<CaRecord> => {
    const ca = await pki.getCa(caId);
    check(ca !== undefined, `CA ${caId} is missing`);
    return ca as CaRecord;
  };
  const expectApi = async (
    work: () => Promise<unknown>,
    expected: { status: number; code: string; reason?: string },
    label: string,
  ): Promise<void> => {
    try {
      await work();
    } catch (error) {
      check(
        error instanceof ApiError &&
          error.statusCode === expected.status &&
          error.code === expected.code &&
          (expected.reason === undefined ||
            error.details?.reason === expected.reason),
        `${label} threw ${
          error instanceof ApiError
            ? `${error.statusCode} ${error.code} ${error.details?.reason}`
            : String(error)
        }`,
      );
      return;
    }
    throw new Error(`PKI KMS verification failed: ${label} did not throw`);
  };
  const subject = (commonName: string) => ({
    organization: "Ministack KMS",
    commonName: `${commonName} ${suffix}`,
  });

  // ---- 1. EXTERNAL_INTERMEDIATE: the CSR is signed in KMS ---------------------------------------
  const external = await cas.create(admin, idem(), {
    environment,
    name: `kms-ext-${suffix}`,
    kind: "EXTERNAL_INTERMEDIATE",
    keyAlgorithm: "ECDSA_P256",
    subject: subject("KMS External"),
    custody: "KMS",
    kmsKeyName: "ms-ext",
  });
  {
    const record = await reload(external.body.caId as string);
    check(
      record.status === "PENDING_CERTIFICATE" &&
        record.key.custody === "KMS" &&
        record.key.wrapped === undefined &&
        record.key.kms?.keyArn === secondArn,
      "the EXTERNAL_INTERMEDIATE is pending with its key bound in KMS",
    );
    const csr = parseRawCsr(
      fromPem(record.csrPem ?? "", "CERTIFICATE REQUEST"),
    );
    check(
      verifySignature(
        csr.spkiDer,
        csr.signatureAlgorithm,
        csr.infoDer,
        csr.signature,
      ),
      "the CSR signed through KMS verifies under the KMS public key",
    );
    const claim = await pki.getKmsKeyClaim(splitArn(secondArn).keyId);
    check(
      claim?.caId === record.caId,
      "the key claim names the EXTERNAL_INTERMEDIATE",
    );
    done("an EXTERNAL_INTERMEDIATE CSR is signed in KMS");
  }

  // ---- 2. A WRAPPED ROOT with a KMS INTERMEDIATE ------------------------------------------------
  const root = await reload(
    (
      await cas.create(admin, idem(), {
        environment,
        name: `kms-root-${suffix}`,
        kind: "ROOT",
        keyAlgorithm: "ECDSA_P384",
        subject: subject("KMS Test Root"),
        requestedConstraints: {
          nameConstraints: { permitted: { dns: ["example.com"] } },
        },
      })
    ).body.caId as string,
  );
  const childBody = {
    environment,
    name: `kms-int-${suffix}`,
    kind: "INTERMEDIATE",
    parentCaId: root.caId,
    keyAlgorithm: "ECDSA_P256",
    subject: subject("KMS Issuing"),
    custody: "KMS",
    kmsKeyName: "ms-int",
  };
  const child = await reload(
    (await cas.create(admin, idem(), childBody)).body.caId as string,
  );
  {
    check(
      child.status === "ACTIVE" &&
        child.key.custody === "KMS" &&
        child.key.wrapped === undefined &&
        child.key.kms?.keyArn === probeArn,
      "the KMS INTERMEDIATE is ACTIVE with its key bound in KMS",
    );
    const cert = parseCertificate(
      fromPem(child.certificatePem ?? "", "CERTIFICATE"),
    );
    const rootCert = parseCertificate(
      fromPem(root.certificatePem ?? "", "CERTIFICATE"),
    );
    check(
      cert.spkiDer.equals(
        Buffer.from(child.key.kms?.publicKey ?? "", "base64"),
      ),
      "the certificate carries the KMS public key",
    );
    check(
      verifySignature(
        rootCert.spkiDer,
        cert.signatureAlgorithm,
        cert.tbsDer,
        cert.signature,
      ),
      "the WRAPPED root's signature over the KMS intermediate verifies",
    );
    const download = await crls.download(child.caId);
    check(download.kind === "bytes", "the intermediate's CRL downloads");
    const crl = parseCrl((download as { der: Buffer }).der);
    check(
      verifyCrlSignature(crl, cert.spkiDer) && crl.entries.length === 0,
      "CRL #1, signed through KMS, verifies under the KMS public key",
    );
    await expectApi(
      () =>
        cas.create(admin, idem(), {
          ...childBody,
          name: `kms-dup-${suffix}`,
          subject: subject("KMS Dup"),
        }),
      { status: 409, code: "conflict", reason: "kms_key_in_use" },
      "binding the same key to a second CA",
    );
    await expectApi(
      () =>
        cas.create(admin, idem(), {
          ...childBody,
          name: `kms-bad-${suffix}`,
          subject: subject("KMS Bad"),
          kmsKeyName: "not-declared",
        }),
      { status: 400, code: "bad_request", reason: "kms_key_not_configured" },
      "binding an undeclared key",
    );
    done(
      "a KMS INTERMEDIATE is created under a WRAPPED ROOT; the key binds once",
    );
  }

  // ---- 3. A leaf, its revocation and the CRL ----------------------------------------------------
  const consumerId = `cons-kms-${suffix}`;
  const fingerprint = randomBytes(32).toString("hex");
  const now = new Date();
  await doc.send(
    new PutCommand({
      TableName: table,
      Item: {
        pk: `CONSUMER#${consumerId}`,
        sk: "PROFILE",
        consumerId,
        environment,
        subjectUri: `spiffe://hemlig/${consumerId}`,
        status: "ACTIVE",
        createdAt: now.toISOString(),
        createdBy: { type: "system", id: "ministack-verify" },
      },
    }),
  );
  await doc.send(
    new PutCommand({
      TableName: table,
      Item: {
        pk: `IDENTITY#${fingerprint}`,
        sk: "PROFILE",
        fingerprint,
        consumerId,
        environment,
        kind: "api",
        status: "ACTIVE",
        notBefore: new Date(now.getTime() - 3_600_000).toISOString(),
        notAfter: new Date(now.getTime() + day).toISOString(),
      },
    }),
  );
  await grants.create(admin, idem(), consumerId, {
    name: "web",
    caId: child.caId,
    names: { dns: { allow: ["*.example.com"] }, maxSans: 10 },
    keyUsages: ["digitalSignature", "keyEncipherment"],
    extendedKeyUsages: { allow: ["serverAuth"], default: ["serverAuth"] },
    lifetime: { defaultSeconds: 3600, maxSeconds: 86_400, minSeconds: 600 },
  });
  const leaf = await issuance.issueForConsumer({
    actor: { type: "consumer", id: fingerprint, consumerId, environment },
    consumerId,
    environment,
    grantName: "web",
    idempotencyKey: idem(),
    body: {
      certificateSigningRequestPem: makeLeafCsr({
        commonName: "kms.example.com",
        dns: ["kms.example.com"],
      }).pem,
    },
  });
  const childCert = parseCertificate(
    fromPem(child.certificatePem ?? "", "CERTIFICATE"),
  );
  {
    check(leaf.status === 201, "a consumer grant on the KMS CA issues a leaf");
    const leafCert = parseCertificate(
      fromPem(leaf.body.certificatePem as string, "CERTIFICATE"),
    );
    check(
      verifySignature(
        childCert.spkiDer,
        leafCert.signatureAlgorithm,
        leafCert.tbsDer,
        leafCert.signature,
      ),
      "the leaf signed through KMS verifies under the KMS intermediate",
    );
    const serial = canonicalSerialHex(leafCert.serialHex);
    await certificates.revoke(admin, idem(), child.caId, serial, {
      reason: "keyCompromise",
    });
    const download = await crls.download(child.caId);
    check(download.kind === "bytes", "the CRL downloads after the revocation");
    const crl = parseCrl((download as { der: Buffer }).der);
    check(
      verifyCrlSignature(crl, childCert.spkiDer) &&
        crl.entries.some(
          (entry) => canonicalSerialHex(entry.serialHex) === serial,
        ),
      "the republished CRL, signed through KMS, lists the revoked leaf and verifies",
    );
    done("a leaf and a CRL are signed in KMS");
  }

  // ---- 4. Revoke and destroy-key: logical only --------------------------------------------------
  {
    const revoked = await cas.revoke(admin, idem(), child.caId, {
      reason: "cessationOfOperation",
    });
    check(revoked.body.changed === true, "the KMS CA revokes");
    const after = await reload(child.caId);
    check(
      after.status === "REVOKED" && after.key.state === "DISABLED",
      "the revoked KMS CA's key is DISABLED",
    );
    const destroyed = await cas.destroyKey(admin, idem(), child.caId);
    const warnings = (
      (destroyed.body.warnings as { code: string }[] | undefined) ?? []
    ).map((warning) => warning.code);
    check(
      warnings.includes("kms_key_release_manual"),
      `destroy-key warns kms_key_release_manual (got ${warnings.join(",")})`,
    );
    check(
      (await reload(child.caId)).key.state === "DESTROYED",
      "destroy-key releases the KMS CA's key",
    );
    // Hemlig never touches the KMS key's own lifecycle: releasing is logical, so the key is still Enabled.
    const state = (
      await options.kms.send(new DescribeKeyCommand({ KeyId: probeArn }))
    ).KeyMetadata?.KeyState;
    check(
      state === "Enabled",
      `the released KMS key is still Enabled (${state})`,
    );
    done(
      "revoke and destroy-key release the key logically; the KMS key is untouched",
    );
  }
};
