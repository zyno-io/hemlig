import {
  DecryptCommand,
  GenerateDataKeyCommand,
  type KMSClient,
} from "@aws-sdk/client-kms";
import { createPrivateKey, createPublicKey, X509Certificate } from "node:crypto";
import { csrPem, leafKey, makeCsrDer, type LeafKey } from "../pki/__fixtures__/testkit";
import forge from "node-forge";
import type { AppConfig } from "../aws/config";
import type { IssuerRecord } from "../domain/types";
import type { DynamoRepository } from "../repositories/dynamo";
import { IssuerService } from "./issuer";

const config: AppConfig = {
  region: "us-east-1",
  environmentName: "test",
  controlTableName: "control",
  workflowDueIndex: "workflow-due",
  retentionDueIndex: "retention-due",
  catalogPathIndex: "catalog-path",
  consumerDirectoryIndex: "consumer-directory",
  consumerIdentityIndex: "consumer-identity",
  secretRevisionIndex: "secret-revision",
  revisionBucketName: "revisions",
  truststoreBucketName: "truststores",
  truststoreKeyPrefix: "truststores",
  payloadKmsKeyArn: "arn:aws:kms:us-east-1:111122223333:key/test",
  auditBucketName: "audit",
  auditPrefix: "audit",
  deliveryApiCustomDomainName: "api.example.test",
  deliveryApiHostname: "api.example.test",
  iotEndpoint: "iot.example.test",
  iotNotificationPolicyName: "test-agent-notifications",
  iotNotificationTopicPrefix: "hemlig/test/consumers",
  adminJwtIssuer: "https://issuer.example.test",
  adminJwtAudience: "hemlig",
  adminActorSubjectClaim: "sub",
  maxPayloadBytes: 768000,
};

describe("Hemlig issuer", () => {
  it("creates one KMS-wrapped root and issues a CSR-backed client leaf", async () => {
    let issuer: IssuerRecord | undefined;
    const repository = {
      getIssuer: jest.fn(async () => issuer),
      createIssuer: jest.fn(async (created: IssuerRecord) => {
        issuer = created;
        return created;
      }),
      ensureIssuerTruststoreRoot: jest.fn(async () => undefined),
    } as unknown as DynamoRepository;
    const dataKey = Buffer.alloc(32, 9);
    const kms = {
      send: jest.fn(async (command: unknown) => {
        if (command instanceof GenerateDataKeyCommand) {
          return {
            Plaintext: dataKey,
            CiphertextBlob: Buffer.from("wrapped-data-key"),
          };
        }
        if (command instanceof DecryptCommand) {
          return { Plaintext: dataKey };
        }
        throw new Error("Unexpected KMS command");
      }),
    } as unknown as KMSClient;
    const service = new IssuerService(repository, kms, config);
    const csrPem = createCsr();

    const rootFingerprint = await service.issuerFingerprint();
    const issued = await service.issueApiIdentity("prod-east", "prod", csrPem);

    expect(issued.rootFingerprint).toBe(rootFingerprint);
    expect(issued.apiIdentity.certificatePem).toContain("BEGIN CERTIFICATE");
    expect(
      service.certificateRequestMatchesCertificate(
        csrPem,
        issued.apiIdentity.certificatePem,
      ),
    ).toBe(true);
    expect(
      service.certificateRequestMatchesCertificate(
        createCsr(),
        issued.apiIdentity.certificatePem,
      ),
    ).toBe(false);
    const root = new X509Certificate(issuer?.rootCertificatePem as string);
    const leaf = new X509Certificate(
      issued.apiIdentity.certificatePem as string,
    );
    const forgeRoot = forge.pki.certificateFromPem(
      issuer?.rootCertificatePem as string,
    );
    const forgeLeaf = forge.pki.certificateFromPem(
      issued.apiIdentity.certificatePem as string,
    );
    expect(leaf.checkIssued(root)).toBe(true);
    expect(leaf.verify(root.publicKey)).toBe(true);
    expect(leaf.keyUsage).toContain("1.3.6.1.5.5.7.3.2");
    expect(leaf.subjectAltName).toContain(
      "URI:spiffe://hemlig/consumer/prod-east",
    );
    expect(
      Number.parseInt(forgeRoot.serialNumber.slice(0, 2), 16),
    ).toBeLessThan(128);
    expect(
      Number.parseInt(forgeLeaf.serialNumber.slice(0, 2), 16),
    ).toBeLessThan(128);
    expect(kms.send).toHaveBeenCalledTimes(2);
    const generate = (kms.send as jest.Mock).mock
      .calls[0]?.[0] as GenerateDataKeyCommand;
    const decrypt = (kms.send as jest.Mock).mock
      .calls[1]?.[0] as DecryptCommand;
    expect(generate.input.EncryptionContext).toEqual({
      service: "hemlig",
      purpose: "issuer-ca",
    });
    expect(decrypt.input.EncryptionContext).toEqual({
      service: "hemlig",
      purpose: "issuer-ca",
    });
    expect(repository.createIssuer).toHaveBeenCalledTimes(1);
  });

  it("rejects a non-CSR request before calling KMS", () => {
    const service = new IssuerService(
      {} as DynamoRepository,
      {} as KMSClient,
      config,
    );
    expect(() => service.certificateRequestFingerprint("not a CSR")).toThrow(
      "apiCertificateSigningRequestPem",
    );
  });
});

describe("Hemlig issuer CSR pins", () => {
  const service = new IssuerService({} as DynamoRepository, {} as KMSClient, config);
  const fingerprint = (pem: string): string => service.certificateRequestFingerprint(pem);

  it("accepts RSA keys from 2048 bits up", () => {
    expect(fingerprint(createCsr())).toMatch(/^[0-9a-f]{64}$/);
  });

  it.each([
    ["ECDSA P-256", { type: "ec", curve: "prime256v1" }],
    ["ECDSA P-384", { type: "ec", curve: "secp384r1" }],
    ["Ed25519", { type: "ed25519" }],
  ] as const)("refuses a %s CSR: identities are RSA only", (_name, spec) => {
    expect(() => fingerprint(csrPem(makeCsrDer({ key: leafKey(spec) })))).toThrow(
      "valid signed RSA CSR",
    );
  });

  it.each([44, 65, 87] as const)("refuses an ML-DSA-%i CSR", (level) => {
    expect(() =>
      fingerprint(csrPem(makeCsrDer({ key: leafKey({ type: "ml-dsa", level }) }))),
    ).toThrow("valid signed RSA CSR");
  });

  it("refuses an RSA key under 2048 bits", () => {
    expect(() =>
      fingerprint(csrPem(makeCsrDer({ key: leafKey({ type: "rsa", bits: 1024 }) }))),
    ).toThrow("valid signed RSA CSR");
  });

  it("refuses an RSA key over 8192 bits", () => {
    expect(() => fingerprint(csrPem(makeCsrDer({ key: oversizedRsaKey() })))).toThrow(
      "valid signed RSA CSR",
    );
  });
});

const modInverse = (value: bigint, modulus: bigint): bigint => {
  let [oldR, r] = [value % modulus, modulus];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  return ((oldS % modulus) + modulus) % modulus;
};

/**
 * A working RSA key of about 8676 bits built from two Mersenne primes
 * (2^4253-1 and 2^4423-1), because generating a random key this large takes
 * minutes. It is valid for signing, which is all the CSR check needs.
 */
const oversizedRsaKey = (): LeafKey => {
  const p = 2n ** 4253n - 1n;
  const q = 2n ** 4423n - 1n;
  const n = p * q;
  const e = 65537n;
  const d = modInverse(e, (p - 1n) * (q - 1n));
  const b64 = (value: bigint): string =>
    Buffer.from(value.toString(16).padStart(Math.ceil(value.toString(16).length / 2) * 2, "0"), "hex").toString("base64url");
  const privateKey = createPrivateKey({
    key: {
      kty: "RSA",
      n: b64(n),
      e: b64(e),
      d: b64(d),
      p: b64(p),
      q: b64(q),
      dp: b64(d % (p - 1n)),
      dq: b64(d % (q - 1n)),
      qi: b64(modInverse(q, p)),
    },
    format: "jwk",
  });
  return {
    spec: { type: "rsa", bits: n.toString(2).length },
    privateKey,
    spkiDer: createPublicKey(privateKey).export({ type: "spki", format: "der" }),
  };
};

const createCsr = (): string => {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: "commonName", value: "prod-east" }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
};
