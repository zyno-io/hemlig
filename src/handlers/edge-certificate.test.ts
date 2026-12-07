import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {
  DeleteCertificateCommand,
  GetCertificateCommand,
  ImportCertificateCommand,
  ListTagsForCertificateCommand,
  type ACMClient,
} from "@aws-sdk/client-acm";
import {
  GetDomainNameCommand,
  type ApiGatewayV2Client,
} from "@aws-sdk/client-apigatewayv2";
import {
  HeadObjectCommand,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import type { CloudFormationCustomResourceEvent } from "aws-lambda";
import {
  EdgeCertificateProvisioner,
  ORIGIN_IDLE_ID,
  ORIGIN_READY_ID,
  ORIGIN_READY_TYPE,
  caCommonNameFor,
  generateEdgeMaterial,
  type EdgeCertificateProperties,
} from "./edge-certificate";

const ORIGIN = "admin-origin.test.example.com";
const arnOf = (n: number): string =>
  `arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-${String(n).padStart(12, "0")}`;
const idOf = (arn: string): string => arn.slice(arn.lastIndexOf("/") + 1);

interface StoredVersion {
  body: string;
  metadata: Record<string, string>;
  versionId: string;
}

interface StoredCertificate {
  certificate: string;
  chain: string;
  key: string;
  tags: Record<string, string>;
}

/** API Gateway refuses a truststore holding two certificates with one subject. */
const subjectsIn = (pem: string): string[] =>
  (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map(
    (certificate) => new X509Certificate(certificate).subject,
  );
const hasUniqueSubjects = (pem: string): boolean =>
  new Set(subjectsIn(pem)).size === subjectsIn(pem).length;

const named = (name: string): Error => Object.assign(new Error(name), { name });

const harness = () => {
  // A versioned bucket: every version stays readable, as the origin domain's
  // pinned truststore version requires.
  const versions = new Map<string, StoredVersion[]>();
  const certs = new Map<string, StoredCertificate>();
  const imports: StoredCertificate[] = [];
  const deletes: string[] = [];
  const commands: string[] = [];
  const inUse = new Set<string>();
  let counter = 0;
  let version = 0;
  let failPut = false;
  const failing = { import: false, get: false, head: false };
  const sleeps: number[] = [];
  let releaseAfterSleeps: number | undefined;
  const s3 = {
    send: jest.fn(async (command: unknown) => {
      commands.push((command as object).constructor.name);
      if (command instanceof PutObjectCommand) {
        if (failPut) {
          throw named("InternalError");
        }
        const input = command.input;
        // The origin domain's own rule, applied to every bundle ever written.
        if (!hasUniqueSubjects(String(input.Body))) {
          throw new Error("Truststore has more than 1 certificate with same subject name.");
        }
        version += 1;
        const key = `${input.Bucket}/${input.Key}`;
        versions.set(key, [
          ...(versions.get(key) ?? []),
          {
            body: String(input.Body),
            metadata: input.Metadata ?? {},
            versionId: `v${version}`,
          },
        ]);
        return { VersionId: `v${version}` };
      }
      if (command instanceof HeadObjectCommand) {
        if (failing.head) {
          throw Object.assign(named("InternalError"), { $metadata: { httpStatusCode: 500 } });
        }
        const latest = versions.get(`${command.input.Bucket}/${command.input.Key}`)?.at(-1);
        if (latest === undefined) {
          // Under the real IAM policy (no s3:ListBucket) a missing key answers 403, which
          // the SDK surfaces as the name "Unknown".
          throw Object.assign(new Error("Forbidden"), { name: "Unknown", $metadata: { httpStatusCode: 403 } });
        }
        return { VersionId: latest.versionId, Metadata: latest.metadata };
      }
      throw new Error("unexpected S3 command");
    }),
  } as unknown as S3Client;
  const acm = {
    send: jest.fn(async (command: unknown) => {
      commands.push((command as object).constructor.name);
      if (command instanceof ImportCertificateCommand) {
        if (failing.import) {
          throw named("ThrottlingException");
        }
        const input = command.input;
        if (input.CertificateArn !== undefined) {
          throw new Error("a rotation must import a new certificate");
        }
        counter += 1;
        const arn = arnOf(counter);
        const stored = {
          certificate: Buffer.from(input.Certificate as Uint8Array).toString(),
          chain: Buffer.from(input.CertificateChain as Uint8Array).toString(),
          key: Buffer.from(input.PrivateKey as Uint8Array).toString(),
          tags: Object.fromEntries(
            (input.Tags ?? []).map((tag) => [tag.Key, tag.Value]),
          ) as Record<string, string>,
        };
        certs.set(arn, stored);
        imports.push(stored);
        return { CertificateArn: arn };
      }
      if (command instanceof GetCertificateCommand) {
        if (failing.get) {
          throw named("ThrottlingException");
        }
        const stored = certs.get(command.input.CertificateArn as string);
        if (stored === undefined) {
          throw named("ResourceNotFoundException");
        }
        return { Certificate: stored.certificate, CertificateChain: stored.chain };
      }
      if (command instanceof ListTagsForCertificateCommand) {
        const stored = certs.get(command.input.CertificateArn as string);
        if (stored === undefined) {
          throw named("ResourceNotFoundException");
        }
        return {
          Tags: Object.entries(stored.tags).map(([Key, Value]) => ({ Key, Value })),
        };
      }
      if (command instanceof DeleteCertificateCommand) {
        const arn = command.input.CertificateArn as string;
        deletes.push(arn);
        if (inUse.has(arn)) {
          throw named("ResourceInUseException");
        }
        if (!certs.delete(arn)) {
          throw named("ResourceNotFoundException");
        }
        return {};
      }
      throw new Error("unexpected ACM command");
    }),
  } as unknown as ACMClient;
  const provisioner = new EdgeCertificateProvisioner({
    acm,
    s3,
    apigw: { send: jest.fn() } as unknown as ApiGatewayV2Client,
    now: () => new Date("2026-12-06T00:00:00Z"),
    sleep: async (milliseconds) => {
      sleeps.push(milliseconds);
      if (sleeps.length === releaseAfterSleeps) {
        inUse.clear();
      }
    },
  });
  const bundle = (key: string, versionId?: string): StoredVersion | undefined => {
    const all = versions.get(`truststore-bucket/${key}`) ?? [];
    return versionId === undefined
      ? all.at(-1)
      : all.find((candidate) => candidate.versionId === versionId);
  };
  return {
    versions,
    certs,
    imports,
    deletes,
    commands,
    inUse,
    s3,
    acm,
    provisioner,
    bundle,
    failBundle: () => {
      failPut = true;
    },
    healBundle: () => {
      failPut = false;
    },
    failing,
    sleeps,
    releaseInUseAfter: (count: number) => {
      releaseAfterSleeps = count;
    },
  };
};

type Harness = ReturnType<typeof harness>;

const properties = (generation = "1"): EdgeCertificateProperties => ({
  Generation: generation,
  TruststoreBucket: "truststore-bucket",
  TruststoreKeyPrefix: "edge",
  EnvironmentName: "test",
  OriginFqdn: ORIGIN,
});

const create = (p = properties()): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Create",
    ResourceType: "Custom::HemligEdgeCertificate",
    ResourceProperties: { ServiceToken: "x", ...p },
  }) as unknown as CloudFormationCustomResourceEvent;

const update = (
  next: EdgeCertificateProperties,
  old: EdgeCertificateProperties,
  physicalId: string,
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Update",
    ResourceType: "Custom::HemligEdgeCertificate",
    PhysicalResourceId: physicalId,
    ResourceProperties: { ServiceToken: "x", ...next },
    OldResourceProperties: { ServiceToken: "x", ...old },
  }) as unknown as CloudFormationCustomResourceEvent;

const remove = (
  physicalId: string,
  p: EdgeCertificateProperties = properties(),
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Delete",
    ResourceType: "Custom::HemligEdgeCertificate",
    PhysicalResourceId: physicalId,
    ResourceProperties: { ServiceToken: "x", ...p },
  }) as unknown as CloudFormationCustomResourceEvent;

const READER_TYPE = "Custom::HemligEdgeTruststore";
const READER_ID = "hemlig-edge-truststore";
const readerEvent = (
  requestType: "Create" | "Update" | "Delete",
  certificateArn: string,
  extra: Record<string, unknown> = {},
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: requestType,
    ResourceType: READER_TYPE,
    ...(requestType === "Create" ? {} : { PhysicalResourceId: READER_ID }),
    ResourceProperties: {
      ServiceToken: "x",
      CertificateArn: certificateArn,
      TruststoreBucket: "truststore-bucket",
      TruststoreKeyPrefix: "edge",
      ...extra,
    },
  }) as unknown as CloudFormationCustomResourceEvent;

const sha256 = (pem: string): string =>
  createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");

type Handled = Awaited<ReturnType<EdgeCertificateProvisioner["handle"]>>;
const dataOf = (result: Handled): Record<string, string> =>
  (result as { Data: Record<string, string> }).Data;

const certificatesIn = (pem: string): string[] =>
  pem
    .split(/(?<=-----END CERTIFICATE-----\n)/)
    .filter((part) => part.trim() !== "");

describe("generateEdgeMaterial", () => {
  it("signs a clientAuth P-256 leaf with a one-shot CA", async () => {
    const material = await generateEdgeMaterial("test", ORIGIN, new Date());
    const ca = new X509Certificate(material.caPem);
    const leaf = new X509Certificate(material.leafPem);
    expect(ca.ca).toBe(true);
    expect(leaf.ca).toBe(false);
    expect(leaf.checkIssued(ca)).toBe(true);
    expect(leaf.verify(ca.publicKey)).toBe(true);
    expect(leaf.publicKey.asymmetricKeyType).toBe("ec");
    expect(leaf.publicKey.asymmetricKeyDetails?.namedCurve).toBe("prime256v1");
    // Node reports the extended key usage OIDs: clientAuth only.
    expect(leaf.keyUsage).toEqual(["1.3.6.1.5.5.7.3.2"]);
    expect(sha256(material.leafPem)).toBe(material.leafSha256);
    // Multi-year, and the CA outlives the leaf it signed.
    expect(new Date(leaf.validTo).getFullYear()).toBeGreaterThanOrEqual(
      new Date().getFullYear() + 4,
    );
    expect(new Date(ca.validTo).getTime()).toBeGreaterThanOrEqual(
      new Date(leaf.validTo).getTime(),
    );
    // The returned key belongs to the leaf, not to the CA.
    expect(
      createPublicKey(createPrivateKey(material.leafKeyPem))
        .export({ type: "spki", format: "der" })
        .equals(leaf.publicKey.export({ type: "spki", format: "der" })),
    ).toBe(true);
    expect(material.caPem).not.toContain("PRIVATE KEY");
    expect(material.leafPem).not.toContain("PRIVATE KEY");
  });

  it("carries the edge-client DNS name as its only SAN", async () => {
    const material = await generateEdgeMaterial("test", ORIGIN, new Date());
    const leaf = new X509Certificate(material.leafPem);
    expect(leaf.subjectAltName).toBe(`DNS:edge-client.${ORIGIN}`);
    expect(leaf.keyUsage).toEqual(["1.3.6.1.5.5.7.3.2"]);
  });

  it("gives every CA a subject of its own, even for identical inputs at the same instant", async () => {
    const now = new Date("2026-12-07T09:41:00Z");
    const a = await generateEdgeMaterial("test", ORIGIN, now);
    const b = await generateEdgeMaterial("test", ORIGIN, now);
    const subjectA = new X509Certificate(a.caPem).subject;
    const subjectB = new X509Certificate(b.caPem).subject;
    expect(subjectA).not.toBe(subjectB);
    expect(subjectA).toMatch(/^O=Hemlig\nCN=Hemlig edge origin CA \(test\) [0-9a-f]{12}$/);
    // The leaf still chains to its own CA by issuer, and by authority key ID where present.
    const leaf = new X509Certificate(a.leafPem);
    expect(leaf.issuer).toBe(subjectA);
    expect(leaf.checkIssued(new X509Certificate(a.caPem))).toBe(true);
    expect(leaf.verify(new X509Certificate(a.caPem).publicKey)).toBe(true);
    expect(leaf.verify(new X509Certificate(b.caPem).publicKey)).toBe(false);
  });

  it("keeps the CA common name within 64 characters, even for the longest environment name", () => {
    const longest = `a${"b".repeat(31)}`;
    for (const environment of ["ab", "acc", longest]) {
      const name = caCommonNameFor(environment);
      expect(name.length).toBeLessThanOrEqual(64);
      expect(name).toMatch(/\([a-z0-9-]+\) [0-9a-f]{7,12}$/);
    }
    expect(caCommonNameFor(longest).length).toBe(64);
  });

  it("the truststore rule check bites: a bundle of two CAs minted with the same token is rejected", async () => {
    const a = await generateEdgeMaterial("test", ORIGIN, new Date(), "same");
    const b = await generateEdgeMaterial("test", ORIGIN, new Date(), "same");
    expect(hasUniqueSubjects(a.caPem + b.caPem)).toBe(false);
    const c = await generateEdgeMaterial("test", ORIGIN, new Date());
    expect(hasUniqueSubjects(a.caPem + c.caPem)).toBe(true);
  });

  it("makes a new CA every time", async () => {
    const a = await generateEdgeMaterial("test", ORIGIN, new Date());
    const b = await generateEdgeMaterial("test", ORIGIN, new Date());
    expect(a.caPem).not.toBe(b.caPem);
    expect(a.leafSha256).not.toBe(b.leafSha256);
  });
});

describe("EdgeCertificateProvisioner", () => {
  it("create: imports a tagged leaf, returns the ARN as the physical ID and writes a one-CA bundle", async () => {
    const h = harness();
    const result = await h.provisioner.handle(create());
    expect(result.PhysicalResourceId).toBe(arnOf(1));
    const data = dataOf(result);
    expect(data.CertificateArn).toBe(arnOf(1));
    expect(data.TruststoreKey).toBe(`edge/${idOf(arnOf(1))}.pem`);
    expect(h.imports[0]?.tags).toEqual({
      "hemlig:purpose": "edge-client",
      "hemlig:environment": "test",
      "hemlig:generation": "1",
    });
    expect(sha256(h.imports[0]?.certificate as string)).toBe(data.LeafSha256);
    expect(data.ClientCertSha256List).toBe(data.LeafSha256);
    const bundle = h.bundle(data.TruststoreKey as string);
    expect(bundle?.versionId).toBe(data.TruststoreVersion);
    expect(certificatesIn(bundle?.body as string)).toHaveLength(1);
    expect(bundle?.body).toBe(h.imports[0]?.chain);
    expect(
      new X509Certificate(h.imports[0]?.certificate as string).verify(
        new X509Certificate(bundle?.body as string).publicKey,
      ),
    ).toBe(true);
    expect(h.commands).not.toContain("ListCertificatesCommand");
  });

  it("never persists the CA key: the only private key leaves for ACM, and it is the leaf's", async () => {
    const h = harness();
    const result = await h.provisioner.handle(create());
    const imported = h.imports[0];
    expect(imported?.key).toContain("BEGIN PRIVATE KEY");
    const everythingElse = JSON.stringify({
      versions: [...h.versions.values()],
      result,
      chain: imported?.chain,
      certificate: imported?.certificate,
    });
    expect(everythingElse).not.toContain("PRIVATE KEY");
    const calls = JSON.stringify(
      (h.s3.send as jest.Mock).mock.calls.map(([c]) => (c as { input: unknown }).input),
    );
    expect(calls).not.toContain("PRIVATE KEY");
    expect(
      createPublicKey(createPrivateKey(imported?.key as string))
        .export({ type: "spki", format: "der" })
        .equals(
          new X509Certificate(imported?.certificate as string).publicKey.export({
            type: "spki",
            format: "der",
          }),
        ),
    ).toBe(true);
  });

  it("rotation mints a new certificate; the bundle trusts the new CA and the previous CA from ACM's chain", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    expect(second.PhysicalResourceId).toBe(arnOf(2));
    expect(second.PhysicalResourceId).not.toBe(first.PhysicalResourceId);
    const a = dataOf(first);
    const b = dataOf(second);
    expect(h.imports[1]?.tags["hemlig:generation"]).toBe("2");
    expect(b.TruststoreKey).toBe(`edge/${idOf(arnOf(2))}.pem`);
    expect(b.ClientCertSha256List).toBe(`${b.LeafSha256},${a.LeafSha256}`);
    const parts = certificatesIn(h.bundle(b.TruststoreKey as string)?.body as string);
    expect(parts).toHaveLength(2);
    // New CA first, then the CA read back from the old certificate's chain.
    expect(parts[0]).toBe(h.imports[1]?.chain);
    expect(parts[1]).toBe(h.imports[0]?.chain);
    // Rotation touches nothing of the old side: it is deleted by CloudFormation later.
    expect(h.certs.has(arnOf(1))).toBe(true);
    expect(h.deletes).toEqual([]);
    expect(h.bundle(a.TruststoreKey as string)?.versionId).toBe(a.TruststoreVersion);
  });

  it("a rotated bundle holds two CAs with distinct subjects", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const third = await h.provisioner.handle(
      update(properties("3"), properties("2"), second.PhysicalResourceId),
    );
    for (const result of [second, third]) {
      const subjects = subjectsIn(
        h.bundle(dataOf(result).TruststoreKey as string)?.body as string,
      );
      expect(subjects).toHaveLength(2);
      expect(new Set(subjects).size).toBe(2);
    }
  });

  it("rotates a single-CA bundle minted before the subject token (bare CA name) into a uniquely named pair", async () => {
    const h = harness();
    // What the earlier code left in place: a one-CA bundle whose CA has the bare name.
    const legacy = await generateEdgeMaterial(
      "test",
      ORIGIN,
      new Date("2026-12-06T00:00:00Z"),
      "",
    );
    expect(new X509Certificate(legacy.caPem).subject).toBe(
      "O=Hemlig\nCN=Hemlig edge origin CA (test)",
    );
    h.certs.set(arnOf(1), {
      certificate: legacy.leafPem,
      chain: legacy.caPem,
      key: legacy.leafKeyPem,
      tags: {
        "hemlig:purpose": "edge-client",
        "hemlig:environment": "test",
        "hemlig:generation": "1",
      },
    });
    h.versions.set(`truststore-bucket/edge/${idOf(arnOf(1))}.pem`, [
      {
        body: legacy.caPem,
        metadata: { "leaf-sha256": legacy.leafSha256 },
        versionId: "legacy",
      },
    ]);
    const rotated = await h.provisioner.handle(
      update(properties("2"), properties("1"), arnOf(1)),
    );
    const subjects = subjectsIn(
      h.bundle(dataOf(rotated).TruststoreKey as string)?.body as string,
    );
    expect(subjects).toHaveLength(2);
    expect(new Set(subjects).size).toBe(2);
    expect(subjects[1]).toBe("O=Hemlig\nCN=Hemlig edge origin CA (test)");
    expect(subjects[0]).toMatch(/\(test\) [0-9a-f]{12}$/);
    expect(String(dataOf(rotated).ClientCertSha256List).split(",")).toEqual([
      dataOf(rotated).LeafSha256,
      legacy.leafSha256,
    ]);
  });

  it("a rotation drops the CA two certificates back", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const third = await h.provisioner.handle(
      update(properties("3"), properties("2"), second.PhysicalResourceId),
    );
    const parts = certificatesIn(
      h.bundle(dataOf(third).TruststoreKey as string)?.body as string,
    );
    expect(parts).toEqual([h.imports[2]?.chain, h.imports[1]?.chain]);
    expect(String(dataOf(third).ClientCertSha256List).split(",")).toEqual([
      dataOf(third).LeafSha256,
      dataOf(second).LeafSha256,
    ]);
  });

  it("lowering the counter is just another rotation", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create(properties("2")));
    const lowered = await h.provisioner.handle(
      update(properties("1"), properties("2"), first.PhysicalResourceId),
    );
    expect(lowered.PhysicalResourceId).toBe(arnOf(2));
    expect(h.imports[1]?.tags["hemlig:generation"]).toBe("1");
    expect(String(dataOf(lowered).ClientCertSha256List).split(",")).toHaveLength(2);
    expect(h.deletes).toEqual([]);
  });

  it("an update with no rotation change reports the same ARN and attributes without writing", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const aclmBefore = (h.acm.send as jest.Mock).mock.calls.length;
    const putsBefore = h.commands.filter((c) => c === "PutObjectCommand").length;
    const again = await h.provisioner.handle(
      update(properties(), properties(), first.PhysicalResourceId),
    );
    expect(again).toEqual(first);
    expect((h.acm.send as jest.Mock).mock.calls.length).toBe(aclmBefore);
    expect(h.commands.filter((c) => c === "PutObjectCommand")).toHaveLength(putsBefore);
    expect(h.imports).toHaveLength(1);
    expect(h.deletes).toEqual([]);
  });

  it("an update whose stored inputs differ is a rotation, even with the same old properties", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const again = await h.provisioner.handle(
      update(properties("2"), properties("2"), first.PhysicalResourceId),
    );
    expect(again.PhysicalResourceId).toBe(arnOf(2));
    expect(h.imports).toHaveLength(2);
  });

  it("an update whose bundle object is missing (a 403 under our IAM) fails without minting", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    h.versions.clear();
    await expect(
      h.provisioner.handle(update(properties(), properties(), first.PhysicalResourceId)),
    ).rejects.toThrow(/edge\/12345678-1234-1234-1234-000000000001\.pem is missing or could not be read \(Unknown, HTTP 403\)/);
    await expect(
      h.provisioner.handle(update(properties("2"), properties("1"), first.PhysicalResourceId)),
    ).rejects.toThrow("HTTP 403");
    expect(h.imports).toHaveLength(1);
    expect(h.deletes).toEqual([]);
  });

  it("an unreadable bundle object fails the update without guessing a rotation", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    h.failing.head = true;
    await expect(
      h.provisioner.handle(update(properties(), properties(), first.PhysicalResourceId)),
    ).rejects.toThrow(/could not be read \(InternalError, HTTP 500\)/);
    expect(h.imports).toHaveLength(1);
  });

  it("a rotation whose old certificate is gone fails clearly and mints nothing", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    h.certs.delete(arnOf(1));
    await expect(
      h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      ),
    ).rejects.toThrow(/no longer exists.*cannot be kept trusted/);
    expect(h.imports).toHaveLength(1);
  });

  it("a rotation whose old certificate is foreign fails clearly and mints nothing", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const stored = h.certs.get(arnOf(1));
    if (stored !== undefined) {
      stored.tags = { ...stored.tags, "hemlig:environment": "other" };
    }
    await expect(
      h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      ),
    ).rejects.toThrow("not this environment's edge client certificate");
    expect(h.imports).toHaveLength(1);
    // Untagged too.
    h.certs.set(arnOf(1), { ...(h.certs.get(arnOf(1)) as StoredCertificate), tags: {} });
    await expect(
      h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      ),
    ).rejects.toThrow("not this environment's");
  });

  it("a rotation from a physical ID that is not an ARN fails clearly", async () => {
    const h = harness();
    await expect(
      h.provisioner.handle(update(properties("2"), properties("1"), "not-an-arn")),
    ).rejects.toThrow("not an ACM certificate ARN");
    expect(h.imports).toHaveLength(0);
  });

  it("a rotation whose old certificate has no chain fails clearly", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    (h.acm.send as jest.Mock).mockImplementationOnce(async () => ({
      Tags: [
        { Key: "hemlig:purpose", Value: "edge-client" },
        { Key: "hemlig:environment", Value: "test" },
      ],
    }));
    (h.acm.send as jest.Mock).mockImplementationOnce(async () => ({
      Certificate: h.imports[0]?.certificate,
    }));
    await expect(
      h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      ),
    ).rejects.toThrow("no certificate chain");
    expect(h.imports).toHaveLength(1);
  });

  it("removes the certificate it just imported when the bundle cannot be written", async () => {
    const h = harness();
    h.failBundle();
    await expect(h.provisioner.handle(create())).rejects.toThrow("InternalError");
    expect(h.deletes).toEqual([arnOf(1)]);
    expect(h.certs.size).toBe(0);
  });

  it("rejects malformed properties", async () => {
    const h = harness();
    for (const bad of [
      { ...properties(), Generation: "0" },
      { ...properties(), Generation: "one" },
      { ...properties(), TruststoreKeyPrefix: "../escape" },
      { ...properties(), TruststoreKeyPrefix: "/edge" },
      { ...properties(), EnvironmentName: "Bad Name" },
      { ...properties(), TruststoreBucket: "" },
      { ...properties(), OriginFqdn: "not a host" },
      { ...properties(), OriginFqdn: "" },
    ]) {
      await expect(h.provisioner.handle(create(bad))).rejects.toThrow();
    }
    expect(h.imports).toHaveLength(0);
  });

  describe("delete", () => {
    it("deletes exactly the ARN it is given, after its tags check out, and lists nothing", async () => {
      const h = harness();
      const first = await h.provisioner.handle(create());
      await h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      );
      const headsBefore = h.commands.filter((c) => c === "HeadObjectCommand").length;
      await expect(
        h.provisioner.handle(remove(arnOf(1))),
      ).resolves.toEqual({ PhysicalResourceId: arnOf(1) });
      expect(h.deletes).toEqual([arnOf(1)]);
      expect([...h.certs.keys()]).toEqual([arnOf(2)]);
      expect(h.commands).not.toContain("ListCertificatesCommand");
      expect(h.commands.filter((c) => c === "HeadObjectCommand")).toHaveLength(headsBefore);
    });

    it("succeeds when the certificate is already gone, without calling delete", async () => {
      const h = harness();
      await h.provisioner.handle(create());
      h.certs.delete(arnOf(1));
      await expect(h.provisioner.handle(remove(arnOf(1)))).resolves.toEqual({
        PhysicalResourceId: arnOf(1),
      });
      expect(h.deletes).toEqual([]);
    });

    it("retries a refusal while the certificate is in use and logs the ARN if it never clears", async () => {
      const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
      const h = harness();
      await h.provisioner.handle(create());
      h.inUse.add(arnOf(1));
      await expect(h.provisioner.handle(remove(arnOf(1)))).resolves.toEqual({
        PhysicalResourceId: arnOf(1),
      });
      expect(h.deletes).toEqual(Array(6).fill(arnOf(1)));
      expect(h.sleeps.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(90_000);
      expect(h.certs.has(arnOf(1))).toBe(true);
      expect(JSON.stringify(warn.mock.calls)).toContain(arnOf(1));
      warn.mockRestore();
    });

    it("deletes once the refusal clears during the retries", async () => {
      const h = harness();
      await h.provisioner.handle(create());
      h.inUse.add(arnOf(1));
      h.releaseInUseAfter(2);
      await h.provisioner.handle(remove(arnOf(1)));
      expect(h.deletes).toEqual([arnOf(1), arnOf(1), arnOf(1)]);
      expect(h.certs.has(arnOf(1))).toBe(false);
    });

    it("does not retry other delete failures", async () => {
      const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
      const h = harness();
      await h.provisioner.handle(create());
      (h.acm.send as jest.Mock).mockImplementationOnce(async () => ({
        Tags: [
          { Key: "hemlig:purpose", Value: "edge-client" },
          { Key: "hemlig:environment", Value: "test" },
        ],
      }));
      (h.acm.send as jest.Mock).mockImplementationOnce(async () => {
        throw named("AccessDeniedException");
      });
      await h.provisioner.handle(remove(arnOf(1)));
      expect(h.sleeps).toEqual([]);
      expect(JSON.stringify(warn.mock.calls)).toContain(arnOf(1));
      warn.mockRestore();
    });

    it("skips a foreign certificate", async () => {
      const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
      const h = harness();
      await h.provisioner.handle(create());
      const stored = h.certs.get(arnOf(1)) as StoredCertificate;
      for (const tags of [
        { ...stored.tags, "hemlig:environment": "other" },
        { ...stored.tags, "hemlig:purpose": "something-else" },
        {},
      ]) {
        h.certs.set(arnOf(1), { ...stored, tags });
        await h.provisioner.handle(remove(arnOf(1)));
      }
      expect(h.deletes).toEqual([]);
      expect(h.certs.has(arnOf(1))).toBe(true);
      warn.mockRestore();
    });

    it("does nothing for a physical ID that is not an ARN or an unusable environment", async () => {
      const h = harness();
      await h.provisioner.handle(create());
      await h.provisioner.handle(remove("2026/12/06/[$LATEST]abc"));
      await h.provisioner.handle(
        remove(arnOf(1), { ...properties(), EnvironmentName: "Bad Name" }),
      );
      expect(h.deletes).toEqual([]);
    });
  });
});

describe("an unknown resource type", () => {
  it("refuses Create and Update without minting, and treats Delete as a no-op", async () => {
    const h = harness();
    const unknown = (event: CloudFormationCustomResourceEvent) =>
      ({ ...event, ResourceType: "Custom::Other" }) as CloudFormationCustomResourceEvent;
    await expect(h.provisioner.handle(unknown(create()))).rejects.toThrow(
      /Unknown custom resource type Custom::Other/,
    );
    await expect(
      h.provisioner.handle(unknown(update(properties("2"), properties("1"), "x"))),
    ).rejects.toThrow(
      /expected Custom::HemligEdgeCertificate, Custom::HemligEdgeTruststore or Custom::HemligEdgeOriginReady/,
    );
    await expect(h.provisioner.handle(unknown(remove("some-id")))).resolves.toEqual({
      PhysicalResourceId: "some-id",
    });
    expect(h.imports).toHaveLength(0);
    expect((h.acm.send as jest.Mock).mock.calls).toHaveLength(0);
  });
});

describe("the truststore reader", () => {
  it("returns the key, version and fingerprints of the bundle of the certificate it is given, under a constant physical ID", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const acmCalls = (h.acm.send as jest.Mock).mock.calls.length;
    const read = await h.provisioner.handle(
      readerEvent("Create", first.PhysicalResourceId),
    );
    expect(read.PhysicalResourceId).toBe(READER_ID);
    expect(dataOf(read)).toEqual(dataOf(first));
    // Reads one object; touches no certificate and writes nothing.
    expect((h.acm.send as jest.Mock).mock.calls).toHaveLength(acmCalls);
    expect(h.commands.filter((c) => c === "PutObjectCommand")).toHaveLength(1);
    expect(h.imports).toHaveLength(1);
  });

  it("follows the ARN it is given: the new bundle after a rotation, the old one again on a rollback Update", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const onNew = await h.provisioner.handle(
      readerEvent("Update", second.PhysicalResourceId),
    );
    expect(dataOf(onNew)).toEqual(dataOf(second));
    expect(String(dataOf(onNew).ClientCertSha256List).split(",")).toHaveLength(2);
    const back = await h.provisioner.handle(
      readerEvent("Update", first.PhysicalResourceId),
    );
    expect(dataOf(back)).toEqual(dataOf(first));
    expect(back.PhysicalResourceId).toBe(READER_ID);
  });

  it("fails closed when the object is missing (a 403 under our IAM) or unreadable", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    h.failing.head = true;
    await expect(
      h.provisioner.handle(readerEvent("Update", first.PhysicalResourceId)),
    ).rejects.toThrow(/is missing or could not be read \(InternalError, HTTP 500\)/);
    h.failing.head = false;
    h.versions.clear();
    await expect(
      h.provisioner.handle(readerEvent("Create", first.PhysicalResourceId)),
    ).rejects.toThrow(/\(Unknown, HTTP 403\)/);
  });

  it("rejects an ARN that is not an ACM certificate and an unsafe location", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    for (const [arn, extra] of [
      ["not-an-arn", {}],
      [arnOf(1), { TruststoreKeyPrefix: "../escape" }],
      [arnOf(1), { TruststoreBucket: "" }],
    ] as const) {
      await expect(h.provisioner.handle(readerEvent("Update", arn, extra))).rejects.toThrow();
    }
  });

  it("echoes a generated physical ID on Delete, as after a failed Create", async () => {
    const h = harness();
    await expect(
      h.provisioner.handle({
        ...readerEvent("Delete", arnOf(1)),
        PhysicalResourceId: "generated-id-456",
      } as CloudFormationCustomResourceEvent),
    ).resolves.toEqual({ PhysicalResourceId: "generated-id-456" });
    expect(h.commands).toEqual([]);
  });

  it("does nothing on Delete", async () => {
    const h = harness();
    await expect(
      h.provisioner.handle(readerEvent("Delete", arnOf(1))),
    ).resolves.toEqual({ PhysicalResourceId: READER_ID });
    expect(h.commands).toEqual([]);
  });
});

/**
 * CloudFormation's real semantics for a replaced custom resource. Rolling back
 * a failed update reverts a REPLACED resource with no provider call: its
 * physical ID (Ref) goes back to the old certificate, while its Fn::GetAtt
 * attributes keep the failed mint's response, and the new physical ID is
 * deleted. A resource updated IN PLACE (the truststore reader, constant
 * physical ID) gets a rollback Update with its old properties. Dependents read
 * the certificate ARN from Ref and everything else from the reader.
 *
 * After every step the presented certificate must exist, be accepted by the
 * Lambdas, and verify against a CA in the pinned truststore version. After
 * every rollback the NEXT deploy of an unrelated change must resolve every
 * dependent to the values it already has.
 */
describe("a rotation under CloudFormation's update and rollback semantics", () => {
  interface Attributes {
    certificateArn: string;
    truststoreKey: string;
    truststoreVersion: string;
    fingerprints: string[];
  }
  const attributesOf = (result: Handled): Attributes => {
    const data = dataOf(result);
    return {
      certificateArn: data.CertificateArn as string,
      truststoreKey: data.TruststoreKey as string,
      truststoreVersion: data.TruststoreVersion as string,
      fingerprints: String(data.ClientCertSha256List).split(","),
    };
  };

  type Fault = "import" | "put" | "get" | "gone" | "retagged" | "timeout";
  type Stage = "reader" | "domain" | "lambdas" | "distribution";

  interface Live {
    domain: Attributes;
    lambdas: Attributes;
    distributionArn: string;
  }

  const stack = async (h: Harness, initial = properties("1")) => {
    const created = attributesOf(await h.provisioner.handle(create(initial)));
    const reader = attributesOf(
      await h.provisioner.handle(readerEvent("Create", created.certificateArn)),
    );
    const m = {
      props: initial,
      /** The certificate resource: Ref is the physical ID; GetAtt can go stale. */
      cert: { ref: created.certificateArn, getAtt: created },
      reader,
      live: {
        domain: reader,
        lambdas: reader,
        distributionArn: created.certificateArn,
      } as Live,
    };

    const check = (label: string): void => {
      const presented = m.live.distributionArn;
      const stored = h.certs.get(presented);
      if (stored === undefined) {
        throw new Error(`${label}: the presented certificate ${presented} was deleted`);
      }
      const leaf = new X509Certificate(stored.certificate);
      if (!m.live.lambdas.fingerprints.includes(sha256(stored.certificate))) {
        throw new Error(`${label}: the Lambdas do not accept the presented leaf`);
      }
      const trusted = h.bundle(m.live.domain.truststoreKey, m.live.domain.truststoreVersion);
      if (trusted === undefined) {
        throw new Error(`${label}: the pinned truststore version is gone`);
      }
      if (!hasUniqueSubjects(trusted.body)) {
        throw new Error(`${label}: the pinned truststore holds two CAs with one subject`);
      }
      if (
        !certificatesIn(trusted.body).some((ca) =>
          leaf.verify(new X509Certificate(ca).publicKey),
        )
      ) {
        throw new Error(`${label}: the origin domain does not trust the presented leaf`);
      }
    };

    /** What the template resolves to now, compared with what the dependents hold. */
    const driftOf = (source: "fixed" | "getatt"): string[] => {
      const wanted =
        source === "fixed"
          ? {
              arn: m.cert.ref,
              key: m.reader.truststoreKey,
              version: m.reader.truststoreVersion,
              fingerprints: m.reader.fingerprints,
            }
          : {
              arn: m.cert.getAtt.certificateArn,
              key: m.cert.getAtt.truststoreKey,
              version: m.cert.getAtt.truststoreVersion,
              fingerprints: m.cert.getAtt.fingerprints,
            };
      const changes: string[] = [];
      if (wanted.arn !== m.live.distributionArn) changes.push("distribution ClientCertificateArn");
      if (wanted.key !== m.live.domain.truststoreKey) changes.push("origin truststore key");
      if (wanted.version !== m.live.domain.truststoreVersion) changes.push("origin truststore version");
      if (wanted.fingerprints.join() !== m.live.lambdas.fingerprints.join()) {
        changes.push("EDGE_CLIENT_CERT_SHA256");
      }
      return changes;
    };

    const arrange = (fault: Fault): void => {
      switch (fault) {
        case "import":
          h.failing.import = true;
          break;
        case "put":
          h.failBundle();
          break;
        case "get":
          h.failing.get = true;
          break;
        case "gone":
          h.certs.delete(m.cert.ref);
          break;
        case "retagged": {
          const stored = h.certs.get(m.cert.ref) as StoredCertificate;
          stored.tags = { ...stored.tags, "hemlig:environment": "other" };
          break;
        }
        case "timeout":
          break;
      }
    };

    const deploy = async (
      next: EdgeCertificateProperties,
      options: { fault?: Fault; failAt?: Stage } = {},
    ) => {
      const old = m.props;
      const before = { cert: { ...m.cert }, reader: m.reader, live: { ...m.live } };
      let minted: string | undefined;
      let readerTouched = false;
      let rollbackAcmCalls = 0;
      try {
        if (options.fault !== undefined) {
          arrange(options.fault);
        }
        const result = await h.provisioner.handle(update(next, old, m.cert.ref));
        if (options.fault === "timeout") {
          throw new Error("the Lambda timed out; CloudFormation never saw its response");
        }
        if (result.PhysicalResourceId !== m.cert.ref) {
          minted = result.PhysicalResourceId;
        }
        m.cert = { ref: result.PhysicalResourceId, getAtt: attributesOf(result) };
        check("after the certificate resource update");
        readerTouched = true;
        if (options.failAt === "reader") {
          h.failing.head = true;
        }
        m.reader = attributesOf(
          await h.provisioner.handle(readerEvent("Update", m.cert.ref)),
        );
        check("after the reader update");
        if (options.failAt === "domain") {
          throw new Error("the origin domain update failed");
        }
        m.live.domain = m.reader;
        check("after the origin domain update");
        if (options.failAt === "lambdas") {
          throw new Error("a Lambda update failed");
        }
        m.live.lambdas = m.reader;
        check("after the Lambda updates");
        if (options.failAt === "distribution") {
          throw new Error("the distribution update failed");
        }
        m.live.distributionArn = m.cert.ref;
        check("after the distribution update");
      } catch (error) {
        h.failing.import = false;
        h.failing.get = false;
        h.failing.head = false;
        h.healBundle();
        if (minted !== undefined) {
          // A replaced resource: no provider call. The physical ID reverts, the
          // attributes stay on the failed mint's response, and its new
          // physical ID is deleted.
          m.cert = { ref: before.cert.ref, getAtt: m.cert.getAtt };
          await h.provisioner.handle(remove(minted, next));
        } else {
          // The resource's own Update failed: CloudFormation rolls it back with
          // the old properties and the old physical ID.
          const calls = (h.acm.send as jest.Mock).mock.calls.length;
          await h.provisioner.handle(update(old, next, before.cert.ref));
          rollbackAcmCalls = (h.acm.send as jest.Mock).mock.calls.length - calls;
        }
        if (readerTouched) {
          // Updated in place: CloudFormation sends it a rollback Update with
          // its old properties (the old ARN).
          m.reader = attributesOf(
            await h.provisioner.handle(readerEvent("Update", before.cert.ref)),
          );
        }
        m.live = { ...before.live };
        return { ok: false as const, error, minted, rollbackAcmCalls };
      }
      m.props = next;
      if (minted !== undefined) {
        // The cleanup phase, after the whole update succeeded.
        await h.provisioner.handle(remove(before.cert.ref, old));
      }
      return { ok: true as const, minted, before: before.cert.ref };
    };

    return { m, check, driftOf, deploy };
  };

  it("a successful rotation: the old certificate is deleted only in cleanup, and nothing drifts afterwards", async () => {
    const h = harness();
    const { m, check, driftOf, deploy } = await stack(h);
    const old = m.cert.ref;
    const result = await deploy(properties("2"));
    expect(result.ok).toBe(true);
    check("after cleanup");
    expect(h.certs.has(old)).toBe(false);
    expect(m.cert.ref).toBe(arnOf(2));
    expect(m.live.distributionArn).toBe(arnOf(2));
    expect(m.reader.fingerprints).toHaveLength(2);
    expect(driftOf("fixed")).toEqual([]);
  });

  it.each<[string, Stage]>([
    ["at the reader", "reader"],
    ["at the origin domain", "domain"],
    ["at the Lambdas", "lambdas"],
    ["at the distribution", "distribution"],
  ])("a failure %s rolls back completely: the old certificate stays, and the next deploy changes nothing", async (_label, failAt) => {
    const h = harness();
    const { m, check, driftOf, deploy } = await stack(h);
    const old = m.cert.ref;
    const before = { reader: m.reader, live: { ...m.live } };
    const result = await deploy(properties("2"), { failAt });
    expect(result.ok).toBe(false);
    // The failed mint is gone and its bundle object stays, harmlessly.
    expect(h.certs.has(arnOf(2))).toBe(false);
    expect(h.certs.has(old)).toBe(true);
    expect(h.deletes).toEqual([arnOf(2)]);
    expect(m.cert.ref).toBe(old);
    // The model of the staging evidence: GetAtt still holds the failed mint.
    expect(m.cert.getAtt.certificateArn).toBe(arnOf(2));
    expect(m.reader).toEqual(before.reader);
    expect(m.live).toEqual(before.live);
    check("after the rollback");
    // The regression: the next deploy of an unrelated change.
    expect(driftOf("fixed")).toEqual([]);
    // And the previous wiring (GetAtt of the certificate resource) would have drifted.
    expect(driftOf("getatt")).toEqual([
      "distribution ClientCertificateArn",
      "origin truststore key",
      "origin truststore version",
      "EDGE_CLIENT_CERT_SHA256",
    ]);
    // A later rotation still works from here.
    const again = await deploy(properties("2"));
    expect(again.ok).toBe(true);
    check("after the retry");
    expect(h.certs.has(old)).toBe(false);
    expect(driftOf("fixed")).toEqual([]);
  });

  it.each<[string, Fault]>([
    ["the import", "import"],
    ["the bundle write", "put"],
    ["the GetCertificate read", "get"],
    ["a timeout after the certificate and bundle were written", "timeout"],
    ["an old certificate that is gone", "gone"],
    ["an old certificate that was retagged", "retagged"],
  ])("a failure of the certificate resource itself at %s: its rollback Update is a no-op and nothing drifts", async (_label, fault) => {
    const h = harness();
    const { m, check, driftOf, deploy } = await stack(h);
    const old = m.cert.ref;
    const before = { cert: { ...m.cert }, reader: m.reader, live: { ...m.live } };
    const importsBefore = h.imports.length;
    const result = await deploy(properties("2"), { fault });
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(m.cert).toEqual(before.cert);
    expect(m.reader).toEqual(before.reader);
    expect(m.live).toEqual(before.live);
    // The rollback Update never touches ACM, so a gone or retagged certificate cannot matter.
    expect(result.rollbackAcmCalls).toBe(0);
    expect(h.deletes).not.toContain(old);
    if (fault === "timeout") {
      // The orphan stays in ACM, unused; never the presented one.
      expect(h.imports).toHaveLength(importsBefore + 1);
      expect(h.certs.has(arnOf(2))).toBe(true);
    } else if (fault === "put") {
      expect(h.imports).toHaveLength(importsBefore + 1);
      expect(h.certs.has(arnOf(2))).toBe(false);
    } else {
      expect(h.imports).toHaveLength(importsBefore);
    }
    if (fault !== "gone") {
      check("after the rollback");
      expect(h.certs.has(old)).toBe(true);
    }
    expect(driftOf("fixed")).toEqual([]);
  });

  it("a missing bundle fails the forward update and the rollback alike, and never deletes the presented certificate", async () => {
    const h = harness();
    const { m, check } = await stack(h);
    const old = m.cert.ref;
    const saved = new Map(h.versions);
    h.versions.clear();
    await expect(
      h.provisioner.handle(update(properties("2"), properties("1"), old)),
    ).rejects.toThrow("HTTP 403");
    await expect(
      h.provisioner.handle(update(properties("1"), properties("2"), old)),
    ).rejects.toThrow("HTTP 403");
    expect(h.imports).toHaveLength(1);
    expect(h.deletes).toEqual([]);
    for (const [key, value] of saved) {
      h.versions.set(key, value);
    }
    // continue-update-rollback
    const rollback = await h.provisioner.handle(update(properties("1"), properties("2"), old));
    expect(attributesOf(rollback)).toEqual(m.cert.getAtt);
    check("after the object was restored");
    expect(h.imports).toHaveLength(1);
  });

  it("a rollback while the new certificate is still attached leaks it harmlessly", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    const { m, check, driftOf, deploy } = await stack(h);
    // ACM refuses to delete the new certificate: the distribution still has it.
    h.inUse.add(arnOf(2));
    const result = await deploy(properties("2"), { failAt: "distribution" });
    expect(result.ok).toBe(false);
    expect(h.certs.has(arnOf(2))).toBe(true);
    expect(JSON.stringify(warn.mock.calls)).toContain(arnOf(2));
    expect(m.cert.ref).toBe(arnOf(1));
    check("after the refused delete");
    expect(driftOf("fixed")).toEqual([]);
    warn.mockRestore();
  });

  it("lowering the counter and rolling back behaves the same way", async () => {
    const h = harness();
    const { m, check, driftOf, deploy } = await stack(h, properties("2"));
    const old = m.cert.ref;
    const result = await deploy(properties("1"), { failAt: "lambdas" });
    expect(result.ok).toBe(false);
    expect(h.certs.has(old)).toBe(true);
    expect(h.certs.has(arnOf(2))).toBe(false);
    check("after the rollback");
    expect(driftOf("fixed")).toEqual([]);
    const again = await deploy(properties("1"));
    expect(again.ok).toBe(true);
    check("after lowering for real");
  });

  /**
   * The stack as staging left it: a failed rotation under the previous wiring
   * rolled the certificate resource back to ARN1 with its GetAtt attributes
   * still on the failed mint (already deleted), and there is no reader yet.
   */
  it("upgrading a stack in the staging state creates the reader and changes nothing about the edge", async () => {
    const h = harness();
    const created = attributesOf(await h.provisioner.handle(create()));
    const live: Live = { domain: created, lambdas: created, distributionArn: created.certificateArn };
    const failedMint = attributesOf(
      await h.provisioner.handle(update(properties("2"), properties("1"), created.certificateArn)),
    );
    await h.provisioner.handle(remove(failedMint.certificateArn, properties("2")));
    const stale = failedMint; // GetAtt still holds the failed mint
    expect(h.certs.has(failedMint.certificateArn)).toBe(false);

    // The previous wiring would now point everything at the deleted certificate.
    expect(stale.certificateArn).not.toBe(created.certificateArn);
    expect(stale.truststoreVersion).not.toBe(created.truststoreVersion);

    // Deploying the fixed template: the reader is created from Ref (ARN1).
    const importsBefore = h.imports.length;
    const deletesBefore = [...h.deletes];
    const reader = attributesOf(
      await h.provisioner.handle(readerEvent("Create", created.certificateArn)),
    );
    // Same bundle, same pinned version, same fingerprints: nothing about the edge changes.
    expect(reader).toEqual(created);
    expect(reader.truststoreKey).toBe(live.domain.truststoreKey);
    expect(reader.truststoreVersion).toBe(live.domain.truststoreVersion);
    expect(reader.fingerprints).toEqual(live.lambdas.fingerprints);
    expect(created.certificateArn).toBe(live.distributionArn);
    // The certificate resource itself has unchanged properties: no provider call, no mint, no delete.
    expect(h.imports).toHaveLength(importsBefore);
    expect(h.deletes).toEqual(deletesBefore);
    expect(h.certs.has(created.certificateArn)).toBe(true);
  });
});

describe("the origin-ready waiter", () => {
  const status = (value: string, message?: string) => ({
    DomainNameConfigurations: [
      { DomainNameStatus: value, DomainNameStatusMessage: message },
    ],
  });
  const event = (
    requestType: "Create" | "Update" | "Delete",
    version = "v1",
    role?: "before-domain" | "after-domain",
    physicalId = role === "before-domain" ? ORIGIN_IDLE_ID : ORIGIN_READY_ID,
  ): CloudFormationCustomResourceEvent =>
    ({
      RequestType: requestType,
      ResourceType: ORIGIN_READY_TYPE,
      ...(requestType === "Create" ? {} : { PhysicalResourceId: physicalId }),
      ResourceProperties: {
        ServiceToken: "x",
        DomainName: ORIGIN,
        TruststoreUri: "s3://truststore-bucket/edge/x.pem",
        TruststoreVersion: version,
        ...(role === undefined ? {} : { Role: role }),
      },
    }) as unknown as CloudFormationCustomResourceEvent;
  const failure = (name: string, httpStatusCode?: number) =>
    Object.assign(new Error(name), { name, $metadata: { httpStatusCode } });
  const waiter = (responses: unknown[], budgetMs = 8 * 60 * 1000) => {
    let time = 0;
    const calls: unknown[] = [];
    const sleeps: number[] = [];
    const queue = [...responses];
    const apigw = {
      send: jest.fn(async (command: unknown) => {
        calls.push(command);
        // The last response repeats, like a domain that stays in one state.
        const next = queue.length > 1 ? queue.shift() : queue[0];
        if (next instanceof Error) {
          throw next;
        }
        return next;
      }),
    } as unknown as ApiGatewayV2Client;
    const h = harness();
    const provisioner = new EdgeCertificateProvisioner({
      acm: h.acm,
      s3: h.s3,
      apigw,
      now: () => new Date("2026-12-06T00:00:00Z"),
      originPollIntervalMs: 10_000,
      originBudgetMs: budgetMs,
      nowMs: () => time,
      sleep: async (milliseconds) => {
        sleeps.push(milliseconds);
        time += milliseconds;
      },
    });
    return { provisioner, calls, sleeps, h, apigw };
  };

  it("returns after two consecutive AVAILABLE polls", async () => {
    const w = waiter([status("AVAILABLE")]);
    await expect(w.provisioner.handle(event("Create"))).resolves.toEqual({
      PhysicalResourceId: ORIGIN_READY_ID,
      Data: { DomainNameStatus: "AVAILABLE" },
    });
    expect(w.calls).toHaveLength(2);
    expect(w.calls[0]).toBeInstanceOf(GetDomainNameCommand);
    expect((w.calls[0] as GetDomainNameCommand).input).toEqual({ DomainName: ORIGIN });
  });

  it("waits through UPDATING, then AVAILABLE, then AVAILABLE", async () => {
    const w = waiter([status("UPDATING"), status("UPDATING"), status("AVAILABLE")]);
    await w.provisioner.handle(event("Create"));
    expect(w.calls).toHaveLength(4);
    expect(w.sleeps).toEqual([10_000, 10_000, 10_000]);
  });

  it("does not finish on a first AVAILABLE followed by UPDATING", async () => {
    const w = waiter([
      status("AVAILABLE"),
      status("UPDATING"),
      status("AVAILABLE"),
      status("AVAILABLE"),
    ]);
    await w.provisioner.handle(event("Update"));
    expect(w.calls).toHaveLength(4);
  });

  it("needs every domain configuration AVAILABLE", async () => {
    const mixed = {
      DomainNameConfigurations: [
        { DomainNameStatus: "AVAILABLE" },
        { DomainNameStatus: "UPDATING" },
      ],
    };
    const w = waiter([mixed, status("AVAILABLE")]);
    await w.provisioner.handle(event("Update"));
    expect(w.calls).toHaveLength(3);
  });

  it("finishes on AVAILABLE in an Update whose version the domain does not report", async () => {
    // A rollback calls Update with the old properties while the domain still
    // shows the forward update: it waits for AVAILABLE and compares nothing.
    const w = waiter([
      { ...status("UPDATING"), MutualTlsAuthentication: { TruststoreVersion: "forward" } },
      { ...status("AVAILABLE"), MutualTlsAuthentication: { TruststoreVersion: "forward" } },
    ]);
    await expect(w.provisioner.handle(event("Update", "old"))).resolves.toEqual({
      PhysicalResourceId: ORIGIN_READY_ID,
      Data: { DomainNameStatus: "AVAILABLE" },
    });
  });

  it("fails clearly when the budget runs out, naming the domain, status and message", async () => {
    const w = waiter([status("UPDATING", "Truststore is being applied")], 60_000);
    const failure = w.provisioner.handle(event("Create"));
    await expect(failure).rejects.toThrow(
      new RegExp(`${ORIGIN} was not AVAILABLE within 60 seconds.*last status UPDATING.*Truststore is being applied`),
    );
    expect(w.sleeps.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(60_000);
  });

  it("never exceeds an 8-minute budget with the 10-second default interval", async () => {
    const w = waiter([status("UPDATING")]);
    await expect(w.provisioner.handle(event("Update"))).rejects.toThrow(/within 480 seconds/);
    expect(w.sleeps.reduce((a, b) => a + b, 0)).toBeLessThan(8 * 60 * 1000);
  });

  it("uses a constant ID per role: ready by default and after the domain, idle before it", async () => {
    const after = waiter([status("AVAILABLE")]);
    await expect(after.provisioner.handle(event("Create", "v1", "after-domain"))).resolves.toMatchObject({
      PhysicalResourceId: ORIGIN_READY_ID,
    });
    const before = waiter([status("AVAILABLE")]);
    await expect(before.provisioner.handle(event("Create", "v1", "before-domain"))).resolves.toMatchObject({
      PhysicalResourceId: ORIGIN_IDLE_ID,
    });
  });

  it("counts a missing domain as ready before the domain, on a fresh stack", async () => {
    const w = waiter([failure("NotFoundException", 404)]);
    await expect(w.provisioner.handle(event("Create", "v1", "before-domain"))).resolves.toEqual({
      PhysicalResourceId: ORIGIN_IDLE_ID,
      Data: { DomainNameStatus: "AVAILABLE" },
    });
    expect(w.calls).toHaveLength(1);
  });

  it("does not count a missing domain as ready after the domain", async () => {
    const w = waiter([failure("NotFoundException", 404)]);
    await expect(w.provisioner.handle(event("Create", "v1", "after-domain"))).rejects.toThrow(
      /NotFoundException/,
    );
  });

  it("retries throttling and 5xx errors within the budget, then succeeds", async () => {
    const w = waiter([
      failure("TooManyRequestsException", 429),
      failure("InternalServerError", 500),
      status("AVAILABLE"),
    ]);
    await expect(w.provisioner.handle(event("Update", "v1", "after-domain"))).resolves.toMatchObject({
      PhysicalResourceId: ORIGIN_READY_ID,
    });
    expect(w.calls).toHaveLength(4);
  });

  it("reports the last error when retries run out of budget", async () => {
    const w = waiter([failure("ThrottlingException", 400)], 60_000);
    await expect(w.provisioner.handle(event("Update"))).rejects.toThrow(
      new RegExp(`${ORIGIN} could not be read within 60 seconds.*ThrottlingException`),
    );
  });

  it("fails fast on AccessDenied and other non-retryable 4xx errors", async () => {
    for (const [name, code] of [
      ["AccessDeniedException", 403],
      ["BadRequestException", 400],
    ] as const) {
      const w = waiter([failure(name, code), status("AVAILABLE")]);
      await expect(w.provisioner.handle(event("Create", "v1", "before-domain"))).rejects.toThrow(name);
      expect(w.calls).toHaveLength(1);
    }
  });

  it("treats Delete as a no-op with no API calls, echoing the physical ID it is given", async () => {
    for (const role of [undefined, "before-domain", "after-domain"] as const) {
      const w = waiter([status("UPDATING")]);
      // CloudFormation sends a generated ID when a Create failed.
      await expect(
        w.provisioner.handle(event("Delete", "v1", role, "generated-id-123")),
      ).resolves.toEqual({ PhysicalResourceId: "generated-id-123" });
      expect(w.calls).toHaveLength(0);
      expect((w.h.acm.send as jest.Mock).mock.calls).toHaveLength(0);
      expect((w.h.s3.send as jest.Mock).mock.calls).toHaveLength(0);
    }
  });
});
