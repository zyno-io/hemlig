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
  HeadObjectCommand,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import type { CloudFormationCustomResourceEvent } from "aws-lambda";
import {
  EdgeCertificateProvisioner,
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
    ResourceProperties: { ServiceToken: "x", ...p },
  }) as unknown as CloudFormationCustomResourceEvent;

const update = (
  next: EdgeCertificateProperties,
  old: EdgeCertificateProperties,
  physicalId: string,
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Update",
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
    PhysicalResourceId: physicalId,
    ResourceProperties: { ServiceToken: "x", ...p },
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

/**
 * CloudFormation's replacement semantics, end to end. The distribution presents
 * the certificate of its current attributes; the origin domain trusts the
 * truststore version of its attributes; the Lambdas accept the fingerprints of
 * theirs. After EVERY step the presented certificate must exist, be accepted by
 * the Lambdas, and verify against a CA in the pinned truststore version.
 */
describe("a rotation under CloudFormation's update and rollback", () => {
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

  /** Dependents in CloudFormation's order: domain, then Lambdas, then distribution. */
  const deployment = (h: Harness, initial: Attributes) => {
    const state = {
      domain: initial,
      lambdas: initial,
      distribution: initial,
    };
    const check = (label: string): void => {
      const presented = state.distribution.certificateArn;
      const stored = h.certs.get(presented);
      if (stored === undefined) {
        throw new Error(`${label}: the presented certificate ${presented} was deleted`);
      }
      const leaf = new X509Certificate(stored.certificate);
      if (!state.lambdas.fingerprints.includes(sha256(stored.certificate))) {
        throw new Error(`${label}: the Lambdas do not accept the presented leaf`);
      }
      const trusted = h.bundle(state.domain.truststoreKey, state.domain.truststoreVersion);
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
    return { state, check };
  };

  it("a successful rotation: the old certificate is deleted only in cleanup", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const old = attributesOf(first);
    const { state, check } = deployment(h, old);
    check("steady state");

    // Step 1: the custom resource is replaced (Update returns a new physical ID).
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const next = attributesOf(second);
    check("after the custom resource update");
    // Step 2: the origin domain moves to the new truststore version.
    state.domain = next;
    check("after the domain update");
    // Step 3: the Lambdas accept both fingerprints.
    state.lambdas = next;
    check("after the Lambda update");
    // Step 4: the distribution switches certificate.
    state.distribution = next;
    check("after the distribution update");
    expect(h.certs.has(old.certificateArn)).toBe(true);
    // Cleanup phase, after the whole stack update succeeded.
    await h.provisioner.handle(remove(first.PhysicalResourceId, properties("1")));
    check("after cleanup");
    expect(h.certs.has(old.certificateArn)).toBe(false);
    expect(h.certs.has(next.certificateArn)).toBe(true);
    expect(state.distribution.certificateArn).toBe(next.certificateArn);
  });

  it.each([
    ["before the domain", 0],
    ["after the domain", 1],
    ["after the Lambdas", 2],
  ])("a failure %s rolls back: the new certificate is deleted and everything stays on the old one", async (_label, failAfter) => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    const old = attributesOf(first);
    const { state, check } = deployment(h, old);

    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const next = attributesOf(second);
    check("after the custom resource update");
    if (failAfter >= 1) {
      state.domain = next;
      check("after the domain update");
    }
    if (failAfter >= 2) {
      state.lambdas = next;
      check("after the Lambda update");
    }
    // The distribution update (or the resource after it) fails. CloudFormation
    // rolls back: Delete of the NEW physical ID, dependents revert to old values.
    await h.provisioner.handle(remove(second.PhysicalResourceId, properties("2")));
    check("after the rollback delete of the new certificate");
    state.lambdas = old;
    state.domain = old;
    check("after the dependents revert");
    expect(h.certs.has(next.certificateArn)).toBe(false);
    expect(h.certs.has(old.certificateArn)).toBe(true);
    expect(state.distribution.certificateArn).toBe(old.certificateArn);
    // The old truststore version survived the whole thing.
    expect(h.bundle(old.truststoreKey, old.truststoreVersion)).toBeDefined();
  });

  it("a rollback while the new certificate is still attached is harmless", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    const first = await h.provisioner.handle(create());
    const old = attributesOf(first);
    const { state, check } = deployment(h, old);
    const second = await h.provisioner.handle(
      update(properties("2"), properties("1"), first.PhysicalResourceId),
    );
    const next = attributesOf(second);
    state.domain = next;
    state.lambdas = next;
    state.distribution = next;
    check("fully updated");
    // ACM refuses to delete a certificate still attached to the distribution.
    h.inUse.add(next.certificateArn);
    await expect(
      h.provisioner.handle(remove(second.PhysicalResourceId, properties("2"))),
    ).resolves.toEqual({ PhysicalResourceId: next.certificateArn });
    check("after the refused delete");
    warn.mockRestore();
  });

  it("lowering the counter and then rolling back behaves the same way", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create(properties("2")));
    const old = attributesOf(first);
    const { state, check } = deployment(h, old);
    const lowered = await h.provisioner.handle(
      update(properties("1"), properties("2"), first.PhysicalResourceId),
    );
    const next = attributesOf(lowered);
    state.domain = next;
    state.lambdas = next;
    check("lowered, dependents updated");
    await h.provisioner.handle(remove(lowered.PhysicalResourceId, properties("1")));
    state.domain = old;
    state.lambdas = old;
    check("lowered, rolled back");
    expect(h.certs.has(old.certificateArn)).toBe(true);
    expect(h.certs.has(next.certificateArn)).toBe(false);
  });

  /**
   * CloudFormation's rollback of a failed custom-resource Update: the same
   * resource, the OLD properties as the new ones, the OLD physical ID.
   */
  describe("rolling back a failed forward Update of the resource itself", () => {
    const failures: Array<[string, (h: Harness) => Promise<void>]> = [
      ["the import", async (h) => void (h.failing.import = true)],
      ["the bundle write", async (h) => void h.failBundle()],
      ["the GetCertificate read", async (h) => void (h.failing.get = true)],
      [
        "a timeout after the certificate and bundle were written",
        async () => undefined,
      ],
      [
        "an old certificate that is gone",
        async (h) => void h.certs.delete(arnOf(1)),
      ],
      [
        "an old certificate that was retagged",
        async (h) => {
          const stored = h.certs.get(arnOf(1)) as StoredCertificate;
          stored.tags = { ...stored.tags, "hemlig:environment": "other" };
        },
      ],
    ];

    it.each(failures)(
      "a failure at %s leaves the presented certificate alone: the rollback Update is a no-op",
      async (label, arrange) => {
        const h = harness();
        const first = await h.provisioner.handle(create());
        const old = attributesOf(first);
        const { state, check } = deployment(h, old);
        check("steady state");
        const gone = label.includes("gone");
        const timeout = label.includes("timeout");
        await arrange(h);

        // The forward Update (new properties) fails and the provider answers FAILED.
        const forward = h.provisioner.handle(
          update(properties("2"), properties("1"), first.PhysicalResourceId),
        );
        if (timeout) {
          // The Lambda did all its work, then was killed before it could answer.
          await forward;
        } else {
          await expect(forward).rejects.toThrow();
        }
        if (!gone) {
          check("after the failed forward update");
        }
        const importsAfterForward = h.imports.length;
        const acmCallsBefore = (h.acm.send as jest.Mock).mock.calls.length;

        // Rollback: old properties are now the properties, the old ID is the physical ID.
        h.failing.import = false;
        h.failing.get = false;
        const rollback = await h.provisioner.handle(
          update(properties("1"), properties("2"), first.PhysicalResourceId),
        );
        expect(rollback).toEqual(first);
        // No new certificate, no ACM call at all (so a gone or retagged certificate cannot matter).
        expect(h.imports).toHaveLength(importsAfterForward);
        expect((h.acm.send as jest.Mock).mock.calls).toHaveLength(acmCallsBefore);
        // CloudFormation sees the same physical ID, so it deletes nothing.
        expect(rollback.PhysicalResourceId).toBe(first.PhysicalResourceId);
        expect(h.deletes).not.toContain(old.certificateArn);
        if (!gone) {
          expect(h.certs.has(old.certificateArn)).toBe(true);
        }
        state.domain = attributesOf(rollback);
        state.lambdas = attributesOf(rollback);
        if (!gone) {
          check("after the rollback update");
        }
      },
    );

    it("a missing bundle fails the forward update and the rollback alike and never deletes the presented certificate", async () => {
      const h = harness();
      const first = await h.provisioner.handle(create());
      const old = attributesOf(first);
      const { check } = deployment(h, old);
      // The bundle object disappears (delete marker): HEAD now answers 403.
      const saved = new Map(h.versions);
      h.versions.clear();
      await expect(
        h.provisioner.handle(
          update(properties("2"), properties("1"), first.PhysicalResourceId),
        ),
      ).rejects.toThrow("HTTP 403");
      await expect(
        h.provisioner.handle(
          update(properties("1"), properties("2"), first.PhysicalResourceId),
        ),
      ).rejects.toThrow("HTTP 403");
      expect(h.imports).toHaveLength(1);
      expect(h.deletes).toEqual([]);
      expect(h.certs.has(old.certificateArn)).toBe(true);
      // Restoring the object lets the stack's continue-update-rollback succeed as a no-op.
      for (const [key, value] of saved) {
        h.versions.set(key, value);
      }
      const rollback = await h.provisioner.handle(
        update(properties("1"), properties("2"), first.PhysicalResourceId),
      );
      expect(rollback).toEqual(first);
      check("after the object was restored");
      expect(h.imports).toHaveLength(1);
    });

    it("a rollback Update after a rotation that was lowered is a no-op too", async () => {
      const h = harness();
      const first = await h.provisioner.handle(create(properties("2")));
      h.failing.get = true;
      await expect(
        h.provisioner.handle(
          update(properties("1"), properties("2"), first.PhysicalResourceId),
        ),
      ).rejects.toThrow();
      h.failing.get = false;
      const rollback = await h.provisioner.handle(
        update(properties("2"), properties("1"), first.PhysicalResourceId),
      );
      expect(rollback).toEqual(first);
      expect(h.imports).toHaveLength(1);
      expect(h.deletes).toEqual([]);
    });
  });
});
