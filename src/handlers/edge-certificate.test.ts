import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {
  DeleteCertificateCommand,
  ImportCertificateCommand,
  ListTagsForCertificateCommand,
  type ACMClient,
} from "@aws-sdk/client-acm";
import {
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import type { CloudFormationCustomResourceEvent } from "aws-lambda";
import {
  EdgeCertificateProvisioner,
  generateEdgeMaterial,
  type EdgeCertificateProperties,
} from "./edge-certificate";

const ORIGIN = "admin-origin.test.example.com";
const arnOf = (n: number): string =>
  `arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-${String(n).padStart(12, "0")}`;

interface StoredObject {
  body: string;
  metadata: Record<string, string>;
  versionId: string;
}

type Tags = Record<string, string>;

const named = (name: string, status?: number): Error =>
  Object.assign(new Error(name), {
    name,
    ...(status === undefined ? {} : { $metadata: { httpStatusCode: status } }),
  });

const harness = () => {
  const objects = new Map<string, StoredObject>();
  const certs = new Map<string, Tags>();
  const imports: {
    arn: string;
    certificate: string;
    key: string;
    chain: string;
    tags: Tags;
  }[] = [];
  const deletes: string[] = [];
  let version = 0;
  let counter = 0;
  let missingKeyStatus: 404 | 403 = 404;
  let deleteError: Error | undefined;
  let failBundlePut = false;
  const s3 = {
    send: jest.fn(async (command: unknown) => {
      if (command instanceof PutObjectCommand) {
        const input = command.input;
        if (failBundlePut && String(input.Key).endsWith(".pem") && !String(input.Key).endsWith("-ca.pem")) {
          throw named("InternalError", 500);
        }
        version += 1;
        objects.set(`${input.Bucket}/${input.Key}`, {
          body: String(input.Body),
          metadata: input.Metadata ?? {},
          versionId: `v${version}`,
        });
        return { VersionId: `v${version}` };
      }
      const input = (command as HeadObjectCommand | GetObjectCommand).input;
      const stored = objects.get(`${input.Bucket}/${input.Key}`);
      if (stored === undefined) {
        // Without s3:ListBucket, S3 answers 403 for a key that does not exist.
        throw missingKeyStatus === 403
          ? named("Forbidden", 403)
          : named("NotFound", 404);
      }
      if (command instanceof HeadObjectCommand) {
        return { VersionId: stored.versionId, Metadata: stored.metadata };
      }
      return { Body: { transformToString: async () => stored.body } };
    }),
  } as unknown as S3Client;
  const acm = {
    send: jest.fn(async (command: unknown) => {
      if (command instanceof ImportCertificateCommand) {
        const input = command.input;
        if (input.CertificateArn !== undefined) {
          throw new Error("rotation must import a new certificate, not re-import");
        }
        counter += 1;
        const arn = arnOf(counter);
        const tags = Object.fromEntries(
          (input.Tags ?? []).map((tag) => [tag.Key, tag.Value]),
        ) as Tags;
        certs.set(arn, tags);
        imports.push({
          arn,
          certificate: Buffer.from(input.Certificate as Uint8Array).toString(),
          key: Buffer.from(input.PrivateKey as Uint8Array).toString(),
          chain: Buffer.from(input.CertificateChain as Uint8Array).toString(),
          tags,
        });
        return { CertificateArn: arn };
      }
      if (command instanceof ListTagsForCertificateCommand) {
        const tags = certs.get(command.input.CertificateArn as string);
        if (tags === undefined) {
          throw named("ResourceNotFoundException", 400);
        }
        return {
          Tags: Object.entries(tags).map(([Key, Value]) => ({ Key, Value })),
        };
      }
      if (command instanceof DeleteCertificateCommand) {
        const arn = command.input.CertificateArn as string;
        deletes.push(arn);
        if (deleteError !== undefined) {
          throw deleteError;
        }
        certs.delete(arn);
        return {};
      }
      throw new Error("unexpected ACM command");
    }),
  } as unknown as ACMClient;
  const provisioner = new EdgeCertificateProvisioner({
    acm,
    s3,
    now: () => new Date("2026-12-06T00:00:00Z"),
  });
  return {
    objects,
    certs,
    imports,
    deletes,
    s3,
    acm,
    provisioner,
    missingKeysAre403: () => {
      missingKeyStatus = 403;
    },
    failDelete: (error: Error) => {
      deleteError = error;
    },
    failBundle: () => {
      failBundlePut = true;
    },
  };
};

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

const PHYSICAL = "hemlig-edge-client-test";

const update = (
  next: EdgeCertificateProperties,
  old: EdgeCertificateProperties,
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Update",
    PhysicalResourceId: PHYSICAL,
    ResourceProperties: { ServiceToken: "x", ...next },
    OldResourceProperties: { ServiceToken: "x", ...old },
  }) as unknown as CloudFormationCustomResourceEvent;

const remove = (
  p: EdgeCertificateProperties = properties(),
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Delete",
    PhysicalResourceId: PHYSICAL,
    ResourceProperties: { ServiceToken: "x", ...p },
  }) as unknown as CloudFormationCustomResourceEvent;

const sha256 = (pem: string): string =>
  createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");

const dataOf = (result: Awaited<ReturnType<EdgeCertificateProvisioner["handle"]>>) =>
  (result as { Data: Record<string, string> }).Data;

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

  it("makes a new CA every time", async () => {
    const a = await generateEdgeMaterial("test", ORIGIN, new Date());
    const b = await generateEdgeMaterial("test", ORIGIN, new Date());
    expect(a.caPem).not.toBe(b.caPem);
    expect(a.leafSha256).not.toBe(b.leafSha256);
  });
});

describe("EdgeCertificateProvisioner", () => {
  it("creates: imports a tagged leaf as a new certificate and publishes only the CA", async () => {
    const h = harness();
    const result = await h.provisioner.handle(create());
    expect(result.PhysicalResourceId).toBe(PHYSICAL);
    const data = dataOf(result);
    expect(data.CertificateArn).toBe(arnOf(1));
    expect(data.TruststoreKey).toBe("edge/1.pem");
    expect(data.TruststoreVersion).toMatch(/^v\d+$/);
    expect(h.imports).toHaveLength(1);
    const imported = h.imports[0];
    expect(imported?.tags).toEqual({
      "hemlig:purpose": "edge-client",
      "hemlig:environment": "test",
      "hemlig:generation": "1",
    });
    expect(sha256(imported?.certificate as string)).toBe(data.LeafSha256);
    expect(data.ClientCertSha256List).toBe(data.LeafSha256);

    const bundle = h.objects.get("truststore-bucket/edge/1.pem");
    expect(bundle?.versionId).toBe(data.TruststoreVersion);
    expect(bundle?.metadata["certificate-arn"]).toBe(arnOf(1));
    expect(bundle?.body.match(/BEGIN CERTIFICATE/g)).toHaveLength(1);
    expect(bundle?.body).toBe(imported?.chain);
    expect(
      new X509Certificate(imported?.certificate as string).verify(
        new X509Certificate(bundle?.body as string).publicKey,
      ),
    ).toBe(true);
  });

  it("never persists the CA key: the only private key leaves for ACM, and it is the leaf's", async () => {
    const h = harness();
    const result = await h.provisioner.handle(create());
    const imported = h.imports[0];
    expect(imported?.key).toContain("BEGIN PRIVATE KEY");
    const everythingElse = JSON.stringify({
      objects: [...h.objects.values()],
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

  it("update with unchanged properties reports the existing certificate and changes nothing", async () => {
    const h = harness();
    const created = await h.provisioner.handle(create());
    const putsBefore = (h.s3.send as jest.Mock).mock.calls.filter(
      ([c]) => c instanceof PutObjectCommand,
    ).length;
    const again = await h.provisioner.handle(update(properties(), properties()));
    expect(again).toEqual(created);
    expect(h.imports).toHaveLength(1);
    expect(h.deletes).toEqual([]);
    expect(
      (h.s3.send as jest.Mock).mock.calls.filter(
        ([c]) => c instanceof PutObjectCommand,
      ),
    ).toHaveLength(putsBefore);
  });

  it("reissues generation 1 when its truststore object is gone", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    h.objects.clear();
    const result = await h.provisioner.handle(update(properties(), properties()));
    expect(dataOf(result).CertificateArn).toBe(arnOf(2));
    expect(h.imports).toHaveLength(2);
  });

  it("rotation imports a NEW certificate and trusts both CAs for the overlap", async () => {
    const h = harness();
    const first = dataOf(await h.provisioner.handle(create()));
    const result = await h.provisioner.handle(
      update(properties("2"), properties("1")),
    );
    const second = dataOf(result);
    expect(result.PhysicalResourceId).toBe(PHYSICAL);
    // A new ARN: the live distribution keeps presenting generation 1 until
    // CloudFormation updates it.
    expect(first.CertificateArn).toBe(arnOf(1));
    expect(second.CertificateArn).toBe(arnOf(2));
    expect(h.imports[1]?.tags["hemlig:generation"]).toBe("2");
    expect(h.certs.has(arnOf(1))).toBe(true);
    expect(second.TruststoreKey).toBe("edge/2.pem");
    expect(second.LeafSha256).not.toBe(first.LeafSha256);
    expect(second.ClientCertSha256List).toBe(
      `${second.LeafSha256},${first.LeafSha256}`,
    );
    const bundle = h.objects.get("truststore-bucket/edge/2.pem");
    expect(bundle?.metadata["previous-certificate-arn"]).toBe(arnOf(1));
    const parts = (bundle?.body as string)
      .split(/(?<=-----END CERTIFICATE-----\n)/)
      .filter((part) => part.trim() !== "");
    expect(parts).toHaveLength(2);
    expect(
      new X509Certificate(h.imports[1]?.certificate as string).verify(
        new X509Certificate(parts[0] as string).publicKey,
      ),
    ).toBe(true);
    expect(
      new X509Certificate(h.imports[0]?.certificate as string).verify(
        new X509Certificate(parts[1] as string).publicKey,
      ),
    ).toBe(true);
  });

  it("keeps current and previous, and deletes a generation only once a later one supersedes it", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    expect(h.deletes).toEqual([]);
    const third = dataOf(
      await h.provisioner.handle(update(properties("3"), properties("2"))),
    );
    // Generation 1 is superseded by 3; 2 is kept for rollback.
    expect(h.deletes).toEqual([arnOf(1)]);
    expect([...h.certs.keys()].sort()).toEqual([arnOf(2), arnOf(3)]);
    expect(String(third.ClientCertSha256List).split(",")).toHaveLength(2);
    const bundle = h.objects.get("truststore-bucket/edge/3.pem")?.body as string;
    expect(bundle.match(/BEGIN CERTIFICATE/g)).toHaveLength(2);
    // Generation 1's CA is no longer in the truststore: its leaf cannot connect.
    const gen1Ca = h.objects.get("truststore-bucket/edge/1-ca.pem")?.body as string;
    expect(bundle).not.toContain(gen1Ca);
  });

  it("a CloudFormation rollback restores the previous ARN without minting another CA", async () => {
    const h = harness();
    const first = dataOf(await h.provisioner.handle(create()));
    await h.provisioner.handle(update(properties("2"), properties("1")));
    const importsBefore = h.imports.length;
    // The update to generation 2 failed downstream: CloudFormation sends
    // Update(new = generation 1, old = generation 2).
    const rolledBack = dataOf(
      await h.provisioner.handle(update(properties("1"), properties("2"))),
    );
    expect(rolledBack).toEqual(first);
    expect(rolledBack.CertificateArn).toBe(arnOf(1));
    expect(h.imports).toHaveLength(importsBefore);
    // The abandoned generation 2 certificate is cleaned up.
    expect(h.deletes).toEqual([arnOf(2)]);
    expect([...h.certs.keys()]).toEqual([arnOf(1)]);
  });

  it("rolling back from generation 3 to 2 keeps 2's own previous trust", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    const second = dataOf(
      await h.provisioner.handle(update(properties("2"), properties("1"))),
    );
    await h.provisioner.handle(update(properties("3"), properties("2")));
    const rolledBack = dataOf(
      await h.provisioner.handle(update(properties("2"), properties("3"))),
    );
    expect(rolledBack).toEqual(second);
    // 1 was deleted by the rotation to 3; 3 is abandoned now; 2 remains.
    expect([...h.certs.keys()]).toEqual([arnOf(2)]);
  });

  it("refuses to delete or reuse a certificate whose tags do not match", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    // Someone retagged generation 1's certificate.
    h.certs.set(arnOf(1), { "hemlig:purpose": "something-else" });
    await h.provisioner.handle(update(properties("3"), properties("2")));
    expect(h.deletes).toEqual([]);
    expect(h.certs.has(arnOf(1))).toBe(true);

    // A foreign ARN planted in a bundle's metadata is never deleted either.
    const foreign = arnOf(99);
    h.certs.set(foreign, {});
    const bundle = h.objects.get("truststore-bucket/edge/3.pem");
    if (bundle !== undefined) {
      bundle.metadata["previous-certificate-arn"] = foreign;
    }
    await h.provisioner.handle(remove(properties("3")));
    expect(h.deletes).not.toContain(foreign);
    expect(h.certs.has(foreign)).toBe(true);
    // A rolled-back generation whose certificate now carries wrong tags is not reused.
    const reissued = await h.provisioner.handle(update(properties("1"), properties("3")));
    expect(dataOf(reissued).CertificateArn).not.toBe(arnOf(1));
    warn.mockRestore();
  });

  it("removes a just-imported certificate when the bundle cannot be written", async () => {
    const h = harness();
    h.failBundle();
    await expect(h.provisioner.handle(create())).rejects.toThrow("InternalError");
    expect(h.deletes).toEqual([arnOf(1)]);
    expect(h.certs.size).toBe(0);
  });

  it("reads a 403 for a missing key (no s3:ListBucket) as missing, and still issues", async () => {
    const h = harness();
    h.missingKeysAre403();
    const created = await h.provisioner.handle(create());
    expect(dataOf(created).CertificateArn).toBe(arnOf(1));
    const rotated = await h.provisioner.handle(
      update(properties("2"), properties("1")),
    );
    expect(String(dataOf(rotated).ClientCertSha256List).split(",")).toHaveLength(2);
  });

  it("surfaces a denied write rather than hiding it", async () => {
    const h = harness();
    (h.s3.send as jest.Mock).mockImplementation(async (command: unknown) => {
      if (command instanceof PutObjectCommand) {
        throw named("AccessDenied", 403);
      }
      throw named("Forbidden", 403);
    });
    // Reads read as missing; the first write fails loudly.
    await expect(h.provisioner.handle(create())).rejects.toThrow("AccessDenied");
    expect(h.imports).toHaveLength(0);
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

  it("delete removes the current and previous certificates and tolerates failure", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    await h.provisioner.handle(remove(properties("2")));
    expect(h.deletes.sort()).toEqual([arnOf(1), arnOf(2)]);
    expect(h.certs.size).toBe(0);

    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const again = harness();
    await again.provisioner.handle(create());
    again.failDelete(
      Object.assign(new Error("in use"), { name: "ResourceInUseException" }),
    );
    await expect(again.provisioner.handle(remove())).resolves.toEqual({
      PhysicalResourceId: PHYSICAL,
    });
    warn.mockRestore();
  });

  it("delete after a failed create (nothing written, bad properties) is a no-op", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    await expect(
      h.provisioner.handle(remove({ ...properties(), Generation: "bad" })),
    ).resolves.toEqual({ PhysicalResourceId: PHYSICAL });
    await expect(h.provisioner.handle(remove())).resolves.toEqual({
      PhysicalResourceId: PHYSICAL,
    });
    expect(h.deletes).toEqual([]);
    warn.mockRestore();
  });
});
