import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {
  DeleteCertificateCommand,
  ImportCertificateCommand,
  ListCertificatesCommand,
  ListTagsForCertificateCommand,
  type ACMClient,
} from "@aws-sdk/client-acm";
import {
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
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
  const deniedS3 = new Set<"list" | "head" | "get" | "put">();
  let pageSize = 100;
  let deleteError: Error | undefined;
  let failBundlePut = false;
  const s3 = {
    send: jest.fn(async (command: unknown) => {
      if (command instanceof PutObjectCommand) {
        const input = command.input;
        if (deniedS3.has("put")) {
          throw named("AccessDenied", 403);
        }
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
      if (command instanceof ListObjectsV2Command) {
        if (deniedS3.has("list")) {
          throw named("AccessDenied", 403);
        }
        const prefix = command.input.Prefix ?? "";
        const bucket = command.input.Bucket ?? "";
        return {
          Contents: [...objects.keys()]
            .filter((full) => full.startsWith(`${bucket}/${prefix}`))
            .sort()
            .slice(0, command.input.MaxKeys ?? 1000)
            .map((full) => ({ Key: full.slice(bucket.length + 1) })),
        };
      }
      const input = (command as HeadObjectCommand | GetObjectCommand).input;
      if (deniedS3.has(command instanceof HeadObjectCommand ? "head" : "get")) {
        throw named(command instanceof HeadObjectCommand ? "Forbidden" : "AccessDenied", 403);
      }
      const stored = objects.get(`${input.Bucket}/${input.Key}`);
      if (stored === undefined) {
        throw named("NotFound", 404);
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
      if (command instanceof ListCertificatesCommand) {
        const all = [...certs.keys()];
        const start = Number(command.input.NextToken ?? 0);
        const slice = all.slice(start, start + pageSize);
        return {
          CertificateSummaryList: slice.map((CertificateArn) => ({
            CertificateArn,
          })),
          ...(start + pageSize < all.length
            ? { NextToken: String(start + pageSize) }
            : {}),
        };
      }
      if (command instanceof ListTagsForCertificateCommand) {
        const tags = certs.get(command.input.CertificateArn as string);
        if (tags === undefined) {
          throw named("ResourceNotFoundException", 400);
        }
        // The role's ResourceTag condition: any other certificate is denied.
        if (
          tags["hemlig:purpose"] !== "edge-client" ||
          tags["hemlig:environment"] !== "test"
        ) {
          throw named("AccessDeniedException", 400);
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
    deny: (...operations: ("list" | "head" | "get" | "put")[]) => {
      for (const operation of operations) {
        deniedS3.add(operation);
      }
    },
    allow: () => deniedS3.clear(),
    pages: (size: number) => {
      pageSize = size;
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

  it("moving back keeps the departed generation trusted and alive", async () => {
    const h = harness();
    const first = dataOf(await h.provisioner.handle(create()));
    const second = dataOf(
      await h.provisioner.handle(update(properties("2"), properties("1"))),
    );
    const importsBefore = h.imports.length;
    // Generation 2 failed downstream, or the operator lowered the setting:
    // Update(new = 1, old = 2). The distribution still presents generation 2.
    const back = dataOf(
      await h.provisioner.handle(update(properties("1"), properties("2"))),
    );
    // The same certificate again: no new CA.
    expect(back.CertificateArn).toBe(first.CertificateArn);
    expect(h.imports).toHaveLength(importsBefore);
    expect(back.LeafSha256).toBe(first.LeafSha256);
    // A new bundle version trusts BOTH CAs, and the env lists BOTH fingerprints.
    expect(back.TruststoreVersion).not.toBe(first.TruststoreVersion);
    expect(back.TruststoreKey).toBe("edge/1.pem");
    expect(back.ClientCertSha256List).toBe(
      `${first.LeafSha256},${second.LeafSha256}`,
    );
    const bundle = h.objects.get("truststore-bucket/edge/1.pem");
    expect(bundle?.versionId).toBe(back.TruststoreVersion);
    expect(bundle?.metadata["previous-certificate-arn"]).toBe(arnOf(2));
    const parts = (bundle?.body as string)
      .split(/(?<=-----END CERTIFICATE-----\n)/)
      .filter((part) => part.trim() !== "");
    expect(parts).toHaveLength(2);
    expect(
      new X509Certificate(h.imports[1]?.certificate as string).verify(
        new X509Certificate(parts[1] as string).publicKey,
      ),
    ).toBe(true);
    // The certificate CloudFront is still presenting is not deleted.
    expect(h.deletes).toEqual([]);
    expect([...h.certs.keys()].sort()).toEqual([arnOf(1), arnOf(2)]);
  });

  it("moving back 3 to 2 deletes nothing; the next move forward retires the one left behind", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    const second = dataOf(
      await h.provisioner.handle(update(properties("2"), properties("1"))),
    );
    const third = dataOf(
      await h.provisioner.handle(update(properties("3"), properties("2"))),
    );
    expect(h.deletes).toEqual([arnOf(1)]);
    const back = dataOf(
      await h.provisioner.handle(update(properties("2"), properties("3"))),
    );
    expect(back.CertificateArn).toBe(second.CertificateArn);
    expect(back.ClientCertSha256List).toBe(
      `${second.LeafSha256},${third.LeafSha256}`,
    );
    expect(h.deletes).toEqual([arnOf(1)]);
    expect([...h.certs.keys()].sort()).toEqual([arnOf(2), arnOf(3)]);
    // Forward to 4 from 2: 2 (departed) is kept; 3 is older than both 4 and 2's
    // successor chain, so it is retired now.
    await h.provisioner.handle(update(properties("4"), properties("2")));
    expect([...h.certs.keys()].sort()).toEqual([arnOf(2), arnOf(4)]);
  });

  it("rolling 1, 2, back to 1, then on to 3 retires 2 only then", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    await h.provisioner.handle(update(properties("1"), properties("2")));
    expect(h.deletes).toEqual([]);
    await h.provisioner.handle(update(properties("3"), properties("1")));
    expect(h.deletes).toEqual([arnOf(2)]);
    expect([...h.certs.keys()].sort()).toEqual([arnOf(1), arnOf(3)]);
  });

  it("refuses a move back to a retired generation, changing nothing", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    await h.provisioner.handle(update(properties("3"), properties("2")));
    // Generation 1's certificate was deleted by the move to 3.
    expect(h.certs.has(arnOf(1))).toBe(false);
    const importsBefore = h.imports.length;
    const objectsBefore = new Map(h.objects);
    await expect(
      h.provisioner.handle(update(properties("1"), properties("3"))),
    ).rejects.toThrow(/Generation 1 was retired.*above 3/);
    expect(h.imports).toHaveLength(importsBefore);
    expect(h.deletes).toEqual([arnOf(1)]);
    expect(h.certs.has(arnOf(3))).toBe(true);
    expect(h.objects).toEqual(objectsBefore);
  });

  it("an unchanged update after a move reports the current bundle without rewriting it", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    const back = await h.provisioner.handle(update(properties("1"), properties("2")));
    const again = await h.provisioner.handle(update(properties("1"), properties("1")));
    expect(again).toEqual(back);
  });

  it("does not reuse or delete a certificate whose tags the role cannot read", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    // Retagged: the role's tag condition now denies ListTags on generation 1.
    h.certs.set(arnOf(1), { "hemlig:purpose": "something-else" });
    // Deleting: skipped with a log line, never failing the deploy.
    await h.provisioner.handle(update(properties("3"), properties("2")));
    expect(h.deletes).toEqual([]);
    expect(h.certs.has(arnOf(1))).toBe(true);
    expect(warn).toHaveBeenCalled();
    // Reusing: a denied tag read is an error, not "not ours".
    await expect(
      h.provisioner.handle(update(properties("1"), properties("3"))),
    ).rejects.toThrow("AccessDeniedException");
    warn.mockRestore();
  });

  it("removes a just-imported certificate when the bundle cannot be written", async () => {
    const h = harness();
    h.failBundle();
    await expect(h.provisioner.handle(create())).rejects.toThrow("InternalError");
    expect(h.deletes).toEqual([arnOf(1)]);
    expect(h.certs.size).toBe(0);
  });

  it("tells a missing key from a denied one: missing issues, denied fails the deploy", async () => {
    const h = harness();
    // Empty bucket: the listing finds nothing, so it is genuinely missing.
    const created = await h.provisioner.handle(create());
    expect(dataOf(created).CertificateArn).toBe(arnOf(1));
    for (const operation of ["list", "head", "get"] as const) {
      const d = harness();
      await d.provisioner.handle(create());
      await d.provisioner.handle(update(properties("2"), properties("1")));
      const importsBefore = d.imports.length;
      d.deny(operation);
      // Moving back reads the bundles with every operation.
      await expect(
        d.provisioner.handle(update(properties("1"), properties("2"))),
      ).rejects.toThrow(/AccessDenied|Forbidden/);
      // No silent reissue, no deletion, nothing minted.
      expect(d.imports).toHaveLength(importsBefore);
      expect(d.deletes).toEqual([]);
    }
  });

  it("a denied read on a forward rotation does not drop the overlap or mint", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    h.deny("list");
    await expect(
      h.provisioner.handle(update(properties("2"), properties("1"))),
    ).rejects.toThrow("AccessDenied");
    expect(h.imports).toHaveLength(1);
    expect(h.deletes).toEqual([]);
  });

  it("surfaces a denied write rather than hiding it", async () => {
    const h = harness();
    h.deny("put");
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

  it("delete finds certificates by tag in ACM, even when the bucket is already empty", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    await h.provisioner.handle(update(properties("2"), properties("1")));
    // Auto-delete has emptied the truststore bucket before the Delete event.
    h.objects.clear();
    // Foreign certificates: untagged, another purpose, another environment.
    h.certs.set(arnOf(90), {});
    h.certs.set(arnOf(91), { "hemlig:purpose": "something-else" });
    h.certs.set(arnOf(92), {
      "hemlig:purpose": "edge-client",
      "hemlig:environment": "other",
    });
    h.pages(2);
    await h.provisioner.handle(remove(properties("2")));
    expect(h.deletes.sort()).toEqual([arnOf(1), arnOf(2)]);
    expect([...h.certs.keys()].sort()).toEqual([arnOf(90), arnOf(91), arnOf(92)]);
  });

  it("delete tolerates a certificate that cannot be deleted yet", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    await h.provisioner.handle(create());
    h.failDelete(
      Object.assign(new Error("in use"), { name: "ResourceInUseException" }),
    );
    await expect(h.provisioner.handle(remove())).resolves.toEqual({
      PhysicalResourceId: PHYSICAL,
    });
    expect(h.deletes).toEqual([arnOf(1)]);
    warn.mockRestore();
  });

  it("delete with no usable environment is a no-op", async () => {
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const h = harness();
    await h.provisioner.handle(create());
    await expect(
      h.provisioner.handle(remove({ ...properties(), EnvironmentName: "Bad Name" })),
    ).resolves.toEqual({ PhysicalResourceId: PHYSICAL });
    expect(h.deletes).toEqual([]);
    warn.mockRestore();
  });
});
