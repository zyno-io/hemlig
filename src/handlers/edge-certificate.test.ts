import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {
  DeleteCertificateCommand,
  ImportCertificateCommand,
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

const ARN =
  "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012";

interface StoredObject {
  body: string;
  metadata: Record<string, string>;
  versionId: string;
}

const harness = () => {
  const objects = new Map<string, StoredObject>();
  const imports: {
    arn: string | undefined;
    certificate: string;
    key: string;
    chain: string;
    tags: unknown;
  }[] = [];
  const deletes: string[] = [];
  let version = 0;
  let notFoundOnReimport = false;
  let deleteError: Error | undefined;
  const missing = (name: string): Error =>
    Object.assign(new Error(name), { name });
  const s3 = {
    send: jest.fn(async (command: unknown) => {
      if (command instanceof PutObjectCommand) {
        const input = command.input;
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
        throw missing("NotFound");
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
        if (input.CertificateArn !== undefined && notFoundOnReimport) {
          throw missing("ResourceNotFoundException");
        }
        imports.push({
          arn: input.CertificateArn,
          certificate: Buffer.from(input.Certificate as Uint8Array).toString(),
          key: Buffer.from(input.PrivateKey as Uint8Array).toString(),
          chain: Buffer.from(input.CertificateChain as Uint8Array).toString(),
          tags: input.Tags,
        });
        return { CertificateArn: input.CertificateArn ?? ARN };
      }
      if (command instanceof DeleteCertificateCommand) {
        deletes.push(command.input.CertificateArn as string);
        if (deleteError !== undefined) {
          throw deleteError;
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
  });
  return {
    objects,
    imports,
    deletes,
    s3,
    acm,
    provisioner,
    failReimportWithNotFound: () => {
      notFoundOnReimport = true;
    },
    failDelete: (error: Error) => {
      deleteError = error;
    },
  };
};

const properties = (generation = "1"): EdgeCertificateProperties => ({
  Generation: generation,
  TruststoreBucket: "truststore-bucket",
  TruststoreKeyPrefix: "edge",
  EnvironmentName: "test",
});

const create = (p = properties()): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Create",
    ResourceProperties: { ServiceToken: "x", ...p },
  }) as unknown as CloudFormationCustomResourceEvent;

const update = (
  next: EdgeCertificateProperties,
  old: EdgeCertificateProperties,
  physicalId = ARN,
): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Update",
    PhysicalResourceId: physicalId,
    ResourceProperties: { ServiceToken: "x", ...next },
    OldResourceProperties: { ServiceToken: "x", ...old },
  }) as unknown as CloudFormationCustomResourceEvent;

const remove = (physicalId: string): CloudFormationCustomResourceEvent =>
  ({
    RequestType: "Delete",
    PhysicalResourceId: physicalId,
    ResourceProperties: { ServiceToken: "x", ...properties() },
  }) as unknown as CloudFormationCustomResourceEvent;

const sha256 = (pem: string): string =>
  createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");

const dataOf = (result: Awaited<ReturnType<EdgeCertificateProvisioner["handle"]>>) =>
  (result as { Data: Record<string, string> }).Data;

describe("generateEdgeMaterial", () => {
  it("signs a clientAuth P-256 leaf with a one-shot CA", async () => {
    const material = await generateEdgeMaterial("test", new Date());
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

  it("makes a new CA every time", async () => {
    const a = await generateEdgeMaterial("test", new Date());
    const b = await generateEdgeMaterial("test", new Date());
    expect(a.caPem).not.toBe(b.caPem);
    expect(a.leafSha256).not.toBe(b.leafSha256);
  });
});

describe("EdgeCertificateProvisioner", () => {
  it("creates: imports the leaf with a tagged ARN and publishes only the CA", async () => {
    const h = harness();
    const result = await h.provisioner.handle(create());
    expect(result.PhysicalResourceId).toBe(ARN);
    const data = dataOf(result);
    expect(data.CertificateArn).toBe(ARN);
    expect(data.TruststoreKey).toBe("edge/1.pem");
    expect(data.TruststoreVersion).toMatch(/^v\d+$/);
    expect(h.imports).toHaveLength(1);
    const imported = h.imports[0];
    expect(imported?.arn).toBeUndefined();
    expect(imported?.tags).toEqual(
      expect.arrayContaining([
        { Key: "hemlig:purpose", Value: "edge-origin-client" },
      ]),
    );
    expect(sha256(imported?.certificate as string)).toBe(data.LeafSha256);
    expect(data.ClientCertSha256List).toBe(data.LeafSha256);

    const bundle = h.objects.get("truststore-bucket/edge/1.pem");
    expect(bundle?.versionId).toBe(data.TruststoreVersion);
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
    // The key handed to ACM matches the leaf, so it cannot be the CA key.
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
    expect(
      (h.s3.send as jest.Mock).mock.calls.filter(
        ([c]) => c instanceof PutObjectCommand,
      ),
    ).toHaveLength(putsBefore);
  });

  it("update with unchanged properties reissues when the truststore object is gone", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    h.objects.clear();
    const result = await h.provisioner.handle(update(properties(), properties()));
    expect(result.PhysicalResourceId).toBe(ARN);
    expect(h.imports).toHaveLength(2);
    expect(h.imports[1]?.arn).toBe(ARN);
  });

  it("rotation re-imports under the same ARN and trusts both CAs for the overlap", async () => {
    const h = harness();
    const first = dataOf(await h.provisioner.handle(create()));
    const result = await h.provisioner.handle(
      update(properties("2"), properties("1")),
    );
    const second = dataOf(result);
    expect(result.PhysicalResourceId).toBe(ARN);
    expect(h.imports[1]?.arn).toBe(ARN);
    expect(h.imports[1]?.tags).toBeUndefined();
    expect(second.TruststoreKey).toBe("edge/2.pem");
    expect(second.LeafSha256).not.toBe(first.LeafSha256);
    expect(second.ClientCertSha256List).toBe(
      `${second.LeafSha256},${first.LeafSha256}`,
    );
    const bundle = h.objects.get("truststore-bucket/edge/2.pem")?.body as string;
    expect(bundle.match(/BEGIN CERTIFICATE/g)).toHaveLength(2);
    const [current, previous] = bundle
      .split(/(?<=-----END CERTIFICATE-----\n)/)
      .filter((part) => part.trim() !== "");
    expect(
      new X509Certificate(h.imports[1]?.certificate as string).verify(
        new X509Certificate(current as string).publicKey,
      ),
    ).toBe(true);
    expect(
      new X509Certificate(h.imports[0]?.certificate as string).verify(
        new X509Certificate(previous as string).publicKey,
      ),
    ).toBe(true);

    // The next rotation drops the generation-1 CA.
    const third = dataOf(
      await h.provisioner.handle(update(properties("3"), properties("2"))),
    );
    expect((third.ClientCertSha256List as string).split(",")).toEqual([
      third.LeafSha256,
      second.LeafSha256,
    ]);
    expect(
      (h.objects.get("truststore-bucket/edge/3.pem")?.body as string).match(
        /BEGIN CERTIFICATE/g,
      ),
    ).toHaveLength(2);
  });

  it("falls back to a fresh import when the certificate was deleted out of band", async () => {
    const h = harness();
    await h.provisioner.handle(create());
    h.failReimportWithNotFound();
    const result = await h.provisioner.handle(
      update(properties("2"), properties("1")),
    );
    expect(h.imports.at(-1)?.arn).toBeUndefined();
    expect(result.PhysicalResourceId).toBe(ARN);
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
    ]) {
      await expect(h.provisioner.handle(create(bad))).rejects.toThrow();
    }
    expect(h.imports).toHaveLength(0);
  });

  it("delete removes the certificate and tolerates failure", async () => {
    const h = harness();
    await h.provisioner.handle(remove(ARN));
    expect(h.deletes).toEqual([ARN]);
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    h.failDelete(Object.assign(new Error("in use"), { name: "ResourceInUseException" }));
    await expect(h.provisioner.handle(remove(ARN))).resolves.toEqual({
      PhysicalResourceId: ARN,
    });
    warn.mockRestore();
  });

  it("delete ignores a physical ID that is not a certificate ARN", async () => {
    const h = harness();
    await h.provisioner.handle(remove("2026/12/06/[$LATEST]abc"));
    expect(h.deletes).toEqual([]);
  });
});
