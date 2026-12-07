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
  const s3 = {
    send: jest.fn(async (command: unknown) => {
      commands.push((command as object).constructor.name);
      if (command instanceof PutObjectCommand) {
        if (failPut) {
          throw named("InternalError");
        }
        const input = command.input;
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
        const latest = versions.get(`${command.input.Bucket}/${command.input.Key}`)?.at(-1);
        if (latest === undefined) {
          throw Object.assign(new Error("NotFound"), { name: "NotFound", $metadata: { httpStatusCode: 404 } });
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

  it("an update with no change fails clearly when its bundle is gone", async () => {
    const h = harness();
    const first = await h.provisioner.handle(create());
    h.versions.clear();
    await expect(
      h.provisioner.handle(update(properties(), properties(), first.PhysicalResourceId)),
    ).rejects.toThrow(/could not be read \(NotFound\)/);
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
      await expect(
        h.provisioner.handle(remove(arnOf(1))),
      ).resolves.toEqual({ PhysicalResourceId: arnOf(1) });
      expect(h.deletes).toEqual([arnOf(1)]);
      expect([...h.certs.keys()]).toEqual([arnOf(2)]);
      expect(h.commands).not.toContain("ListCertificatesCommand");
      expect(h.commands.filter((c) => c === "HeadObjectCommand")).toHaveLength(0);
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

    it("logs and succeeds when ACM refuses because the certificate is still in use", async () => {
      const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
      const h = harness();
      await h.provisioner.handle(create());
      h.inUse.add(arnOf(1));
      await expect(h.provisioner.handle(remove(arnOf(1)))).resolves.toEqual({
        PhysicalResourceId: arnOf(1),
      });
      expect(h.deletes).toEqual([arnOf(1)]);
      expect(warn).toHaveBeenCalled();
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
});
