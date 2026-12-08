import {
  authorityKeyIdentifierValue,
  basicConstraintsValue,
  EKU,
  EXT,
  extendedKeyUsageValue,
  extension,
  keyIdentifierFromSpki,
  keyIdentifierValue,
  keyUsageValue,
} from "../pki/asn1/extensions";
import { fromPem } from "../pki/asn1/pem";
import { parseCertificate, type ParsedCertificate } from "../pki/asn1/certificate";
import {
  days,
  hours,
  makeCert,
  makeIntermediate,
  makeRoot,
  newKey,
  subjectDer,
  type TestCert,
  type TestKey,
} from "../pki/__fixtures__/testkit";
import { createRealIssuer, type RealIssuer } from "./identity-fixtures";
import {
  createAnchorCache,
  isSupportedIdentityCertificate,
  parseIdentityRootPem,
  verifyIdentityCertificate,
} from "./identity-chain";

// Reassigned after the slow key generation below: leaves are valid from a minute before issuance.
let now = new Date();

describe("identity chain verifier with leaves from the real IssuerService", () => {
  jest.setTimeout(300_000);
  let issuer: RealIssuer;
  let root: ParsedCertificate;
  const leaves = new Map<number, string>();

  beforeAll(async () => {
    issuer = createRealIssuer();
    leaves.set(2048, await issuer.issueLeaf(2048));
    root = parseIdentityRootPem(issuer.record().rootCertificatePem) as ParsedCertificate;
    for (const bits of [3072, 4096]) {
      leaves.set(bits, await issuer.issueLeaf(bits));
    }
    now = new Date();
  });

  it("parses the forge-built root", () => {
    expect(root).toBeDefined();
    expect(isSupportedIdentityCertificate(root)).toBe(true);
  });

  it.each([2048, 3072, 4096])(
    "accepts an RSA-%i leaf the strict parser must understand",
    (bits) => {
      const der = fromPem(leaves.get(bits) as string, "CERTIFICATE");
      const result = verifyIdentityCertificate(der, root, now);
      expect(result).toMatchObject({ ok: true });
      if (result.ok) {
        expect(fromPem(result.pem, "CERTIFICATE").equals(der)).toBe(true);
      }
    },
  );

  it("refuses the same leaf after it expires and before it begins", () => {
    const der = fromPem(leaves.get(2048) as string, "CERTIFICATE");
    expect(
      verifyIdentityCertificate(der, root, new Date(now.getTime() + days(400))),
    ).toEqual({ ok: false, reason: "not_valid" });
    expect(
      verifyIdentityCertificate(der, root, new Date(now.getTime() - days(1))),
    ).toEqual({ ok: false, reason: "not_valid" });
  });

  it("refuses trailing bytes after the certificate", () => {
    const der = fromPem(leaves.get(2048) as string, "CERTIFICATE");
    expect(
      verifyIdentityCertificate(Buffer.concat([der, Buffer.from([0])]), root, now),
    ).toEqual({ ok: false, reason: "malformed" });
  });
});

describe("identity chain verifier refusals", () => {
  jest.setTimeout(300_000);
  let rootCert: TestCert;
  let rootParsed: ParsedCertificate;
  let leafKey: TestKey;

  const leafExtensions = (
    key: TestKey,
    options: { eku?: readonly string[]; aki?: Buffer | null; critical?: Buffer } = {},
  ): Buffer[] => [
    extension(EXT.basicConstraints, true, basicConstraintsValue(false)),
    extension(EXT.keyUsage, true, keyUsageValue(["digitalSignature"])),
    ...(options.eku === undefined
      ? []
      : [extension(EXT.extendedKeyUsage, false, extendedKeyUsageValue(options.eku))]),
    extension(EXT.subjectKeyIdentifier, false, keyIdentifierValue(keyIdentifierFromSpki(key.spkiDer))),
    ...(options.aki === null
      ? []
      : [
          extension(
            EXT.authorityKeyIdentifier,
            false,
            authorityKeyIdentifierValue(
              options.aki ?? keyIdentifierFromSpki(rootCert.key.spkiDer),
            ),
          ),
        ]),
    ...(options.critical === undefined ? [] : [options.critical]),
  ];

  const issue = (
    overrides: {
      issuer?: TestCert;
      key?: TestKey;
      signedBy?: TestKey;
      subject?: Buffer;
      notBefore?: Date;
      notAfter?: Date;
      eku?: readonly string[];
      aki?: Buffer | null;
      critical?: Buffer;
    } = {},
  ): Buffer => {
    const key = overrides.key ?? leafKey;
    return makeCert({
      issuer: overrides.issuer ?? rootCert,
      key,
      subject: overrides.subject ?? subjectDer("hemlig-prod-east"),
      extensions: leafExtensions(key, overrides),
      ...(overrides.signedBy === undefined ? {} : { signedBy: overrides.signedBy }),
      ...(overrides.notBefore === undefined ? {} : { notBefore: overrides.notBefore }),
      ...(overrides.notAfter === undefined ? {} : { notAfter: overrides.notAfter }),
    }).cert.der;
  };

  const verify = (der: Buffer, anchor: ParsedCertificate = rootParsed) =>
    verifyIdentityCertificate(der, anchor, now);

  beforeAll(async () => {
    rootCert = await makeRoot({
      algorithm: "RSA_3072",
      subject: "Hemlig test Issuing Root",
    });
    rootParsed = rootCert.cert;
    leafKey = await newKey("RSA_3072");
  });

  it("accepts a well-formed leaf (control)", () => {
    expect(verify(issue({ eku: [EKU.clientAuth] }))).toMatchObject({ ok: true });
    expect(verify(issue({ eku: [EKU.any] }))).toMatchObject({ ok: true });
    expect(verify(issue())).toMatchObject({ ok: true });
  });

  it("refuses a self-signed certificate carrying the root's subject and key identifier", () => {
    const der = makeCert({
      key: leafKey,
      subject: rootCert.cert.subjectDer,
      extensions: [
        extension(EXT.basicConstraints, true, basicConstraintsValue(false)),
        extension(EXT.subjectKeyIdentifier, false, keyIdentifierValue(keyIdentifierFromSpki(rootCert.key.spkiDer))),
      ],
    }).cert.der;
    expect(verify(der)).toEqual({ ok: false, reason: "untrusted" });
  });

  it("refuses a leaf with the root's name signed by another key", async () => {
    const forger = await newKey("RSA_3072");
    expect(verify(issue({ signedBy: forger }))).toEqual({
      ok: false,
      reason: "untrusted",
    });
  });

  it("refuses a leaf from an unrelated issuer", async () => {
    const other = await makeRoot({ algorithm: "RSA_3072", subject: "Other Root" });
    expect(verify(issue({ issuer: other, aki: null }))).toEqual({
      ok: false,
      reason: "untrusted",
    });
  });

  it("refuses an authority key identifier that is not the root's", () => {
    expect(verify(issue({ aki: Buffer.alloc(20, 7) }))).toEqual({
      ok: false,
      reason: "untrusted",
    });
  });

  it("lets the signature decide when the root has no subject key identifier", async () => {
    const bare = await makeRoot({
      algorithm: "RSA_3072",
      subject: "Bare Root",
      extensions: () => [
        extension(EXT.basicConstraints, true, basicConstraintsValue(true)),
        extension(EXT.keyUsage, true, keyUsageValue(["keyCertSign"])),
      ],
    });
    expect(bare.cert.subjectKeyIdentifier).toBeUndefined();
    const key = await newKey("RSA_3072");
    const good = makeCert({
      issuer: bare,
      key,
      subject: subjectDer("hemlig-prod-east"),
      extensions: leafExtensions(key, { aki: Buffer.alloc(20, 3) }),
    }).cert.der;
    expect(verify(good, bare.cert)).toMatchObject({ ok: true });
    const forger = await newKey("RSA_3072");
    const forged = makeCert({
      issuer: bare,
      signedBy: forger,
      key,
      subject: subjectDer("hemlig-prod-east"),
      extensions: leafExtensions(key, { aki: Buffer.alloc(20, 3) }),
    }).cert.der;
    expect(verify(forged, bare.cert)).toEqual({ ok: false, reason: "untrusted" });
  });

  it("refuses a PKI-module style chain: a leaf under an intermediate", async () => {
    const intermediate = await makeIntermediate(rootCert, {
      key: await newKey("RSA_3072"),
    });
    const der = issue({ issuer: intermediate, aki: null });
    expect(verify(der)).toEqual({ ok: false, reason: "untrusted" });
  });

  it("refuses an expired and a not yet valid leaf", () => {
    expect(
      verify(
        issue({
          notBefore: new Date(now.getTime() - days(30)),
          notAfter: new Date(now.getTime() - days(1)),
        }),
      ),
    ).toEqual({ ok: false, reason: "not_valid" });
    expect(
      verify(
        issue({
          notBefore: new Date(now.getTime() + hours(1)),
          notAfter: new Date(now.getTime() + days(30)),
        }),
      ),
    ).toEqual({ ok: false, reason: "not_valid" });
  });

  it("refuses a leaf under an expired root", async () => {
    const expiredRoot = await makeRoot({
      algorithm: "RSA_3072",
      subject: "Hemlig test Issuing Root",
      notBefore: new Date(now.getTime() - days(30)),
      notAfter: new Date(now.getTime() - days(1)),
    });
    const key = await newKey("RSA_3072");
    const der = makeCert({
      issuer: expiredRoot,
      key,
      subject: subjectDer("hemlig-prod-east"),
      extensions: leafExtensions(key, { aki: null }),
    }).cert.der;
    expect(verify(der, expiredRoot.cert)).toEqual({ ok: false, reason: "not_valid" });
  });

  it("refuses a leaf whose extended key usage excludes client authentication", () => {
    expect(verify(issue({ eku: [EKU.serverAuth] }))).toEqual({
      ok: false,
      reason: "unsupported",
    });
  });

  it("refuses an unrecognized critical extension", () => {
    const unknown = extension("1.3.6.1.4.1.99999.1", true, Buffer.from([0x05, 0x00]));
    expect(verify(issue({ critical: unknown }))).toEqual({
      ok: false,
      reason: "unsupported",
    });
  });

  it("refuses unsupported leaf keys", async () => {
    const ed = await newKey("ED25519");
    expect(verify(issue({ key: ed }))).toEqual({ ok: false, reason: "unsupported" });
  });

  it("refuses an Ed25519 root as the anchor", async () => {
    const edRoot = await makeRoot({ algorithm: "ED25519" });
    expect(isSupportedIdentityCertificate(edRoot.cert)).toBe(false);
  });

  it("refuses garbage and a truncated certificate", () => {
    expect(verify(Buffer.from([0x30, 0x03, 0x01, 0x01, 0x00]))).toEqual({
      ok: false,
      reason: "malformed",
    });
    const der = issue();
    expect(verify(der.subarray(0, der.length - 5))).toEqual({
      ok: false,
      reason: "malformed",
    });
  });

  it("never calls a parsed certificate valid without verifying its signature", () => {
    const der = Buffer.from(issue());
    // Flip a bit in the last signature byte.
    der[der.length - 1] = (der[der.length - 1] as number) ^ 1;
    expect(parseCertificate(der)).toBeDefined();
    expect(verify(der)).toEqual({ ok: false, reason: "untrusted" });
  });

  it("allows P-256 and P-384 keys in the predicate", async () => {
    expect(isSupportedIdentityCertificate((await makeRoot({ algorithm: "ECDSA_P256" })).cert)).toBe(true);
    expect(isSupportedIdentityCertificate((await makeRoot({ algorithm: "ECDSA_P384" })).cert)).toBe(true);
  });
});

describe("identity anchor cache", () => {
  let rootPem: string;
  beforeAll(async () => {
    rootPem = (await makeRoot({ algorithm: "RSA_3072", subject: "Cache Root" })).pem;
  });

  const setup = () => {
    let clock = 1_000_000;
    const load = jest.fn();
    const cache = createAnchorCache({
      load,
      now: () => clock,
      positiveTtlMs: 5 * 60_000,
      negativeTtlMs: 30_000,
    });
    return { load, cache, advance: (ms: number) => (clock += ms) };
  };

  it("caches a root for five minutes", async () => {
    const { load, cache, advance } = setup();
    load.mockResolvedValue({ rootCertificatePem: rootPem });
    expect(await cache.get()).toBeDefined();
    advance(299_000);
    await cache.get();
    expect(load).toHaveBeenCalledTimes(1);
    advance(2_000);
    await cache.get();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("caches a missing issuer for 30 seconds", async () => {
    const { load, cache, advance } = setup();
    load.mockResolvedValue(undefined);
    expect(await cache.get()).toBeUndefined();
    advance(29_000);
    expect(await cache.get()).toBeUndefined();
    expect(load).toHaveBeenCalledTimes(1);
    advance(2_000);
    load.mockResolvedValue({ rootCertificatePem: rootPem });
    expect(await cache.get()).toBeDefined();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("serves the stale root when a refresh fails, and retries after 30 seconds", async () => {
    const { load, cache, advance } = setup();
    load.mockResolvedValueOnce({ rootCertificatePem: rootPem });
    const first = await cache.get();
    advance(301_000);
    load.mockRejectedValue(new Error("dynamo down"));
    expect(await cache.get()).toBe(first);
    expect(load).toHaveBeenCalledTimes(2);
    advance(10_000);
    expect(await cache.get()).toBe(first);
    expect(load).toHaveBeenCalledTimes(2);
    advance(21_000);
    expect(await cache.get()).toBe(first);
    expect(load).toHaveBeenCalledTimes(3);
  });

  it("throws when the first load fails, and recovers later", async () => {
    const { load, cache } = setup();
    load.mockRejectedValueOnce(new Error("dynamo down"));
    await expect(cache.get()).rejects.toThrow("dynamo down");
    load.mockResolvedValue({ rootCertificatePem: rootPem });
    expect(await cache.get()).toBeDefined();
  });

  it("throws on an unreadable stored root instead of treating it as absent", async () => {
    const { load, cache } = setup();
    load.mockResolvedValue({ rootCertificatePem: "not a certificate" });
    await expect(cache.get()).rejects.toThrow();
  });

  it("shares one in-flight load between concurrent callers", async () => {
    const { load, cache } = setup();
    load.mockResolvedValue({ rootCertificatePem: rootPem });
    await Promise.all([cache.get(), cache.get(), cache.get()]);
    expect(load).toHaveBeenCalledTimes(1);
  });
});
