import { createHash } from "node:crypto";
import {
  expectGolden,
  goldenFixtures as fixtures,
  makeIntermediate,
  makeRoot,
  newKey,
  subjectDer,
} from "../__fixtures__/testkit";
import type { PkiKeyAlgorithm } from "../types";
import { caSignatureAlgorithmIdentifier } from "./algorithms";
import {
  assembleCertificate,
  buildCaTbs,
  buildLeafTbs,
  buildRootTbs,
  generateSerial,
  parseCertificate,
  verifyCertificateSignature,
  type LeafTbsInput,
  type ParsedCertificate,
} from "./certificate";
import { children, explicit, parseDer, seq, tlv } from "./der";
import { EKU, EXT, extension } from "./extensions";

const serial = Buffer.from("0102030405060708090a0b0c0d0e0f1011121314", "hex");

/** Parses a TBS wrapped in a certificate with a placeholder signature. */
const unsigned = (tbs: Buffer): ParsedCertificate =>
  parseCertificate(
    assembleCertificate(
      tbs,
      caSignatureAlgorithmIdentifier("ECDSA_P256"),
      Buffer.alloc(8, 1),
    ),
  );

const leafInput = (
  issuer: ParsedCertificate,
  leafSpki: Buffer,
  overrides: Partial<LeafTbsInput> = {},
): LeafTbsInput => ({
  issuer,
  serial,
  notBefore: new Date("2026-11-22T00:00:00Z"),
  notAfter: new Date("2027-02-20T00:00:00Z"),
  subjectDer: subjectDer("api.example.com"),
  spkiDer: leafSpki,
  keyUsage: ["digitalSignature"],
  extendedKeyUsage: [EKU.serverAuth, EKU.clientAuth],
  san: {
    dns: ["api.example.com"],
    ip: ["10.0.0.5"],
    uri: ["spiffe://prod.example.com/ns/a"],
  },
  subjectEmpty: false,
  policies: ["1.3.6.1.4.1.99999.1"],
  ...overrides,
});

describe("buildLeafTbs", () => {
  it("matches the golden TBS and the criticality profile", async () => {
    const { issuer, leafSpki } = await fixtures();
    const { tbs } = buildLeafTbs(leafInput(issuer, leafSpki));
    expectGolden("leaf.tbs.der", tbs);

    const leaf = unsigned(tbs);
    expect(leaf.version).toBe(2);
    expect(leaf.serialHex).toBe(serial.toString("hex"));
    expect(
      leaf.extensions.map((extension) => [extension.oid, extension.critical]),
    ).toEqual([
      [EXT.basicConstraints, true],
      [EXT.keyUsage, true],
      [EXT.extendedKeyUsage, false],
      [EXT.subjectAltName, false],
      [EXT.subjectKeyIdentifier, false],
      [EXT.authorityKeyIdentifier, false],
      [EXT.certificatePolicies, false],
    ]);
    expect(leaf.basicConstraints).toEqual({
      ca: false,
      pathLen: undefined,
      critical: true,
    });
    expect(leaf.keyUsage).toEqual(["digitalSignature"]);
    expect(leaf.extendedKeyUsage).toEqual([EKU.serverAuth, EKU.clientAuth]);
  });

  it("sets SKI by RFC 7093 method 1 and AKI to the issuer SKI bytes", async () => {
    const { issuer, leafSpki } = await fixtures();
    const leaf = unsigned(buildLeafTbs(leafInput(issuer, leafSpki)).tbs);
    // P-256 SPKI ends with the 65-byte uncompressed point, the BIT STRING contents.
    const expected = createHash("sha256")
      .update(leafSpki.subarray(leafSpki.length - 65))
      .digest()
      .subarray(0, 20);
    expect(leaf.subjectKeyIdentifier?.toString("hex")).toBe(
      expected.toString("hex"),
    );
    expect(leaf.authorityKeyIdentifier?.toString("hex")).toBe(
      issuer.subjectKeyIdentifier?.toString("hex"),
    );
    const aki = leaf.extensions.find(
      (extension) => extension.oid === EXT.authorityKeyIdentifier,
    );
    expect(aki?.value.toString("hex")).toBe(
      `3016 8014 ${issuer.subjectKeyIdentifier?.toString("hex")}`.replace(
        / /g,
        "",
      ),
    );
  });

  it("copies the issuer DN byte for byte", async () => {
    const { issuer, leafSpki } = await fixtures();
    const { tbs } = buildLeafTbs(leafInput(issuer, leafSpki));
    expect(unsigned(tbs).issuerDer.equals(issuer.subjectDer)).toBe(true);
    expect(tbs.includes(issuer.subjectDer)).toBe(true);
  });

  it("makes SubjectAltName critical for an empty subject", async () => {
    const { issuer, leafSpki } = await fixtures();
    const empty = Buffer.from("3000", "hex");
    const { tbs } = buildLeafTbs(
      leafInput(issuer, leafSpki, {
        subjectDer: empty,
        subjectEmpty: true,
        policies: undefined,
      }),
    );
    expectGolden("leaf-empty-subject.tbs.der", tbs);
    const leaf = unsigned(tbs);
    expect(
      leaf.extensions.find((extension) => extension.oid === EXT.subjectAltName)
        ?.critical,
    ).toBe(true);
    expect(() =>
      buildLeafTbs(
        leafInput(issuer, leafSpki, {
          subjectDer: empty,
          subjectEmpty: true,
          san: {},
        }),
      ),
    ).toThrow(/SubjectAltName/);
  });

  it("encodes validity as UTCTime before 2050 and GeneralizedTime from 2050", async () => {
    const { issuer, leafSpki } = await fixtures();
    const { tbs } = buildLeafTbs(
      leafInput(issuer, leafSpki, {
        notBefore: new Date("2049-12-31T23:59:59Z"),
        notAfter: new Date("2050-03-01T00:00:00Z"),
      }),
    );
    expectGolden("leaf-2050.tbs.der", tbs);
    expect(
      tbs.includes(Buffer.from("170d3439313233313233353935395a", "hex")),
    ).toBe(true);
    expect(
      tbs.includes(Buffer.from("180f32303530303330313030303030305a", "hex")),
    ).toBe(true);
    const leaf = unsigned(tbs);
    expect(leaf.notBefore.toISOString()).toBe("2049-12-31T23:59:59.000Z");
    expect(leaf.notAfter.toISOString()).toBe("2050-03-01T00:00:00.000Z");
  });
});

describe("certificate parsing strictness", () => {
  const base = async () => {
    const { issuer, leafSpki } = await fixtures();
    const { tbs, signatureAlgorithm } = buildLeafTbs(
      leafInput(issuer, leafSpki),
    );
    return {
      kids: children(parseDer(tbs)).map((kid) => kid.raw),
      signatureAlgorithm,
    };
  };
  const extensionsBlock = explicit(3, seq());

  it.each([
    [
      "a duplicate [3] extensions block",
      [explicit(3, seq(extension("1.2.3.4", false, seq())))],
    ],
    ["a field after the extensions", [tlv(0xa4, Buffer.alloc(0))]],
    ["an out-of-order unique id", [tlv(0xa2, Buffer.from([0, 1]))]],
  ])("rejects %s", async (_, extra) => {
    const { kids, signatureAlgorithm } = await base();
    const tbs = seq(...kids, ...extra);
    expect(() =>
      parseCertificate(
        assembleCertificate(tbs, signatureAlgorithm, Buffer.alloc(8, 1)),
      ),
    ).toThrow();
    void extensionsBlock;
  });

  it("generates one canonical serial form", () => {
    for (let i = 0; i < 2000; i += 1) {
      const value = generateSerial();
      expect(value[0]).toBeGreaterThan(0);
      expect(value[0]).toBeLessThan(0x80);
    }
  });

  it("keeps the generated, encoded and parsed serial identical", async () => {
    const { issuer, leafSpki } = await fixtures();
    const generated = generateSerial();
    const { tbs, signatureAlgorithm } = buildLeafTbs(
      leafInput(issuer, leafSpki, { serial: generated }),
    );
    const parsed = parseCertificate(
      assembleCertificate(tbs, signatureAlgorithm, Buffer.alloc(8, 1)),
    );
    expect(parsed.serialHex).toBe(generated.toString("hex"));
    expect(parsed.serialHex).toHaveLength(40);
  });
});

describe("buildCaTbs", () => {
  it("builds the intermediate profile with critical constraints", async () => {
    const root = await makeRoot();
    const key = await newKey();
    const { tbs } = buildCaTbs({
      issuer: root.cert,
      serial,
      notBefore: new Date("2026-11-22T00:00:00Z"),
      notAfter: new Date("2028-11-22T00:00:00Z"),
      subjectDer: subjectDer("Issuing"),
      spkiDer: key.spkiDer,
      pathLen: 0,
      nameConstraints: {
        permitted: [{ type: "dns", value: "example.com" }],
        excluded: [],
      },
      extendedKeyUsage: [EKU.serverAuth],
    });
    const ca = unsigned(tbs);
    expect(
      ca.extensions.map((extension) => [extension.oid, extension.critical]),
    ).toEqual([
      [EXT.basicConstraints, true],
      [EXT.keyUsage, true],
      [EXT.nameConstraints, true],
      [EXT.extendedKeyUsage, false],
      [EXT.subjectKeyIdentifier, false],
      [EXT.authorityKeyIdentifier, false],
    ]);
    expect(ca.extensions[0]?.value.toString("hex")).toBe("30060101ff020100");
    expect(ca.extensions[1]?.value.toString("hex")).toBe("03020106");
    expect(ca.basicConstraints).toMatchObject({ ca: true, pathLen: 0 });
    expect(ca.nameConstraints?.permitted).toEqual([
      { type: "dns", value: "example.com" },
    ]);
  });
});

describe("certificate parsing and signatures", () => {
  it("verifies a chain and rejects the wrong key", async () => {
    const root = await makeRoot();
    const intermediate = await makeIntermediate(root);
    const other = await newKey("ECDSA_P384");
    expect(
      verifyCertificateSignature(intermediate.cert, root.cert.spkiDer),
    ).toBe(true);
    expect(verifyCertificateSignature(intermediate.cert, other.spkiDer)).toBe(
      false,
    );
    expect(verifyCertificateSignature(root.cert, root.cert.spkiDer)).toBe(true);
  });

  it("generates 20-byte positive serials with the top bit clear", () => {
    for (let i = 0; i < 50; i += 1) {
      const value = generateSerial();
      expect(value).toHaveLength(20);
      expect((value[0] as number) & 0x80).toBe(0);
      expect(value.some((byte) => byte !== 0)).toBe(true);
    }
  });

  it("rejects garbage", () => {
    expect(() => parseCertificate(Buffer.from("3000", "hex"))).toThrow();
    expect(() => parseCertificate(Buffer.from("deadbeef", "hex"))).toThrow();
  });
});

describe("buildRootTbs", () => {
  const algorithms: PkiKeyAlgorithm[] = [
    "ECDSA_P256",
    "ECDSA_P384",
    "RSA_3072",
    "ED25519",
  ];

  it.each([1, 2, 3, 4])(
    "encodes BasicConstraints pathLenConstraint %i in a root and in a CA-issuing intermediate",
    async (pathLen) => {
      const key = await newKey("ECDSA_P256");
      const rootBuilt = buildRootTbs({
        algorithm: "ECDSA_P256",
        serial,
        notBefore: new Date("2026-11-22T00:00:00Z"),
        notAfter: new Date("2036-11-22T00:00:00Z"),
        subjectDer: subjectDer("Hemlig Root"),
        spkiDer: key.spkiDer,
        pathLen,
      });
      const root = parseCertificate(
        assembleCertificate(rootBuilt.tbs, rootBuilt.signatureAlgorithm, key.sign(rootBuilt.tbs)),
      );
      expect(root.basicConstraints).toMatchObject({ ca: true, critical: true, pathLen });
      const childKey = await newKey("ECDSA_P256");
      const childBuilt = buildCaTbs({
        issuer: root,
        serial,
        notBefore: new Date("2026-11-23T00:00:00Z"),
        notAfter: new Date("2035-11-22T00:00:00Z"),
        subjectDer: subjectDer("Hemlig Mid"),
        spkiDer: childKey.spkiDer,
        pathLen: pathLen - 1,
      });
      const child = parseCertificate(
        assembleCertificate(childBuilt.tbs, childBuilt.signatureAlgorithm, key.sign(childBuilt.tbs)),
      );
      expect(child.basicConstraints).toMatchObject({ ca: true, critical: true, pathLen: pathLen - 1 });
    },
  );

  it.each(algorithms)(
    "builds a self-issued %s root without an AKI",
    async (algorithm) => {
      const key = await newKey(algorithm);
      const name = subjectDer("Hemlig Root");
      const built = buildRootTbs({
        algorithm,
        serial,
        notBefore: new Date("2026-11-22T00:00:00Z"),
        notAfter: new Date("2036-11-22T00:00:00Z"),
        subjectDer: name,
        spkiDer: key.spkiDer,
        pathLen: 1,
        nameConstraints: {
          permitted: [{ type: "dns", value: "example.com" }],
          excluded: [],
        },
        extendedKeyUsage: [EKU.serverAuth],
      });
      expect(
        built.signatureAlgorithm.equals(
          caSignatureAlgorithmIdentifier(algorithm),
        ),
      ).toBe(true);
      const root = assembleCertificate(
        built.tbs,
        built.signatureAlgorithm,
        key.sign(built.tbs),
      );
      const parsed = parseCertificate(root);
      expect(parsed.issuerDer.equals(parsed.subjectDer)).toBe(true);
      expect(parsed.basicConstraints).toMatchObject({
        ca: true,
        critical: true,
        pathLen: 1,
      });
      expect(parsed.keyUsageCritical).toBe(true);
      expect(parsed.keyUsage).toEqual(["keyCertSign", "cRLSign"]);
      expect(parsed.subjectKeyIdentifier).toBeDefined();
      expect(parsed.authorityKeyIdentifier).toBeUndefined();
      expect(
        parsed.extensions.map((entry) => [entry.oid, entry.critical]),
      ).toEqual([
        [EXT.basicConstraints, true],
        [EXT.keyUsage, true],
        [EXT.nameConstraints, true],
        [EXT.extendedKeyUsage, false],
        [EXT.subjectKeyIdentifier, false],
      ]);
      expect(verifyCertificateSignature(parsed, key.spkiDer)).toBe(true);
    },
  );

  it("omits NameConstraints when empty and rejects a mismatched key", async () => {
    const key = await newKey("ECDSA_P256");
    const input = {
      algorithm: "ECDSA_P256" as const,
      serial,
      notBefore: new Date("2026-11-22T00:00:00Z"),
      notAfter: new Date("2036-11-22T00:00:00Z"),
      subjectDer: subjectDer("Hemlig Root"),
      spkiDer: key.spkiDer,
      pathLen: 1,
    };
    const parsed = unsigned(
      buildRootTbs({
        ...input,
        nameConstraints: { permitted: [], excluded: [] },
      }).tbs,
    );
    expect(parsed.extensions.map((entry) => entry.oid)).toEqual([
      EXT.basicConstraints,
      EXT.keyUsage,
      EXT.subjectKeyIdentifier,
    ]);
    expect(() => buildRootTbs({ ...input, algorithm: "ECDSA_P384" })).toThrow();
  });
});
