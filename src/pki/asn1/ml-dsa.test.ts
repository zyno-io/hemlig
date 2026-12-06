import { generateKeyPairSync, sign } from "node:crypto";
import { readFixture } from "../__fixtures__/testkit";
import {
  caSignatureAlgorithm,
  caSignatureAlgorithmIdentifier,
  describePublicKey,
  leafKeyAlgorithm,
  OID,
  parseAlgorithmIdentifier,
  PublicKeyError,
  verifySignature,
} from "./algorithms";
import {
  assembleCertificate,
  parseCertificate,
  verifyCertificateSignature,
} from "./certificate";
import {
  children,
  derNull,
  oid,
  parseDer,
  seq,
  TAG,
  tlv,
  type Tlv,
} from "./der";
import { fromPem } from "./pem";

const levels = [
  { level: 44, oid: OID.mlDsa44, publicKey: 1312, signature: 2420 },
  { level: 65, oid: OID.mlDsa65, publicKey: 1952, signature: 3309 },
  { level: 87, oid: OID.mlDsa87, publicKey: 2592, signature: 4627 },
] as const;

const keyFor = (level: 44 | 65 | 87) => generateKeyPairSync(`ml-dsa-${level}`);

const spkiOf = (level: 44 | 65 | 87): Buffer =>
  keyFor(level).publicKey.export({ type: "spki", format: "der" });

/** The raw public key inside an ML-DSA SPKI: the BIT STRING contents without the unused-bits byte. */
const rawKey = (spki: Buffer): Buffer =>
  (children(parseDer(spki))[1] as Tlv).value.subarray(1);

const spkiWith = (
  algorithm: string,
  key: Buffer,
  parameters?: Buffer,
  unused = 0,
): Buffer =>
  seq(
    seq(oid(algorithm), ...(parameters === undefined ? [] : [parameters])),
    tlv(TAG.bitString, Buffer.from([unused]), key),
  );

const reasonOf = (action: () => unknown): string | undefined => {
  try {
    action();
  } catch (error) {
    if (error instanceof PublicKeyError) {
      return error.reason;
    }
    throw error;
  }
  return undefined;
};

describe("ML-DSA public keys (RFC 9881)", () => {
  it.each(levels)("accepts a valid ML-DSA-$level SPKI", (entry) => {
    const spki = spkiOf(entry.level);
    expect(describePublicKey(spki)).toEqual({
      kind: "ml-dsa",
      level: entry.level,
    });
    expect(leafKeyAlgorithm(describePublicKey(spki))).toBe(
      `ML_DSA_${entry.level}`,
    );
  });

  it.each(levels)(
    "encodes ML-DSA-$level with the OID alone and the exact key length",
    (entry) => {
      const spki = spkiOf(entry.level);
      expect(
        parseAlgorithmIdentifier(children(parseDer(spki))[0] as Tlv),
      ).toMatchObject({ oid: entry.oid, parameters: undefined });
      const raw = rawKey(spki);
      expect(raw).toHaveLength(entry.publicKey);
      expect(caSignatureAlgorithmIdentifier(`ML_DSA_${entry.level}`)).toEqual(
        seq(oid(entry.oid)),
      );
      expect(caSignatureAlgorithm(`ML_DSA_${entry.level}`)).toMatchObject({
        oid: entry.oid,
        digest: null,
        key: `ml-dsa-${entry.level}`,
        nullParameters: false,
      });
    },
  );

  it("rejects NULL or any other parameters on the SPKI", () => {
    for (const entry of levels) {
      const raw = rawKey(spkiOf(entry.level));
      expect(reasonOf(() => describePublicKey(spkiWith(entry.oid, raw)))).toBe(
        undefined,
      );
      expect(
        reasonOf(() => describePublicKey(spkiWith(entry.oid, raw, derNull()))),
      ).toBe("malformed_public_key");
      expect(
        reasonOf(() =>
          describePublicKey(spkiWith(entry.oid, raw, seq(oid(OID.sha256)))),
        ),
      ).toBe("malformed_public_key");
    }
  });

  it("rejects wrong key lengths, nonzero unused bits and trailing bytes", () => {
    for (const entry of levels) {
      const raw = rawKey(spkiOf(entry.level));
      expect(
        reasonOf(() =>
          describePublicKey(spkiWith(entry.oid, raw.subarray(0, -1))),
        ),
      ).toBe("malformed_public_key");
      expect(
        reasonOf(() =>
          describePublicKey(
            spkiWith(entry.oid, Buffer.concat([raw, Buffer.from([0])])),
          ),
        ),
      ).toBe("malformed_public_key");
      expect(
        reasonOf(() =>
          describePublicKey(spkiWith(entry.oid, raw, undefined, 1)),
        ),
      ).toBe("malformed_public_key");
    }
  });

  it("rejects a key under another level's OID", () => {
    const k44 = rawKey(spkiOf(44));
    const k65 = rawKey(spkiOf(65));
    expect(reasonOf(() => describePublicKey(spkiWith(OID.mlDsa65, k44)))).toBe(
      "malformed_public_key",
    );
    expect(reasonOf(() => describePublicKey(spkiWith(OID.mlDsa44, k65)))).toBe(
      "malformed_public_key",
    );
    expect(reasonOf(() => describePublicKey(spkiWith(OID.mlDsa87, k65)))).toBe(
      "malformed_public_key",
    );
  });

  it("refuses the HashML-DSA OIDs as unsupported", () => {
    for (const hashOid of [
      OID.hashMlDsa44WithSha512,
      OID.hashMlDsa65WithSha512,
      OID.hashMlDsa87WithSha512,
    ]) {
      expect(
        reasonOf(() =>
          describePublicKey(spkiWith(hashOid, rawKey(spkiOf(44)))),
        ),
      ).toBe("unsupported_key_algorithm");
    }
    const { publicKey, privateKey } = keyFor(44);
    const data = Buffer.from("data");
    const signature = sign(null, data, privateKey);
    const spki = publicKey.export({ type: "spki", format: "der" });
    const alg = (id: string) =>
      parseAlgorithmIdentifier(parseDer(seq(oid(id))));
    expect(verifySignature(spki, alg(OID.mlDsa44), data, signature)).toBe(true);
    expect(
      verifySignature(spki, alg(OID.hashMlDsa44WithSha512), data, signature),
    ).toBe(false);
  });
});

describe("ML-DSA signatures", () => {
  const alg = (id: string, parameters?: Buffer) =>
    parseAlgorithmIdentifier(
      parseDer(seq(oid(id), ...(parameters === undefined ? [] : [parameters]))),
    );

  it.each(levels)("verifies ML-DSA-$level with the exact length", (entry) => {
    const { publicKey, privateKey } = keyFor(entry.level);
    const spki = publicKey.export({ type: "spki", format: "der" });
    const data = Buffer.from("to be signed");
    const signature = sign(null, data, privateKey);
    expect(signature).toHaveLength(entry.signature);
    expect(verifySignature(spki, alg(entry.oid), data, signature)).toBe(true);
    expect(
      verifySignature(spki, alg(entry.oid), Buffer.from("other"), signature),
    ).toBe(false);
    // Wrong length, even when a prefix or padding would otherwise be tolerated.
    expect(
      verifySignature(spki, alg(entry.oid), data, signature.subarray(0, -1)),
    ).toBe(false);
    expect(
      verifySignature(
        spki,
        alg(entry.oid),
        data,
        Buffer.concat([signature, Buffer.from([0])]),
      ),
    ).toBe(false);
    // NULL parameters on the signature algorithm.
    expect(
      verifySignature(spki, alg(entry.oid, derNull()), data, signature),
    ).toBe(false);
    // A different level's OID for the same key.
    const other = levels.find((candidate) => candidate.level !== entry.level);
    expect(verifySignature(spki, alg(other?.oid ?? ""), data, signature)).toBe(
      false,
    );
  });
});

describe("RFC 9881 appendix C.3 example certificates", () => {
  it.each(levels)(
    "parses and verifies the ML-DSA-$level certificate",
    (entry) => {
      const pem = readFixture(`rfc9881-ml-dsa-${entry.level}.crt`).toString(
        "utf8",
      );
      const certificate = parseCertificate(fromPem(pem, "CERTIFICATE"));
      expect(certificate.signatureAlgorithm.oid).toBe(entry.oid);
      expect(certificate.signatureAlgorithm.parameters).toBeUndefined();
      expect(certificate.signature).toHaveLength(entry.signature);
      expect(describePublicKey(certificate.spkiDer)).toEqual({
        kind: "ml-dsa",
        level: entry.level,
      });
      expect(verifyCertificateSignature(certificate, certificate.spkiDer)).toBe(
        true,
      );
      // A corrupted signature fails.
      const tampered = Buffer.from(certificate.der);
      tampered[tampered.length - 1] =
        (tampered[tampered.length - 1] as number) ^ 1;
      expect(
        verifyCertificateSignature(
          parseCertificate(tampered),
          certificate.spkiDer,
        ),
      ).toBe(false);
      expect(
        assembleCertificate(
          certificate.tbsDer,
          certificate.signatureAlgorithm.raw,
          certificate.signature,
        ),
      ).toEqual(certificate.der);
    },
  );
});

describe("when ML-DSA is unavailable", () => {
  it("describePublicKey throws unsupported_key_algorithm", () => {
    jest.isolateModules(() => {
      jest.doMock("../algorithm-support", () => ({
        mlDsaAvailable: () => false,
      }));
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const isolated = require("./algorithms") as typeof import("./algorithms");
      const spki = spkiOf(65);
      let reason: string | undefined;
      try {
        isolated.describePublicKey(spki);
      } catch (error) {
        reason = (error as InstanceType<typeof isolated.PublicKeyError>).reason;
      }
      expect(reason).toBe("unsupported_key_algorithm");
    });
    jest.dontMock("../algorithm-support");
  });
});
