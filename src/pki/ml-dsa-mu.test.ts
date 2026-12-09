import { generateKeyPairSync } from "node:crypto";
import { PublicKeyError } from "./asn1/algorithms";
import { fromPem } from "./asn1/pem";
import { mlDsaAvailable } from "./algorithm-support";
import { parseCertificate } from "./asn1/certificate";
import { leafKey, readFixture } from "./__fixtures__/testkit";
import {
  ML_DSA_MU_BYTES,
  mlDsaExternalMu,
  mlDsaRawPublicKey,
} from "./ml-dsa-mu";

const suite = mlDsaAvailable() ? describe : describe.skip;

/**
 * Golden μ values over the RFC 9881 example public keys, computed independently of this module with Python's
 * hashlib (SHAKE256) and cross-checked against OpenSSL's `mu:1` signing in openssl.test.ts. The message is the ASCII
 * string below.
 */
const message = Buffer.from("hemlig p8 external-mu golden vector");
const golden = {
  44: { publicKeyBytes: 1312, mu: "0eb8babff68d921ee1ceed1ace00993f349f9160c357e639b206459ffe07852b63d398d4663f0bee9e895449b81b84991d8ebeb7907fc8fa0e684f76954137b0" },
  65: { publicKeyBytes: 1952, mu: "14657de976e97f41e97525c823123867038509bdd490420c1dfab4ab78d79aef05bf9430a9966bd03aec876eb39497a07193de4f787697fcb3abe2d013b77f99" },
  87: { publicKeyBytes: 2592, mu: "980335438f3ab91457ad721526a879d68f0c9e2c29da2bfee7c80dcca537313cbecd84fa672bf85a2d6a4d2c61824449199587fb14941ff2afab8142f2f4e9dc" },
} as const;

const fixtureSpki = (level: 44 | 65 | 87): Buffer =>
  parseCertificate(
    fromPem(
      readFixture(`rfc9881-ml-dsa-${level}.crt`).toString("utf8"),
      "CERTIFICATE",
    ),
  ).spkiDer;

suite("ML-DSA external μ", () => {
  it("has a 64-byte μ", () => {
    expect(ML_DSA_MU_BYTES).toBe(64);
  });

  it.each([44, 65, 87] as const)(
    "ML-DSA-%d: raw key length and the golden μ",
    (level) => {
      const spki = fixtureSpki(level);
      const raw = mlDsaRawPublicKey(spki);
      expect(raw).toHaveLength(golden[level].publicKeyBytes);
      // The raw key is the tail of the SPKI.
      expect(spki.subarray(spki.length - raw.length).equals(raw)).toBe(true);
      const mu = mlDsaExternalMu(raw, message);
      expect(mu).toHaveLength(64);
      expect(mu.toString("hex")).toBe(golden[level].mu);
    },
  );

  it("changes with the message and with the key", () => {
    const a = mlDsaRawPublicKey(fixtureSpki(44));
    const b = mlDsaRawPublicKey(fixtureSpki(65));
    expect(mlDsaExternalMu(a, message).equals(mlDsaExternalMu(a, Buffer.from("x")))).toBe(false);
    expect(mlDsaExternalMu(a, message).equals(mlDsaExternalMu(b, message))).toBe(false);
  });

  it("accepts a freshly generated key of every level", () => {
    for (const [level, bytes] of [[44, 1312], [65, 1952], [87, 2592]] as const) {
      const key = leafKey({ type: "ml-dsa", level });
      expect(mlDsaRawPublicKey(key.spkiDer)).toHaveLength(bytes);
    }
  });

  it("refuses non-ML-DSA and malformed SPKIs", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
      .publicKey.export({ type: "spki", format: "der" });
    expect(() => mlDsaRawPublicKey(ec)).toThrow(PublicKeyError);
    expect(() => mlDsaRawPublicKey(Buffer.from([0x30, 0x00]))).toThrow(PublicKeyError);
    expect(() => mlDsaRawPublicKey(Buffer.alloc(0))).toThrow(PublicKeyError);
    const good = fixtureSpki(44);
    expect(() => mlDsaRawPublicKey(good.subarray(0, good.length - 1))).toThrow(PublicKeyError);
    expect(() => mlDsaRawPublicKey(Buffer.concat([good, Buffer.from([0])]))).toThrow(PublicKeyError);
  });
});
