import {
  createPublicKey,
  verify,
  constants,
  type KeyObject,
} from "node:crypto";
import { mlDsaAvailable } from "../algorithm-support";
import type { LeafKeyAlgorithm, PkiKeyAlgorithm } from "../types";
import {
  children,
  decodeOid,
  decodeUnsignedInteger,
  derNull,
  expectTag,
  oid,
  parseDer,
  seq,
  TAG,
  type Tlv,
} from "./der";

export const OID = {
  rsaEncryption: "1.2.840.113549.1.1.1",
  rsaPss: "1.2.840.113549.1.1.10",
  sha256WithRsa: "1.2.840.113549.1.1.11",
  sha384WithRsa: "1.2.840.113549.1.1.12",
  sha512WithRsa: "1.2.840.113549.1.1.13",
  mgf1: "1.2.840.113549.1.1.8",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
  ecPublicKey: "1.2.840.10045.2.1",
  ecdsaSha256: "1.2.840.10045.4.3.2",
  ecdsaSha384: "1.2.840.10045.4.3.3",
  ecdsaSha512: "1.2.840.10045.4.3.4",
  prime256v1: "1.2.840.10045.3.1.7",
  secp384r1: "1.3.132.0.34",
  secp521r1: "1.3.132.0.35",
  ed25519: "1.3.101.112",
  // RFC 9881: the same OID is the SPKI and the signature algorithm, with parameters absent.
  mlDsa44: "2.16.840.1.101.3.4.3.17",
  mlDsa65: "2.16.840.1.101.3.4.3.18",
  mlDsa87: "2.16.840.1.101.3.4.3.19",
  // HashML-DSA (pre-hash) variants: recognized only so they can be refused as unsupported.
  hashMlDsa44WithSha512: "2.16.840.1.101.3.4.3.32",
  hashMlDsa65WithSha512: "2.16.840.1.101.3.4.3.33",
  hashMlDsa87WithSha512: "2.16.840.1.101.3.4.3.34",
} as const;

type MlDsaKey = "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";

const mlDsaLevels = {
  [OID.mlDsa44]: {
    key: "ml-dsa-44",
    algorithm: "ML_DSA_44",
    level: 44,
    publicKeyBytes: 1312,
    signatureBytes: 2420,
  },
  [OID.mlDsa65]: {
    key: "ml-dsa-65",
    algorithm: "ML_DSA_65",
    level: 65,
    publicKeyBytes: 1952,
    signatureBytes: 3309,
  },
  [OID.mlDsa87]: {
    key: "ml-dsa-87",
    algorithm: "ML_DSA_87",
    level: 87,
    publicKeyBytes: 2592,
    signatureBytes: 4627,
  },
} as const;

export class PublicKeyError extends Error {
  public constructor(
    public readonly reason:
      | "malformed_public_key"
      | "unsupported_key_algorithm"
      | "explicit_ec_parameters"
      | "unsupported_curve",
  ) {
    super(`Unsupported or malformed public key (${reason}).`);
  }
}

export interface AlgorithmIdentifierParts {
  readonly oid: string;
  /** Raw parameters element, when present. */
  readonly parameters?: Tlv;
  readonly raw: Buffer;
}

export const parseAlgorithmIdentifier = (
  element: Tlv,
): AlgorithmIdentifierParts => {
  expectTag(element, TAG.sequence, "an AlgorithmIdentifier");
  const [id, parameters, ...extra] = children(element);
  if (id === undefined || extra.length > 0) {
    throw new PublicKeyError("malformed_public_key");
  }
  return { oid: decodeOid(id), parameters, raw: element.raw };
};

interface SignatureAlgorithm {
  readonly oid: string;
  /** The signed digest, or null for Ed25519 and ML-DSA. */
  readonly digest: "sha256" | "sha384" | "sha512" | null;
  readonly key: "ec" | "rsa" | "ed25519" | MlDsaKey;
  readonly nullParameters: boolean;
}

const signatureAlgorithms: Record<string, SignatureAlgorithm> = {
  [OID.ecdsaSha256]: {
    oid: OID.ecdsaSha256,
    digest: "sha256",
    key: "ec",
    nullParameters: false,
  },
  [OID.ecdsaSha384]: {
    oid: OID.ecdsaSha384,
    digest: "sha384",
    key: "ec",
    nullParameters: false,
  },
  [OID.ecdsaSha512]: {
    oid: OID.ecdsaSha512,
    digest: "sha512",
    key: "ec",
    nullParameters: false,
  },
  [OID.sha256WithRsa]: {
    oid: OID.sha256WithRsa,
    digest: "sha256",
    key: "rsa",
    nullParameters: true,
  },
  [OID.sha384WithRsa]: {
    oid: OID.sha384WithRsa,
    digest: "sha384",
    key: "rsa",
    nullParameters: true,
  },
  [OID.sha512WithRsa]: {
    oid: OID.sha512WithRsa,
    digest: "sha512",
    key: "rsa",
    nullParameters: true,
  },
  [OID.ed25519]: {
    oid: OID.ed25519,
    digest: null,
    key: "ed25519",
    nullParameters: false,
  },
  ...Object.fromEntries(
    Object.entries(mlDsaLevels).map(([id, level]) => [
      id,
      { oid: id, digest: null, key: level.key, nullParameters: false },
    ]),
  ),
};

/** The signature algorithm Hemlig uses for each CA key type (see "Key custody (WRAPPED)"). */
export const caSignatureAlgorithm = (
  algorithm: PkiKeyAlgorithm,
): SignatureAlgorithm => {
  switch (algorithm) {
    case "ECDSA_P256":
      return signatureAlgorithms[OID.ecdsaSha256] as SignatureAlgorithm;
    case "ECDSA_P384":
      return signatureAlgorithms[OID.ecdsaSha384] as SignatureAlgorithm;
    case "RSA_3072":
    case "RSA_4096":
      return signatureAlgorithms[OID.sha256WithRsa] as SignatureAlgorithm;
    case "ED25519":
      return signatureAlgorithms[OID.ed25519] as SignatureAlgorithm;
    case "ML_DSA_44":
      return signatureAlgorithms[OID.mlDsa44] as SignatureAlgorithm;
    case "ML_DSA_65":
      return signatureAlgorithms[OID.mlDsa65] as SignatureAlgorithm;
    case "ML_DSA_87":
      return signatureAlgorithms[OID.mlDsa87] as SignatureAlgorithm;
  }
};

/** DER AlgorithmIdentifier for a CA key's signature algorithm. */
export const caSignatureAlgorithmIdentifier = (
  algorithm: PkiKeyAlgorithm,
): Buffer => {
  const alg = caSignatureAlgorithm(algorithm);
  return alg.nullParameters ? seq(oid(alg.oid), derNull()) : seq(oid(alg.oid));
};

const hashOids: Record<string, "sha256" | "sha384" | "sha512"> = {
  [OID.sha256]: "sha256",
  [OID.sha384]: "sha384",
  [OID.sha512]: "sha512",
};

const pssParameters = (
  parameters: Tlv | undefined,
): { digest: "sha256" | "sha384" | "sha512"; saltLength: number } => {
  if (parameters === undefined || parameters.tag !== TAG.sequence) {
    throw new Error("RSASSA-PSS parameters are required.");
  }
  let digest: "sha256" | "sha384" | "sha512" | undefined;
  let mgfDigest: "sha256" | "sha384" | "sha512" | undefined;
  let saltLength = 20;
  for (const field of children(parameters)) {
    const inner = children(field)[0];
    if (inner === undefined) {
      throw new Error("Malformed RSASSA-PSS parameters.");
    }
    if (field.tag === 0xa0) {
      digest = hashOids[parseAlgorithmIdentifier(inner).oid];
    } else if (field.tag === 0xa1) {
      const mgf = parseAlgorithmIdentifier(inner);
      if (mgf.oid !== OID.mgf1 || mgf.parameters === undefined) {
        throw new Error("Unsupported MGF.");
      }
      mgfDigest = hashOids[parseAlgorithmIdentifier(mgf.parameters).oid];
    } else if (field.tag === 0xa2) {
      const salt = BigInt("0x" + decodeUnsignedInteger(inner).toString("hex"));
      if (salt > 0x7fffffffn) {
        throw new Error("Unsupported RSASSA-PSS salt length.");
      }
      saltLength = Number(salt);
    } else if (field.tag !== 0xa3) {
      throw new Error("Malformed RSASSA-PSS parameters.");
    }
  }
  // Any declared salt length is passed to the verifier, which enforces the RSA encoding limit.
  if (digest === undefined || mgfDigest !== digest) {
    throw new Error("Unsupported RSASSA-PSS parameters.");
  }
  return { digest, saltLength };
};

export const spkiToKeyObject = (spkiDer: Uint8Array): KeyObject =>
  createPublicKey({ key: Buffer.from(spkiDer), format: "der", type: "spki" });

/** True when `signature` is a valid signature over `data` by the key in `spkiDer` under `algorithm`. Never throws. */
export const verifySignature = (
  spkiDer: Uint8Array,
  algorithm: AlgorithmIdentifierParts,
  data: Uint8Array,
  signature: Uint8Array,
): boolean => {
  try {
    const key = spkiToKeyObject(spkiDer);
    if (algorithm.oid === OID.rsaPss) {
      if (key.asymmetricKeyType !== "rsa") {
        return false;
      }
      const { digest, saltLength } = pssParameters(algorithm.parameters);
      return verify(
        digest,
        data,
        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength },
        signature,
      );
    }
    const known = signatureAlgorithms[algorithm.oid];
    if (known === undefined || key.asymmetricKeyType !== known.key) {
      return false;
    }
    const mlDsa = mlDsaLevels[algorithm.oid as keyof typeof mlDsaLevels];
    if (mlDsa !== undefined && signature.length !== mlDsa.signatureBytes) {
      return false;
    }
    if (known.nullParameters) {
      // RFC 4055 section 5: absent parameters and a DER NULL (zero content) are both accepted.
      if (
        algorithm.parameters !== undefined &&
        (algorithm.parameters.tag !== TAG.null ||
          algorithm.parameters.value.length !== 0)
      ) {
        return false;
      }
    } else if (algorithm.parameters !== undefined) {
      return false;
    }
    if (known.key === "ec") {
      return verify(known.digest, data, { key, dsaEncoding: "der" }, signature);
    }
    return verify(known.digest, data, key, signature);
  } catch {
    return false;
  }
};

export type PublicKeyInfo =
  | {
      readonly kind: "rsa";
      readonly bits: number;
      readonly modulus: bigint;
      readonly exponent: bigint;
    }
  | { readonly kind: "ec"; readonly curve: "P-256" | "P-384" | "P-521" }
  | { readonly kind: "ed25519" }
  | { readonly kind: "ml-dsa"; readonly level: 44 | 65 | 87 };

const curves: Record<string, "P-256" | "P-384" | "P-521"> = {
  [OID.prime256v1]: "P-256",
  [OID.secp384r1]: "P-384",
  [OID.secp521r1]: "P-521",
};

const uncompressedPointLength: Record<"P-256" | "P-384" | "P-521", number> = {
  "P-256": 65,
  "P-384": 97,
  "P-521": 133,
};

const base64UrlToBigInt = (value: string): bigint =>
  BigInt("0x" + Buffer.from(value, "base64url").toString("hex"));

/** Classifies a SubjectPublicKeyInfo. Explicit EC parameters, unknown curves and unknown algorithms are refused. */
export const describePublicKey = (spkiDer: Uint8Array): PublicKeyInfo => {
  let algorithm: AlgorithmIdentifierParts;
  let keyBits: Buffer;
  try {
    const spki = parseDer(spkiDer);
    const [algorithmElement, bits, ...extra] = children(spki);
    if (
      spki.tag !== TAG.sequence ||
      algorithmElement === undefined ||
      bits?.tag !== TAG.bitString ||
      extra.length > 0
    ) {
      throw new PublicKeyError("malformed_public_key");
    }
    algorithm = parseAlgorithmIdentifier(algorithmElement);
    keyBits = bits.value;
  } catch (error) {
    throw error instanceof PublicKeyError
      ? error
      : new PublicKeyError("malformed_public_key");
  }
  let key: KeyObject;
  const load = (): KeyObject => {
    // The SPKI must be the canonical encoding of the key it holds: no trailing bytes, no alternate forms.
    try {
      const loaded = spkiToKeyObject(spkiDer);
      const canonical = loaded.export({ type: "spki", format: "der" });
      if (!canonical.equals(Buffer.from(spkiDer))) {
        throw new Error("non-canonical SPKI");
      }
      return loaded;
    } catch {
      throw new PublicKeyError("malformed_public_key");
    }
  };
  switch (algorithm.oid) {
    case OID.rsaEncryption: {
      if (algorithm.parameters?.tag !== TAG.null) {
        throw new PublicKeyError("malformed_public_key");
      }
      key = load();
      const jwk = key.export({ format: "jwk" });
      if (jwk.n === undefined || jwk.e === undefined) {
        throw new PublicKeyError("malformed_public_key");
      }
      const modulus = base64UrlToBigInt(jwk.n);
      return {
        kind: "rsa",
        bits: modulus.toString(2).length,
        modulus,
        exponent: base64UrlToBigInt(jwk.e),
      };
    }
    case OID.ecPublicKey: {
      const parameters = algorithm.parameters;
      if (parameters?.tag === TAG.sequence) {
        throw new PublicKeyError("explicit_ec_parameters");
      }
      if (parameters?.tag !== TAG.oid) {
        throw new PublicKeyError("malformed_public_key");
      }
      const curve = curves[decodeOid(parameters)];
      if (curve === undefined) {
        throw new PublicKeyError("unsupported_curve");
      }
      // Uncompressed points only: Go's x509 parser rejects compressed SPKIs,
      // and one encoding per key keeps spkiSha256 a key identity.
      const point = keyBits.subarray(1);
      if (
        keyBits[0] !== 0 ||
        point[0] !== 0x04 ||
        point.length !== uncompressedPointLength[curve]
      ) {
        throw new PublicKeyError("malformed_public_key");
      }
      load();
      return { kind: "ec", curve };
    }
    case OID.ed25519:
      if (algorithm.parameters !== undefined) {
        throw new PublicKeyError("malformed_public_key");
      }
      load();
      return { kind: "ed25519" };
    case OID.mlDsa44:
    case OID.mlDsa65:
    case OID.mlDsa87: {
      const level = mlDsaLevels[algorithm.oid];
      // Parameters MUST be absent (RFC 9881 section 3); a NULL is refused too.
      if (
        algorithm.parameters !== undefined ||
        keyBits[0] !== 0 ||
        keyBits.length - 1 !== level.publicKeyBytes
      ) {
        throw new PublicKeyError("malformed_public_key");
      }
      if (!mlDsaAvailable()) {
        throw new PublicKeyError("unsupported_key_algorithm");
      }
      key = load();
      // A key of one level under another level's OID is refused.
      if (key.asymmetricKeyType !== level.key) {
        throw new PublicKeyError("malformed_public_key");
      }
      return { kind: "ml-dsa", level: level.level };
    }
    // HashML-DSA is refused: pure ML-DSA with an empty context is the only supported mode.
    case OID.hashMlDsa44WithSha512:
    case OID.hashMlDsa65WithSha512:
    case OID.hashMlDsa87WithSha512:
    default:
      throw new PublicKeyError("unsupported_key_algorithm");
  }
};

/** Whether the SPKI names one of the pure ML-DSA OIDs, whatever the rest holds. Never throws. */
export const isMlDsaSpki = (spkiDer: Uint8Array): boolean => {
  try {
    const [algorithmElement] = children(parseDer(spkiDer));
    return (
      algorithmElement !== undefined &&
      parseAlgorithmIdentifier(algorithmElement).oid in mlDsaLevels
    );
  } catch {
    return false;
  }
};

/** DER bytes a certificate gains over its TBS beyond the signature itself: the algorithm, BIT STRING and outer SEQUENCE. */
const SIGNATURE_FRAMING_BYTES = 22;
/** The allowance the 16 KiB certificate limit leaves for a classical signature. */
export const CLASSICAL_SIGNATURE_ALLOWANCE_BYTES = 1_024;

/**
 * How many bytes signing adds to a TBS, for sizing a certificate before it is signed. Classical keys keep the fixed
 * 1 KiB allowance. ML-DSA signatures (2,420, 3,309 and 4,627 bytes) exceed it, so they use their exact size.
 */
export const signatureOverheadBytes = (
  signer: PkiKeyAlgorithm | LeafKeyAlgorithm,
): number => {
  switch (signer) {
    case "ML_DSA_44":
      return mlDsaLevels[OID.mlDsa44].signatureBytes + SIGNATURE_FRAMING_BYTES;
    case "ML_DSA_65":
      return mlDsaLevels[OID.mlDsa65].signatureBytes + SIGNATURE_FRAMING_BYTES;
    case "ML_DSA_87":
      return mlDsaLevels[OID.mlDsa87].signatureBytes + SIGNATURE_FRAMING_BYTES;
    default:
      return CLASSICAL_SIGNATURE_ALLOWANCE_BYTES;
  }
};

/** The leaf key algorithm name, or undefined for sizes outside the allowed set (such as RSA 2560). */
export const leafKeyAlgorithm = (
  info: PublicKeyInfo,
): LeafKeyAlgorithm | undefined => {
  switch (info.kind) {
    case "ec":
      return info.curve === "P-256"
        ? "ECDSA_P256"
        : info.curve === "P-384"
          ? "ECDSA_P384"
          : "ECDSA_P521";
    case "ed25519":
      return "ED25519";
    case "ml-dsa":
      return `ML_DSA_${info.level}`;
    case "rsa":
      return (
        {
          2048: "RSA_2048",
          3072: "RSA_3072",
          4096: "RSA_4096",
          8192: "RSA_8192",
        } as const
      )[info.bits as 2048 | 3072 | 4096 | 8192];
  }
};

/** The CA key algorithm of an SPKI, or undefined when it isn't one Hemlig offers for CA keys. */
export const pkiKeyAlgorithm = (
  info: PublicKeyInfo,
): PkiKeyAlgorithm | undefined => {
  const leaf = leafKeyAlgorithm(info);
  return leaf === "ECDSA_P256" ||
    leaf === "ECDSA_P384" ||
    leaf === "RSA_3072" ||
    leaf === "RSA_4096" ||
    leaf === "ED25519" ||
    leaf === "ML_DSA_44" ||
    leaf === "ML_DSA_65" ||
    leaf === "ML_DSA_87"
    ? leaf
    : undefined;
};
