import { createHash } from "node:crypto";
import {
  describePublicKey,
  PublicKeyError,
} from "./asn1/algorithms";
import { children, parseDer } from "./asn1/der";

/** The length of the ML-DSA message representative μ (FIPS 204, Algorithm 7 line 6). */
export const ML_DSA_MU_BYTES = 64;

/**
 * The raw ML-DSA public key inside an SPKI: the BIT STRING contents after the unused-bits octet. `describePublicKey`
 * validates the OID, the absent parameters, the length and the canonical form first, so a non-ML-DSA or malformed
 * SPKI throws a `PublicKeyError`.
 */
export const mlDsaRawPublicKey = (spkiDer: Uint8Array): Buffer => {
  if (describePublicKey(spkiDer).kind !== "ml-dsa") {
    throw new PublicKeyError("unsupported_key_algorithm");
  }
  const bits = children(parseDer(spkiDer))[1];
  if (bits === undefined) {
    throw new PublicKeyError("malformed_public_key");
  }
  // `Tlv.value` of a BIT STRING includes the unused-bits octet.
  return bits.value.subarray(1);
};

/**
 * FIPS 204 pure ML-DSA with an empty context: μ = SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || M, 64). The first
 * octet is the pure-mode domain separator (0 for pure, 1 for HashML-DSA) and the second the context length. KMS
 * `EXTERNAL_MU` signs this value in place of the message.
 */
export const mlDsaExternalMu = (
  rawPublicKey: Uint8Array,
  message: Uint8Array,
): Buffer =>
  createHash("shake256", { outputLength: ML_DSA_MU_BYTES })
    .update(
      createHash("shake256", { outputLength: ML_DSA_MU_BYTES })
        .update(rawPublicKey)
        .digest(),
    )
    .update(Buffer.from([0x00, 0x00]))
    .update(message)
    .digest();
