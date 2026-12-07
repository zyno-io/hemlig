import { generateKeyPairSync, sign } from "node:crypto";
import { ApiError } from "../domain/errors";

let mlDsaSupported: boolean | undefined;

/** DER length of a seed-only ML-DSA PKCS#8 (RFC 9881 `seed` CHOICE), the form Hemlig stores in WRAPPED custody. */
const SEED_ONLY_PKCS8_BYTES = 54;

/**
 * Whether this runtime's `node:crypto` supports ML-DSA as Hemlig needs it: it can sign, and it exports private keys
 * in the seed-only PKCS#8 form (Node 24.22+ or 26; earlier Node 24 releases export seed plus expanded key). Probed
 * once, by generating an ML-DSA-44 key, checking its export and signing with it, then memoized.
 */
export const mlDsaAvailable = (): boolean => {
  if (mlDsaSupported === undefined) {
    try {
      const { privateKey } = generateKeyPairSync("ml-dsa-44");
      const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
      mlDsaSupported =
        pkcs8.length === SEED_ONLY_PKCS8_BYTES && sign(null, Buffer.alloc(1), privateKey).length > 0;
    } catch {
      mlDsaSupported = false;
    }
  }
  return mlDsaSupported;
};

/** Clears the memoized probe. Tests only. */
export const resetMlDsaAvailabilityForTests = (): void => {
  mlDsaSupported = undefined;
};

/** Throws the 503 `algorithm_unavailable` error when ML-DSA is not supported by this runtime. */
export const requireMlDsa = (): void => {
  if (!mlDsaAvailable()) {
    throw new ApiError(
      503,
      "algorithm_unavailable",
      "ML-DSA is not available in this runtime.",
      "algorithm_unavailable",
    );
  }
};
