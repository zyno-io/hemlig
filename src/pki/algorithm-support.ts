import { generateKeyPairSync, sign } from "node:crypto";
import { ApiError } from "../domain/errors";

let mlDsaSupported: boolean | undefined;

/**
 * Whether this runtime's `node:crypto` supports ML-DSA (Node 24.6+ with OpenSSL 3.5+). Probed once, by generating an
 * ML-DSA-44 key and signing with it, then memoized.
 */
export const mlDsaAvailable = (): boolean => {
  if (mlDsaSupported === undefined) {
    try {
      const { privateKey } = generateKeyPairSync("ml-dsa-44");
      mlDsaSupported = sign(null, Buffer.alloc(1), privateKey).length > 0;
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
