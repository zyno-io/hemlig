import { caKeyUnavailable } from "./errors";
import { EMPTY_KMS_CA_KEYS, type KmsCaKeyEntry } from "./kms-keys-config";
import { resolveKmsBinding } from "./kms-binding";
import { pkcs8Signer, type CaSigner } from "./signer";
import type { PkiApplication } from "./app";
import type { PkiServiceDeps } from "./service-types";
import type { CaRecord, PkiKeyAlgorithm } from "./types";
import { generateCaKeyPair, wrapCaKey } from "./wrapped-keys";

/** The key of a CA being created: generated and wrapped (WRAPPED), or bound to a declared KMS key (KMS). */
export interface NewCaKey {
  readonly algorithm: PkiKeyAlgorithm;
  readonly spkiDer: Buffer;
  /** Lowercase hex SHA-256 of the SPKI DER. */
  readonly spkiSha256: string;
  /** Signs the new CA's own CSR, certificate and CRL #1: a PKCS#8 signer (WRAPPED) or a `KmsCaSigner` (KMS). */
  readonly signer: CaSigner;
  /** The `key` of the CA record. WRAPPED wraps the key under the application CMK; KMS records the binding. */
  record(): Promise<CaRecord["key"]>;
  /** WRAPPED: zeroes the plaintext key. KMS: nothing to do. Always call it, in a `finally`. */
  dispose(): void;
}

export interface NewCaKeyRequest {
  readonly caId: string;
  readonly environment: string;
  readonly keyAlgorithm: PkiKeyAlgorithm;
  /** KMS custody only. */
  readonly custody?: "KMS";
  readonly kmsKeyName?: string;
  readonly policy: CaRecord["policy"];
}

export type NewCaKeyDeps = Pick<PkiServiceDeps, "kms" | "config"> & {
  readonly signerFor: PkiApplication["signerFor"];
};

/**
 * Makes the key for a new CA. WRAPPED generates a key pair in process, exactly as before KMS custody; the caller signs
 * with `signer`, calls `record()` once it is done signing, and `dispose()`s in a `finally`. KMS checks the declared
 * key (`resolveKmsBinding`) and returns a signer that signs in KMS and verifies every signature locally. `precheck`
 * runs after the no-KMS checks and before any KMS call, for the service's fail-fast claim read.
 */
export const newCaKey = async (
  deps: NewCaKeyDeps,
  request: NewCaKeyRequest,
  precheck?: (entry: KmsCaKeyEntry) => Promise<void>,
): Promise<NewCaKey> => {
  if (request.custody === "KMS") {
    if (request.kmsKeyName === undefined) {
      throw caKeyUnavailable();
    }
    const resolved = await resolveKmsBinding(
      {
        kms: deps.kms,
        kmsCaKeys: deps.config.pkiKmsCaKeys ?? EMPTY_KMS_CA_KEYS,
      },
      {
        keyName: request.kmsKeyName,
        keyAlgorithm: request.keyAlgorithm,
        policy: request.policy,
      },
      precheck,
    );
    const key: CaRecord["key"] = {
      custody: "KMS",
      algorithm: request.keyAlgorithm,
      spkiSha256: resolved.spkiSha256,
      state: "ACTIVE",
      kms: resolved.binding,
    };
    return {
      algorithm: request.keyAlgorithm,
      spkiDer: resolved.spkiDer,
      spkiSha256: resolved.spkiSha256,
      signer: deps.signerFor({
        caId: request.caId,
        environment: request.environment,
        key,
      }),
      record: async () => key,
      dispose: () => undefined,
    };
  }
  const generated = await generateCaKeyPair(request.keyAlgorithm);
  return {
    algorithm: request.keyAlgorithm,
    spkiDer: generated.spkiDer,
    spkiSha256: generated.spkiSha256,
    signer: pkcs8Signer(request.keyAlgorithm, generated.privateKeyDer),
    record: async () => ({
      custody: "WRAPPED",
      algorithm: request.keyAlgorithm,
      spkiSha256: generated.spkiSha256,
      state: "ACTIVE",
      wrapped: await wrapCaKey(
        deps.kms,
        deps.config.payloadKmsKeyArn,
        generated.privateKeyDer,
        { caId: request.caId, environment: request.environment },
      ),
    }),
    dispose: () => {
      generated.privateKeyDer.fill(0);
    },
  };
};
