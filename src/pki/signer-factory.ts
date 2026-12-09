import { caKeyUnavailable } from "./errors";
import type { KmsCaKeysConfig } from "./kms-keys-config";
import { KmsCaSigner } from "./kms-signer";
import { WrappedCaSigner, type CaSigner } from "./signer";
import type { CaRecord } from "./types";
import type { PkiKmsClient } from "./wrapped-keys";

export interface SignerFactoryDeps {
  readonly kms: PkiKmsClient;
  /** The application CMK that wraps WRAPPED CA keys. */
  readonly applicationKeyArn: string;
  readonly kmsCaKeys: KmsCaKeysConfig;
}

/** Whether the record carries what its custody needs to sign: `kms` for KMS, `wrapped` for anything else. */
export const hasSigningKeyMaterial = (key: CaRecord["key"]): boolean =>
  key.custody === "KMS" ? key.kms !== undefined : key.wrapped !== undefined;

/**
 * Builds the signer for a CA record. The logical `key.state` gates both custodies. Any custody value other than
 * "KMS" is WRAPPED, so a record the code cannot interpret fails closed with `ca_key_unavailable`.
 */
export const createSignerFor =
  (deps: SignerFactoryDeps) =>
  ({
    caId,
    environment,
    key,
  }: Pick<CaRecord, "caId" | "environment" | "key">): CaSigner => {
    if (key.state !== "ACTIVE") {
      throw caKeyUnavailable();
    }
    if (key.custody === "KMS") {
      if (key.kms === undefined) {
        throw caKeyUnavailable();
      }
      return new KmsCaSigner({
        kms: deps.kms,
        keyArn: key.kms.keyArn,
        algorithm: key.algorithm,
        spkiDer: Buffer.from(key.kms.publicKey, "base64"),
        spkiSha256: key.spkiSha256,
        configured: deps.kmsCaKeys.byArn(key.kms.keyArn) !== undefined,
      });
    }
    if (key.wrapped === undefined) {
      throw caKeyUnavailable();
    }
    return new WrappedCaSigner({
      kms: deps.kms,
      kmsKeyId: deps.applicationKeyArn,
      caId,
      environment,
      algorithm: key.algorithm,
      wrapped: key.wrapped,
    });
  };
