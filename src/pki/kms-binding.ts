import { createHash } from "node:crypto";
import {
  DescribeKeyCommand,
  GetPublicKeyCommand,
  type KeyMetadata,
} from "@aws-sdk/client-kms";
import {
  describePublicKey,
  pkiKeyAlgorithm,
  PublicKeyError,
} from "./asn1/algorithms";
import { pkiBadRequest, pkiConflict } from "./errors";
import type { KmsCaKeyEntry, KmsCaKeysConfig } from "./kms-keys-config";
import { kmsKeySpecAlgorithm, kmsSigningProfile, mapKmsSignError } from "./kms-signer";
import type { KmsKeyBinding, PkiKeyAlgorithm } from "./types";
import type { PkiKmsClient } from "./wrapped-keys";

export interface KmsBindingRequest {
  /** The declared key's name (`kmsKeyName`). */
  readonly keyName: string;
  readonly keyAlgorithm: PkiKeyAlgorithm;
  /** The new CA's policy: `leaves` keys need `issueLeaves`, `cas` keys need `issueSubordinates`. */
  readonly policy: {
    readonly issueLeaves: boolean;
    readonly issueSubordinates: boolean;
  };
}

export interface ResolvedKmsKey {
  readonly entry: KmsCaKeyEntry;
  readonly binding: KmsKeyBinding;
  readonly spkiDer: Buffer;
  /** Lowercase hex SHA-256 of the SPKI DER. */
  readonly spkiSha256: string;
}

const unsuitable = (): never => {
  throw pkiBadRequest(
    "kms_key_unsuitable",
    "The KMS key cannot be used as a CA key.",
  );
};

/** A NotFound or InvalidArn from KMS means the declared key is not a usable CA key; anything else maps as a Sign does. */
const mapKmsReadError = (error: unknown): Error => {
  const name = error instanceof Error ? error.name : "";
  if (name === "NotFoundException" || name === "InvalidArnException") {
    return pkiBadRequest(
      "kms_key_unsuitable",
      "The KMS key cannot be used as a CA key.",
    );
  }
  return mapKmsSignError(error);
};

/**
 * Binds a new CA to a key declared in `pkiKmsCaKeys`: the config, algorithm and use checks first (400, no KMS call),
 * then `precheck` (the service's fail-fast claim read), then DescribeKey and GetPublicKey. Nothing is written; the
 * binding is recorded only by the create transaction, which claims the key.
 */
export const resolveKmsBinding = async (
  deps: { readonly kms: PkiKmsClient; readonly kmsCaKeys: KmsCaKeysConfig },
  request: KmsBindingRequest,
  precheck?: (entry: KmsCaKeyEntry) => Promise<void>,
): Promise<ResolvedKmsKey> => {
  const entry = deps.kmsCaKeys.byName(request.keyName);
  if (entry === undefined) {
    throw pkiBadRequest(
      "kms_key_not_configured",
      "kmsKeyName does not name a configured KMS key.",
    );
  }
  const profile = kmsSigningProfile(request.keyAlgorithm);
  if (profile === undefined) {
    throw pkiBadRequest(
      "kms_key_algorithm_unsupported",
      `${request.keyAlgorithm} CA keys cannot be held in KMS.`,
    );
  }
  if (kmsKeySpecAlgorithm(entry.keySpec) !== request.keyAlgorithm) {
    throw pkiBadRequest(
      "kms_key_algorithm_mismatch",
      "keyAlgorithm does not match the KMS key's algorithm.",
    );
  }
  if (
    entry.use === "leaves"
      ? !request.policy.issueLeaves
      : !request.policy.issueSubordinates
  ) {
    throw pkiBadRequest(
      "kms_key_use_mismatch",
      entry.use === "leaves"
        ? "This KMS key is declared for CAs that issue leaves, and this CA does not."
        : "This KMS key is declared for CAs that issue CAs, and this CA does not.",
    );
  }
  await precheck?.(entry);

  let metadata: KeyMetadata | undefined;
  try {
    metadata = (
      await deps.kms.send(new DescribeKeyCommand({ KeyId: entry.keyArn }))
    ).KeyMetadata;
  } catch (error) {
    throw mapKmsReadError(error);
  }
  if (
    metadata === undefined ||
    (metadata.Arn !== undefined && metadata.Arn !== entry.keyArn) ||
    metadata.KeyUsage !== "SIGN_VERIFY" ||
    (metadata.KeySpec ?? metadata.CustomerMasterKeySpec) !== entry.keySpec ||
    metadata.MultiRegion === true ||
    metadata.Origin !== "AWS_KMS" ||
    metadata.KeyManager !== "CUSTOMER" ||
    !(metadata.SigningAlgorithms ?? []).includes(profile.signingAlgorithm)
  ) {
    return unsuitable();
  }
  if (metadata.KeyState !== "Enabled") {
    throw pkiConflict("kms_key_not_enabled");
  }

  let out;
  try {
    out = await deps.kms.send(new GetPublicKeyCommand({ KeyId: entry.keyArn }));
  } catch (error) {
    throw mapKmsReadError(error);
  }
  if (
    (out.KeyId !== undefined && out.KeyId !== entry.keyArn) ||
    out.KeyUsage !== "SIGN_VERIFY" ||
    (out.KeySpec ?? out.CustomerMasterKeySpec) !== entry.keySpec ||
    out.PublicKey === undefined
  ) {
    return unsuitable();
  }
  const publicKey = out.PublicKey;
  const spkiDer = Buffer.from(publicKey);
  try {
    if (pkiKeyAlgorithm(describePublicKey(spkiDer)) !== request.keyAlgorithm) {
      return unsuitable();
    }
  } catch (error) {
    if (error instanceof PublicKeyError) {
      return unsuitable();
    }
    throw error;
  }
  return {
    entry,
    spkiDer,
    spkiSha256: createHash("sha256").update(spkiDer).digest("hex"),
    binding: {
      keyName: entry.name,
      keyArn: entry.keyArn,
      keySpec: entry.keySpec,
      use: entry.use,
      publicKey: spkiDer.toString("base64"),
    },
  };
};
