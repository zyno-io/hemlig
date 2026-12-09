import { createHash } from "node:crypto";
import {
  SignCommand,
  type MessageType,
  type SigningAlgorithmSpec,
} from "@aws-sdk/client-kms";
import { ApiError } from "../domain/errors";
import { requireMlDsa } from "./algorithm-support";
import {
  caSignatureAlgorithmIdentifier,
  parseAlgorithmIdentifier,
  PublicKeyError,
  verifySignature,
} from "./asn1/algorithms";
import { parseDer } from "./asn1/der";
import { caKeyUnavailable } from "./errors";
import { KMS_CA_KEY_SPECS } from "./kms-keys-config";
import { mlDsaExternalMu, mlDsaRawPublicKey } from "./ml-dsa-mu";
import type { CaSigner } from "./signer";
import type { KmsCaKeySpec, PkiKeyAlgorithm } from "./types";
import type { PkiKmsClient } from "./wrapped-keys";

export { KMS_CA_KEY_SPECS };

/** The CA algorithm of a KMS key spec. */
export const kmsKeySpecAlgorithm = (spec: KmsCaKeySpec): PkiKeyAlgorithm => {
  switch (spec) {
    case "ECC_NIST_P256":
      return "ECDSA_P256";
    case "ECC_NIST_P384":
      return "ECDSA_P384";
    case "RSA_3072":
    case "RSA_4096":
    case "ML_DSA_44":
    case "ML_DSA_65":
    case "ML_DSA_87":
      return spec;
  }
};

export interface KmsSigningProfile {
  readonly keySpec: KmsCaKeySpec;
  readonly signingAlgorithm: SigningAlgorithmSpec;
  readonly messageType: MessageType;
  /** The `Message` KMS signs: a digest of the TBS, or μ for ML-DSA. */
  message(tbs: Uint8Array, spkiDer: Uint8Array): Buffer;
}

const digest =
  (algorithm: "sha256" | "sha384") =>
  (tbs: Uint8Array): Buffer =>
    createHash(algorithm).update(tbs).digest();

const mlDsa = (keySpec: KmsCaKeySpec): KmsSigningProfile => ({
  keySpec,
  signingAlgorithm: "ML_DSA_SHAKE_256",
  messageType: "EXTERNAL_MU",
  message: (tbs, spkiDer) =>
    mlDsaExternalMu(mlDsaRawPublicKey(spkiDer), tbs),
});

/**
 * How each CA algorithm signs in KMS: DIGEST for ECDSA and RSA (PKCS#1 v1.5, SHA-256), EXTERNAL_MU for pure ML-DSA
 * with an empty context. Ed25519 is refused (KMS signs only RAW Ed25519 messages up to 4,096 bytes, and CRLs exceed
 * that), so it has no profile.
 */
export const kmsSigningProfile = (
  algorithm: PkiKeyAlgorithm,
): KmsSigningProfile | undefined => {
  switch (algorithm) {
    case "ECDSA_P256":
      return {
        keySpec: "ECC_NIST_P256",
        signingAlgorithm: "ECDSA_SHA_256",
        messageType: "DIGEST",
        message: digest("sha256"),
      };
    case "ECDSA_P384":
      return {
        keySpec: "ECC_NIST_P384",
        signingAlgorithm: "ECDSA_SHA_384",
        messageType: "DIGEST",
        message: digest("sha384"),
      };
    case "RSA_3072":
    case "RSA_4096":
      return {
        keySpec: algorithm,
        signingAlgorithm: "RSASSA_PKCS1_V1_5_SHA_256",
        messageType: "DIGEST",
        message: digest("sha256"),
      };
    case "ML_DSA_44":
    case "ML_DSA_65":
    case "ML_DSA_87":
      return mlDsa(algorithm);
    default:
      return undefined;
  }
};

const serviceUnavailableWith = (
  reason: string,
  message: string,
  retry: boolean,
): ApiError =>
  new ApiError(503, "service_unavailable", message, reason, {
    details: { reason },
    ...(retry ? { headers: { "retry-after": "1" } } : {}),
  });

const NETWORK_ERROR_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "ETIMEDOUT",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EPIPE",
  "EHOSTUNREACH",
  "ENETUNREACH",
]);

/**
 * Maps a KMS `Sign` failure to the API error the plan's table assigns, keyed on `error.name`. A `ValidationException`
 * means Hemlig built a bad request: it is logged by name and returned as a plain Error (a 500), never as a KMS
 * message. Anything unrecognized that is not a timeout, network error or HTTP 5xx is treated the same way.
 */
export const mapKmsSignError = (error: unknown): Error => {
  const name = error instanceof Error ? error.name : typeof error;
  switch (name) {
    case "ThrottlingException":
      return serviceUnavailableWith(
        "kms_throttled",
        "KMS is throttling signing requests.",
        true,
      );
    case "KMSInternalException":
    case "DependencyTimeoutException":
    case "KeyUnavailableException":
    case "TimeoutError":
    case "AbortError":
      return serviceUnavailableWith(
        "kms_unavailable",
        "KMS is unavailable.",
        true,
      );
    case "AccessDeniedException":
      return new ApiError(
        503,
        "service_unavailable",
        "KMS denied the signing request.",
        "kms_access_denied",
        { details: { reason: "kms_access_denied" } },
      );
    case "DisabledException":
      return caKeyUnavailable("kms_key_disabled");
    case "KMSInvalidStateException":
      return caKeyUnavailable("kms_key_invalid_state");
    case "NotFoundException":
    case "InvalidArnException":
      return caKeyUnavailable("kms_key_not_found");
    case "InvalidKeyUsageException":
    case "UnsupportedOperationException":
      return caKeyUnavailable("kms_key_usage");
  }
  const detail = error as {
    code?: unknown;
    $fault?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  } | null;
  const status = detail?.$metadata?.httpStatusCode;
  if (
    (typeof status === "number" && status >= 500) ||
    detail?.$fault === "server" ||
    (typeof detail?.code === "string" && NETWORK_ERROR_CODES.has(detail.code))
  ) {
    return serviceUnavailableWith(
      "kms_unavailable",
      "KMS is unavailable.",
      true,
    );
  }
  // A bug (for example a ValidationException): log the name only, never the KMS message.
  console.error("PKI KMS Sign failed", { name });
  return new Error("The KMS signing request failed.");
};

export interface KmsCaSignerOptions {
  readonly kms: PkiKmsClient;
  readonly keyArn: string;
  readonly algorithm: PkiKeyAlgorithm;
  /** The CA key's SPKI DER from the record (`key.kms.publicKey`). */
  readonly spkiDer: Uint8Array;
  /** Lowercase hex SHA-256 of the SPKI DER (`key.spkiSha256`). */
  readonly spkiSha256: string;
  /** Whether the key is still declared in this Lambda's configuration. */
  readonly configured: boolean;
}

/**
 * Signs with a customer-managed KMS key. Every signature is verified locally over the TBS against the recorded public
 * key before it is returned, which also proves the ML-DSA μ computation end to end.
 */
export class KmsCaSigner implements CaSigner {
  public readonly algorithm: PkiKeyAlgorithm;

  public constructor(protected readonly options: KmsCaSignerOptions) {
    this.algorithm = options.algorithm;
  }

  public async sign(tbs: Uint8Array): Promise<Uint8Array> {
    const { options } = this;
    // Deferred out of the constructor so the callers' failure reporters count it.
    if (!options.configured) {
      throw caKeyUnavailable("kms_key_not_configured");
    }
    const profile = kmsSigningProfile(this.algorithm);
    if (profile === undefined) {
      throw caKeyUnavailable("kms_key_algorithm_unsupported");
    }
    if (
      createHash("sha256").update(options.spkiDer).digest("hex") !==
      options.spkiSha256
    ) {
      throw caKeyUnavailable("kms_public_key_mismatch");
    }
    if (this.algorithm.startsWith("ML_DSA_")) {
      requireMlDsa();
    }
    let message: Buffer;
    try {
      message = profile.message(tbs, options.spkiDer);
    } catch (error) {
      // The recorded SPKI is not a usable key of this algorithm (hash-consistent, but not an ML-DSA SPKI).
      if (error instanceof PublicKeyError) {
        throw caKeyUnavailable("kms_public_key_mismatch");
      }
      throw error;
    }
    let out;
    try {
      out = await options.kms.send(
        new SignCommand({
          KeyId: options.keyArn,
          Message: message,
          MessageType: profile.messageType,
          SigningAlgorithm: profile.signingAlgorithm,
        }),
      );
    } catch (error) {
      throw mapKmsSignError(error);
    }
    if (
      out.Signature === undefined ||
      out.KeyId !== options.keyArn ||
      out.SigningAlgorithm !== profile.signingAlgorithm ||
      !verifySignature(
        options.spkiDer,
        parseAlgorithmIdentifier(
          parseDer(caSignatureAlgorithmIdentifier(this.algorithm)),
        ),
        tbs,
        out.Signature,
      )
    ) {
      throw serviceUnavailableWith(
        "kms_signature_invalid",
        "The KMS signature could not be verified.",
        false,
      );
    }
    return out.Signature;
  }
}
