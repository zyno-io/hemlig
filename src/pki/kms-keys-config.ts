import type { KmsCaKeySpec } from "./types";

/** The AWS KMS key specs Hemlig accepts for CA keys. */
export const KMS_CA_KEY_SPECS: readonly KmsCaKeySpec[] = [
  "ECC_NIST_P256",
  "ECC_NIST_P384",
  "RSA_3072",
  "RSA_4096",
  "ML_DSA_44",
  "ML_DSA_65",
  "ML_DSA_87",
];

/** At most this many declared keys per deployment (keeps the Lambda environment small and the cost visible). */
export const MAX_KMS_CA_KEYS = 10;

export interface KmsCaKeyEntry {
  readonly name: string;
  readonly keyId: string;
  readonly keyArn: string;
  readonly keySpec: KmsCaKeySpec;
  /** "leaves": CAs that issue leaves; "cas": ROOT and CA-issuing INTERMEDIATE keys. */
  readonly use: "leaves" | "cas";
  readonly managed: "stack" | "adopted";
}

export interface KmsCaKeysConfig {
  readonly entries: readonly KmsCaKeyEntry[];
  byName(name: string): KmsCaKeyEntry | undefined;
  byArn(arn: string): KmsCaKeyEntry | undefined;
}

const build = (entries: readonly KmsCaKeyEntry[]): KmsCaKeysConfig => {
  const names = new Map(entries.map((entry) => [entry.name, entry]));
  const arns = new Map(entries.map((entry) => [entry.keyArn, entry]));
  return {
    entries,
    byName: (name) => names.get(name),
    byArn: (arn) => arns.get(arn),
  };
};

/** No KMS keys declared: every `byName` and `byArn` lookup misses. */
export const EMPTY_KMS_CA_KEYS: KmsCaKeysConfig = build([]);

const NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
const KEY_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ARN_PREFIX = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/$/;

/**
 * Parses `PKI_KMS_KEY_ARN_PREFIX` and `PKI_KMS_CA_KEYS` (`<name>=<keyId>:<keySpec>:<use>:<stack|adopted>[,...]`).
 * Both must be set or both absent; anything malformed throws, so a bad value fails at cold start. Error messages name
 * the variable and the entry position, never a value.
 */
export const parseKmsCaKeysEnv = (
  prefix: string | undefined,
  value: string | undefined,
): KmsCaKeysConfig => {
  const hasPrefix = prefix !== undefined && prefix.trim().length > 0;
  const hasValue = value !== undefined && value.trim().length > 0;
  if (!hasPrefix && !hasValue) {
    return EMPTY_KMS_CA_KEYS;
  }
  if (!hasPrefix || !hasValue) {
    throw new Error(
      "PKI_KMS_KEY_ARN_PREFIX and PKI_KMS_CA_KEYS must be set together.",
    );
  }
  if (!ARN_PREFIX.test(prefix.trim())) {
    throw new Error("PKI_KMS_KEY_ARN_PREFIX is not a KMS key ARN prefix.");
  }
  const arnPrefix = prefix.trim();
  const items = value.split(",");
  if (items.length > MAX_KMS_CA_KEYS) {
    throw new Error(
      `PKI_KMS_CA_KEYS lists more than ${MAX_KMS_CA_KEYS} keys.`,
    );
  }
  const entries: KmsCaKeyEntry[] = [];
  items.forEach((item, index) => {
    const position = `PKI_KMS_CA_KEYS entry ${index + 1}`;
    const equals = item.indexOf("=");
    const name = equals < 0 ? "" : item.slice(0, equals);
    const parts = (equals < 0 ? "" : item.slice(equals + 1)).split(":");
    if (!NAME.test(name) || name.length < 3 || name.length > 32) {
      throw new Error(`${position} has an invalid name.`);
    }
    const [keyId, keySpec, use, managed, ...extra] = parts;
    if (
      keyId === undefined ||
      keySpec === undefined ||
      use === undefined ||
      managed === undefined ||
      extra.length > 0
    ) {
      throw new Error(`${position} is malformed.`);
    }
    if (!KEY_ID.test(keyId)) {
      throw new Error(`${position} has an invalid key ID.`);
    }
    if (!(KMS_CA_KEY_SPECS as readonly string[]).includes(keySpec)) {
      throw new Error(`${position} has an unsupported key spec.`);
    }
    if (use !== "leaves" && use !== "cas") {
      throw new Error(`${position} has an invalid use.`);
    }
    if (managed !== "stack" && managed !== "adopted") {
      throw new Error(`${position} has an invalid management mode.`);
    }
    if (entries.some((entry) => entry.name === name || entry.keyId === keyId)) {
      throw new Error(`${position} duplicates an earlier name or key ID.`);
    }
    entries.push({
      name,
      keyId,
      keyArn: `${arnPrefix}${keyId}`,
      keySpec: keySpec as KmsCaKeySpec,
      use,
      managed,
    });
  });
  return build(entries);
};
