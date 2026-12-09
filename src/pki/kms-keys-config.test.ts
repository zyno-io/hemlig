import { EMPTY_KMS_CA_KEYS, parseKmsCaKeysEnv } from "./kms-keys-config";

const prefix = "arn:aws:kms:us-east-1:111122223333:key/";
const id1 = "11111111-2222-4333-8444-555555555555";
const id2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

describe("parseKmsCaKeysEnv", () => {
  it("is empty when both variables are absent or blank", () => {
    expect(parseKmsCaKeysEnv(undefined, undefined)).toBe(EMPTY_KMS_CA_KEYS);
    expect(parseKmsCaKeysEnv("", "  ")).toBe(EMPTY_KMS_CA_KEYS);
    expect(EMPTY_KMS_CA_KEYS.byName("x")).toBeUndefined();
    expect(EMPTY_KMS_CA_KEYS.byArn(`${prefix}${id1}`)).toBeUndefined();
  });

  it("parses entries and looks them up by name and ARN", () => {
    const config = parseKmsCaKeysEnv(
      prefix,
      `pq-int=${id1}:ML_DSA_65:leaves:stack,ec-root=${id2}:ECC_NIST_P256:cas:adopted`,
    );
    expect(config.entries).toHaveLength(2);
    expect(config.byName("pq-int")).toEqual({
      name: "pq-int",
      keyId: id1,
      keyArn: `${prefix}${id1}`,
      keySpec: "ML_DSA_65",
      use: "leaves",
      managed: "stack",
    });
    expect(config.byArn(`${prefix}${id2}`)?.name).toBe("ec-root");
    expect(config.byArn(`${prefix}${id2}`)?.managed).toBe("adopted");
    expect(config.byName("nope")).toBeUndefined();
  });

  it("requires both variables or neither", () => {
    expect(() => parseKmsCaKeysEnv(prefix, undefined)).toThrow(/together/);
    expect(() =>
      parseKmsCaKeysEnv(undefined, `a-b=${id1}:ML_DSA_65:leaves:stack`),
    ).toThrow(/together/);
  });

  it.each([
    ["a bad prefix", "arn:aws:s3:::bucket/", `abc=${id1}:ML_DSA_65:leaves:stack`],
    ["a short name", prefix, `ab=${id1}:ML_DSA_65:leaves:stack`],
    ["an uppercase name", prefix, `Abc=${id1}:ML_DSA_65:leaves:stack`],
    ["no name", prefix, `${id1}:ML_DSA_65:leaves:stack`],
    ["a bad key ID", prefix, "abc=not-a-uuid:ML_DSA_65:leaves:stack"],
    ["an mrk key", prefix, "abc=mrk-0123456789abcdef0123456789abcdef:ML_DSA_65:leaves:stack"],
    ["Ed25519", prefix, `abc=${id1}:ECC_NIST_EDWARDS25519:leaves:stack`],
    ["P-521", prefix, `abc=${id1}:ECC_NIST_P521:leaves:stack`],
    ["RSA 2048", prefix, `abc=${id1}:RSA_2048:leaves:stack`],
    ["a bad use", prefix, `abc=${id1}:ML_DSA_65:everything:stack`],
    ["a bad mode", prefix, `abc=${id1}:ML_DSA_65:leaves:imported`],
    ["a missing field", prefix, `abc=${id1}:ML_DSA_65:leaves`],
    ["an extra field", prefix, `abc=${id1}:ML_DSA_65:leaves:stack:x`],
    ["a duplicate name", prefix, `abc=${id1}:ML_DSA_65:leaves:stack,abc=${id2}:ML_DSA_65:leaves:stack`],
    ["a duplicate key ID", prefix, `abc=${id1}:ML_DSA_65:leaves:stack,abd=${id1}:ML_DSA_65:leaves:stack`],
  ])("refuses %s", (_label, p, value) => {
    expect(() => parseKmsCaKeysEnv(p, value)).toThrow();
  });

  it("refuses more than ten entries", () => {
    const entries = Array.from(
      { length: 11 },
      (_, index) =>
        `key-${index}=aaaaaaaa-bbbb-4ccc-8ddd-${String(index).padStart(12, "0")}:ML_DSA_65:leaves:stack`,
    );
    expect(() => parseKmsCaKeysEnv(prefix, entries.slice(0, 10).join(","))).not.toThrow();
    expect(() => parseKmsCaKeysEnv(prefix, entries.join(","))).toThrow(/more than 10/);
  });

  it("never echoes a value in an error", () => {
    try {
      parseKmsCaKeysEnv(prefix, `abc=SECRET-VALUE:ML_DSA_65:leaves:stack`);
    } catch (error) {
      expect((error as Error).message).not.toContain("SECRET-VALUE");
    }
  });
});
