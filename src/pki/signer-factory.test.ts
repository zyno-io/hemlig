import { ApiError } from "../domain/errors";
import { mockKms } from "./__fixtures__/testkit";
import { FakeKms } from "./__fixtures__/fake-kms";
import { EMPTY_KMS_CA_KEYS, parseKmsCaKeysEnv } from "./kms-keys-config";
import { KmsCaSigner } from "./kms-signer";
import { WrappedCaSigner } from "./signer";
import { createSignerFor, hasSigningKeyMaterial } from "./signer-factory";
import type { CaRecord } from "./types";
import { generateCaKeyPair, wrapCaKey } from "./wrapped-keys";

const ids = { caId: "ca-0a1b2c3d", environment: "prod" };
const tbs = Buffer.from("tbs");

const wrappedKey = async (state: CaRecord["key"]["state"] = "ACTIVE") => {
  const mock = mockKms();
  const generated = await generateCaKeyPair("ECDSA_P256");
  const wrapped = await wrapCaKey(mock.kms, "arn:key", generated.privateKeyDer, ids);
  return {
    mock,
    key: {
      custody: "WRAPPED" as const,
      algorithm: "ECDSA_P256" as const,
      spkiSha256: generated.spkiSha256,
      state,
      wrapped,
    },
  };
};

const thrown = (action: () => unknown): ApiError => {
  try {
    action();
  } catch (error) {
    return error as ApiError;
  }
  throw new Error("expected a throw");
};

describe("createSignerFor", () => {
  it("builds a WrappedCaSigner for a WRAPPED record", async () => {
    const { mock, key } = await wrappedKey();
    const factory = createSignerFor({
      kms: mock.kms,
      applicationKeyArn: "arn:key",
      kmsCaKeys: EMPTY_KMS_CA_KEYS,
    });
    const signer = factory({ ...ids, key });
    expect(signer).toBeInstanceOf(WrappedCaSigner);
    expect((await signer.sign(tbs)).length).toBeGreaterThan(0);
  });

  it("treats any custody other than KMS as WRAPPED", async () => {
    const { mock, key } = await wrappedKey();
    const factory = createSignerFor({
      kms: mock.kms,
      applicationKeyArn: "arn:key",
      kmsCaKeys: EMPTY_KMS_CA_KEYS,
    });
    expect(
      factory({ ...ids, key: { ...key, custody: "SOMETHING" as never } }),
    ).toBeInstanceOf(WrappedCaSigner);
  });

  it.each(["DISABLED", "DESTROYED"] as const)(
    "refuses a %s key for either custody",
    async (state) => {
      const { mock, key } = await wrappedKey(state);
      const factory = createSignerFor({
        kms: mock.kms,
        applicationKeyArn: "arn:key",
        kmsCaKeys: EMPTY_KMS_CA_KEYS,
      });
      expect(thrown(() => factory({ ...ids, key })).code).toBe("ca_key_unavailable");
      expect(
        thrown(() =>
          factory({
            ...ids,
            key: { ...key, custody: "KMS", wrapped: undefined },
          }),
        ).code,
      ).toBe("ca_key_unavailable");
    },
  );

  it("fails closed on a WRAPPED record without a wrapped key (a pre-P8 view of a KMS record)", async () => {
    const { mock, key } = await wrappedKey();
    const factory = createSignerFor({
      kms: mock.kms,
      applicationKeyArn: "arn:key",
      kmsCaKeys: EMPTY_KMS_CA_KEYS,
    });
    expect(thrown(() => factory({ ...ids, key: { ...key, wrapped: undefined } })).code).toBe(
      "ca_key_unavailable",
    );
    expect(thrown(() => factory({ ...ids, key: { ...key, custody: "KMS" } })).code).toBe(
      "ca_key_unavailable",
    );
  });

  it("builds a KmsCaSigner that signs when the key is configured", async () => {
    const fake = new FakeKms("ECDSA_P256");
    const keyId = fake.keyArn.split("/")[1] as string;
    const config = parseKmsCaKeysEnv(
      "arn:aws:kms:us-east-1:111122223333:key/",
      `pq-int=${keyId}:ECC_NIST_P256:leaves:stack`,
    );
    const factory = createSignerFor({
      kms: fake.client,
      applicationKeyArn: "arn:key",
      kmsCaKeys: config,
    });
    const key: CaRecord["key"] = {
      custody: "KMS",
      algorithm: "ECDSA_P256",
      spkiSha256: fake.spkiSha256,
      state: "ACTIVE",
      kms: {
        keyName: "pq-int",
        keyArn: fake.keyArn,
        keySpec: "ECC_NIST_P256",
        use: "leaves",
        publicKey: fake.spkiDer.toString("base64"),
      },
    };
    const signer = factory({ ...ids, key });
    expect(signer).toBeInstanceOf(KmsCaSigner);
    // No TBS handoff, so the fake refuses: that proves the request reached it (and was not short-circuited).
    const log = jest.spyOn(console, "error").mockImplementation(() => {});
    await signer.sign(tbs).catch(() => undefined);
    log.mockRestore();
    expect(fake.send).toHaveBeenCalledTimes(1);
  });

  it("builds a signer for an unconfigured KMS key that fails inside sign()", async () => {
    const fake = new FakeKms("ECDSA_P256");
    const factory = createSignerFor({
      kms: fake.client,
      applicationKeyArn: "arn:key",
      kmsCaKeys: EMPTY_KMS_CA_KEYS,
    });
    const signer = factory({
      ...ids,
      key: {
        custody: "KMS",
        algorithm: "ECDSA_P256",
        spkiSha256: fake.spkiSha256,
        state: "ACTIVE",
        kms: {
          keyName: "x",
          keyArn: fake.keyArn,
          keySpec: "ECC_NIST_P256",
          use: "leaves",
          publicKey: fake.spkiDer.toString("base64"),
        },
      },
    });
    const error = (await signer.sign(tbs).catch((caught: unknown) => caught)) as ApiError;
    expect(error.safeReason).toBe("kms_key_not_configured");
    expect(fake.send).not.toHaveBeenCalled();
  });
});

describe("hasSigningKeyMaterial", () => {
  const base = {
    algorithm: "ECDSA_P256" as const,
    spkiSha256: "0".repeat(64),
    state: "ACTIVE" as const,
  };
  it("needs kms for KMS and wrapped for everything else", () => {
    const kms = {
      keyName: "x",
      keyArn: "arn",
      keySpec: "ECC_NIST_P256" as const,
      use: "leaves" as const,
      publicKey: "",
    };
    expect(hasSigningKeyMaterial({ ...base, custody: "KMS", kms })).toBe(true);
    expect(hasSigningKeyMaterial({ ...base, custody: "KMS" })).toBe(false);
    expect(hasSigningKeyMaterial({ ...base, custody: "WRAPPED", kms })).toBe(false);
    expect(
      hasSigningKeyMaterial({ ...base, custody: "WRAPPED", wrapped: {} as never }),
    ).toBe(true);
  });
});
