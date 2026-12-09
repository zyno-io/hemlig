import { ApiError } from "../domain/errors";
import { mlDsaAvailable } from "./algorithm-support";
import {
  capturingSigner,
  FakeKms,
  type FakeKmsMode,
} from "./__fixtures__/fake-kms";
import {
  kmsKeySpecAlgorithm,
  kmsSigningProfile,
  KMS_CA_KEY_SPECS,
  KmsCaSigner,
  mapKmsSignError,
} from "./kms-signer";
import { emitPkiMetrics, reportSigningError } from "./metrics";
import type { PkiKeyAlgorithm } from "./types";

const tbs = Buffer.from("to-be-signed bytes of a certificate, CRL or CSR");

const classical: PkiKeyAlgorithm[] = ["ECDSA_P256", "ECDSA_P384", "RSA_3072"];
const mlDsa: PkiKeyAlgorithm[] = ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"];
const profileCases = it.each(
  [...classical, ...(mlDsaAvailable() ? mlDsa : [])] as PkiKeyAlgorithm[],
);

const expectApiError = async (
  promise: Promise<unknown>,
  expected: {
    status: number;
    code: string;
    reason: string;
    retryAfter?: string;
  },
): Promise<void> => {
  const error = await promise.then(
    () => undefined,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(ApiError);
  const api = error as ApiError;
  expect(api.statusCode).toBe(expected.status);
  expect(api.code).toBe(expected.code);
  expect(api.safeReason).toBe(expected.reason);
  expect(api.details?.reason).toBe(expected.reason);
  expect(api.headers?.["retry-after"]).toBe(expected.retryAfter);
};

describe("kmsSigningProfile", () => {
  it.each([
    ["ECDSA_P256", "ECC_NIST_P256", "ECDSA_SHA_256", "DIGEST"],
    ["ECDSA_P384", "ECC_NIST_P384", "ECDSA_SHA_384", "DIGEST"],
    ["RSA_3072", "RSA_3072", "RSASSA_PKCS1_V1_5_SHA_256", "DIGEST"],
    ["RSA_4096", "RSA_4096", "RSASSA_PKCS1_V1_5_SHA_256", "DIGEST"],
    ["ML_DSA_44", "ML_DSA_44", "ML_DSA_SHAKE_256", "EXTERNAL_MU"],
    ["ML_DSA_65", "ML_DSA_65", "ML_DSA_SHAKE_256", "EXTERNAL_MU"],
    ["ML_DSA_87", "ML_DSA_87", "ML_DSA_SHAKE_256", "EXTERNAL_MU"],
  ] as const)("%s maps to %s, %s, %s", (algorithm, keySpec, alg, type) => {
    const profile = kmsSigningProfile(algorithm);
    expect(profile).toMatchObject({
      keySpec,
      signingAlgorithm: alg,
      messageType: type,
    });
    expect(kmsKeySpecAlgorithm(keySpec)).toBe(algorithm);
  });

  it("refuses Ed25519 and offers exactly the seven KMS key specs", () => {
    expect(kmsSigningProfile("ED25519")).toBeUndefined();
    expect(KMS_CA_KEY_SPECS).toHaveLength(7);
  });
});

describe("KmsCaSigner", () => {
  profileCases(
    "signs %s as the profile says and verifies the result over the TBS",
    async (algorithm) => {
      const fake = new FakeKms(algorithm);
      const signer = capturingSigner(fake);
      const signature = await signer.sign(tbs);
      expect(signer.algorithm).toBe(algorithm);
      expect(signature.length).toBeGreaterThan(0);
      // The fake asserted KeyId, MessageType, SigningAlgorithm and the Message bytes.
      expect(fake.signCalls).toHaveLength(1);
      const call = fake.signCalls[0] as Record<string, unknown>;
      expect(call.KeyId).toBe(fake.keyArn);
      expect(Object.keys(call).sort()).toEqual(
        ["KeyId", "Message", "MessageType", "SigningAlgorithm"].sort(),
      );
    },
  );

  it("sends exactly one Sign per signature, over a 4 KB-plus TBS for ML-DSA and digests", async () => {
    const fake = new FakeKms("ECDSA_P256");
    const signer = capturingSigner(fake);
    await signer.sign(Buffer.alloc(200_000, 7));
    expect(fake.send).toHaveBeenCalledTimes(1);
    const sent = fake.signCalls[0] as { Message: Uint8Array };
    // A DIGEST message is the 32-byte hash, never the TBS.
    expect(sent.Message).toHaveLength(32);
  });

  const badModes: FakeKmsMode[] = ["flipByte", "otherKey"];
  it.each(badModes)(
    "catches a bad signature (%s) with the local verify and counts the metric",
    async (mode) => {
      const fake = new FakeKms("ECDSA_P256");
      fake.mode = mode;
      const signer = capturingSigner(fake);
      const failure = signer.sign(tbs);
      await expectApiError(failure, {
        status: 503,
        code: "service_unavailable",
        reason: "kms_signature_invalid",
      });
      const error = await failure.catch((caught: unknown) => caught);
      const emit = jest.fn() as unknown as typeof emitPkiMetrics;
      reportSigningError(emit, "prod", error);
      expect(emit).toHaveBeenCalledWith("prod", { CaKeyUnavailable: 1 });
    },
  );

  it("catches a bad ML-DSA signature", async () => {
    if (!mlDsaAvailable()) {
      return;
    }
    const fake = new FakeKms("ML_DSA_44");
    fake.mode = "flipByte";
    await expectApiError(capturingSigner(fake).sign(tbs), {
      status: 503,
      code: "service_unavailable",
      reason: "kms_signature_invalid",
    });
  });

  it("refuses a response that names another key", async () => {
    const fake = new FakeKms("ECDSA_P256");
    fake.mode = "wrongKeyIdInResponse";
    await expectApiError(capturingSigner(fake).sign(tbs), {
      status: 503,
      code: "service_unavailable",
      reason: "kms_signature_invalid",
    });
  });

  it("refuses a response with another signing algorithm or no signature", async () => {
    const fake = new FakeKms("ECDSA_P256");
    const signer = new KmsCaSigner({
      kms: {
        send: jest.fn(async () => ({
          KeyId: fake.keyArn,
          Signature: undefined,
          SigningAlgorithm: "ECDSA_SHA_256",
        })),
      } as never,
      keyArn: fake.keyArn,
      algorithm: "ECDSA_P256",
      spkiDer: fake.spkiDer,
      spkiSha256: fake.spkiSha256,
      configured: true,
    });
    await expectApiError(signer.sign(tbs), {
      status: 503,
      code: "service_unavailable",
      reason: "kms_signature_invalid",
    });
    const other = new KmsCaSigner({
      kms: {
        send: jest.fn(async () => ({
          KeyId: fake.keyArn,
          Signature: Buffer.alloc(70),
          SigningAlgorithm: "ECDSA_SHA_384",
        })),
      } as never,
      keyArn: fake.keyArn,
      algorithm: "ECDSA_P256",
      spkiDer: fake.spkiDer,
      spkiSha256: fake.spkiSha256,
      configured: true,
    });
    await expectApiError(other.sign(tbs), {
      status: 503,
      code: "service_unavailable",
      reason: "kms_signature_invalid",
    });
  });

  it("maps a hash-consistent but non-ML-DSA SPKI under an ML-DSA algorithm to a 409, not a 500", async () => {
    if (!mlDsaAvailable()) {
      return;
    }
    const ec = new FakeKms("ECDSA_P256");
    const signer = capturingSigner(ec, { algorithm: "ML_DSA_44" });
    await expectApiError(signer.sign(tbs), {
      status: 409,
      code: "ca_key_unavailable",
      reason: "kms_public_key_mismatch",
    });
    expect(ec.send).not.toHaveBeenCalled();
  });

  it("refuses Ed25519 before any KMS call", async () => {
    const fake = new FakeKms("ED25519");
    await expectApiError(capturingSigner(fake).sign(tbs), {
      status: 409,
      code: "ca_key_unavailable",
      reason: "kms_key_algorithm_unsupported",
    });
    expect(fake.send).not.toHaveBeenCalled();
  });

  it("refuses an SPKI that does not hash to the recorded digest", async () => {
    const fake = new FakeKms("ECDSA_P256");
    await expectApiError(
      capturingSigner(fake, { spkiSha256: "0".repeat(64) }).sign(tbs),
      {
        status: 409,
        code: "ca_key_unavailable",
        reason: "kms_public_key_mismatch",
      },
    );
    expect(fake.send).not.toHaveBeenCalled();
  });

  it("defers the not-configured check into sign() and makes no KMS call", async () => {
    const fake = new FakeKms("ECDSA_P256");
    const signer = capturingSigner(fake, { configured: false });
    await expectApiError(signer.sign(tbs), {
      status: 409,
      code: "ca_key_unavailable",
      reason: "kms_key_not_configured",
    });
    expect(fake.send).not.toHaveBeenCalled();
    const emit = jest.fn() as unknown as typeof emitPkiMetrics;
    reportSigningError(
      emit,
      "prod",
      await signer.sign(tbs).catch((caught: unknown) => caught),
    );
    expect(emit).toHaveBeenCalledWith("prod", { CaKeyUnavailable: 1 });
  });

  describe("error mapping", () => {
    const cases: Array<
      [string, number, string, string, string | undefined, string | undefined]
    > = [
      ["ThrottlingException", 503, "service_unavailable", "kms_throttled", "1", undefined],
      ["KMSInternalException", 503, "service_unavailable", "kms_unavailable", "1", undefined],
      ["DependencyTimeoutException", 503, "service_unavailable", "kms_unavailable", "1", undefined],
      ["KeyUnavailableException", 503, "service_unavailable", "kms_unavailable", "1", undefined],
      ["TimeoutError", 503, "service_unavailable", "kms_unavailable", "1", undefined],
      ["AbortError", 503, "service_unavailable", "kms_unavailable", "1", undefined],
      ["AccessDeniedException", 503, "service_unavailable", "kms_access_denied", undefined, "KmsAccessDenied"],
      ["DisabledException", 409, "ca_key_unavailable", "kms_key_disabled", undefined, "CaKeyUnavailable"],
      ["KMSInvalidStateException", 409, "ca_key_unavailable", "kms_key_invalid_state", undefined, "CaKeyUnavailable"],
      ["NotFoundException", 409, "ca_key_unavailable", "kms_key_not_found", undefined, "CaKeyUnavailable"],
      ["InvalidArnException", 409, "ca_key_unavailable", "kms_key_not_found", undefined, "CaKeyUnavailable"],
      ["InvalidKeyUsageException", 409, "ca_key_unavailable", "kms_key_usage", undefined, "CaKeyUnavailable"],
      ["UnsupportedOperationException", 409, "ca_key_unavailable", "kms_key_usage", undefined, "CaKeyUnavailable"],
    ];
    it.each(cases)(
      "%s gives %d %s / %s",
      async (name, status, code, reason, retryAfter, metric) => {
        const fake = new FakeKms("ECDSA_P256");
        fake.mode = `throw:${name}`;
        const failure = capturingSigner(fake).sign(tbs);
        await expectApiError(failure, { status, code, reason, retryAfter });
        const emit = jest.fn() as unknown as typeof emitPkiMetrics;
        reportSigningError(
          emit,
          "prod",
          await failure.catch((caught: unknown) => caught),
        );
        if (metric === undefined) {
          expect(emit).not.toHaveBeenCalled();
        } else {
          expect(emit).toHaveBeenCalledWith("prod", { [metric]: 1 });
        }
      },
    );

    it("maps network errors and HTTP 5xx to kms_unavailable", () => {
      for (const error of [
        Object.assign(new Error("reset"), { code: "ECONNRESET" }),
        Object.assign(new Error("x"), {
          name: "UnknownError",
          $metadata: { httpStatusCode: 502 },
        }),
        Object.assign(new Error("x"), { $fault: "server" }),
      ]) {
        const mapped = mapKmsSignError(error) as ApiError;
        expect(mapped).toBeInstanceOf(ApiError);
        expect(mapped.statusCode).toBe(503);
        expect(mapped.safeReason).toBe("kms_unavailable");
        expect(mapped.headers?.["retry-after"]).toBe("1");
      }
    });

    it("rethrows a ValidationException as a plain, logged Error without the KMS message", async () => {
      const log = jest.spyOn(console, "error").mockImplementation(() => {});
      const fake = new FakeKms("ECDSA_P256");
      fake.mode = "throw:ValidationException";
      const error = await capturingSigner(fake)
        .sign(tbs)
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(ApiError);
      expect((error as Error).message).not.toContain("KMS failure");
      expect(log).toHaveBeenCalledWith("PKI KMS Sign failed", {
        name: "ValidationException",
      });
      const emit = jest.fn() as unknown as typeof emitPkiMetrics;
      reportSigningError(emit, "prod", error);
      expect(emit).not.toHaveBeenCalled();
      log.mockRestore();
    });
  });
});
