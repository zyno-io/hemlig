import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from "node:crypto";
import {
  DescribeKeyCommand,
  GetPublicKeyCommand,
  SignCommand,
} from "@aws-sdk/client-kms";
import { mlDsaExternalMu, mlDsaRawPublicKey } from "../ml-dsa-mu";
import { KmsCaSigner, type KmsCaSignerOptions } from "../kms-signer";
import type { KmsCaKeySpec, PkiKeyAlgorithm } from "../types";
import type { PkiKmsClient } from "../wrapped-keys";

export type FakeKmsMode =
  | "ok"
  | "flipByte"
  | "otherKey"
  | "wrongKeyIdInResponse"
  | `throw:${string}`;

export const FAKE_KMS_KEY_ID = "11111111-2222-4333-8444-555555555555";
export const FAKE_KMS_KEY_ARN = `arn:aws:kms:us-east-1:111122223333:key/${FAKE_KMS_KEY_ID}`;

const specOf = (algorithm: PkiKeyAlgorithm): KmsCaKeySpec | "ED25519" =>
  algorithm === "ECDSA_P256"
    ? "ECC_NIST_P256"
    : algorithm === "ECDSA_P384"
      ? "ECC_NIST_P384"
      : algorithm === "ED25519"
        ? "ED25519"
        : (algorithm as KmsCaKeySpec);

const generate = (algorithm: PkiKeyAlgorithm): KeyObject => {
  switch (algorithm) {
    case "ECDSA_P256":
      return generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        .privateKey;
    case "ECDSA_P384":
      return generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey;
    case "RSA_3072":
      return generateKeyPairSync("rsa", { modulusLength: 3072 }).privateKey;
    case "RSA_4096":
      return generateKeyPairSync("rsa", { modulusLength: 4096 }).privateKey;
    case "ED25519":
      return generateKeyPairSync("ed25519").privateKey;
    case "ML_DSA_44":
      return generateKeyPairSync("ml-dsa-44").privateKey;
    case "ML_DSA_65":
      return generateKeyPairSync("ml-dsa-65").privateKey;
    case "ML_DSA_87":
      return generateKeyPairSync("ml-dsa-87").privateKey;
    default:
      throw new Error(`The fake KMS does not support ${algorithm}.`);
  }
};

const spkiOf = (key: KeyObject): Buffer =>
  createPublicKey(key).export({ type: "spki", format: "der" });

/**
 * A fake KMS with a real Node key pair. It handles `Sign`, `GetPublicKey` and `DescribeKey`. Node cannot sign a
 * prehashed digest or an external μ, so a test-only `CapturingKmsCaSigner` hands it the TBS first (`expectTbs`); the
 * fake then asserts the request (KeyId, MessageType, SigningAlgorithm and the exact `Message` bytes, computed here
 * without the signer's helpers for the digests) and returns a real signature over the TBS.
 */
export class FakeKms {
  public readonly algorithm: PkiKeyAlgorithm;
  public readonly keyArn: string;
  public readonly spkiDer: Buffer;
  public readonly spkiSha256: string;
  public mode: FakeKmsMode = "ok";
  public readonly signCalls: Array<Record<string, unknown>> = [];
  private readonly privateKey: KeyObject;
  private readonly otherKey: KeyObject;
  private tbs: Uint8Array | undefined;

  public readonly send = jest.fn(async (command: unknown) => {
    if (command instanceof SignCommand) {
      return this.handleSign(command.input);
    }
    if (command instanceof GetPublicKeyCommand) {
      return {
        KeyId: this.keyArn,
        PublicKey: this.spkiDer,
        KeySpec: specOf(this.algorithm),
        KeyUsage: "SIGN_VERIFY",
      };
    }
    if (command instanceof DescribeKeyCommand) {
      return {
        KeyMetadata: {
          KeyId: FAKE_KMS_KEY_ID,
          Arn: this.keyArn,
          KeySpec: specOf(this.algorithm),
          KeyUsage: "SIGN_VERIFY",
          KeyState: "Enabled",
          KeyManager: "CUSTOMER",
          Origin: "AWS_KMS",
          MultiRegion: false,
        },
      };
    }
    throw new Error("unexpected KMS command");
  });

  public readonly client = { send: this.send } as unknown as PkiKmsClient;

  public constructor(
    algorithm: PkiKeyAlgorithm,
    keyArn: string = FAKE_KMS_KEY_ARN,
  ) {
    this.algorithm = algorithm;
    this.keyArn = keyArn;
    this.privateKey = generate(algorithm);
    this.otherKey = generate(algorithm);
    this.spkiDer = spkiOf(this.privateKey);
    this.spkiSha256 = createHash("sha256").update(this.spkiDer).digest("hex");
  }

  /** Called by `CapturingKmsCaSigner` just before it signs. */
  public expectTbs(tbs: Uint8Array): void {
    this.tbs = tbs;
  }

  private signOver(key: KeyObject, tbs: Uint8Array): Buffer {
    switch (this.algorithm) {
      case "ECDSA_P256":
        return sign("sha256", tbs, { key, dsaEncoding: "der" });
      case "ECDSA_P384":
        return sign("sha384", tbs, { key, dsaEncoding: "der" });
      case "RSA_3072":
      case "RSA_4096":
        return sign("sha256", tbs, key);
      default:
        return sign(null, tbs, key);
    }
  }

  /** The `Message` the request must carry, computed independently of the signer's profile table. */
  private expectedRequest(tbs: Uint8Array): {
    signingAlgorithm: string;
    messageType: string;
    message: Buffer;
  } {
    switch (this.algorithm) {
      case "ECDSA_P256":
        return {
          signingAlgorithm: "ECDSA_SHA_256",
          messageType: "DIGEST",
          message: createHash("sha256").update(tbs).digest(),
        };
      case "ECDSA_P384":
        return {
          signingAlgorithm: "ECDSA_SHA_384",
          messageType: "DIGEST",
          message: createHash("sha384").update(tbs).digest(),
        };
      case "RSA_3072":
      case "RSA_4096":
        return {
          signingAlgorithm: "RSASSA_PKCS1_V1_5_SHA_256",
          messageType: "DIGEST",
          message: createHash("sha256").update(tbs).digest(),
        };
      default:
        return {
          signingAlgorithm: "ML_DSA_SHAKE_256",
          messageType: "EXTERNAL_MU",
          message: mlDsaExternalMu(mlDsaRawPublicKey(this.spkiDer), tbs),
        };
    }
  }

  private handleSign(input: {
    KeyId?: string;
    Message?: Uint8Array;
    MessageType?: string;
    SigningAlgorithm?: string;
  }): {
    KeyId: string;
    Signature: Uint8Array;
    SigningAlgorithm: string | undefined;
  } {
    this.signCalls.push({ ...input });
    if (this.mode.startsWith("throw:")) {
      const error = new Error("KMS failure");
      error.name = this.mode.slice("throw:".length);
      throw error;
    }
    if (this.tbs === undefined) {
      throw new Error("The fake KMS needs the TBS from CapturingKmsCaSigner.");
    }
    const expected = this.expectedRequest(this.tbs);
    if (input.KeyId !== this.keyArn) {
      throw new Error(`Sign used KeyId ${String(input.KeyId)}.`);
    }
    if (
      input.MessageType !== expected.messageType ||
      input.SigningAlgorithm !== expected.signingAlgorithm
    ) {
      throw new Error(
        `Sign used ${String(input.MessageType)}/${String(input.SigningAlgorithm)}, expected ${expected.messageType}/${expected.signingAlgorithm}.`,
      );
    }
    if (
      input.Message === undefined ||
      !Buffer.from(input.Message).equals(expected.message)
    ) {
      throw new Error("Sign carried the wrong Message bytes.");
    }
    let signature = this.signOver(
      this.mode === "otherKey" ? this.otherKey : this.privateKey,
      this.tbs,
    );
    if (this.mode === "flipByte") {
      signature = Buffer.from(signature);
      // Flip a byte inside the signature value, away from any DER framing.
      const index = signature.length - 1;
      signature[index] = (signature[index] ?? 0) ^ 0x01;
    }
    return {
      KeyId:
        this.mode === "wrongKeyIdInResponse"
          ? `${this.keyArn.slice(0, -1)}0`
          : this.keyArn,
      Signature: signature,
      SigningAlgorithm: expected.signingAlgorithm,
    };
  }
}

/**
 * Test-only: hands the TBS to the fake before the real signer builds and sends its request, so the fake can check
 * the request and return a genuine signature over the TBS.
 */
export class CapturingKmsCaSigner extends KmsCaSigner {
  public constructor(
    options: KmsCaSignerOptions,
    private readonly fake: FakeKms,
  ) {
    super(options);
  }

  public override async sign(tbs: Uint8Array): Promise<Uint8Array> {
    this.fake.expectTbs(tbs);
    return super.sign(tbs);
  }
}

/** A capturing signer wired to `fake` with correct options; override any of them. */
export const capturingSigner = (
  fake: FakeKms,
  overrides: Partial<KmsCaSignerOptions> = {},
): CapturingKmsCaSigner =>
  new CapturingKmsCaSigner(
    {
      kms: fake.client,
      keyArn: fake.keyArn,
      algorithm: fake.algorithm,
      spkiDer: fake.spkiDer,
      spkiSha256: fake.spkiSha256,
      configured: true,
      ...overrides,
    },
    fake,
  );
