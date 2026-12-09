import { createHash } from "node:crypto";
import { DescribeKeyCommand, GetPublicKeyCommand, SignCommand } from "@aws-sdk/client-kms";
import { CrlService } from "./crl-service";
import { PKI_METRICS } from "./metrics";
import { kmsKeyIdOfArn } from "../repositories/pki";
import { parseKmsCaKeysEnv, type KmsCaKeysConfig } from "./kms-keys-config";
import { createSignerFor } from "./signer-factory";
import type { CaRecord, KmsCaKeySpec, PkiKeyAlgorithm } from "./types";
import {
  capturingSignerFor,
  FakeKms,
  kmsRouter,
} from "./__fixtures__/fake-kms";
import {
  admin,
  childBody,
  hierarchyHarness,
  rootBody,
} from "./__fixtures__/hierarchy-harness";
import { errorOf, issuanceHarness } from "./__fixtures__/issuance-harness";

const PREFIX = "arn:aws:kms:us-east-1:111122223333:key/";
const id = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

interface KeyDef {
  readonly id: string;
  readonly spec: KmsCaKeySpec;
  readonly algorithm: PkiKeyAlgorithm;
  readonly use: "leaves" | "cas";
}
const KEYS: Record<string, KeyDef> = {
  "root-key": { id: id(1), spec: "ML_DSA_65", algorithm: "ML_DSA_65", use: "cas" },
  "int-key": { id: id(2), spec: "ECC_NIST_P256", algorithm: "ECDSA_P256", use: "leaves" },
  "ext-key": { id: id(3), spec: "ECC_NIST_P384", algorithm: "ECDSA_P384", use: "leaves" },
  "int-key-two": { id: id(4), spec: "ECC_NIST_P256", algorithm: "ECDSA_P256", use: "leaves" },
  "cas-p256": { id: id(5), spec: "ECC_NIST_P256", algorithm: "ECDSA_P256", use: "cas" },
};
const arnOf = (name: string): string => `${PREFIX}${KEYS[name]!.id}`;
const configFor = (): KmsCaKeysConfig =>
  parseKmsCaKeysEnv(
    PREFIX,
    Object.entries(KEYS)
      .map(([name, key]) => `${name}=${key.id}:${key.spec}:${key.use}:stack`)
      .join(","),
  );

const commandName = (call: unknown[]): string => (call[0] as object).constructor.name;

/** A CaService over the hierarchy harness, with every declared key backed by a fake KMS key. */
const setup = () => {
  const h = hierarchyHarness();
  const config = configFor();
  const fakes = Object.fromEntries(
    Object.entries(KEYS).map(([name, key]) => [name, new FakeKms(key.algorithm, arnOf(name))]),
  ) as Record<string, FakeKms>;
  const all = Object.values(fakes);
  Object.assign(h.deps, {
    kms: kmsRouter(all, h.kms.kms),
    signerFor: capturingSignerFor(
      all,
      config,
      createSignerFor({ kms: h.kms.kms, applicationKeyArn: "arn:key", kmsCaKeys: config }),
    ),
  });
  Object.assign(h.deps.config, { pkiKmsCaKeys: config });
  const create = async (body: Record<string, unknown>, key = h.key()) => h.service.create(admin, key, body);
  const kmsRoot = (extra: Record<string, unknown> = {}) =>
    rootBody({ keyAlgorithm: "ML_DSA_65", custody: "KMS", kmsKeyName: "root-key", ...extra });
  const kmsChild = (parentCaId: string, extra: Record<string, unknown> = {}) =>
    childBody(parentCaId, { custody: "KMS", kmsKeyName: "int-key", ...extra });
  const kmsExternal = (extra: Record<string, unknown> = {}) => ({
    environment: "prod",
    name: "ext-ca",
    kind: "EXTERNAL_INTERMEDIATE",
    keyAlgorithm: "ECDSA_P384",
    subject: { commonName: "Ext CA", organization: "Example Corp" },
    custody: "KMS",
    kmsKeyName: "ext-key",
    ...extra,
  });
  return { h, fakes, config, create, kmsRoot, kmsChild, kmsExternal };
};

type Setup = ReturnType<typeof setup>;
const caOf = (s: Setup, result: { body: Record<string, unknown> }): CaRecord =>
  s.h.state.cas.get(result.body.caId as string)!;
const codes = (body: Record<string, unknown>): string[] =>
  ((body.warnings as { code: string }[] | undefined) ?? []).map((warning) => warning.code);
const metricsOf = (s: Setup): string[] =>
  s.h.emit.mock.calls.flatMap((call) => Object.keys(call[1] as object));

describe("creating a KMS CA", () => {
  it("creates a ROOT, an INTERMEDIATE and an EXTERNAL_INTERMEDIATE in KMS", async () => {
    const s = setup();
    const root = await s.create(s.kmsRoot());
    expect(root.status).toBe(201);
    const rootRecord = caOf(s, root);
    expect(rootRecord.key).toEqual({
      custody: "KMS",
      algorithm: "ML_DSA_65",
      spkiSha256: s.fakes["root-key"]!.spkiSha256,
      state: "ACTIVE",
      kms: {
        keyName: "root-key",
        keyArn: arnOf("root-key"),
        keySpec: "ML_DSA_65",
        use: "cas",
        publicKey: s.fakes["root-key"]!.spkiDer.toString("base64"),
      },
    });
    expect(rootRecord.key.wrapped).toBeUndefined();
    expect(root.body.key).toEqual({
      custody: "KMS",
      algorithm: "ML_DSA_65",
      spkiSha256: s.fakes["root-key"]!.spkiSha256,
      state: "ACTIVE",
      kms: { keyName: "root-key", keyArn: arnOf("root-key"), keySpec: "ML_DSA_65", use: "cas" },
    });
    expect(root.body.custody).toBe("KMS");
    expect(codes(root.body)).toEqual(expect.arrayContaining(["external_root_recommended", "ml_dsa_compatibility"]));
    expect(JSON.stringify(root.body.warnings)).toContain("held in AWS KMS");
    expect(root.auditTarget).toMatchObject({ custody: "KMS", kmsKeyId: id(1) });
    // The root's certificate and CRL #1 are both signed in KMS; the application key is never touched.
    expect(s.fakes["root-key"]!.signCalls).toHaveLength(2);
    expect(s.h.put).toHaveBeenCalledTimes(1);
    expect(s.h.kms.send).not.toHaveBeenCalled();
    expect(s.h.state.kmsClaims.get(id(1))).toMatchObject({ caId: rootRecord.caId });

    const child = await s.create(s.kmsChild(rootRecord.caId, { requestedConstraints: { pathLen: 0 } }));
    expect(child.status).toBe(201);
    const childRecord = caOf(s, child);
    expect(childRecord.key).toMatchObject({ custody: "KMS", algorithm: "ECDSA_P256", kms: { keyName: "int-key", use: "leaves" } });
    expect(childRecord.key.wrapped).toBeUndefined();
    expect(codes(child.body)).not.toContain("external_root_recommended");
    // The parent signs the certificate (a third root signature); the new key signs CRL #1.
    expect(s.fakes["root-key"]!.signCalls).toHaveLength(3);
    expect(s.fakes["int-key"]!.signCalls).toHaveLength(1);
    expect(s.h.state.kmsClaims.get(id(2))).toMatchObject({ caId: childRecord.caId });
    expect(s.h.state.crls.get(childRecord.caId)?.lastNumber).toBe(1);

    const external = await s.create(s.kmsExternal());
    expect(external.status).toBe(201);
    const externalRecord = caOf(s, external);
    expect(externalRecord).toMatchObject({ status: "PENDING_CERTIFICATE", key: { custody: "KMS", kms: { keyName: "ext-key" } } });
    expect(externalRecord.csrPem).toContain("BEGIN CERTIFICATE REQUEST");
    expect(s.fakes["ext-key"]!.signCalls).toHaveLength(1);
    expect(s.h.put).toHaveBeenCalledTimes(2);
    expect(s.h.state.kmsClaims.size).toBe(3);
    expect(s.h.kms.send).not.toHaveBeenCalled();
  });

  it("reports the KMS summary and keeps WRAPPED creation unchanged next to it", async () => {
    const s = setup();
    const kms = await s.create(s.kmsExternal());
    const wrapped = await s.create(s.kmsExternal({ name: "wrapped-ca", custody: undefined, kmsKeyName: undefined, subject: { commonName: "W", organization: "Example Corp" } }));
    expect(caOf(s, wrapped).key.custody).toBe("WRAPPED");
    expect(caOf(s, wrapped).key.wrapped).toBeDefined();
    expect(wrapped.auditTarget).not.toHaveProperty("custody");
    expect(wrapped.auditTarget).not.toHaveProperty("kmsKeyId");
    expect(kms.auditTarget).toMatchObject({ custody: "KMS", kmsKeyId: id(3) });
    expect(s.h.state.kmsClaims.size).toBe(1);
  });

  it("commits nothing when KMS returns a bad signature", async () => {
    for (const mode of ["flipByte", "otherKey", "wrongKeyIdInResponse"] as const) {
      const rootSetup = setup();
      rootSetup.fakes["root-key"]!.mode = mode;
      expect(await errorOf(rootSetup.create(rootSetup.kmsRoot()))).toMatchObject({
        statusCode: 503,
        safeReason: "kms_signature_invalid",
      });
      expect(rootSetup.h.pki.createCa).not.toHaveBeenCalled();
      expect(rootSetup.h.put).not.toHaveBeenCalled();
      expect(rootSetup.h.state.kmsClaims.size).toBe(0);
      expect(metricsOf(rootSetup)).toContain(PKI_METRICS.caKeyUnavailable);

      const externalSetup = setup();
      externalSetup.fakes["ext-key"]!.mode = mode;
      expect(await errorOf(externalSetup.create(externalSetup.kmsExternal()))).toMatchObject({
        statusCode: 503,
        safeReason: "kms_signature_invalid",
      });
      expect(externalSetup.h.pki.createCa).not.toHaveBeenCalled();
      expect(externalSetup.h.state.kmsClaims.size).toBe(0);

      // The new key signs CRL #1 before anything is put or committed.
      const childSetup = setup();
      const parent = await childSetup.h.createRoot();
      childSetup.fakes["int-key"]!.mode = mode;
      const before = childSetup.h.put.mock.calls.length;
      expect(await errorOf(childSetup.create(childSetup.kmsChild(parent.caId)))).toMatchObject({
        statusCode: 503,
        safeReason: "kms_signature_invalid",
      });
      expect(childSetup.h.pki.createIntermediateCa).not.toHaveBeenCalled();
      expect(childSetup.h.put.mock.calls).toHaveLength(before);
      expect(childSetup.h.state.kmsClaims.size).toBe(0);
    }
  });

  it("commits nothing when the parent's KMS signature is bad", async () => {
    const s = setup();
    const root = caOf(s, await s.create(s.kmsRoot()));
    s.fakes["root-key"]!.mode = "flipByte";
    expect(await errorOf(s.create(s.kmsChild(root.caId, { requestedConstraints: { pathLen: 0 } })))).toMatchObject({
      statusCode: 503,
      safeReason: "kms_signature_invalid",
    });
    expect(s.h.pki.createIntermediateCa).not.toHaveBeenCalled();
    expect(s.h.state.kmsClaims.has(id(2))).toBe(false);
    expect(metricsOf(s)).toContain(PKI_METRICS.caKeyUnavailable);
  });

  it("maps a throttled KMS to a retryable 503 and commits nothing", async () => {
    const s = setup();
    s.fakes["ext-key"]!.mode = "throw:ThrottlingException";
    const error = await errorOf(s.create(s.kmsExternal()));
    expect(error).toMatchObject({ statusCode: 503, safeReason: "kms_throttled", headers: { "retry-after": "1" } });
    expect(s.h.pki.createCa).not.toHaveBeenCalled();
  });
});

describe("the KMS key claim", () => {
  it("binds one key to one CA, ever: a second CA gets 409 kms_key_in_use before any KMS call", async () => {
    const s = setup();
    await s.create(s.kmsExternal());
    s.fakes["ext-key"]!.send.mockClear();
    const error = await errorOf(
      s.create(s.kmsExternal({ name: "ext-two", subject: { commonName: "Ext Two", organization: "Example Corp" } })),
    );
    expect(error).toMatchObject({ statusCode: 409, code: "conflict", safeReason: "kms_key_in_use" });
    expect(s.fakes["ext-key"]!.send).not.toHaveBeenCalled();
    expect(s.h.pki.createCa).toHaveBeenCalledTimes(1);
    expect(s.h.state.kmsClaims.size).toBe(1);
  });

  it("keeps the claim after the CA is abandoned: the key does not move to a second CA", async () => {
    const s = setup();
    const first = caOf(s, await s.create(s.kmsExternal()));
    Object.assign(s.h.pki, {
      abandonCa: jest.fn(async (input: { caId: string }) => {
        s.h.state.cas.set(input.caId, { ...s.h.state.cas.get(input.caId)!, status: "FAILED", key: { ...first.key, state: "DESTROYED" } });
        return { kind: "committed" };
      }),
    });
    await s.h.service.abandon(admin, s.h.key(), first.caId, first.version);
    expect(s.h.state.kmsClaims.has(id(3))).toBe(true);
    expect(
      await errorOf(s.create(s.kmsExternal({ name: "ext-again", subject: { commonName: "Again", organization: "Example Corp" } }))),
    ).toMatchObject({ safeReason: "kms_key_in_use" });
  });

  it("loses a race on the claim slot with 409 kms_key_in_use (every kind)", async () => {
    const s = setup();
    // The first CA wins; the fail-fast read of the loser sees nothing, so only the transaction can refuse it.
    await s.create(s.kmsExternal());
    s.h.pki.getKmsKeyClaim.mockResolvedValueOnce(undefined);
    expect(
      await errorOf(s.create(s.kmsExternal({ name: "ext-two", subject: { commonName: "Two", organization: "Example Corp" } }))),
    ).toMatchObject({ statusCode: 409, safeReason: "kms_key_in_use" });

    await s.create(s.kmsRoot());
    s.h.pki.getKmsKeyClaim.mockResolvedValueOnce(undefined);
    expect(
      await errorOf(s.create(s.kmsRoot({ name: "root-two", subject: { commonName: "Root Two", organization: "Example Corp" } }))),
    ).toMatchObject({ statusCode: 409, safeReason: "kms_key_in_use" });

    const parent = await s.h.createTier("plain-root", 1);
    await s.create(s.kmsChild(parent.caId));
    s.h.pki.getKmsKeyClaim.mockResolvedValueOnce(undefined);
    expect(
      await errorOf(
        s.create(s.kmsChild(parent.caId, { name: "int-two", subject: { commonName: "Int Two", organization: "Example Corp" } })),
      ),
    ).toMatchObject({ statusCode: 409, safeReason: "kms_key_in_use" });
    expect(s.h.state.kmsClaims.size).toBe(3);
  });

  describe("a replay beats kms_key_in_use", () => {
    /** Makes the name and subject reads and the top-of-create replay check miss once, as if the winner committed a moment later. */
    const missEarlyChecks = (s: Setup): void => {
      s.h.repository.getIdempotency.mockResolvedValueOnce(undefined);
      s.h.pki.getCaNameClaim.mockResolvedValueOnce(undefined);
      s.h.pki.getSubjectClaim.mockResolvedValueOnce(undefined);
    };

    it("at the fail-fast claim read: replays the stored result with no KMS call and no commit", async () => {
      const s = setup();
      const key = "idem-replay-0001";
      const first = await s.create(s.kmsExternal(), key);
      const fake = s.fakes["ext-key"]!;
      s.h.pki.getKmsKeyClaim.mockClear();
      s.h.pki.createCa.mockClear();
      fake.send.mockClear();
      missEarlyChecks(s);
      const second = await s.create(s.kmsExternal(), key);
      expect(second.status).toBe(201);
      expect(second.body.caId).toBe(first.body.caId);
      // The claim read found the claim, then the idempotency record: a replay, not a conflict.
      expect(s.h.pki.getKmsKeyClaim).toHaveBeenCalledTimes(1);
      expect(s.h.pki.createCa).not.toHaveBeenCalled();
      expect(fake.send).not.toHaveBeenCalled();
      expect(s.h.state.cas.size).toBe(1);
    });

    it("at the create transaction: the idempotency slot wins over the claim slot", async () => {
      const s = setup();
      const key = "idem-replay-0002";
      const first = await s.create(s.kmsExternal(), key);
      s.h.pki.getKmsKeyClaim.mockClear();
      s.h.pki.createCa.mockClear();
      missEarlyChecks(s);
      s.h.pki.getKmsKeyClaim.mockResolvedValueOnce(undefined);
      const second = await s.create(s.kmsExternal(), key);
      expect(second.body.caId).toBe(first.body.caId);
      expect(s.h.pki.getKmsKeyClaim).toHaveBeenCalledTimes(1);
      expect(s.h.pki.createCa).toHaveBeenCalledTimes(1);
      expect(s.h.pki.createCa).toHaveReturnedWith(expect.any(Promise));
      expect(await s.h.pki.createCa.mock.results[0]!.value).toEqual({ kind: "replay" });
      expect(s.h.state.cas.size).toBe(1);
    });

    it("on an intermediate: a kmsKeyInUse outcome replays the identical request that committed", async () => {
      const s = setup();
      const parent = await s.h.createTier("plain-root", 1);
      const key = "idem-replay-0003";
      const first = await s.create(s.kmsChild(parent.caId), key);
      s.h.pki.getKmsKeyClaim.mockClear();
      s.h.pki.createIntermediateCa.mockClear();
      missEarlyChecks(s);
      s.h.pki.getKmsKeyClaim.mockResolvedValueOnce(undefined);
      s.h.state.createOutcomes.push({ kind: "kmsKeyInUse" });
      const second = await s.create(s.kmsChild(parent.caId), key);
      expect(second.body.caId).toBe(first.body.caId);
      expect(s.h.state.createOutcomes).toHaveLength(0);
      expect(s.h.pki.getKmsKeyClaim).toHaveBeenCalledTimes(1);
      expect(s.h.pki.createIntermediateCa).toHaveBeenCalledTimes(1);
      expect(await s.h.pki.createIntermediateCa.mock.results[0]!.value).toEqual({ kind: "kmsKeyInUse" });
      expect(s.h.state.kmsClaims.size).toBe(1);
    });
  });
});

describe("the KMS key checks", () => {
  it("refuses a name that is not configured with 400 kms_key_not_configured", async () => {
    const s = setup();
    expect(await errorOf(s.create(s.kmsExternal({ kmsKeyName: "missing-key" })))).toMatchObject({
      statusCode: 400,
      safeReason: "kms_key_not_configured",
    });
  });

  it("treats a deployment without pkiKmsCaKeys as having no keys", async () => {
    const s = setup();
    delete (s.h.deps.config as { pkiKmsCaKeys?: unknown }).pkiKmsCaKeys;
    expect(await errorOf(s.create(s.kmsExternal()))).toMatchObject({ safeReason: "kms_key_not_configured" });
  });

  it("refuses a key whose algorithm differs from keyAlgorithm with 400 kms_key_algorithm_mismatch", async () => {
    const s = setup();
    expect(await errorOf(s.create(s.kmsExternal({ keyAlgorithm: "ECDSA_P256" })))).toMatchObject({
      statusCode: 400,
      safeReason: "kms_key_algorithm_mismatch",
    });
    expect(s.fakes["ext-key"]!.send).not.toHaveBeenCalled();
  });

  it("refuses a key whose use does not fit the CA with 400 kms_key_use_mismatch", async () => {
    const s = setup();
    // A ROOT issues CAs only: a leaves key does not fit.
    expect(
      await errorOf(s.create(rootBody({ keyAlgorithm: "ECDSA_P256", custody: "KMS", kmsKeyName: "int-key" }))),
    ).toMatchObject({ statusCode: 400, safeReason: "kms_key_use_mismatch" });
    // A leaf-issuing intermediate: a cas key does not fit.
    const parent = await s.h.createRoot();
    expect(await errorOf(s.create(s.kmsChild(parent.caId, { kmsKeyName: "cas-p256" })))).toMatchObject({
      statusCode: 400,
      safeReason: "kms_key_use_mismatch",
    });
    // A CA-issuing intermediate takes a cas key and refuses a leaves key.
    const tier = await s.h.createTier("tier-parent", 2);
    expect(
      await errorOf(s.create(childBody(tier.caId, { custody: "KMS", kmsKeyName: "int-key", requestedConstraints: { pathLen: 1 } }))),
    ).toMatchObject({ safeReason: "kms_key_use_mismatch" });
    expect(
      (await s.create(childBody(tier.caId, { custody: "KMS", kmsKeyName: "cas-p256", requestedConstraints: { pathLen: 1 } }))).status,
    ).toBe(201);
    expect(s.h.state.kmsClaims.has(id(5))).toBe(true);
    expect(s.fakes["int-key"]!.send).not.toHaveBeenCalled();
  });

  it.each([
    ["KeyUsage", { KeyUsage: "ENCRYPT_DECRYPT" }],
    ["KeySpec", { KeySpec: "ECC_NIST_P256" }],
    ["MultiRegion", { MultiRegion: true }],
    ["Origin", { Origin: "EXTERNAL" }],
    ["KeyManager", { KeyManager: "AWS" }],
    ["SigningAlgorithms", { SigningAlgorithms: ["ECDSA_SHA_256"] }],
    ["Arn", { Arn: `${PREFIX}${id(99)}` }],
  ])("refuses a key with an unsuitable %s with 400 kms_key_unsuitable", async (_label, override) => {
    const s = setup();
    s.fakes["ext-key"]!.describeOverrides = override;
    expect(await errorOf(s.create(s.kmsExternal()))).toMatchObject({
      statusCode: 400,
      safeReason: "kms_key_unsuitable",
    });
    expect(s.h.pki.createCa).not.toHaveBeenCalled();
    expect(s.fakes["ext-key"]!.signCalls).toHaveLength(0);
  });

  describe("GetPublicKey answers", () => {
    const answering = (s: Setup, answer: Record<string, unknown> | Error) => {
      const fake = s.fakes["ext-key"]!;
      const original = fake.send.getMockImplementation()!;
      fake.send.mockImplementation(async (command: unknown) => {
        if (!(command instanceof GetPublicKeyCommand)) {
          return original(command);
        }
        if (answer instanceof Error) {
          throw answer;
        }
        return { KeyId: arnOf("ext-key"), PublicKey: fake.spkiDer, KeySpec: "ECC_NIST_P384", KeyUsage: "SIGN_VERIFY", ...answer };
      });
    };
    const refused = async (s: Setup) => {
      const error = await errorOf(s.create(s.kmsExternal()));
      expect(s.h.pki.createCa).not.toHaveBeenCalled();
      expect(s.h.state.kmsClaims.size).toBe(0);
      expect(s.fakes["ext-key"]!.signCalls).toHaveLength(0);
      return error;
    };

    it.each([
      ["a different KeyId", { KeyId: `${PREFIX}${id(99)}` }],
      ["a different KeySpec", { KeySpec: "ECC_NIST_P256" }],
      ["a different KeyUsage", { KeyUsage: "KEY_AGREEMENT" }],
      ["no PublicKey", { PublicKey: undefined }],
      ["a garbage SPKI", { PublicKey: Buffer.from("not a public key") }],
      ["an SPKI of another algorithm", { PublicKey: new FakeKms("ECDSA_P256", arnOf("ext-key")).spkiDer }],
    ])("with %s is 400 kms_key_unsuitable", async (_label, answer) => {
      const s = setup();
      answering(s, answer);
      expect(await refused(s)).toMatchObject({ statusCode: 400, safeReason: "kms_key_unsuitable" });
    });

    it("with a thrown AccessDeniedException is 503 kms_access_denied, counted", async () => {
      const s = setup();
      answering(s, Object.assign(new Error("denied"), { name: "AccessDeniedException" }));
      expect(await refused(s)).toMatchObject({ statusCode: 503, safeReason: "kms_access_denied" });
      expect(metricsOf(s)).toContain(PKI_METRICS.kmsAccessDenied);
    });
  });

  it("refuses a key that is not Enabled with 409 kms_key_not_enabled", async () => {
    const s = setup();
    s.fakes["ext-key"]!.describeOverrides = { KeyState: "Disabled" };
    expect(await errorOf(s.create(s.kmsExternal()))).toMatchObject({
      statusCode: 409,
      code: "conflict",
      safeReason: "kms_key_not_enabled",
    });
    expect(s.h.state.kmsClaims.size).toBe(0);
  });

  it("maps AccessDenied on DescribeKey to 503 kms_access_denied and counts it", async () => {
    const s = setup();
    s.fakes["ext-key"]!.send.mockImplementationOnce(async () => {
      throw Object.assign(new Error("denied"), { name: "AccessDeniedException" });
    });
    expect(await errorOf(s.create(s.kmsExternal()))).toMatchObject({
      statusCode: 503,
      safeReason: "kms_access_denied",
    });
    expect(metricsOf(s)).toContain(PKI_METRICS.kmsAccessDenied);
  });

  it("maps a key KMS cannot find to 400 kms_key_unsuitable", async () => {
    const s = setup();
    s.fakes["ext-key"]!.send.mockImplementationOnce(async () => {
      throw Object.assign(new Error("gone"), { name: "NotFoundException" });
    });
    expect(await errorOf(s.create(s.kmsExternal()))).toMatchObject({ statusCode: 400, safeReason: "kms_key_unsuitable" });
  });

  it("refuses Ed25519 and a malformed custody before touching KMS", async () => {
    const s = setup();
    expect(await errorOf(s.create(s.kmsExternal({ keyAlgorithm: "ED25519" })))).toMatchObject({
      safeReason: "kms_key_algorithm_unsupported",
    });
    expect(await errorOf(s.create(s.kmsExternal({ custody: "HSM" })))).toMatchObject({ safeReason: "invalid_custody" });
    expect(await errorOf(s.create(s.kmsExternal({ kmsKeyName: undefined })))).toMatchObject({
      safeReason: "kms_key_name_required",
    });
    expect(await errorOf(s.create(s.kmsExternal({ custody: "WRAPPED" })))).toMatchObject({
      safeReason: "kms_key_name_not_allowed",
    });
    expect(s.fakes["ext-key"]!.send).not.toHaveBeenCalled();
  });
});

describe("KMS lifecycle never calls KMS", () => {
  const lifecycle = async () => {
    const s = setup();
    const created = await s.create(s.kmsExternal());
    const ca = caOf(s, created);
    const fake = s.fakes["ext-key"]!;
    Object.assign(s.h.pki, {
      abandonCa: jest.fn(async (input: { caId: string; newVersion: string; idempotency: { idempotencyKey: string; operationType: string; requestDigest: string; result: unknown } }) => {
        const current = s.h.state.cas.get(input.caId)!;
        s.h.state.cas.set(input.caId, { ...current, status: "FAILED", version: input.newVersion, key: { ...current.key, state: "DESTROYED" } });
        s.h.state.human.set(input.idempotency.idempotencyKey, {
          operationType: input.idempotency.operationType,
          requestDigest: input.idempotency.requestDigest,
          status: "COMMITTED",
          result: input.idempotency.result,
        });
        return { kind: "committed" };
      }),
      destroyKey: jest.fn(async (input: { caId: string; newVersion: string; idempotency: { idempotencyKey: string; operationType: string; requestDigest: string; result: unknown } }) => {
        const current = s.h.state.cas.get(input.caId)!;
        s.h.state.cas.set(input.caId, { ...current, version: input.newVersion, key: { ...current.key, state: "DESTROYED" } });
        s.h.state.human.set(input.idempotency.idempotencyKey, {
          operationType: input.idempotency.operationType,
          requestDigest: input.idempotency.requestDigest,
          status: "COMMITTED",
          result: input.idempotency.result,
        });
        return { kind: "committed" };
      }),
    });
    return { s, ca, fake };
  };

  const kmsCommandsOf = (fake: FakeKms): string[] => [...new Set(fake.send.mock.calls.map(commandName))];

  it("abandon warns kms_key_release_manual with the ARN, keeps the claim and makes no KMS call", async () => {
    const { s, ca, fake } = await lifecycle();
    fake.send.mockClear();
    const key = s.h.key();
    const result = await s.h.service.abandon(admin, key, ca.caId, ca.version);
    expect(codes(result.body)).toEqual(["kms_key_release_manual"]);
    const warning = (result.body.warnings as { message: string }[])[0]!.message;
    expect(warning).toContain(arnOf("ext-key"));
    expect(warning).toContain("ext-key");
    expect(warning).toContain("schedule its deletion in AWS KMS");
    expect(result.auditTarget).toMatchObject({ custody: "KMS", kmsKeyId: id(3) });
    expect(fake.send).not.toHaveBeenCalled();
    expect(s.h.state.cas.get(ca.caId)!.key).toMatchObject({ state: "DESTROYED", kms: { keyArn: arnOf("ext-key") } });
    expect(s.h.state.kmsClaims.has(id(3))).toBe(true);
    // A replay repeats the warning.
    const replay = await s.h.service.abandon(admin, key, ca.caId, ca.version);
    expect(codes(replay.body)).toEqual(["kms_key_release_manual"]);
  });

  it("destroy-key warns kms_key_release_manual with the ARN and audits kmsKeyId, with no KMS call", async () => {
    const { s, ca, fake } = await lifecycle();
    s.h.state.cas.set(ca.caId, { ...ca, key: { ...ca.key, state: "DISABLED" } });
    fake.send.mockClear();
    const key = s.h.key();
    const result = await s.h.service.destroyKey(admin, key, ca.caId);
    expect(codes(result.body)).toEqual(["kms_key_release_manual"]);
    expect((result.body.warnings as { message: string }[])[0]!.message).toContain(arnOf("ext-key"));
    expect(result.body.key).toMatchObject({ custody: "KMS", state: "DESTROYED", kms: { keyArn: arnOf("ext-key") } });
    expect(result.auditTarget).toMatchObject({ kmsKeyId: id(3), custody: "KMS" });
    expect(fake.send).not.toHaveBeenCalled();
    expect(codes((await s.h.service.destroyKey(admin, key, ca.caId)).body)).toEqual(["kms_key_release_manual"]);
  });

  it("never sends a KMS management command across create and release", async () => {
    const { s, ca, fake } = await lifecycle();
    await s.h.service.abandon(admin, s.h.key(), ca.caId, ca.version);
    for (const name of kmsCommandsOf(fake)) {
      expect(["DescribeKeyCommand", "GetPublicKeyCommand", "SignCommand"]).toContain(name);
    }
    expect(s.h.kms.send).not.toHaveBeenCalled();
    expect(fake.send.mock.calls.some((call) => call[0] instanceof DescribeKeyCommand)).toBe(true);
    expect(fake.send.mock.calls.some((call) => call[0] instanceof GetPublicKeyCommand)).toBe(true);
    expect(fake.send.mock.calls.some((call) => call[0] instanceof SignCommand)).toBe(true);
  });

  it("gives a WRAPPED abandon and destroy-key no warnings", async () => {
    const { s } = await lifecycle();
    const wrapped = caOf(
      s,
      await s.create(s.kmsExternal({ name: "wrapped-ca", custody: undefined, kmsKeyName: undefined, subject: { commonName: "W", organization: "Example Corp" } })),
    );
    const result = await s.h.service.abandon(admin, s.h.key(), wrapped.caId, wrapped.version);
    expect(result.body.warnings).toBeUndefined();
    expect(result.auditTarget).not.toHaveProperty("custody");
  });
});

describe("issuing and publishing through KMS", () => {
  const useKms = async (algorithm: PkiKeyAlgorithm, spec: KmsCaKeySpec) => {
    const h = await issuanceHarness({
      caAlgorithm: algorithm,
      ...(algorithm.startsWith("ML_DSA") ? { rootAlgorithm: algorithm } : {}),
    });
    const keyId = id(7);
    const fake = FakeKms.fromPkcs8(algorithm, h.cert.key.pkcs8, `${PREFIX}${keyId}`);
    const config = parseKmsCaKeysEnv(PREFIX, `leaf-key=${keyId}:${spec}:leaves:stack`);
    h.ca.key = {
      custody: "KMS",
      algorithm,
      spkiSha256: createHash("sha256").update(h.cert.key.spkiDer).digest("hex"),
      state: "ACTIVE",
      kms: {
        keyName: "leaf-key",
        keyArn: fake.keyArn,
        keySpec: spec,
        use: "leaves",
        publicKey: h.cert.key.spkiDer.toString("base64"),
      },
    };
    Object.assign(h.deps, {
      signerFor: capturingSignerFor(
        [fake],
        config,
        createSignerFor({ kms: h.kms.kms, applicationKeyArn: "arn:key", kmsCaKeys: config }),
      ),
    });
    return { h, fake, config };
  };

  it.each([
    ["ML_DSA_65", "ML_DSA_65"],
    ["ECDSA_P256", "ECC_NIST_P256"],
  ] as const)("issues a %s CA's leaf with one KMS signature", async (algorithm, spec) => {
    const { h, fake } = await useKms(algorithm, spec);
    h.kms.send.mockClear();
    const result = await h.issuance.issueForConsumer(h.ctx());
    expect(result.body.certificatePem).toContain("BEGIN CERTIFICATE");
    expect(h.state.commits).toHaveLength(1);
    expect(fake.signCalls).toHaveLength(1);
    expect(h.kms.send).not.toHaveBeenCalled();
  });

  it("answers a throttled KMS with a retryable 503 and commits nothing", async () => {
    const { h, fake } = await useKms("ECDSA_P256", "ECC_NIST_P256");
    fake.mode = "throw:ThrottlingException";
    const error = await errorOf(h.issuance.issueForConsumer(h.ctx()));
    expect(error).toMatchObject({ statusCode: 503, safeReason: "kms_throttled", headers: { "retry-after": "1" } });
    expect(h.state.commits).toHaveLength(0);
  });

  it("commits nothing and counts CaKeyUnavailable on a bad KMS signature", async () => {
    const { h, fake } = await useKms("ECDSA_P256", "ECC_NIST_P256");
    fake.mode = "flipByte";
    expect(await errorOf(h.issuance.issueForConsumer(h.ctx()))).toMatchObject({
      statusCode: 503,
      safeReason: "kms_signature_invalid",
    });
    expect(h.state.commits).toHaveLength(0);
    expect(h.emit.mock.calls.flatMap((call) => Object.keys(call[1] as object))).toContain(PKI_METRICS.caKeyUnavailable);
  });

  it("answers a key that left the configuration with 409 ca_key_unavailable", async () => {
    const { h } = await useKms("ECDSA_P256", "ECC_NIST_P256");
    // The real factory, with the key no longer declared: the signer refuses before any KMS call.
    Object.assign(h.deps, {
      signerFor: createSignerFor({ kms: h.kms.kms, applicationKeyArn: "arn:key", kmsCaKeys: parseKmsCaKeysEnv(undefined, undefined) }),
    });
    expect(await errorOf(h.issuance.issueForConsumer(h.ctx()))).toMatchObject({
      statusCode: 409,
      code: "ca_key_unavailable",
      safeReason: "kms_key_not_configured",
      details: { reason: "kms_key_not_configured" },
    });
    expect(h.state.commits).toHaveLength(0);
  });

  it("answers a pre-P8-shaped KMS record (no binding) with 409 ca_key_unavailable", async () => {
    const h = await issuanceHarness();
    h.ca.key = { custody: "KMS", algorithm: h.ca.key.algorithm, spkiSha256: h.ca.key.spkiSha256, state: "ACTIVE" };
    expect(await errorOf(h.issuance.issueForConsumer(h.ctx()))).toMatchObject({
      statusCode: 409,
      code: "ca_key_unavailable",
    });
    expect(h.state.commits).toHaveLength(0);
    // The same for a custody value the code does not know and that holds no wrapped key.
    h.ca.key = { custody: "HSM" as never, algorithm: h.ca.key.algorithm, spkiSha256: h.ca.key.spkiSha256, state: "ACTIVE" };
    expect(await errorOf(h.issuance.issueForConsumer(h.ctx()))).toMatchObject({ statusCode: 409, code: "ca_key_unavailable" });
  });

  it("refreshes a KMS CA's CRL in maintenance", async () => {
    const { h, fake } = await useKms("ML_DSA_65", "ML_DSA_65");
    const pki = {
      getCa: jest.fn(async () => h.ca),
      acquireCrlLease: jest.fn(async () => "acquired"),
      allocateCrlNumber: jest.fn(async () => ({ number: 5, startRevision: 2 })),
      listRevocationsSince: jest.fn(async () => []),
      commitCrlPublication: jest.fn(async () => "committed"),
      expireCarriedRevocations: jest.fn(async () => 0),
      markCrlSwept: jest.fn(async () => undefined),
      releaseCrlLease: jest.fn(async () => undefined),
      getCaCrlState: jest.fn(),
    };
    const put = jest.fn(async () => ({}));
    const emit = jest.fn();
    const service = new CrlService(
      {
        pki,
        objects: { putImmutableOrGet: put },
        signerFor: h.deps.signerFor,
        config: { pkiBucketName: "pki", environmentName: "test" },
        now: () => h.clock.now,
        emit,
      } as never,
      async () => undefined,
    );
    const ok = await service.publish(h.ca, { trigger: "maintenance" });
    expect(ok.kind).toBe("published");
    expect(fake.signCalls).toHaveLength(1);
    expect(put).toHaveBeenCalledTimes(1);
    expect(pki.commitCrlPublication).toHaveBeenCalledTimes(1);

    fake.mode = "flipByte";
    pki.commitCrlPublication.mockClear();
    put.mockClear();
    await expect(service.publish(h.ca, { trigger: "maintenance" })).rejects.toMatchObject({
      statusCode: 503,
      safeReason: "kms_signature_invalid",
    });
    expect(put).not.toHaveBeenCalled();
    expect(pki.commitCrlPublication).not.toHaveBeenCalled();
    expect(emit.mock.calls.flatMap((call) => Object.keys(call[1] as object))).toContain(PKI_METRICS.caKeyUnavailable);
  });
});

describe("the key ID of an ARN", () => {
  it("is the last path segment", () => {
    expect(kmsKeyIdOfArn(arnOf("root-key"))).toBe(id(1));
  });
});

describe("listing the declared KMS keys", () => {
  it("lists every key with its binding, from config and claim reads only", async () => {
    const s = setup();
    const root = await s.create(s.kmsRoot());
    const rootRecord = caOf(s, root);
    s.h.pki.getKmsKeyClaim.mockImplementation(async (keyId: string) =>
      keyId === KEYS["root-key"]!.id
        ? { keyId, caId: rootRecord.caId, caName: rootRecord.name, environment: "prod" }
        : undefined,
    );
    s.h.pki.getKmsKeyClaim.mockClear();
    const out = (await s.h.service.listKmsKeys()) as {
      keys: Record<string, unknown>[];
      generatedAt: string;
    };
    expect(out.keys).toHaveLength(Object.keys(KEYS).length);
    expect(s.h.pki.getKmsKeyClaim).toHaveBeenCalledTimes(Object.keys(KEYS).length);
    expect(out.keys[0]).toEqual({
      name: "root-key",
      keySpec: "ML_DSA_65",
      keyAlgorithm: "ML_DSA_65",
      use: "cas",
      managed: "stack",
      keyArn: arnOf("root-key"),
      binding: { caId: rootRecord.caId, caName: rootRecord.name, environment: "prod" },
    });
    expect(out.keys[1]).toEqual({
      name: "int-key",
      keySpec: "ECC_NIST_P256",
      keyAlgorithm: "ECDSA_P256",
      use: "leaves",
      managed: "stack",
      keyArn: arnOf("int-key"),
    });
    expect(typeof out.generatedAt).toBe("string");
  });

  it("returns no keys when none are declared", async () => {
    const h = hierarchyHarness();
    await expect(h.service.listKmsKeys()).resolves.toMatchObject({ keys: [] });
  });
});
