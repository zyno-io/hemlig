import type { DynamoDBDocumentClient } from "@aws-sdk/lib-dynamodb";
import { MAX_HEMLIG_ANCESTORS } from "../pki/hierarchy-model";
import type { CaCrlState, CaRecord, IssuedCertificateRecord } from "../pki/types";
import {
  buildCreateCaTransaction,
  buildCreateIntermediateTransaction,
  kmsKeyIdOfArn,
  maxTransactionItems,
  pkiKeys,
  PkiRepository,
  type CreateIntermediateTransaction,
} from "./pki";

const now = new Date("2026-11-22T10:30:00.000Z");
const actor = { type: "human" as const, id: "admin-1" };
const idempotency = {
  actor,
  idempotencyKey: "idempotency-key-3",
  operationType: "pki.ca.create",
  requestDigest: "d".repeat(64),
  result: { caId: "ca-child-one" },
  now: now.toISOString(),
};
const keyId = "11111111-2222-4333-8444-555555555555";
const keyArn = `arn:aws:kms:us-east-1:111122223333:key/${keyId}`;

const caRecord = (kms: boolean): CaRecord =>
  ({
    caId: "ca-child-one",
    environment: "prod",
    name: "child-one",
    kind: "INTERMEDIATE",
    status: "ACTIVE",
    version: "pkv-child",
    parent: { type: "ca", id: "ca-root-one" },
    parentCaId: "ca-root-one",
    crlIssuers: [],
    key: kms
      ? {
          custody: "KMS",
          algorithm: "ML_DSA_65",
          spkiSha256: "c".repeat(64),
          state: "ACTIVE",
          kms: { keyName: "pq-int", keyArn, keySpec: "ML_DSA_65", use: "leaves", publicKey: "AAAA" },
        }
      : { custody: "WRAPPED", algorithm: "ECDSA_P256", spkiSha256: "c".repeat(64), state: "ACTIVE" },
    subject: { CN: "Child" },
    subjectKey: "d".repeat(64),
    requested: { pathLen: 0 },
    policy: {},
    maxIssueLifetimeEverSeconds: 1,
    serial: "0a0b",
    createdAt: now.toISOString(),
    createdBy: actor,
  }) as unknown as CaRecord;

const crl: CaCrlState = { revision: 0, lastNumber: 1, sweptThrough: now.toISOString() };
const row = (): IssuedCertificateRecord =>
  ({
    caId: "ca-root-one",
    environment: "prod",
    serial: "0a0b",
    status: "ISSUED",
    certificatePem: "PEM",
    fingerprint: "a".repeat(64),
    spkiSha256: "b".repeat(64),
    subject: "CN=test",
    sans: { dns: [], ip: [], uri: [] },
    keyAlgorithm: "ECDSA_P256",
    keyUsages: [],
    extendedKeyUsages: [],
    isCa: true,
    childCaId: "ca-child-one",
    notBefore: now.toISOString(),
    notAfter: "2026-12-22T10:30:00.000Z",
    issuedAt: now.toISOString(),
    requester: { type: "human", id: "admin-1" },
  }) as IssuedCertificateRecord;
const intermediate = (
  kms: boolean,
  ancestors: readonly string[] = [],
): CreateIntermediateTransaction => ({
  idempotency,
  ca: caRecord(kms),
  crl,
  certificate: row(),
  ancestors,
  parent: {
    caId: "ca-root-one",
    version: "pkv-root",
    issuancePerHour: 2000,
    loadedMaxIssueLifetimeEverSeconds: 0,
    childLifetimeSeconds: 31_536_000,
  },
  now,
  adminPerHour: 100,
});

const repositoryFailing = (error: unknown) =>
  new PkiRepository({ send: jest.fn().mockRejectedValue(error) } as unknown as DynamoDBDocumentClient, {
    tableName: "control",
    directoryIndex: "pki-directory",
    sleep: async () => undefined,
    random: () => 0,
  });

const cancelWith = (slots: readonly string[], failed: readonly string[]) =>
  Object.assign(new Error("canceled"), {
    name: "TransactionCanceledException",
    CancellationReasons: slots.map((slot) => ({
      Code: failed.includes(slot) ? "ConditionalCheckFailed" : "None",
    })),
  });

describe("the KMS key claim", () => {
  it("has a PKI_KMS_KEY key and refuses a malformed key id", () => {
    expect(pkiKeys.kmsKey(keyId)).toEqual({ pk: `PKI_KMS_KEY#${keyId}`, sk: "LOOKUP" });
    expect(() => pkiKeys.kmsKey("abc")).toThrow();
    expect(() => pkiKeys.kmsKey("AAAAAAAA-2222-4333-8444-555555555555")).toThrow();
    expect(kmsKeyIdOfArn(keyArn)).toBe(keyId);
  });

  it("is a slot of a KMS CA's create transaction only", () => {
    const wrapped = buildCreateCaTransaction("control", { idempotency, ca: caRecord(false), crl });
    expect(wrapped.map((item) => item.slot)).toEqual(["idempotency", "name", "subject", "profile", "crl"]);
    const kms = buildCreateCaTransaction("control", { idempotency, ca: caRecord(true), crl });
    expect(kms.map((item) => item.slot)).toEqual(["idempotency", "name", "subject", "kmsKey", "profile", "crl"]);
    expect(kms[3]!.item.Put).toEqual({
      TableName: "control",
      Item: {
        pk: `PKI_KMS_KEY#${keyId}`,
        sk: "LOOKUP",
        keyId,
        keyArn,
        keyName: "pq-int",
        caId: "ca-child-one",
        caName: "child-one",
        environment: "prod",
        claimedAt: now.toISOString(),
      },
      ConditionExpression: "attribute_not_exists(pk)",
    });
  });

  it("is never released: no item deletes it", () => {
    const items = buildCreateIntermediateTransaction("control", intermediate(true));
    expect(items.filter((item) => item.item.Delete !== undefined)).toEqual([]);
  });

  it("is in the intermediate transaction only for KMS, and the WRAPPED slots do not change", () => {
    expect(buildCreateIntermediateTransaction("control", intermediate(false)).map((item) => item.slot)).toEqual([
      "idempotency", "name", "subject", "profile", "crl", "certificate", "adminHour", "caHour", "parent",
    ]);
    expect(buildCreateIntermediateTransaction("control", intermediate(true)).map((item) => item.slot)).toEqual([
      "idempotency", "name", "subject", "kmsKey", "profile", "crl", "certificate", "adminHour", "caHour", "parent",
    ]);
  });

  it("keeps the deepest KMS intermediate transaction well under the item limit", () => {
    // A service CA under the deepest CA-issuing tier: the parent's own ancestors are the other tiers and the root.
    const ancestors = Array.from({ length: MAX_HEMLIG_ANCESTORS - 1 }, (_, index) => `ca-anc-${index}`);
    const items = buildCreateIntermediateTransaction("control", intermediate(true, ancestors));
    expect(items).toHaveLength(10 + MAX_HEMLIG_ANCESTORS - 1);
    expect(items.length).toBeLessThan(100);
    expect(items.length).toBeLessThanOrEqual(maxTransactionItems / 4);
    // Even the maximum ancestry the CA record allows (MAX_HEMLIG_ANCESTORS) stays far below 100.
    expect(
      buildCreateIntermediateTransaction(
        "control",
        intermediate(true, Array.from({ length: MAX_HEMLIG_ANCESTORS }, (_, index) => `ca-anc-${index}`)),
      ).length,
    ).toBeLessThan(100);
  });
});

describe("create outcomes for the claim", () => {
  const createSlots = buildCreateCaTransaction("control", { idempotency, ca: caRecord(true), crl }).map(
    (item) => item.slot,
  );
  const intermediateSlots = buildCreateIntermediateTransaction("control", intermediate(true)).map(
    (item) => item.slot,
  );

  it("createCa maps a failed claim to kmsKeyInUse, after the idempotency, name and subject slots", async () => {
    const run = (failed: string[]) =>
      repositoryFailing(cancelWith(createSlots, failed)).createCa({ idempotency, ca: caRecord(true), crl });
    await expect(run(["kmsKey"])).resolves.toEqual({ kind: "kmsKeyInUse" });
    await expect(run(["idempotency", "kmsKey"])).resolves.toEqual({ kind: "replay" });
    await expect(run(["name", "kmsKey"])).resolves.toEqual({ kind: "nameInUse" });
    await expect(run(["subject", "kmsKey"])).resolves.toEqual({ kind: "subjectInUse" });
  });

  it("createIntermediateCa maps a failed claim to kmsKeyInUse, with replay first", async () => {
    const run = (failed: string[]) =>
      repositoryFailing(cancelWith(intermediateSlots, failed)).createIntermediateCa(intermediate(true));
    await expect(run(["kmsKey"])).resolves.toEqual({ kind: "kmsKeyInUse" });
    await expect(run(["idempotency", "kmsKey"])).resolves.toEqual({ kind: "replay" });
    await expect(run(["name", "kmsKey"])).resolves.toEqual({ kind: "nameInUse" });
    await expect(run(["kmsKey", "parent"])).resolves.toEqual({ kind: "kmsKeyInUse" });
  });

  it("getKmsKeyClaim reads the claim item", async () => {
    const send = jest.fn().mockResolvedValue({ Item: { pk: `PKI_KMS_KEY#${keyId}`, sk: "LOOKUP", caId: "ca-child-one" } });
    const repository = new PkiRepository({ send } as unknown as DynamoDBDocumentClient, {
      tableName: "control",
      directoryIndex: "pki-directory",
    });
    await expect(repository.getKmsKeyClaim(keyId)).resolves.toMatchObject({ caId: "ca-child-one" });
    expect(send.mock.calls[0]![0].input).toMatchObject({ Key: { pk: `PKI_KMS_KEY#${keyId}`, sk: "LOOKUP" } });
  });
});
