import { caDetail, caSummary, parseCreateCaRequest, requestDigest } from "./ca-model";
import { hierarchyHarness } from "./__fixtures__/hierarchy-harness";
import type { CaRecord } from "./types";

const base = {
  environment: "prod",
  subject: { commonName: "Hemlig CA", organization: "Example Corp" },
};
const bodies: Record<string, Record<string, unknown>> = {
  root: {
    ...base,
    name: "hemlig-root",
    kind: "ROOT",
    keyAlgorithm: "ECDSA_P384",
    requestedConstraints: {
      nameConstraints: { permitted: { dns: ["example.com"] } },
      extendedKeyUsages: ["serverAuth"],
    },
  },
  intermediate: {
    ...base,
    name: "hemlig-issuing-1",
    kind: "INTERMEDIATE",
    parentCaId: "ca-parent-one",
    keyAlgorithm: "ECDSA_P256",
  },
  external: {
    ...base,
    name: "prod-issuing-1",
    kind: "EXTERNAL_INTERMEDIATE",
    keyAlgorithm: "ECDSA_P256",
    displayName: "Prod Issuing",
  },
  mldsa: { ...base, name: "pq-root", kind: "ROOT", keyAlgorithm: "ML_DSA_65", validitySeconds: 315_360_000 },
};

/** Computed on main (9dad028) before KMS custody existed; WRAPPED digests must never change. */
const MAIN_DIGESTS: Record<string, string> = {
  root: "9d976d02e636c61e76e74508d2bc4f0258cb084af27d7228a27592ab832e3383",
  intermediate: "2b27f58d4aa1fca3008fea48697271f37442150423593ffa268a03df8a089613",
  external: "72dc9eb4ab47235755506d24d9dcb3ab62a63d6ca467ae9aa67dabb39930d58c",
  mldsa: "a39fd0b9f2333907a649a6097b5df29b3efeb767d2714462265392be79afa25a",
};

const digest = (body: unknown): string => requestDigest("pki.ca.create", parseCreateCaRequest(body));

const reasonOf = (work: () => unknown) => {
  try {
    work();
  } catch (error) {
    return error as { statusCode: number; code: string; safeReason?: string };
  }
  throw new Error("expected an error");
};

describe("WRAPPED create idempotency digest", () => {
  it.each(Object.keys(bodies))("is byte-identical to main for %s", (name) => {
    expect(digest(bodies[name])).toBe(MAIN_DIGESTS[name]);
  });

  it.each(Object.keys(bodies))("is the same with an explicit WRAPPED custody for %s", (name) => {
    expect(digest({ ...bodies[name], custody: "WRAPPED" })).toBe(MAIN_DIGESTS[name]);
    const parsed = parseCreateCaRequest({ ...bodies[name], custody: "WRAPPED" });
    expect(parsed).not.toHaveProperty("custody");
    expect(parsed).not.toHaveProperty("kmsKeyName");
  });

  it("differs for KMS custody and for a different key name", () => {
    const kms = digest({ ...bodies.root, custody: "KMS", kmsKeyName: "root-key" });
    expect(kms).not.toBe(MAIN_DIGESTS.root);
    expect(digest({ ...bodies.root, custody: "KMS", kmsKeyName: "other-key" })).not.toBe(kms);
    expect(parseCreateCaRequest({ ...bodies.root, custody: "KMS", kmsKeyName: "root-key" })).toMatchObject({
      custody: "KMS",
      kmsKeyName: "root-key",
    });
  });
});

describe("custody request fields", () => {
  it.each([
    [{ custody: "kms" }, "invalid_custody"],
    [{ custody: "HSM" }, "invalid_custody"],
    [{ custody: 1 }, "invalid_custody"],
    [{ custody: "KMS" }, "kms_key_name_required"],
    [{ custody: "WRAPPED", kmsKeyName: "root-key" }, "kms_key_name_not_allowed"],
    [{ kmsKeyName: "root-key" }, "kms_key_name_not_allowed"],
    [{ custody: "KMS", kmsKeyName: "Root_Key" }, "kms_key_not_configured"],
    [{ custody: "KMS", kmsKeyName: "ab" }, "kms_key_not_configured"],
    [{ custody: "KMS", kmsKeyName: 7 }, "kms_key_not_configured"],
    [{ custody: "KMS", kmsKeyName: "root-key", keyAlgorithm: "ED25519" }, "kms_key_algorithm_unsupported"],
  ])("refuses %j with 400 %s", (extra, reason) => {
    expect(reasonOf(() => parseCreateCaRequest({ ...bodies.root, ...extra }))).toMatchObject({
      statusCode: 400,
      safeReason: reason,
    });
  });

  it("accepts KMS on every kind", () => {
    for (const body of Object.values(bodies)) {
      expect(parseCreateCaRequest({ ...body, custody: "KMS", kmsKeyName: "some-key" })).toMatchObject({
        custody: "KMS",
        kmsKeyName: "some-key",
      });
    }
  });
});

describe("KMS views", () => {
  const record = async (kms: boolean): Promise<CaRecord> => {
    const h = hierarchyHarness();
    const ca = await h.createRoot();
    return kms
      ? {
          ...ca,
          key: {
            custody: "KMS",
            algorithm: ca.key.algorithm,
            spkiSha256: ca.key.spkiSha256,
            state: "ACTIVE",
            kms: {
              keyName: "root-key",
              keyArn: "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-4333-8444-555555555555",
              keySpec: "ECC_NIST_P384",
              use: "cas",
              publicKey: "AAAA",
            },
          },
        }
      : ca;
  };

  it("keeps WRAPPED summaries and details free of KMS fields", async () => {
    const ca = await record(false);
    expect(caSummary(ca)).not.toHaveProperty("custody");
    const detail = caDetail(ca, { now: new Date() }) as { key: Record<string, unknown> };
    expect(Object.keys(detail.key)).toEqual(["custody", "algorithm", "spkiSha256", "state"]);
    expect(detail.key.custody).toBe("WRAPPED");
  });

  it("adds custody to a KMS summary and the binding, without the public key, to the detail", async () => {
    const ca = await record(true);
    expect(caSummary(ca)).toMatchObject({ custody: "KMS", keyState: "ACTIVE" });
    const detail = caDetail(ca, { now: new Date() }) as { key: Record<string, unknown> };
    expect(detail.key).toEqual({
      custody: "KMS",
      algorithm: "ECDSA_P384",
      spkiSha256: ca.key.spkiSha256,
      state: "ACTIVE",
      kms: {
        keyName: "root-key",
        keyArn: "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-4333-8444-555555555555",
        keySpec: "ECC_NIST_P384",
        use: "cas",
      },
    });
    expect(JSON.stringify(detail)).not.toContain("AAAA");
  });
});
