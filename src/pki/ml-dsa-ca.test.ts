import { parseCertificate, verifyCertificateSignature } from "./asn1/certificate";
import { parseCrl, verifyCrlSignature } from "./asn1/crl";
import { parseRawCsr } from "./asn1/csr";
import { verifySignature } from "./asn1/algorithms";
import { fromPem } from "./asn1/pem";
import { parseCreateCaRequest, parseUpdateCaRequest } from "./ca-model";
import type { CaRecord } from "./types";
import {
  admin,
  childBody,
  hierarchyHarness,
  rootBody,
} from "./__fixtures__/hierarchy-harness";
import {
  errorOf,
  issuanceHarness,
  makeCsr,
  samplePolicy,
} from "./__fixtures__/issuance-harness";
import { leafKey } from "./__fixtures__/testkit";

// A switch that makes the capability probe report no ML-DSA, whatever the runtime has.
const runtime = { off: false };
jest.mock("./algorithm-support", () => {
  const actual = jest.requireActual<typeof import("./algorithm-support")>(
    "./algorithm-support",
  );
  const { ApiError } =
    jest.requireActual<typeof import("../domain/errors")>("../domain/errors");
  return {
    ...actual,
    mlDsaAvailable: () => !runtime.off && actual.mlDsaAvailable(),
    requireMlDsa: () => {
      if (runtime.off) {
        throw new ApiError(
          503,
          "algorithm_unavailable",
          "ML-DSA is not available in this runtime.",
          "algorithm_unavailable",
        );
      }
    },
  };
});

const levels = [44, 65, 87] as const;
const signatureBytes = { 44: 2420, 65: 3309, 87: 4627 } as const;
const algorithmOf = (level: 44 | 65 | 87) => `ML_DSA_${level}` as const;
const certOf = (ca: CaRecord) =>
  parseCertificate(fromPem(ca.certificatePem!, "CERTIFICATE"));
const codesOf = (body: Record<string, unknown>) =>
  ((body.warnings as { code: string }[] | undefined) ?? []).map((w) => w.code);

describe("ML-DSA CA creation (WRAPPED custody)", () => {
  it.each(levels)(
    "creates an ML-DSA-%s ROOT whose certificate and CRL verify",
    async (level) => {
      const h = hierarchyHarness();
      const result = await h.service.create(
        admin,
        h.key(),
        rootBody({ keyAlgorithm: algorithmOf(level) }),
      );
      const root = h.state.cas.get(result.body.caId as string)!;
      const cert = certOf(root);
      expect(root.key).toMatchObject({
        custody: "WRAPPED",
        algorithm: algorithmOf(level),
      });
      expect(result.body.keyAlgorithm).toBe(algorithmOf(level));
      expect(verifyCertificateSignature(cert, cert.spkiDer)).toBe(true);
      expect(cert.basicConstraints).toMatchObject({ ca: true });
      expect(cert.keyUsage).toEqual(["keyCertSign", "cRLSign"]);
      const crl = h.state.crls.get(root.caId)!;
      expect(
        verifyCrlSignature(
          parseCrl(h.state.objects.get(crl.published!.objectKey)!),
          cert.spkiDer,
        ),
      ).toBe(true);
      expect(codesOf(result.body)).toEqual([
        "ml_dsa_compatibility",
        "external_root_recommended",
      ]);
    },
  );

  it("an ML-DSA ROOT signs an ML-DSA INTERMEDIATE with no chain warning, and a replay repeats the warnings", async () => {
    const h = await hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ML_DSA_65" });
    const key = h.key();
    const body = childBody(root.caId, { keyAlgorithm: "ML_DSA_65" });
    const result = await h.service.create(admin, key, body);
    const child = h.state.cas.get(result.body.caId as string)!;
    const cert = certOf(child);
    expect(verifyCertificateSignature(cert, certOf(root).spkiDer)).toBe(true);
    expect(cert.keyUsage).toEqual(["keyCertSign", "cRLSign"]);
    expect(codesOf(result.body)).toEqual(["ml_dsa_compatibility"]);
    const replay = await h.service.create(admin, key, body);
    expect(codesOf(replay.body)).toEqual(["ml_dsa_compatibility"]);
  });

  it("warns weak_pq_chain for an ML-DSA CA under a classical parent, also on replay", async () => {
    const h = hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ECDSA_P384" });
    const key = h.key();
    const body = childBody(root.caId, { keyAlgorithm: "ML_DSA_65" });
    const result = await h.service.create(admin, key, body);
    const child = h.state.cas.get(result.body.caId as string)!;
    expect(verifyCertificateSignature(certOf(child), certOf(root).spkiDer)).toBe(
      true,
    );
    expect(codesOf(result.body)).toEqual([
      "ml_dsa_compatibility",
      "weak_pq_chain",
    ]);
    const replay = await h.service.create(admin, key, body);
    expect(codesOf(replay.body)).toEqual([
      "ml_dsa_compatibility",
      "weak_pq_chain",
    ]);
  });

  it("allows a classical INTERMEDIATE under an ML-DSA ROOT without an ML-DSA warning", async () => {
    const h = hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ML_DSA_87" });
    const result = await h.service.create(
      admin,
      h.key(),
      childBody(root.caId, { keyAlgorithm: "ECDSA_P256" }),
    );
    const child = h.state.cas.get(result.body.caId as string)!;
    expect(verifyCertificateSignature(certOf(child), certOf(root).spkiDer)).toBe(
      true,
    );
    expect(codesOf(result.body)).toEqual([]);
  });

  it("creates an ML-DSA EXTERNAL_INTERMEDIATE with a verifying CSR", async () => {
    const h = hierarchyHarness();
    const result = await h.service.create(admin, h.key(), {
      ...rootBody({ keyAlgorithm: "ML_DSA_65" }),
      kind: "EXTERNAL_INTERMEDIATE",
    });
    const csr = parseRawCsr(fromPem(result.body.csrPem as string, "CERTIFICATE REQUEST"));
    expect(
      verifySignature(
        csr.spkiDer,
        csr.signatureAlgorithm,
        csr.infoDer,
        csr.signature,
      ),
    ).toBe(true);
    expect(codesOf(result.body)).toContain("ml_dsa_compatibility");
  });

  it("refuses an unknown key algorithm and accepts ML-DSA in the leaf policy list", async () => {
    const h = hierarchyHarness();
    expect(
      await errorOf(
        h.service.create(
          admin,
          h.key(),
          rootBody({ keyAlgorithm: "ML_DSA_99" }),
        ),
      ),
    ).toMatchObject({ statusCode: 400 });
    const result = await h.service.create(
      admin,
      h.key(),
      rootBody({
        keyAlgorithm: "ML_DSA_65",
        name: "pq-root",
        subject: { commonName: "PQ Root", organization: "Example Corp" },
      }),
    );
    expect(result.status).toBe(201);
  });
});

describe("ML-DSA leaves", () => {
  const pqPolicy = (extra: Record<string, unknown> = {}) =>
    samplePolicy({
      keyAlgorithms: ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"],
      ...extra,
    });
  const allPq = [
    "ECDSA_P256",
    "ECDSA_P384",
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
  ] as never;

  it.each(levels)(
    "an EC CA issues an ML-DSA-%s leaf only when the grant lists it, without keyEncipherment",
    async (level) => {
      const h = await issuanceHarness({
        policy: pqPolicy(),
        caPolicy: { leafKeyAlgorithms: allPq },
      });
      const csr = makeCsr({ key: leafKey({ type: "ml-dsa", level }) });
      const result = await h.issuance.issueForConsumer(
        h.ctx({ body: { certificateSigningRequestPem: csr } }),
      );
      const leaf = parseCertificate(
        fromPem(result.body.certificatePem as string, "CERTIFICATE"),
      );
      expect(leaf.keyUsage).toEqual(["digitalSignature"]);
      expect(h.state.commits[0]!.certificate.keyAlgorithm).toBe(
        algorithmOf(level),
      );
      expect(
        verifyCertificateSignature(leaf, parseCertificate(
          fromPem(h.ca.certificatePem!, "CERTIFICATE"),
        ).spkiDer),
      ).toBe(true);
    },
  );

  it("denies an ML-DSA leaf under the default grant and the default CA policy", async () => {
    const csr = makeCsr({ key: leafKey({ type: "ml-dsa", level: 65 }) });
    const plain = await issuanceHarness();
    expect(
      await errorOf(
        plain.issuance.issueForConsumer(
          plain.ctx({ body: { certificateSigningRequestPem: csr } }),
        ),
      ),
    ).toMatchObject({ code: "issuance_denied" });
    // Listed by the grant but not by the CA's leaf policy.
    const grantOnly = await issuanceHarness({ policy: pqPolicy() });
    expect(
      await errorOf(
        grantOnly.issuance.issueForConsumer(
          grantOnly.ctx({ body: { certificateSigningRequestPem: csr } }),
        ),
      ),
    ).toMatchObject({ code: "issuance_denied" });
  });

  it.each(levels)(
    "an ML-DSA-%s CA issues an EC leaf, and an ML-DSA leaf when listed",
    async (level) => {
      const h = await issuanceHarness({
        caAlgorithm: algorithmOf(level),
        rootAlgorithm: algorithmOf(level),
        policy: samplePolicy({
          keyAlgorithms: ["ECDSA_P256", "ML_DSA_65"],
        }),
        caPolicy: { leafKeyAlgorithms: allPq },
      });
      const caCert = parseCertificate(
        fromPem(h.ca.certificatePem!, "CERTIFICATE"),
      );
      for (const key of [
        leafKey({ type: "ec", curve: "prime256v1" }),
        leafKey({ type: "ml-dsa", level: 65 }),
      ]) {
        const result = await h.issuance.issueForConsumer(
          h.ctx({
            body: { certificateSigningRequestPem: makeCsr({ key }) },
          }),
        );
        const leaf = parseCertificate(
          fromPem(result.body.certificatePem as string, "CERTIFICATE"),
        );
        expect(verifyCertificateSignature(leaf, caCert.spkiDer)).toBe(true);
        expect(leaf.keyUsage).toEqual(["digitalSignature"]);
      }
    },
  );
});

const longName = (i: number): string => {
  const label = (seed: string) => (seed + "a".repeat(63)).slice(0, 59);
  return `${label(`n${i}x`)}.${label("b")}.${label("c")}.${label("d")}.example.com`;
};
const decryptsOrGenerates = (kms: { send: jest.Mock }) =>
  kms.send.mock.calls.length;

describe("certificate size limits with ML-DSA signatures", () => {
  // A classical CA signs these SAN lists; each TBS is above the room an ML-DSA signature leaves.
  it.each([
    [44, 55],
    [65, 52],
    [87, 50],
  ] as const)(
    "an ML-DSA-%s CA denies a %s-name leaf before signing, where an EC CA issues it",
    async (level, names) => {
      const policy = samplePolicy({
        names: {
          dns: { allow: ["**.example.com", "*.example.com", "example.com"] },
          maxSans: 100,
        },
      });
      const csr = makeCsr({
        dns: ["web.example.com", ...Array.from({ length: names }, (_, i) => longName(i))],
      });
      const classical = await issuanceHarness({ policy });
      const issued = await classical.issuance.issueForConsumer(
        classical.ctx({ body: { certificateSigningRequestPem: csr } }),
      );
      const tbs = parseCertificate(
        fromPem(issued.body.certificatePem as string, "CERTIFICATE"),
      ).tbsDer.length;
      // The sample sits between the ML-DSA cap and the classical one.
      expect(tbs).toBeGreaterThan(16_384 - (signatureBytes[level] + 22));
      expect(tbs).toBeLessThanOrEqual(15_360);

      const pq = await issuanceHarness({
        policy,
        caAlgorithm: algorithmOf(level),
        rootAlgorithm: algorithmOf(level),
      });
      const kmsBefore = decryptsOrGenerates(pq.kms);
      const error = await errorOf(
        pq.issuance.issueForConsumer(
          pq.ctx({ body: { certificateSigningRequestPem: csr } }),
        ),
      );
      expect(error).toMatchObject({
        statusCode: 403,
        code: "issuance_denied",
        safeReason: "certificate_too_large",
      });
      // Denied before the KMS Decrypt and the signature.
      expect(decryptsOrGenerates(pq.kms)).toBe(kmsBefore);
      expect(pq.state.commits).toHaveLength(0);
    },
  );

  it("an ML-DSA CA still issues a leaf that fits", async () => {
    const h = await issuanceHarness({
      caAlgorithm: "ML_DSA_87",
      rootAlgorithm: "ML_DSA_87",
    });
    const result = await h.issuance.issueForConsumer(h.ctx());
    expect(result.status).toBe(201);
    expect(
      fromPem(result.body.certificatePem as string, "CERTIFICATE").length,
    ).toBeLessThanOrEqual(16_384);
  });

  const subtrees = (count: number) => ({
    nameConstraints: {
      permitted: { dns: Array.from({ length: count }, (_, i) => longName(i)) },
    },
    extendedKeyUsages: ["serverAuth"],
  });

  it("refuses an ML-DSA-87 ROOT whose name constraints overflow, with a 400 and no side effects", async () => {
    const h = hierarchyHarness();
    const error = await errorOf(
      h.service.create(
        admin,
        h.key(),
        rootBody({
          keyAlgorithm: "ML_DSA_87",
          requestedConstraints: subtrees(50),
        }),
      ),
    );
    expect(error).toMatchObject({
      statusCode: 400,
      code: "bad_request",
      safeReason: "certificate_too_large",
    });
    expect(h.state.cas.size).toBe(0);
    expect(h.state.objects.size).toBe(0);
    expect(h.state.names.size).toBe(0);
    expect(h.kms.send).not.toHaveBeenCalled();
  });

  it("refuses a child whose certificate overflows under an ML-DSA root, before any KMS or S3 work", async () => {
    // The largest constraint list an ML-DSA-44 root still fits; its ML-DSA-87 child then cannot.
    let fits = 0;
    for (let count = 30; count <= 60; count += 1) {
      const probe = hierarchyHarness();
      try {
        await probe.service.create(
          admin,
          probe.key(),
          rootBody({
            keyAlgorithm: "ML_DSA_44",
            requestedConstraints: subtrees(count),
          }),
        );
        fits = count;
      } catch {
        break;
      }
    }
    expect(fits).toBeGreaterThan(30);
    const h = hierarchyHarness();
    const root = await h.createRoot({
      keyAlgorithm: "ML_DSA_44",
      requestedConstraints: subtrees(fits),
    });
    const objects = h.state.objects.size;
    const kms = decryptsOrGenerates(h.kms);
    const error = await errorOf(
      h.service.create(
        admin,
        h.key(),
        childBody(root.caId, { keyAlgorithm: "ML_DSA_87" }),
      ),
    );
    expect(error).toMatchObject({
      statusCode: 400,
      safeReason: "certificate_too_large",
    });
    expect(h.state.objects.size).toBe(objects);
    expect(decryptsOrGenerates(h.kms)).toBe(kms);
    expect(h.state.cas.size).toBe(1);
  });
});

describe("ML-DSA unavailable in the runtime", () => {
  afterEach(() => {
    runtime.off = false;
  });

  it("returns 503 algorithm_unavailable for an ML-DSA CA and leaves classical creation alone", async () => {
    const h = hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ECDSA_P384" });
    runtime.off = true;
    for (const kind of ["ROOT", "EXTERNAL_INTERMEDIATE"]) {
      expect(
        await errorOf(
          h.service.create(
            admin,
            h.key(),
            rootBody({ keyAlgorithm: "ML_DSA_65", kind, name: "pq-x" }),
          ),
        ),
      ).toMatchObject({ statusCode: 503, code: "algorithm_unavailable" });
    }
    expect(h.state.cas.size).toBe(1);
    expect(h.state.names.size).toBe(1);
    expect(
      await errorOf(
        h.service.create(
          admin,
          h.key(),
          childBody(root.caId, { keyAlgorithm: "ML_DSA_44" }),
        ),
      ),
    ).toMatchObject({ statusCode: 503, code: "algorithm_unavailable" });
    const classical = await h.service.create(
      admin,
      h.key(),
      childBody(root.caId, { keyAlgorithm: "ECDSA_P256" }),
    );
    expect(classical.status).toBe(201);
  });

  it("returns 503, before any side effect, for a classical INTERMEDIATE under an ML-DSA ROOT", async () => {
    const h = hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ML_DSA_65" });
    const objects = h.state.objects.size;
    const kms = h.kms.send.mock.calls.length;
    runtime.off = true;
    expect(
      await errorOf(
        h.service.create(
          admin,
          h.key(),
          childBody(root.caId, { keyAlgorithm: "ECDSA_P256" }),
        ),
      ),
    ).toMatchObject({ statusCode: 503, code: "algorithm_unavailable" });
    expect(h.state.objects.size).toBe(objects);
    expect(h.kms.send.mock.calls.length).toBe(kms);
    expect(h.state.cas.size).toBe(1);
  });

  it("returns 503 for an ML-DSA CSR", async () => {
    const csr = makeCsr({ key: leafKey({ type: "ml-dsa", level: 65 }) });
    const h = await issuanceHarness({
      policy: samplePolicy({ keyAlgorithms: ["ML_DSA_65"] }),
      caPolicy: { leafKeyAlgorithms: ["ECDSA_P256", "ML_DSA_65"] as never },
    });
    runtime.off = true;
    expect(
      await errorOf(
        h.issuance.issueForConsumer(
          h.ctx({ body: { certificateSigningRequestPem: csr } }),
        ),
      ),
    ).toMatchObject({ statusCode: 503, code: "algorithm_unavailable" });
  });

  it("returns 503 when an ML-DSA CA is asked to sign", async () => {
    const h = await issuanceHarness({
      caAlgorithm: "ML_DSA_65",
      rootAlgorithm: "ML_DSA_65",
    });
    runtime.off = true;
    expect(
      await errorOf(h.issuance.issueForConsumer(h.ctx())),
    ).toMatchObject({ statusCode: 503, code: "algorithm_unavailable" });
  });
});

// Create takes `custody` and `kmsKeyName` since P8 (see ca-service-kms.test.ts); update and a nested `key` still don't.
describe("KMS custody is not an input of update or a nested key", () => {
  const base = {
    environment: "prod",
    name: "pq-ca-1",
    kind: "ROOT",
    keyAlgorithm: "ML_DSA_65",
    subject: { commonName: "PQ", organization: "Example" },
  };
  const reasonOf = (work: () => unknown) => {
    try {
      work();
    } catch (error) {
      return error as { statusCode: number; code: string; safeReason?: string };
    }
    throw new Error("expected an error");
  };

  it("refuses a nested key on create and custody on update with 400 unknown_field", () => {
    for (const body of [{ ...base, key: { custody: "KMS" } }]) {
      expect(reasonOf(() => parseCreateCaRequest(body))).toMatchObject({
        statusCode: 400,
        safeReason: "unknown_field",
      });
    }
    expect(reasonOf(() => parseUpdateCaRequest({ custody: "KMS" }))).toMatchObject(
      { statusCode: 400, safeReason: "unknown_field" },
    );
    expect(
      reasonOf(() => parseUpdateCaRequest({ policy: {}, custody: "KMS" })),
    ).toMatchObject({ statusCode: 400, safeReason: "unknown_field" });
  });
});
