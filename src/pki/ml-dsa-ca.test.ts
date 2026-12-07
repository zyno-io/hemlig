import { parseCertificate, verifyCertificateSignature } from "./asn1/certificate";
import { parseCrl, verifyCrlSignature } from "./asn1/crl";
import { parseRawCsr } from "./asn1/csr";
import { verifySignature } from "./asn1/algorithms";
import { fromPem } from "./asn1/pem";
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
