import {
  assertHumanReplay,
  assertRootPolicyUpdate,
  caDetail,
  caSummary,
  crlReasonName,
  externalCaDetail,
  parseActivateRequest,
  parseCaPolicy,
  parseCreateCaRequest,
  parseNameConstraints,
  parseUpdateCaRequest,
  parseUploadCrlRequest,
  requestDigest,
  resolvePolicy,
  DEFAULT_ROOT_POLICY,
  rootCrlState,
  subjectDn,
  toSubtreeMap,
} from "./ca-model";
import { assembleCertificate, buildRootTbs } from "./asn1/certificate";
import { MAX_ROOT_PATH_LEN } from "./hierarchy-model";
import { toPem } from "./asn1/pem";
import { newKey, subjectDer } from "./__fixtures__/testkit";
import type { CaRecord, ExternalCaRecord } from "./types";

const base = {
  environment: "prod",
  name: "prod-issuing-1",
  kind: "EXTERNAL_INTERMEDIATE",
  keyAlgorithm: "ECDSA_P256",
  subject: { commonName: "Prod Issuing CA 1", organization: "Example Corp" },
};

const reason = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (error) {
    return (error as { details?: { reason?: string }; message: string }).details
      ?.reason;
  }
  return "no error";
};

describe("parseCreateCaRequest", () => {
  it("maps the subject and applies the policy defaults", () => {
    const parsed = parseCreateCaRequest(base);
    expect(parsed.subject).toEqual({
      CN: "Prod Issuing CA 1",
      O: "Example Corp",
    });
    expect(parsed.policy).toEqual({
      issueLeaves: true,
      issueSubordinates: false,
      maxLeafLifetimeSeconds: 90 * 86_400,
      leafKeyAlgorithms: expect.any(Array),
      capacity: 8000,
      issuancePerHour: 2000,
      crlValiditySeconds: 604_800,
    });
    expect(parsed.requested).toEqual({ pathLen: 0 });
  });

  it("accepts the CRL validity in the policy or in crl", () => {
    expect(
      parseCreateCaRequest({ ...base, policy: { crlValiditySeconds: 7200 } })
        .policy.crlValiditySeconds,
    ).toBe(7200);
    expect(
      parseCreateCaRequest({ ...base, crl: { validitySeconds: 3600 } }).policy
        .crlValiditySeconds,
    ).toBe(3600);
    expect(
      reason(() =>
        parseCreateCaRequest({
          ...base,
          crl: { validitySeconds: 3600 },
          policy: { crlValiditySeconds: 7200 },
        }),
      ),
    ).toBe("invalid_policy");
  });

  it("rejects unknown keys, other kinds and bad subjects", () => {
    expect(reason(() => parseCreateCaRequest({ ...base, extra: 1 }))).toBe(
      "unknown_field",
    );
    expect(
      reason(() =>
        parseCreateCaRequest({
          ...base,
          subject: { commonName: "x", cn: "y" },
        }),
      ),
    ).toBe("unknown_field");
    expect(reason(() => parseCreateCaRequest({ ...base, kind: "BOGUS" }))).toBe(
      "kind_not_supported",
    );
    expect(() =>
      parseCreateCaRequest({ ...base, subject: { commonName: "café" } }),
    ).toThrow();
    expect(() => parseCreateCaRequest({ ...base, name: "Bad Name" })).toThrow();
  });

  it("maps constraints and EKUs to the stored shapes", () => {
    const parsed = parseCreateCaRequest({
      ...base,
      requestedConstraints: {
        nameConstraints: {
          permitted: {
            dns: ["Example.com", ".sub.example.com", "example.com"],
            ip: ["10.0.0.0/8"],
          },
          excluded: { uri: ["bad.example.com"] },
        },
        extendedKeyUsages: ["serverAuth"],
      },
    });
    expect(parsed.requested.nameConstraints).toEqual({
      permitted: [
        { type: "dns", value: "example.com" },
        { type: "dns", value: ".sub.example.com" },
        { type: "ip", value: "10.0.0.0/8" },
      ],
      excluded: [{ type: "uri", value: "bad.example.com" }],
    });
    expect(parsed.requested.extendedKeyUsages).toEqual(["1.3.6.1.5.5.7.3.1"]);
    expect(toSubtreeMap(parsed.requested.nameConstraints!)).toEqual({
      permitted: {
        dns: ["example.com", ".sub.example.com"],
        ip: ["10.0.0.0/8"],
      },
      excluded: { uri: ["bad.example.com"] },
    });
  });
});

describe("name constraints", () => {
  it("rejects malformed bases", () => {
    expect(
      reason(() =>
        parseNameConstraints({ permitted: { dns: ["bad_name.com"] } }),
      ),
    ).toBe("invalid_name_constraint");
    expect(
      reason(() => parseNameConstraints({ permitted: { ip: ["10.0.0.1/8"] } })),
    ).toBe("invalid_name_constraint");
    expect(
      reason(() => parseNameConstraints({ permitted: { ip: ["not-a-cidr"] } })),
    ).toBe("invalid_name_constraint");
  });

  it("allows 50 subtrees and rejects 51", () => {
    const dns = (count: number) => ({
      permitted: {
        dns: Array.from({ length: count }, (_, i) => `h${i}.example.com`),
      },
    });
    expect(parseNameConstraints(dns(50))?.permitted).toHaveLength(50);
    expect(reason(() => parseNameConstraints(dns(51)))).toBe(
      "invalid_name_constraint",
    );
  });

  it("reserves the hemlig URI host and stores an empty set as absent", () => {
    expect(
      reason(() => parseNameConstraints({ permitted: { uri: ["hemlig"] } })),
    ).toBe("reserved_name");
    expect(
      reason(() => parseNameConstraints({ permitted: { uri: [".hemlig"] } })),
    ).toBe("reserved_name");
    expect(
      parseNameConstraints({ excluded: { uri: ["hemlig"] } }),
    ).toBeDefined();
    expect(parseNameConstraints({})).toBeUndefined();
  });
});

describe("policy", () => {
  it("enforces the bounds", () => {
    for (const bad of [
      { maxLeafLifetimeSeconds: 299 },
      { capacity: 0 },
      { capacity: 12001 },
      { issuancePerHour: 6001 },
      { crlValiditySeconds: 3599 },
      { leafKeyAlgorithms: [] },
      { leafKeyAlgorithms: ["ECDSA_P256", "ECDSA_P256"] },
      { leafKeyAlgorithms: ["DSA"] },
      { bogus: 1 },
    ]) {
      expect(() => parseCaPolicy(bad)).toThrow();
    }
  });

  it("refuses a budget over 12000 and accepts the boundary", () => {
    expect(() =>
      parseCaPolicy({ capacity: 8000, issuancePerHour: 2001 }),
    ).toThrow(expect.objectContaining({ code: "ca_issuance_budget_exceeded" }));
    expect(
      parseCaPolicy({ capacity: 8000, issuancePerHour: 2000 }).capacity,
    ).toBe(8000);
  });

  it("keeps the stored values for omitted fields on update", () => {
    const existing = parseCaPolicy({ capacity: 100, issuancePerHour: 10 });
    expect(parseCaPolicy({ capacity: 200 }, existing)).toMatchObject({
      capacity: 200,
      issuancePerHour: 10,
    });
    expect(parseUpdateCaRequest({ policy: { capacity: 5 } }).policy).toEqual({
      capacity: 5,
    });
    expect(() => parseUpdateCaRequest({})).toThrow();
    expect(parseUpdateCaRequest({ policy: {} })).not.toHaveProperty(
      "displayName",
    );
    expect(parseUpdateCaRequest({ policy: {}, displayName: null })).toEqual({
      policy: {},
      displayName: null,
    });
    expect(() =>
      parseUpdateCaRequest({ policy: {}, displayName: "" }),
    ).toThrow();
  });
});

describe("other parsers and digests", () => {
  it("are strict", () => {
    expect(
      reason(() =>
        parseActivateRequest({ certificatePem: "a", chainPem: "b", x: 1 }),
      ),
    ).toBe("unknown_field");
    expect(reason(() => parseUploadCrlRequest({ crl: "a", x: 1 }))).toBe(
      "unknown_field",
    );
    expect(
      parseActivateRequest({ certificatePem: "a", chainPem: "b" }),
    ).toEqual({
      certificatePem: "a",
      chainPem: "b",
      acceptBroaderConstraints: false,
    });
  });

  it("derives digests that ignore key order", () => {
    expect(requestDigest("x", { a: 1, b: { c: 2, d: 3 } })).toBe(
      requestDigest("x", { b: { d: 3, c: 2 }, a: 1 }),
    );
    expect(requestDigest("x", { a: 1 })).not.toBe(requestDigest("y", { a: 1 }));
  });

  it("rejects a replay of a different operation", () => {
    const stored = { operationType: "pki.ca.create", requestDigest: "d1" };
    expect(() =>
      assertHumanReplay(stored, "pki.ca.create", "d1"),
    ).not.toThrow();
    expect(() => assertHumanReplay(stored, "pki.ca.create", "d2")).toThrow(
      expect.objectContaining({ statusCode: 409 }),
    );
    expect(() => assertHumanReplay(stored, "pki.ca.retire", "d1")).toThrow();
  });

  it("maps CRL reason codes", () => {
    expect(crlReasonName()).toBe("unspecified");
    expect(crlReasonName(0)).toBe("unspecified");
    expect(crlReasonName(1)).toBe("keyCompromise");
    expect(crlReasonName(6)).toBe("certificateHold");
    expect(crlReasonName(9)).toBe("privilegeWithdrawn");
    expect(crlReasonName(10)).toBe("aACompromise");
    expect(crlReasonName(7)).toBe("code:7");
  });

  it("classifies the root CRL state", () => {
    const now = new Date("2026-11-22T00:00:00.000Z");
    expect(rootCrlState(undefined, now)).toBe("MISSING");
    expect(rootCrlState({ nextUpdate: "2026-11-22T00:00:00.000Z" }, now)).toBe(
      "STALE",
    );
    expect(rootCrlState({ nextUpdate: "2026-11-22T00:00:01.000Z" }, now)).toBe(
      "CURRENT",
    );
  });

  it("formats DNs in encoded order", () => {
    expect(
      subjectDn([
        { oid: "2.5.4.6", value: "US" },
        { oid: "0.9.2342.19200300.100.1.25", value: "example" },
        { oid: "1.2.3", value: "odd" },
        { oid: "2.5.4.3", value: "Root" },
      ]),
    ).toBe("C=US, DC=example, 1.2.3=odd, CN=Root");
  });
});

describe("response mappers", () => {
  const ca = {
    caId: "ca-one",
    environment: "prod",
    name: "prod-one",
    kind: "EXTERNAL_INTERMEDIATE",
    status: "ACTIVE",
    version: "pkv-1",
    crlIssuers: [],
    key: {
      custody: "WRAPPED",
      algorithm: "ECDSA_P256",
      spkiSha256: "a".repeat(64),
      state: "ACTIVE",
      wrapped: {
        algorithm: "AES-256-GCM",
        encryptedDataKey: "SECRET-EDK",
        iv: "iv",
        tag: "tag",
        ciphertext: "SECRET-CT",
      },
    },
    subject: { CN: "Prod One", O: "Example" },
    subjectKey: "k",
    requested: { pathLen: 0 },
    policy: parseCaPolicy({}),
    maxIssueLifetimeEverSeconds: 1,
    createdAt: "2026-11-01T00:00:00.000Z",
    createdBy: { type: "human", id: "a" },
    parent: { type: "external", id: "ext-1" },
  } as unknown as CaRecord;

  describe("caSummary parent fields", () => {
    const stored = (extra: Record<string, unknown>): CaRecord =>
      ({ ...ca, parent: undefined, ...extra }) as unknown as CaRecord;

    it("carries parentCaId and parent for an INTERMEDIATE", () => {
      expect(
        caSummary(
          stored({
            kind: "INTERMEDIATE",
            parentCaId: "ca-root-one",
            parent: { type: "ca", id: "ca-root-one" },
          }),
        ),
      ).toMatchObject({
        parentCaId: "ca-root-one",
        parent: { type: "ca", id: "ca-root-one" },
      });
    });

    it("carries the external parent of an activated EXTERNAL_INTERMEDIATE", () => {
      const summary = caSummary(
        stored({
          kind: "EXTERNAL_INTERMEDIATE",
          parent: { type: "external", id: "ext-1" },
        }),
      );
      expect(summary).toMatchObject({ parent: { type: "external", id: "ext-1" } });
      expect("parentCaId" in summary).toBe(false);
    });

    it("has neither for a ROOT or a pending CA", () => {
      for (const summary of [
        caSummary(stored({ kind: "ROOT" })),
        caSummary(stored({ status: "PENDING_CERTIFICATE" })),
      ]) {
        expect("parent" in summary).toBe(false);
        expect("parentCaId" in summary).toBe(false);
      }
    });
  });

  it("never emits wrapped key material", () => {
    const now = new Date("2026-11-22T00:00:00.000Z");
    const text = JSON.stringify([
      caSummary(ca),
      caDetail(ca, {
        now,
        external: { crl: undefined } as unknown as ExternalCaRecord,
      }),
    ]);
    for (const secret of [
      "wrapped",
      "encryptedDataKey",
      "ciphertext",
      "SECRET",
    ]) {
      expect(text).not.toContain(secret);
    }
    expect(caDetail(ca, { now })).toMatchObject({
      subjectDn: "O=Example, CN=Prod One",
      rootCrl: { extId: "ext-1", state: "MISSING" },
      drained: false,
    });
  });

  it("returns an integer pendingRevocations", () => {
    const view = caDetail(ca, {
      now: new Date("2026-11-22T00:00:00.000Z"),
      crl: {
        revision: 3,
        lastNumber: 2,
        published: {
          number: 2,
          objectKey: "k",
          sha256: "s",
          thisUpdate: "2026-11-21T00:00:00.000Z",
          nextUpdate: "2026-11-28T00:00:00.000Z",
          revision: 1,
          entryCount: 0,
        },
      },
    });
    expect(
      (view.crl as { pendingRevocations: number }).pendingRevocations,
    ).toBe(2);
  });

  it("maps an external CA with sorted sets", () => {
    const view = externalCaDetail(
      {
        extId: "ext-1",
        certificatePem: "pem",
        fingerprint: "f",
        spkiSha256: "s",
        subjectDer: "",
        subjectAttributes: [{ oid: "2.5.4.3", value: "Root" }],
        subjectKey: "k",
        subjectKeyIdentifier: "aa",
        notAfter: "2030-01-01T00:00:00.000Z",
        createdAt: "2026-01-01T00:00:00.000Z",
        dependents: new Set(["ca-b", "ca-a"]),
        environments: new Set(["prod"]),
        version: "v",
      },
      new Date("2026-11-22T00:00:00.000Z"),
    );
    expect(view).toMatchObject({
      dependents: ["ca-a", "ca-b"],
      subjectDn: "CN=Root",
      crlState: "MISSING",
    });
  });
});

describe("caDetail ancestry and pathLen", () => {
  const now = new Date("2026-11-22T00:00:00.000Z");
  const record = (extra: Record<string, unknown>): CaRecord =>
    ({
      caId: "ca-one",
      environment: "prod",
      name: "prod-one",
      kind: "INTERMEDIATE",
      status: "ACTIVE",
      version: "pkv-1",
      crlIssuers: [],
      key: {
        custody: "WRAPPED",
        algorithm: "ECDSA_P256",
        spkiSha256: "a".repeat(64),
        state: "ACTIVE",
      },
      subject: { CN: "One" },
      subjectKey: "k",
      requested: { pathLen: 0 },
      policy: parseCaPolicy({}),
      maxIssueLifetimeEverSeconds: 1,
      createdAt: "2026-11-01T00:00:00.000Z",
      createdBy: { type: "human", id: "a" },
      ...extra,
    }) as unknown as CaRecord;

  it("lists the stored ancestry, nearest first", () => {
    expect(
      caDetail(
        record({
          parentCaId: "ca-mid",
          ancestorCaIds: ["ca-mid", "ca-root"],
        }),
        { now },
      ),
    ).toMatchObject({ ancestorCaIds: ["ca-mid", "ca-root"] });
  });

  it("derives the ancestry of a two-tier record from its parent, and omits it for a top-level CA", () => {
    expect(
      caDetail(record({ parentCaId: "ca-root" }), { now }),
    ).toMatchObject({ ancestorCaIds: ["ca-root"] });
    expect(
      "ancestorCaIds" in caDetail(record({ kind: "ROOT" }), { now }),
    ).toBe(false);
  });

  it("reports the requested pathLen when there is no certificate yet", () => {
    expect(
      caDetail(record({ requested: { pathLen: 1 } }), { now }),
    ).toMatchObject({ pathLen: 1 });
    expect(caDetail(record({}), { now })).toMatchObject({ pathLen: 0 });
  });

  it("omits pathLen for a certificate with no pathLenConstraint, and reads one that has it", async () => {
    const key = await newKey("ECDSA_P256");
    const certOf = (pathLen: number | undefined) => {
      const built = buildRootTbs({
        algorithm: "ECDSA_P256",
        serial: Buffer.alloc(20, 1),
        notBefore: new Date(now.getTime() - 60_000),
        notAfter: new Date(now.getTime() + 86_400_000),
        subjectDer: subjectDer("Unconstrained"),
        spkiDer: key.spkiDer,
        pathLen: pathLen as number,
      });
      return toPem(
        assembleCertificate(
          built.tbs,
          built.signatureAlgorithm,
          key.sign(built.tbs),
        ),
        "CERTIFICATE",
      );
    };
    const unlimited = caDetail(
      record({ requested: { pathLen: 0 }, certificatePem: certOf(undefined) }),
      { now },
    );
    expect("pathLen" in unlimited).toBe(false);
    expect(
      caDetail(
        record({ requested: { pathLen: 0 }, certificatePem: certOf(3) }),
        { now },
      ),
    ).toMatchObject({ pathLen: 3 });
  });

  it("falls back to the requested pathLen for a certificate that cannot be read", () => {
    expect(
      caDetail(
        record({
          requested: { pathLen: 2 },
          certificatePem:
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        }),
        { now },
      ),
    ).toMatchObject({ pathLen: 2 });
  });
});

/**
 * Digests of requests that omit `pathLen`, captured from main at 3cb31e7 before the hierarchy core. They pin the stored
 * idempotency records: a replay of an older request must still match.
 */
describe("CA create idempotency digests are unchanged (golden)", () => {
  const owner = { commonName: "Hemlig Root CA", organization: "Example Corp" };
  const parent = "ca-0a1b2c3d-0000-4000-8000-000000000001";
  const cases: [string, Record<string, unknown>, string, unknown][] = [
    [
      "a ROOT",
      {
        environment: "prod",
        name: "hemlig-root",
        kind: "ROOT",
        keyAlgorithm: "ECDSA_P384",
        subject: owner,
      },
      "79149f95d6992b7dadd4a986d8929398fc6f5ec13a332bb8df83bccfffed260f",
      { pathLen: 1 },
    ],
    [
      "a constrained ROOT",
      {
        environment: "prod",
        name: "hemlig-root",
        kind: "ROOT",
        keyAlgorithm: "ECDSA_P384",
        subject: owner,
        requestedConstraints: {
          nameConstraints: { permitted: { dns: ["example.com"] } },
          extendedKeyUsages: ["serverAuth"],
        },
        validitySeconds: 315360000,
      },
      "7405de3338940f76bcf97d778739f338c90a3dd771b8872336356d07229083cd",
      {
        pathLen: 1,
        nameConstraints: {
          permitted: [{ type: "dns", value: "example.com" }],
          excluded: [],
        },
        extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
      },
    ],
    [
      "an INTERMEDIATE",
      {
        environment: "prod",
        name: "hemlig-issuing-1",
        kind: "INTERMEDIATE",
        parentCaId: parent,
        keyAlgorithm: "ECDSA_P256",
        subject: { commonName: "Hemlig Issuing CA 1", organization: "Example Corp" },
      },
      "60e6421d19356d88104004ea21d8950e575a096fa41095890e9f47840b9e34aa",
      { pathLen: 0 },
    ],
    [
      "an INTERMEDIATE with constraints, policy and validity",
      {
        environment: "prod",
        name: "hemlig-issuing-2",
        displayName: "Issuing Two",
        kind: "INTERMEDIATE",
        parentCaId: parent,
        keyAlgorithm: "ML_DSA_65",
        subject: {
          commonName: "Hemlig Issuing CA 2",
          organization: "Example Corp",
          country: "US",
        },
        requestedConstraints: {
          nameConstraints: {
            permitted: { dns: ["api.example.com"] },
            excluded: { dns: ["internal.example.com"] },
          },
          extendedKeyUsages: ["serverAuth", "clientAuth"],
        },
        policy: {
          maxLeafLifetimeSeconds: 86400,
          capacity: 1000,
          issuancePerHour: 100,
          crlValiditySeconds: 86400,
        },
        validitySeconds: 63072000,
      },
      "f2bd53387433411b9f6de3d38c3b3eaa6e382c7306ed7dee6575de6eadce4a31",
      {
        pathLen: 0,
        nameConstraints: {
          permitted: [{ type: "dns", value: "api.example.com" }],
          excluded: [{ type: "dns", value: "internal.example.com" }],
        },
        extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"],
      },
    ],
    [
      "an EXTERNAL_INTERMEDIATE",
      {
        environment: "prod",
        name: "ext-int-1",
        kind: "EXTERNAL_INTERMEDIATE",
        keyAlgorithm: "ECDSA_P384",
        subject: { commonName: "External Issuing CA", organization: "Example Corp" },
      },
      "b70724a42b845eeba9b16bf5acb663f88c5df621fb231f18636c2d134250ac97",
      { pathLen: 0 },
    ],
  ];

  it.each(cases)("%s", (_label, body, digest, requested) => {
    const parsed = parseCreateCaRequest(body);
    expect(requestDigest("pki.ca.create", parsed)).toBe(digest);
    expect(parsed.requested).toEqual(requested);
  });
});

describe("EXTERNAL create digest stability (T-A7)", () => {
  it("keeps the digest of an EXTERNAL_INTERMEDIATE create byte-identical", () => {
    // Computed on the Phase 6 code. Stored idempotency records hold this digest, so it must never change.
    const parsed = parseCreateCaRequest({
      environment: "prod",
      name: "prod-issuing-1",
      kind: "EXTERNAL_INTERMEDIATE",
      keyAlgorithm: "ECDSA_P256",
      subject: {
        commonName: "Prod Issuing CA 1",
        organization: "Example Corp",
      },
      requestedConstraints: {
        nameConstraints: { permitted: { dns: ["example.com"] } },
        extendedKeyUsages: ["serverAuth"],
      },
      policy: { capacity: 100 },
      displayName: "Prod",
    });
    expect(requestDigest("pki.ca.create", parsed)).toBe(
      "1306d773c2240662578d0b957368f36d013e1ff9bb4dff19b40e5275d974a5ad",
    );
  });
});

describe("ROOT and INTERMEDIATE creation", () => {
  const root = { ...base, kind: "ROOT" };
  const intermediate = {
    ...base,
    kind: "INTERMEDIATE",
    parentCaId: "ca-root-one",
  };

  it("defaults a ROOT to pathLen 1, no leaf issuance and 3,650 days", () => {
    const parsed = parseCreateCaRequest(root);
    expect(parsed).toMatchObject({
      kind: "ROOT",
      requested: { pathLen: 1 },
      validitySeconds: 315_360_000,
      policy: { issueLeaves: false, issueSubordinates: true },
    });
    expect("parentCaId" in parsed).toBe(false);
  });

  it("defaults an INTERMEDIATE to pathLen 0, leaf issuance and 365 days", () => {
    expect(parseCreateCaRequest(intermediate)).toMatchObject({
      kind: "INTERMEDIATE",
      parentCaId: "ca-root-one",
      requested: { pathLen: 0 },
      validitySeconds: 31_536_000,
      policy: { issueLeaves: true, issueSubordinates: false },
    });
  });

  it("applies the parentCaId rules", () => {
    expect(
      reason(() => parseCreateCaRequest({ ...base, kind: "INTERMEDIATE" })),
    ).toBe("parent_required");
    expect(
      reason(() =>
        parseCreateCaRequest({ ...root, parentCaId: "ca-root-one" }),
      ),
    ).toBe("parent_not_allowed");
    expect(
      reason(() =>
        parseCreateCaRequest({ ...base, parentCaId: "ca-root-one" }),
      ),
    ).toBe("parent_not_allowed");
    expect(() =>
      parseCreateCaRequest({ ...intermediate, parentCaId: "x" }),
    ).toThrow();
  });

  it("checks the validity bounds per kind and refuses it for the EXTERNAL kind", () => {
    const rootOf = (validitySeconds: number) => () =>
      parseCreateCaRequest({ ...root, validitySeconds });
    const childOf = (validitySeconds: number) => () =>
      parseCreateCaRequest({ ...intermediate, validitySeconds });
    expect(rootOf(7_776_000)().kind).toBe("ROOT");
    expect(reason(rootOf(7_775_999))).toBe("invalid_validity");
    expect(rootOf(630_720_000)().kind).toBe("ROOT");
    expect(reason(rootOf(630_720_001))).toBe("invalid_validity");
    expect(childOf(2_592_000)().kind).toBe("INTERMEDIATE");
    expect(reason(childOf(2_591_999))).toBe("invalid_validity");
    expect(reason(childOf(630_720_001))).toBe("invalid_validity");
    expect(
      reason(() => parseCreateCaRequest({ ...root, validitySeconds: 1.5 })),
    ).toBe("invalid_validity");
    expect(
      reason(() =>
        parseCreateCaRequest({ ...base, validitySeconds: 2_592_000 }),
      ),
    ).toBe("validity_not_allowed");
  });

  it("refuses leaf fields on a ROOT and accepts them on an INTERMEDIATE", () => {
    for (const policy of [
      { maxLeafLifetimeSeconds: 3600 },
      { leafKeyAlgorithms: ["ECDSA_P256"] },
    ]) {
      expect(reason(() => parseCreateCaRequest({ ...root, policy }))).toBe(
        "invalid_policy",
      );
    }
    expect(
      parseCreateCaRequest({ ...root, policy: { capacity: 100 } }).policy
        .capacity,
    ).toBe(100);
    expect(
      parseCreateCaRequest({
        ...intermediate,
        policy: { maxLeafLifetimeSeconds: 3600 },
      }).policy.maxLeafLifetimeSeconds,
    ).toBe(3600);
  });

  it("requires a two-letter country for the Hemlig kinds only", () => {
    const withCountry = (extra: Record<string, unknown>, country: string) => ({
      ...extra,
      subject: { ...base.subject, country },
    });
    for (const extra of [root, intermediate]) {
      expect(parseCreateCaRequest(withCountry(extra, "US")).subject.C).toBe(
        "US",
      );
      for (const bad of ["USA", "U", "1A", ""]) {
        expect(() => parseCreateCaRequest(withCountry(extra, bad))).toThrow();
      }
    }
    expect(parseCreateCaRequest(withCountry(base, "USA")).subject.C).toBe(
      "USA",
    );
  });

  it("names the three kinds when refusing another", () => {
    try {
      parseCreateCaRequest({ ...base, kind: "BOGUS" });
    } catch (error) {
      expect((error as Error).message).toBe(
        "kind must be EXTERNAL_INTERMEDIATE, ROOT or INTERMEDIATE.",
      );
    }
  });
});

describe("resolvePolicy and root policy updates", () => {
  it("keeps the stored issue flags", () => {
    expect(resolvePolicy({ capacity: 5 }, DEFAULT_ROOT_POLICY)).toMatchObject({
      issueLeaves: false,
      issueSubordinates: true,
      capacity: 5,
    });
    expect(resolvePolicy({})).toMatchObject({
      issueLeaves: true,
      issueSubordinates: false,
    });
  });

  it("passes equal leaf fields and refuses different ones", () => {
    expect(() =>
      assertRootPolicyUpdate(
        {
          maxLeafLifetimeSeconds: DEFAULT_ROOT_POLICY.maxLeafLifetimeSeconds,
          leafKeyAlgorithms: [...DEFAULT_ROOT_POLICY.leafKeyAlgorithms],
          capacity: 7,
        },
        DEFAULT_ROOT_POLICY,
      ),
    ).not.toThrow();
    expect(() => assertRootPolicyUpdate({}, DEFAULT_ROOT_POLICY)).not.toThrow();
    expect(
      reason(() =>
        assertRootPolicyUpdate(
          { maxLeafLifetimeSeconds: 600 },
          DEFAULT_ROOT_POLICY,
        ),
      ),
    ).toBe("invalid_policy");
    expect(
      reason(() =>
        assertRootPolicyUpdate(
          { leafKeyAlgorithms: ["ECDSA_P256"] },
          DEFAULT_ROOT_POLICY,
        ),
      ),
    ).toBe("invalid_policy");
  });

  it("shows parentCaId in the detail", () => {
    const detail = caDetail(
      {
        caId: "ca-child",
        environment: "prod",
        name: "child",
        kind: "INTERMEDIATE",
        status: "ACTIVE",
        version: "v",
        parent: { type: "ca", id: "ca-root-one" },
        parentCaId: "ca-root-one",
        crlIssuers: [],
        key: {
          custody: "WRAPPED",
          algorithm: "ECDSA_P256",
          spkiSha256: "a",
          state: "ACTIVE",
        },
        subject: { CN: "Child" },
        subjectKey: "k",
        requested: { pathLen: 0 },
        policy: parseCaPolicy({}),
        maxIssueLifetimeEverSeconds: 1,
        createdAt: "2026-11-01T00:00:00.000Z",
        createdBy: { type: "human", id: "a" },
      } as unknown as CaRecord,
      { now: new Date("2026-11-22T00:00:00Z") },
    );
    expect(detail.parentCaId).toBe("ca-root-one");
  });
});

describe("requestedConstraints.pathLen (D3: ranges come from MAX_ROOT_PATH_LEN)", () => {
  const owner = { commonName: "Hemlig Root CA", organization: "Example Corp" };
  const parent = "ca-0a1b2c3d-0000-4000-8000-000000000001";
  const root = { ...base, kind: "ROOT", subject: owner };
  const intermediate = { ...base, kind: "INTERMEDIATE", parentCaId: parent };
  const withPathLen = (extra: Record<string, unknown>, pathLen: unknown) => ({
    ...extra,
    requestedConstraints: { pathLen },
  });

  it("takes 1 to MAX for a ROOT, 0 to MAX-1 for an INTERMEDIATE and only 0 for an EXTERNAL_INTERMEDIATE", () => {
    for (let n = 1; n <= MAX_ROOT_PATH_LEN; n += 1) {
      expect(parseCreateCaRequest(withPathLen(root, n)).requested.pathLen).toBe(n);
    }
    for (const bad of [0, MAX_ROOT_PATH_LEN + 1, -1, 1.5, "2", null]) {
      expect(reason(() => parseCreateCaRequest(withPathLen(root, bad)))).toBe("invalid_path_len");
    }
    for (let n = 0; n <= MAX_ROOT_PATH_LEN - 1; n += 1) {
      expect(parseCreateCaRequest(withPathLen(intermediate, n)).requested.pathLen).toBe(n);
    }
    for (const bad of [MAX_ROOT_PATH_LEN, -1, 1.5, "1"]) {
      expect(reason(() => parseCreateCaRequest(withPathLen(intermediate, bad)))).toBe("invalid_path_len");
    }
    expect(parseCreateCaRequest(withPathLen(base, 0)).requested.pathLen).toBe(0);
    expect(reason(() => parseCreateCaRequest(withPathLen(base, 1)))).toBe("invalid_path_len");
  });

  it("keeps a pathLen next to name constraints and EKUs", () => {
    const parsed = parseCreateCaRequest({
      ...root,
      requestedConstraints: {
        pathLen: 2,
        nameConstraints: { permitted: { dns: ["example.com"] } },
        extendedKeyUsages: ["serverAuth"],
      },
    });
    expect(parsed.requested).toMatchObject({ pathLen: 2, extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"] });
  });

  it("makes an INTERMEDIATE with pathLen 1 or more CA-issuing: root policy, no leaf fields", () => {
    const mid = parseCreateCaRequest(withPathLen(intermediate, 1));
    expect(mid.policy).toMatchObject({ issueLeaves: false, issueSubordinates: true });
    expect(mid.policy).toEqual(parseCreateCaRequest(root).policy);
    for (const policy of [{ maxLeafLifetimeSeconds: 3600 }, { leafKeyAlgorithms: ["ECDSA_P256"] }]) {
      expect(
        reason(() => parseCreateCaRequest({ ...withPathLen(intermediate, 1), policy })),
      ).toBe("invalid_policy");
    }
    expect(
      parseCreateCaRequest({ ...withPathLen(intermediate, 1), policy: { capacity: 100 } }).policy.capacity,
    ).toBe(100);
    // pathLen 0 stays a leaf issuer and keeps its leaf fields.
    expect(
      parseCreateCaRequest({ ...withPathLen(intermediate, 0), policy: { maxLeafLifetimeSeconds: 3600 } }).policy,
    ).toMatchObject({ issueLeaves: true, issueSubordinates: false, maxLeafLifetimeSeconds: 3600 });
  });

  it("gives a request that states its kind's default pathLen the digest of one that omits it", () => {
    for (const [body, pathLen] of [
      [root, 1],
      [intermediate, 0],
      [base, 0],
    ] as const) {
      expect(requestDigest("pki.ca.create", parseCreateCaRequest(withPathLen(body, pathLen)))).toBe(
        requestDigest("pki.ca.create", parseCreateCaRequest(body)),
      );
    }
  });

  // Pinned on the CA tiers code: a non-default pathLen only enters the digest of requests that send it.
  it.each([
    ["a ROOT with pathLen 2", withPathLen(root, 2), root, "1f98a733a9ec4af94a557359efbada2106943862c2cd66ee6858ba915c9b15d6"],
    ["an INTERMEDIATE with pathLen 1", withPathLen(intermediate, 1), intermediate, "79170e92132cd536c9646f91b51422809a17e4e1de2a7c635c5892f29dc4b1af"],
  ])("pins the digest of %s", (_label, body, plain, digest) => {
    const parsed = parseCreateCaRequest(body);
    expect(requestDigest("pki.ca.create", parsed)).toBe(digest);
    expect(requestDigest("pki.ca.create", parsed)).not.toBe(
      requestDigest("pki.ca.create", parseCreateCaRequest(plain)),
    );
  });

  describe("views", () => {
    const record = (kind: string, pathLen: number, extra: Record<string, unknown> = {}): CaRecord =>
      ({
        caId: "ca-one",
        environment: "prod",
        name: "prod-one",
        kind,
        status: "ACTIVE",
        version: "pkv-1",
        crlIssuers: [],
        key: { custody: "WRAPPED", algorithm: "ECDSA_P256", spkiSha256: "a".repeat(64), state: "ACTIVE" },
        subject: { CN: "One" },
        subjectKey: "k",
        requested: { pathLen },
        policy: parseCaPolicy({}),
        maxIssueLifetimeEverSeconds: 1,
        createdAt: "2026-11-01T00:00:00.000Z",
        createdBy: { type: "human", id: "a" },
        ...extra,
      }) as unknown as CaRecord;
    const now = new Date("2026-11-22T00:00:00.000Z");
    const requestedView = (ca: CaRecord) =>
      (caDetail(ca, { now }) as { requestedConstraints: Record<string, unknown> }).requestedConstraints;

    it("shows requestedConstraints.pathLen only when it differs from the kind's default", () => {
      // The defaults: a Pulumi refresh of an existing CA sees no change.
      expect(requestedView(record("ROOT", 1))).toEqual({});
      expect(requestedView(record("INTERMEDIATE", 0))).toEqual({});
      expect(requestedView(record("EXTERNAL_INTERMEDIATE", 0))).toEqual({});
      expect(requestedView(record("ROOT", 3))).toEqual({ pathLen: 3 });
      expect(requestedView(record("INTERMEDIATE", 2))).toEqual({ pathLen: 2 });
      // A ROOT's default is 1, so 0 would differ; an INTERMEDIATE's default is 0, so 1 differs.
      expect(requestedView(record("INTERMEDIATE", 1))).toEqual({ pathLen: 1 });
    });

    it("never puts pathLen in the effective constraints", () => {
      const view = caDetail(record("ROOT", 2, { effective: { extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"] } }), {
        now,
      }) as { effectiveConstraints: Record<string, unknown> };
      expect("pathLen" in view.effectiveConstraints).toBe(false);
    });

    it("adds the requested pathLen to the summary and lets the detail carry the certificate's", () => {
      expect(caSummary(record("INTERMEDIATE", 1))).toMatchObject({ pathLen: 1 });
      expect(caSummary(record("ROOT", 2))).toMatchObject({ pathLen: 2 });
      expect(caDetail(record("INTERMEDIATE", 1), { now })).toMatchObject({ pathLen: 1 });
    });
  });
});
