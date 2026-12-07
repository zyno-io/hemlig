import {
  assembleCertificate,
  buildCaTbs,
  buildRootTbs,
  parseCertificate,
} from "./asn1/certificate";
import { DEFAULT_ROOT_POLICY } from "./ca-model";
import {
  assertAncestorsIntact,
  assertBuiltCaCertificate,
  assertParentCanIssue,
  childAncestry,
  childChainPem,
  childCrlIssuers,
  childValidity,
  DEFAULT_ROOT_PATH_LEN,
  deriveChildConstraints,
  hemligAncestors,
  MAX_HEMLIG_ANCESTORS,
  MAX_ROOT_PATH_LEN,
  parseRevokeCaRequest,
  rootValidity,
} from "./hierarchy-model";
import { newKey, subjectDer } from "./__fixtures__/testkit";
import type { CaRecord } from "./types";

const now = new Date("2026-11-22T12:00:00.000Z");
const day = 86_400_000;

const rootRecord = (overrides: Partial<CaRecord> = {}): CaRecord =>
  ({
    caId: "ca-root-one",
    environment: "prod",
    name: "hemlig-root",
    kind: "ROOT",
    status: "ACTIVE",
    version: "pkv-1",
    requested: { pathLen: 1 },
    key: {
      custody: "WRAPPED",
      algorithm: "ECDSA_P384",
      spkiSha256: "00",
      state: "ACTIVE",
      wrapped: { algorithm: "AES-256-GCM" },
    },
    policy: { ...DEFAULT_ROOT_POLICY },
    certificatePem:
      "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
    subjectDer: "AA==",
    subjectKeyIdentifier: "aa",
    notBefore: new Date(now.getTime() - day).toISOString(),
    notAfter: new Date(now.getTime() + 3650 * day).toISOString(),
    ...overrides,
  }) as unknown as CaRecord;

const reasonOf = (work: () => unknown): { code?: string; reason?: string } => {
  try {
    work();
  } catch (error) {
    const e = error as {
      code?: string;
      details?: { reason?: string };
      safeReason?: string;
    };
    return { code: e.code, reason: e.details?.reason ?? e.safeReason };
  }
  throw new Error("expected an error");
};

describe("assertParentCanIssue", () => {
  it("returns an active ROOT in the environment", () => {
    const root = rootRecord();
    expect(assertParentCanIssue(root, "prod", now, 0)).toBe(root);
  });

  it.each([
    ["missing", undefined, "prod", "not_found", "parent_not_found"],
    [
      "foreign environment",
      rootRecord(),
      "staging",
      "conflict",
      "parent_environment_mismatch",
    ],
    [
      "an INTERMEDIATE that issues leaves",
      rootRecord({
        kind: "INTERMEDIATE",
        policy: { ...DEFAULT_ROOT_POLICY, issueSubordinates: false },
      }),
      "prod",
      "ca_not_active",
      "subordinates_not_permitted",
    ],
    [
      "a ROOT that may not issue subordinates",
      rootRecord({
        policy: { ...DEFAULT_ROOT_POLICY, issueSubordinates: false },
      }),
      "prod",
      "ca_not_active",
      "subordinates_not_permitted",
    ],
    [
      "retired",
      rootRecord({ status: "RETIRED" }),
      "prod",
      "ca_not_active",
      "retired",
    ],
    [
      "revoked",
      rootRecord({ status: "REVOKED" }),
      "prod",
      "ca_not_active",
      "revoked",
    ],
    [
      "a disabled key",
      rootRecord({
        key: { ...rootRecord().key, state: "DISABLED" },
      }),
      "prod",
      "ca_key_unavailable",
      "ca_key_unavailable",
    ],
    [
      "not yet valid",
      rootRecord({ notBefore: new Date(now.getTime() + day).toISOString() }),
      "prod",
      "ca_not_active",
      "not_yet_valid",
    ],
    [
      "expired",
      rootRecord({ notAfter: now.toISOString() }),
      "prod",
      "ca_not_active",
      "expired",
    ],
    [
      "without a certificate",
      rootRecord({ certificatePem: undefined }),
      "prod",
      "service_unavailable",
      undefined,
    ],
  ])("refuses %s", (_label, parent, environment, code, reason) => {
    const got = reasonOf(() =>
      assertParentCanIssue(parent as CaRecord | undefined, environment, now, 0),
    );
    expect(got.code).toBe(code);
    if (reason !== undefined) {
      expect(got.reason).toBe(reason);
    }
  });

  it("refuses a missing wrapped key", () => {
    const key = { ...rootRecord().key, wrapped: undefined };
    expect(
      reasonOf(() => assertParentCanIssue(rootRecord({ key }), "prod", now, 0))
        .code,
    ).toBe("ca_key_unavailable");
  });
});

describe("assertParentCanIssue and CA-issuing intermediates", () => {
  const mid = (pathLen: number) =>
    rootRecord({
      caId: "ca-mid",
      kind: "INTERMEDIATE",
      requested: { pathLen },
      parentCaId: "ca-root-one",
    });

  it("accepts an INTERMEDIATE with issueSubordinates", () => {
    const parent = mid(1);
    expect(assertParentCanIssue(parent, "prod", now, 0)).toBe(parent);
  });

  it.each([
    ["a ROOT with pathLen 1 and a CA-issuing child", rootRecord(), 1],
    ["a mid with pathLen 1 and a child of 1", mid(1), 1],
    ["a mid with pathLen 0", mid(0), 0],
    [
      "a ROOT at the cap and a child of the cap",
      rootRecord({ requested: { pathLen: MAX_ROOT_PATH_LEN } }),
      MAX_ROOT_PATH_LEN,
    ],
  ])("refuses path_len_exceeds_parent for %s", (_label, parent, childPathLen) => {
    expect(
      reasonOf(() => assertParentCanIssue(parent, "prod", now, childPathLen)),
    ).toEqual({ code: "bad_request", reason: "path_len_exceeds_parent" });
  });

  it("accepts a child pathLen of the parent's minus one, down to the depth cap", () => {
    for (let pathLen = 1; pathLen <= MAX_ROOT_PATH_LEN; pathLen += 1) {
      expect(() =>
        assertParentCanIssue(
          rootRecord({ requested: { pathLen } }),
          "prod",
          now,
          pathLen - 1,
        ),
      ).not.toThrow();
    }
  });

  it("reports the status checks before the pathLen check", () => {
    expect(
      reasonOf(() =>
        assertParentCanIssue(
          rootRecord({ status: "REVOKED" }),
          "prod",
          now,
          5,
        ),
      ).reason,
    ).toBe("revoked");
  });
});

describe("depth constants", () => {
  it("cap the hierarchy at four intermediate tiers (D3)", () => {
    expect(MAX_ROOT_PATH_LEN).toBe(4);
    expect(MAX_HEMLIG_ANCESTORS).toBe(MAX_ROOT_PATH_LEN);
    expect(DEFAULT_ROOT_PATH_LEN).toBe(1);
  });
});

describe("deriveChildConstraints", () => {
  const nc = (...dns: string[]) => ({
    permitted: dns.map((value) => ({ type: "dns" as const, value })),
    excluded: [],
  });
  const requested = (overrides: Partial<CaRecord["requested"]> = {}) => ({
    pathLen: 0 as const,
    ...overrides,
  });

  it("inherits NameConstraints and EKU when the request has none", () => {
    expect(
      deriveChildConstraints(
        {
          nameConstraints: nc("example.com"),
          extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
        },
        requested(),
      ),
    ).toEqual({
      nameConstraints: nc("example.com"),
      extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    });
  });

  it("accepts a permitted subset and an EKU subset", () => {
    expect(
      deriveChildConstraints(
        {
          nameConstraints: nc("example.com"),
          extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"],
        },
        requested({
          nameConstraints: nc("api.example.com"),
          extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
        }),
      ),
    ).toEqual({
      nameConstraints: nc("api.example.com"),
      extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    });
  });

  it("passes the child's own constraints through under an unconstrained parent", () => {
    expect(
      deriveChildConstraints(
        undefined,
        requested({ nameConstraints: nc("example.org") }),
      ),
    ).toEqual({ nameConstraints: nc("example.org") });
    expect(deriveChildConstraints({}, requested())).toEqual({});
  });

  it("refuses a permitted base outside the parent's", () => {
    expect(
      reasonOf(() =>
        deriveChildConstraints(
          { nameConstraints: nc("example.com") },
          requested({ nameConstraints: nc("example.org") }),
        ),
      ),
    ).toEqual({
      code: "bad_request",
      reason: "name_constraints_broader_than_parent",
    });
  });

  it("refuses a child that omits a parent exclusion", () => {
    expect(
      reasonOf(() =>
        deriveChildConstraints(
          {
            nameConstraints: {
              permitted: [{ type: "dns", value: "example.com" }],
              excluded: [{ type: "dns", value: "bad.example.com" }],
            },
          },
          requested({ nameConstraints: nc("example.com") }),
        ),
      ).reason,
    ).toBe("name_constraints_broader_than_parent");
  });

  it("refuses an EKU superset", () => {
    expect(
      reasonOf(() =>
        deriveChildConstraints(
          { extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"] },
          requested({
            extendedKeyUsages: ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"],
          }),
        ),
      ).reason,
    ).toBe("extended_key_usage_broader_than_parent");
  });
});

describe("validity", () => {
  const parent = (notAfterDays: number) => ({
    notBefore: new Date(now.getTime() - day).toISOString(),
    notAfter: new Date(now.getTime() + notAfterDays * day).toISOString(),
  });

  it("backdates a minute and keeps the requested lifetime when it fits", () => {
    const v = childValidity(parent(3650), 365 * 86_400, now);
    expect(v.notBefore.toISOString()).toBe("2026-11-22T11:59:00.000Z");
    expect(v.notAfter.getTime() - v.notBefore.getTime()).toBe(365 * day);
    expect(v.clamped).toBe(false);
    expect(v.lifetimeSeconds).toBe(365 * 86_400);
  });

  it("starts no earlier than the parent and clamps to its notAfter", () => {
    const early = {
      notBefore: new Date(now.getTime() - 30_000).toISOString(),
      notAfter: new Date(now.getTime() + 100 * day).toISOString(),
    };
    const v = childValidity(early, 365 * 86_400, now);
    expect(v.notBefore.toISOString()).toBe(early.notBefore);
    expect(v.notAfter.toISOString()).toBe(early.notAfter);
    expect(v.clamped).toBe(true);
  });

  it("accepts exactly 30 days and refuses one second less", () => {
    const exact = {
      notBefore: new Date(now.getTime() - 60_000).toISOString(),
      notAfter: new Date(now.getTime() - 60_000 + 30 * day).toISOString(),
    };
    expect(childValidity(exact, 365 * 86_400, now).lifetimeSeconds).toBe(
      30 * 86_400,
    );
    const short = {
      ...exact,
      notAfter: new Date(
        now.getTime() - 60_000 + 30 * day - 1000,
      ).toISOString(),
    };
    expect(reasonOf(() => childValidity(short, 365 * 86_400, now))).toEqual({
      code: "conflict",
      reason: "parent_validity_insufficient",
    });
  });

  it("accepts the 30-day minimum request under a long-lived parent", () => {
    expect(childValidity(parent(3650), 2_592_000, now).lifetimeSeconds).toBe(
      2_592_000,
    );
  });

  it("builds a root window from a minute ago", () => {
    const v = rootValidity(7_776_000, now);
    expect(v.notBefore.toISOString()).toBe("2026-11-22T11:59:00.000Z");
    expect(v.notAfter.getTime() - v.notBefore.getTime()).toBe(90 * day);
  });
});

describe("parseRevokeCaRequest", () => {
  const future = new Date("2026-06-01T00:00:00Z");

  it("defaults to unspecified and accepts every CA reason", () => {
    expect(parseRevokeCaRequest({}, future)).toMatchObject({
      reason: "unspecified",
    });
    for (const reason of [
      "caCompromise",
      "affiliationChanged",
      "superseded",
      "cessationOfOperation",
      "privilegeWithdrawn",
    ]) {
      expect(parseRevokeCaRequest({ reason }, future).reason).toBe(reason);
    }
  });

  it("takes an invalidity date only with caCompromise and not from the future", () => {
    expect(
      parseRevokeCaRequest(
        { reason: "caCompromise", invalidityDate: "2026-05-01T00:00:00Z" },
        future,
      ).invalidityDate,
    ).toBe("2026-05-01T00:00:00.000Z");
    expect(
      reasonOf(() =>
        parseRevokeCaRequest(
          { reason: "superseded", invalidityDate: "2026-05-01T00:00:00Z" },
          future,
        ),
      ).reason,
    ).toBe("invalidity_date_requires_ca_compromise");
    expect(
      reasonOf(() =>
        parseRevokeCaRequest(
          { invalidityDate: "2026-05-01T00:00:00Z" },
          future,
        ),
      ).reason,
    ).toBe("invalidity_date_requires_ca_compromise");
    for (const invalidityDate of ["2027-01-01T00:00:00Z", "nope", 5]) {
      expect(
        reasonOf(() =>
          parseRevokeCaRequest(
            { reason: "caCompromise", invalidityDate },
            future,
          ),
        ).reason,
      ).toBe("invalid_invalidity_date");
    }
  });

  it("refuses keyCompromise, unknown reasons, unknown fields and non-objects", () => {
    expect(
      reasonOf(() => parseRevokeCaRequest({ reason: "keyCompromise" }, future)),
    ).toEqual({ code: "bad_request", reason: "invalid_reason" });
    expect(
      reasonOf(() => parseRevokeCaRequest({ reason: 1 }, future)).reason,
    ).toBe("invalid_reason");
    expect(
      reasonOf(() => parseRevokeCaRequest({ other: 1 }, future)).reason,
    ).toBe("unknown_field");
    expect(reasonOf(() => parseRevokeCaRequest([], future)).reason).toBe(
      "invalid_body",
    );
  });
});

describe("assertBuiltCaCertificate", () => {
  const build = async (pathLen = 1) => {
    const key = await newKey("ECDSA_P256");
    const built = buildRootTbs({
      algorithm: "ECDSA_P256",
      serial: Buffer.alloc(20, 1),
      notBefore: new Date("2026-11-22T00:00:00Z"),
      notAfter: new Date("2036-11-22T00:00:00Z"),
      subjectDer: subjectDer("Root"),
      spkiDer: key.spkiDer,
      pathLen,
    });
    const der = assembleCertificate(
      built.tbs,
      built.signatureAlgorithm,
      key.sign(built.tbs),
    );
    return { key, built, der };
  };

  it("returns the parsed certificate for a good one", async () => {
    const { key, built, der } = await build();
    const parsed = assertBuiltCaCertificate(der, built, {
      issuerSpkiDer: key.spkiDer,
      pathLen: 1,
    });
    expect(parsed.fingerprint).toBe(parseCertificate(der).fingerprint);
  });

  it("refuses a tampered signature, swapped TBS bytes and a wrong pathLen with a 503 and no DER in the log", async () => {
    const log = jest.spyOn(console, "error").mockImplementation(() => {});
    try {
      const { key, built, der } = await build();
      const bad = Buffer.from(der);
      bad[bad.length - 2] = (bad[bad.length - 2] as number) ^ 0xff;
      const other = await build(0);
      for (const [certificate, tbs, pathLen] of [
        [bad, built, 1],
        [der, other.built, 1],
        [der, built, 0],
      ] as const) {
        expect(
          reasonOf(() =>
            assertBuiltCaCertificate(certificate, tbs, {
              issuerSpkiDer: key.spkiDer,
              pathLen,
            }),
          ).code,
        ).toBe("service_unavailable");
      }
      const logged = JSON.stringify(log.mock.calls);
      expect(logged).not.toContain(der.toString("base64"));
      expect(logged).not.toContain(der.toString("hex"));
      expect(log.mock.calls.map((call) => call[1])).toEqual([
        { field: "signature" },
        { field: "tbs" },
        { field: "basicConstraints" },
      ]);
    } finally {
      log.mockRestore();
    }
  });

  it("refuses an oversized certificate", async () => {
    const log = jest.spyOn(console, "error").mockImplementation(() => {});
    try {
      const { key, built, der } = await build();
      const padded = Buffer.concat([der, Buffer.alloc(20_000)]);
      // The trailing bytes also break the parse; either way it is refused.
      expect(
        reasonOf(() =>
          assertBuiltCaCertificate(padded, built, {
            issuerSpkiDer: key.spkiDer,
            pathLen: 1,
          }),
        ).code,
      ).toBe("service_unavailable");
    } finally {
      log.mockRestore();
    }
  });

  it("verifies a child built by buildCaTbs under the root's key", async () => {
    const root = await build();
    const rootCert = parseCertificate(root.der);
    const child = await newKey("ECDSA_P256");
    const built = buildCaTbs({
      issuer: rootCert,
      serial: Buffer.alloc(20, 2),
      notBefore: new Date("2026-11-22T00:00:00Z"),
      notAfter: new Date("2027-11-22T00:00:00Z"),
      subjectDer: subjectDer("Child"),
      spkiDer: child.spkiDer,
      pathLen: 0,
    });
    const der = assembleCertificate(
      built.tbs,
      built.signatureAlgorithm,
      root.key.sign(built.tbs),
    );
    expect(
      assertBuiltCaCertificate(der, built, {
        issuerSpkiDer: rootCert.spkiDer,
        pathLen: 0,
      }).basicConstraints?.pathLen,
    ).toBe(0);
  });
});

describe("hemligAncestors", () => {
  it("is empty without a parent and the parent otherwise", () => {
    expect(hemligAncestors({})).toEqual([]);
    expect(hemligAncestors({ parentCaId: "ca-root-one" })).toEqual([
      "ca-root-one",
    ]);
  });

  it("prefers the stored ancestry, nearest first", () => {
    expect(
      hemligAncestors({
        parentCaId: "ca-mid",
        ancestorCaIds: ["ca-mid", "ca-root-one"],
      }),
    ).toEqual(["ca-mid", "ca-root-one"]);
  });
});

const PEM = (label: string) =>
  `-----BEGIN CERTIFICATE-----\n${label}\n-----END CERTIFICATE-----`;

/** root(4) -> t1(3) -> t2(2) -> t3(1) -> svc(0), with the chain and CRL issuers each tier stores. */
const tiers = () => {
  const root = rootRecord({
    caId: "ca-root",
    certificatePem: `${PEM("ROOT")}\n`,
    chainPem: `${PEM("ROOT")}\n`,
    crlIssuers: [{ type: "ca", id: "ca-root" }],
    requested: { pathLen: 4 },
  });
  const chain: CaRecord[] = [root];
  for (const [index, name] of ["t1", "t2", "t3", "svc"].entries()) {
    const parent = chain[index]!;
    chain.push(
      rootRecord({
        caId: `ca-${name}`,
        kind: "INTERMEDIATE",
        parentCaId: parent.caId,
        ancestorCaIds: childAncestry(parent),
        certificatePem: `${PEM(name.toUpperCase())}\n`,
        chainPem: childChainPem(parent),
        crlIssuers: childCrlIssuers(`ca-${name}`, parent),
        requested: { pathLen: 3 - index },
      }),
    );
  }
  return chain;
};

describe("ancestry, chain and CRL issuer helpers", () => {
  it("at depth 1 (a service CA under a ROOT)", () => {
    const [root] = tiers();
    expect(childAncestry(root!)).toEqual(["ca-root"]);
    expect(childChainPem(root!)).toBe(`${PEM("ROOT")}\n`);
    expect(childCrlIssuers("ca-t1", root!)).toEqual([
      { type: "ca", id: "ca-t1" },
      { type: "ca", id: "ca-root" },
    ]);
  });

  it("at depth 2 (a service CA under a mid)", () => {
    const [, t1] = tiers();
    expect(childAncestry(t1!)).toEqual(["ca-t1", "ca-root"]);
    expect(childChainPem(t1!)).toBe(`${PEM("T1")}\n${PEM("ROOT")}\n`);
    expect(childCrlIssuers("ca-t2", t1!).map((ref) => ref.id)).toEqual([
      "ca-t2",
      "ca-t1",
      "ca-root",
    ]);
  });

  it("at depth 3", () => {
    const [, , t2] = tiers();
    expect(childAncestry(t2!)).toEqual(["ca-t2", "ca-t1", "ca-root"]);
    expect(childChainPem(t2!)).toBe(
      `${PEM("T2")}\n${PEM("T1")}\n${PEM("ROOT")}\n`,
    );
  });

  it("at the full depth of 4: the chain ends in the root and the ancestry is the cap", () => {
    const chain = tiers();
    const svc = chain[4]!;
    expect(svc.ancestorCaIds).toEqual(["ca-t3", "ca-t2", "ca-t1", "ca-root"]);
    expect(svc.ancestorCaIds).toHaveLength(MAX_HEMLIG_ANCESTORS);
    expect(svc.chainPem).toBe(
      `${PEM("T3")}\n${PEM("T2")}\n${PEM("T1")}\n${PEM("ROOT")}\n`,
    );
    expect(svc.crlIssuers.map((ref) => ref.id)).toEqual([
      "ca-svc",
      "ca-t3",
      "ca-t2",
      "ca-t1",
      "ca-root",
    ]);
    expect(hemligAncestors(svc)).toEqual(svc.ancestorCaIds);
  });

  it("refuses a child beyond the ancestry cap", () => {
    const svc = tiers()[4]!;
    expect(reasonOf(() => childAncestry(svc))).toEqual({
      code: "ca_not_active",
      reason: "subordinates_not_permitted",
    });
  });

  it("normalizes PEM blocks and refuses a parent without a certificate", () => {
    const parent = rootRecord({
      kind: "INTERMEDIATE",
      certificatePem: `  ${PEM("MID")}  \n\n`,
      chainPem: `${PEM("ROOT")}`,
    });
    expect(childChainPem(parent)).toBe(`${PEM("MID")}\n${PEM("ROOT")}\n`);
    expect(
      reasonOf(() => childChainPem(rootRecord({ certificatePem: undefined })))
        .code,
    ).toBe("service_unavailable");
    expect(
      reasonOf(() =>
        childChainPem(
          rootRecord({ kind: "INTERMEDIATE", chainPem: undefined }),
        ),
      ).code,
    ).toBe("service_unavailable");
  });
});

describe("assertAncestorsIntact", () => {
  const top = { status: "ACTIVE" as const };
  const mid = { status: "ACTIVE" as const, parentCaId: "ca-root" };

  it("accepts an intact ancestry, and none", () => {
    expect(() => assertAncestorsIntact([mid, top])).not.toThrow();
    expect(() => assertAncestorsIntact([])).not.toThrow();
  });

  it("answers 503 for a missing ancestor", () => {
    expect(reasonOf(() => assertAncestorsIntact([mid, undefined])).code).toBe(
      "service_unavailable",
    );
  });

  it("answers ca_not_active ancestor_revoked for a REVOKED ancestor, at any level", () => {
    for (const ancestors of [
      [{ ...mid, status: "REVOKED" as const }, top],
      [mid, { ...top, status: "REVOKED" as const }],
    ]) {
      expect(reasonOf(() => assertAncestorsIntact(ancestors))).toEqual({
        code: "ca_not_active",
        reason: "ancestor_revoked",
      });
    }
  });

  it("answers 503 when the top ancestor has a parent", () => {
    expect(reasonOf(() => assertAncestorsIntact([mid])).code).toBe(
      "service_unavailable",
    );
  });
});
