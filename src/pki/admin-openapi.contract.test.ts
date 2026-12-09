import { readFileSync } from "node:fs";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020";
import { parse } from "yaml";
import { pkiAdminRoutes } from "../handlers/pki-admin-routes";
import { pkiIssuerRoutes } from "../handlers/pki-issuer-routes";
import {
  caDetail,
  caSummary,
  parseCaPolicy,
  parseActivateRequest,
  parseCreateCaRequest,
  parseUpdateCaRequest,
  parseUploadCrlRequest,
} from "./ca-model";
import {
  parseBulkRevokeRequest,
  parseRevokeRequest,
} from "./certificate-service";
import { caBundleView } from "./bundle-model";
import { parseRevokeCaRequest } from "./hierarchy-model";
import { parseGrantRequest } from "./grant-model";
import { validateGrantPolicy } from "./grant-policy";
import {
  parseAdminIssueRequest,
  parseConsumerIssueRequest,
} from "./issuance-model";
import { parseEvaluateRequest } from "./issuance-service";
import type { CaRecord } from "./types";

const document = parse(
  readFileSync(join(__dirname, "../../openapi/consumer-secrets.yaml"), "utf8"),
) as {
  paths: Record<string, Record<string, unknown>>;
  components: {
    schemas: Record<
      string,
      { properties: { error: { properties: { code: { enum: string[] } } } } }
    >;
  };
};
const ajv = new Ajv2020({ strict: false, validateFormats: false });
ajv.addSchema(document, "openapi.json");
const schema = (name: string) =>
  ajv.compile({ $ref: `openapi.json#/components/schemas/${name}` });

const subject = { commonName: "Prod CA", organization: "Example" };
const create = (extra: Record<string, unknown> = {}) => ({
  environment: "prod",
  name: "prod-ca-1",
  kind: "EXTERNAL_INTERMEDIATE",
  keyAlgorithm: "ECDSA_P256",
  subject,
  ...extra,
});


const futureNow = new Date("2026-06-01T00:00:00.000Z");
const grantPolicy = {
  names: { dns: { allow: ["*.example.com"] }, maxSans: 10 },
  keyUsages: ["digitalSignature"],
  extendedKeyUsages: { allow: ["serverAuth"], default: ["serverAuth"] },
  lifetime: { defaultSeconds: 3600, maxSeconds: 86400 },
};
const grant = (extra: Record<string, unknown> = {}) => ({
  name: "web",
  caId: "ca-test-one",
  ...grantPolicy,
  ...extra,
});
const parseGrant =
  (kind: "create" | "update") =>
  (body: unknown): unknown => {
    const { policyFields } = parseGrantRequest(body, kind, futureNow, "web");
    const result = validateGrantPolicy(policyFields);
    if (!result.ok) {
      throw new Error("invalid policy");
    }
    return result;
  };
const grantCases = (kind: "create" | "update"): [string, unknown][] => {
  const named = (extra: Record<string, unknown>) =>
    kind === "create"
      ? grant(extra)
      : (({ name: _name, ...rest }) => rest)(grant(extra));
  return [
    ["minimal", named({})],
    ["envelope", named({ displayName: "Web", status: "DISABLED", expiresAt: "2999-01-01T00:00:00Z" })],
    ["unknown key", named({ other: 1 })],
    ["expectedGrantUid", named({ expectedGrantUid: "pkg-x" })],
    ["status DELETED", named({ status: "DELETED" })],
    ["bad caId", named({ caId: "x" })],
    ["missing caId", { ...named({}), caId: undefined }],
    ["missing names", { ...named({}), names: undefined }],
    ["missing lifetime", { ...named({}), lifetime: undefined }],
    ["quotas", named({ quotas: { perHour: 5, perDay: 50 } })],
    ["unknown quota key", named({ quotas: { perWeek: 5 } })],
    ["display name too long", named({ displayName: "x".repeat(129) })],
  ];
};
const issueBody = (extra: Record<string, unknown> = {}) => ({
  certificateSigningRequestPem: "csr",
  ...extra,
});

const corpora: [string, (body: unknown) => unknown, [string, unknown][]][] = [
  [
    "PkiCreateCaRequest",
    parseCreateCaRequest,
    [
      ["minimal", create()],
      ["unknown top-level key", create({ extra: 1 })],
      [
        "unknown subject key",
        create({ subject: { commonName: "x", cn: "y" } }),
      ],
      ["missing subject", { ...create(), subject: undefined }],
      ["other kind", create({ kind: "BOGUS" })],
      ["root minimal", create({ kind: "ROOT" })],
      ["root min validity", create({ kind: "ROOT", validitySeconds: 7_776_000 })],
      ["root short validity", create({ kind: "ROOT", validitySeconds: 7_775_999 })],
      ["root max validity", create({ kind: "ROOT", validitySeconds: 630_720_000 })],
      ["root long validity", create({ kind: "ROOT", validitySeconds: 630_720_001 })],
      ["root capacity", create({ kind: "ROOT", policy: { capacity: 100 } })],
      ["root leaf lifetime", create({ kind: "ROOT", policy: { maxLeafLifetimeSeconds: 3600 } })],
      ["root leaf algorithms", create({ kind: "ROOT", policy: { leafKeyAlgorithms: ["ECDSA_P256"] } })],
      ["root with parent", create({ kind: "ROOT", parentCaId: "ca-root-one" })],
      ["intermediate", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one" })],
      ["intermediate without parent", create({ kind: "INTERMEDIATE" })],
      ["intermediate bad parent", create({ kind: "INTERMEDIATE", parentCaId: "x" })],
      ["intermediate min validity", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", validitySeconds: 2_592_000 })],
      ["intermediate short validity", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", validitySeconds: 2_591_999 })],
      ["root country", create({ kind: "ROOT", subject: { ...subject, country: "US" } })],
      ["root long country", create({ kind: "ROOT", subject: { ...subject, country: "USA" } })],
      ["intermediate long country", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", subject: { ...subject, country: "USA" } })],
      ["external long country", create({ subject: { ...subject, country: "USA" } })],
      ["external validity", create({ validitySeconds: 2_592_000 })],
      ["external parent", create({ parentCaId: "ca-root-one" })],
      ["custody wrapped", create({ custody: "WRAPPED" })],
      ["custody bad", create({ custody: "HSM" })],
      ["custody lowercase", create({ custody: "kms", kmsKeyName: "ext-key" })],
      ["custody kms", create({ custody: "KMS", kmsKeyName: "ext-key" })],
      ["custody kms root", create({ kind: "ROOT", keyAlgorithm: "ML_DSA_65", custody: "KMS", kmsKeyName: "root-key" })],
      ["custody kms intermediate", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", custody: "KMS", kmsKeyName: "int-key" })],
      ["custody kms without name", create({ custody: "KMS" })],
      ["custody wrapped with name", create({ custody: "WRAPPED", kmsKeyName: "ext-key" })],
      ["name without custody", create({ kmsKeyName: "ext-key" })],
      ["custody kms ed25519", create({ custody: "KMS", kmsKeyName: "ext-key", keyAlgorithm: "ED25519" })],
      ["custody kms bad name", create({ custody: "KMS", kmsKeyName: "Ext_Key" })],
      ["custody kms short name", create({ custody: "KMS", kmsKeyName: "ab" })],
      ["custody kms long name", create({ custody: "KMS", kmsKeyName: "a".repeat(33) })],
      ["custody kms numeric name", create({ custody: "KMS", kmsKeyName: 7 })],
      ["bad algorithm", create({ keyAlgorithm: "DSA" })],
      ["ml-dsa-44", create({ keyAlgorithm: "ML_DSA_44" })],
      ["ml-dsa-65 root", create({ kind: "ROOT", keyAlgorithm: "ML_DSA_65" })],
      [
        "ml-dsa-87 intermediate",
        create({
          kind: "INTERMEDIATE",
          parentCaId: "ca-root-one",
          keyAlgorithm: "ML_DSA_87",
        }),
      ],
      ["unknown ml-dsa level", create({ keyAlgorithm: "ML_DSA_99" })],
      ["root pathLen 1", create({ kind: "ROOT", requestedConstraints: { pathLen: 1 } })],
      ["root pathLen 2", create({ kind: "ROOT", requestedConstraints: { pathLen: 2 } })],
      ["root pathLen 3", create({ kind: "ROOT", requestedConstraints: { pathLen: 3 } })],
      ["root pathLen 4", create({ kind: "ROOT", requestedConstraints: { pathLen: 4 } })],
      ["root pathLen 0", create({ kind: "ROOT", requestedConstraints: { pathLen: 0 } })],
      ["root pathLen 5", create({ kind: "ROOT", requestedConstraints: { pathLen: 5 } })],
      ["intermediate pathLen 0", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 0 } })],
      ["intermediate pathLen 1", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 1 } })],
      ["intermediate pathLen 2", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 2 } })],
      ["intermediate pathLen 3", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 3 } })],
      ["intermediate pathLen 4", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 4 } })],
      ["external pathLen 0", create({ requestedConstraints: { pathLen: 0 } })],
      ["external pathLen 1", create({ requestedConstraints: { pathLen: 1 } })],
      ["root pathLen 1.5", create({ kind: "ROOT", requestedConstraints: { pathLen: 1.5 } })],
      ["intermediate pathLen 1.5", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 1.5 } })],
      ["external pathLen 1.5", create({ requestedConstraints: { pathLen: 1.5 } })],
      ["root pathLen -1", create({ kind: "ROOT", requestedConstraints: { pathLen: -1 } })],
      ["intermediate pathLen -1", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: -1 } })],
      ["external pathLen -1", create({ requestedConstraints: { pathLen: -1 } })],
      ["root pathLen string", create({ kind: "ROOT", requestedConstraints: { pathLen: "1" } })],
      ["intermediate pathLen string", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: "1" } })],
      ["external pathLen string", create({ requestedConstraints: { pathLen: "1" } })],
      ["root pathLen null", create({ kind: "ROOT", requestedConstraints: { pathLen: null } })],
      ["intermediate pathLen null", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: null } })],
      ["external pathLen null", create({ requestedConstraints: { pathLen: null } })],
      ["intermediate pathLen 1 with leaf lifetime", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 1 }, policy: { maxLeafLifetimeSeconds: 3600 } })],
      ["intermediate pathLen 0 with leaf lifetime", create({ kind: "INTERMEDIATE", parentCaId: "ca-root-one", requestedConstraints: { pathLen: 0 }, policy: { maxLeafLifetimeSeconds: 3600 } })],
      [
        "ml-dsa leaf algorithms",
        create({
          policy: { leafKeyAlgorithms: ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"] },
        }),
      ],
      ["bad name", create({ name: "Bad Name" })],
      ["policy bounds", create({ policy: { capacity: 12001 } })],
      ["policy low bound", create({ policy: { crlValiditySeconds: 10 } })],
      ["policy key", create({ policy: { bogus: 1 } })],
      [
        "policy ok",
        create({
          policy: {
            capacity: 100,
            issuancePerHour: 10,
            leafKeyAlgorithms: ["ECDSA_P256"],
          },
        }),
      ],
      ["empty algorithms", create({ policy: { leafKeyAlgorithms: [] } })],
      [
        "duplicate algorithms",
        create({ policy: { leafKeyAlgorithms: ["ECDSA_P256", "ECDSA_P256"] } }),
      ],
      ["crl validity", create({ crl: { validitySeconds: 3600 } })],
      ["crl unknown key", create({ crl: { other: 1 } })],
      [
        "eku",
        create({ requestedConstraints: { extendedKeyUsages: ["serverAuth"] } }),
      ],
      [
        "bad eku",
        create({
          requestedConstraints: { extendedKeyUsages: ["codeSigning"] },
        }),
      ],
      [
        "constraints key",
        create({
          requestedConstraints: {
            nameConstraints: { permitted: { email: ["a"] } },
          },
        }),
      ],
      ["display name too long", create({ displayName: "x".repeat(129) })],
      ["display name", create({ displayName: "Prod" })],
    ],
  ],
  [
    "PkiUpdateCaRequest",
    parseUpdateCaRequest,
    [
      ["policy only", { policy: { capacity: 5 } }],
      ["empty policy", { policy: {} }],
      ["missing policy", {}],
      ["unknown key", { policy: {}, extra: 1 }],
      ["null display name", { policy: {}, displayName: null }],
      ["empty display name", { policy: {}, displayName: "" }],
      ["bad bound", { policy: { issuancePerHour: 0 } }],
    ],
  ],
  [
    "PkiActivateCaRequest",
    parseActivateRequest,
    [
      ["minimal", { certificatePem: "a", chainPem: "b" }],
      [
        "with crl",
        {
          certificatePem: "a",
          chainPem: "b",
          rootCrl: "c",
          acceptBroaderConstraints: true,
        },
      ],
      ["missing chain", { certificatePem: "a" }],
      ["unknown", { certificatePem: "a", chainPem: "b", x: 1 }],
      [
        "bad boolean",
        { certificatePem: "a", chainPem: "b", acceptBroaderConstraints: "yes" },
      ],
    ],
  ],
  [
    "PkiUploadCrlRequest",
    parseUploadCrlRequest,
    [
      ["ok", { crl: "x" }],
      ["missing", {}],
      ["unknown", { crl: "x", y: 1 }],
      ["not a string", { crl: 1 }],
    ],
  ],
  ["PkiCreateIssuanceGrantRequest", parseGrant("create"), grantCases("create")],
  ["PkiIssuanceGrantInput", parseGrant("update"), grantCases("update")],
  [
    "PkiIssueCertificateRequest",
    parseConsumerIssueRequest,
    [
      ["minimal", issueBody()],
      ["full", issueBody({ durationSeconds: 60, usages: ["server auth"], requester: { kubernetes: { namespace: "a", name: "b", uid: "1" } } })],
      ["sans refused", issueBody({ sans: { dns: ["a"] } })],
      ["unknown", issueBody({ extra: 1 })],
      ["expectedGrantUid", issueBody({ expectedGrantUid: "x" })],
      ["missing csr", {}],
      ["csr not string", { certificateSigningRequestPem: 1 }],
      ["zero duration", issueBody({ durationSeconds: 0 })],
      ["too many usages", issueBody({ usages: new Array(17).fill("a") })],
      ["requester unknown", issueBody({ requester: { other: 1 } })],
      ["requester bad uid", issueBody({ requester: { kubernetes: { namespace: "a", name: "b", uid: "zz" } } })],
      ["requester missing name", issueBody({ requester: { kubernetes: { namespace: "a", uid: "1" } } })],
    ],
  ],
  [
    "PkiAdminIssueCertificateRequest",
    parseAdminIssueRequest,
    [
      ["minimal", issueBody()],
      ["names", issueBody({ sans: { dns: ["a.example.com"] }, subject: { commonName: "a", country: "US" } })],
      ["csr names", issueBody({ useCsrNames: true })],
      ["unknown", issueBody({ extra: 1 })],
      ["unknown sans key", issueBody({ sans: { email: [] } })],
      ["unknown subject key", issueBody({ subject: { title: "x" } })],
      ["useCsrNames not boolean", issueBody({ useCsrNames: "yes" })],
      ["too many sans", issueBody({ sans: { dns: new Array(101).fill("a.example.com") } })],
    ],
  ],
  [
    "PkiRevokeCertificateRequest",
    (body: unknown) => parseRevokeRequest(body, futureNow),
    [
      ["empty", {}],
      ["reason", { reason: "superseded" }],
      ["keyCompromise date", { reason: "keyCompromise", invalidityDate: "2026-05-01T00:00:00Z" }],
      ["caCompromise", { reason: "caCompromise" }],
      ["unknown", { other: 1 }],
      ["reason not string", { reason: 1 }],
    ],
  ],
  [
    "PkiRevokeCaRequest",
    (body: unknown) => parseRevokeCaRequest(body, futureNow),
    [
      ["empty", {}],
      ["caCompromise", { reason: "caCompromise" }],
      ["caCompromise date", { reason: "caCompromise", invalidityDate: "2026-05-01T00:00:00Z" }],
      ["keyCompromise", { reason: "keyCompromise" }],
      ["unknown", { other: 1 }],
      ["reason not string", { reason: 1 }],
    ],
  ],
  [
    "PkiBulkRevokeRequest",
    (body: unknown) => parseBulkRevokeRequest(body, futureNow),
    [
      ["empty", {}],
      ["grant", { issuanceGrant: "web", issuanceGrantUid: "pkg-1" }],
      ["unknown", { other: 1 }],
      ["grant not string", { issuanceGrant: 1 }],
    ],
  ],
  [
    "PkiEvaluateRequest",
    parseEvaluateRequest,
    [
      ["csr", { certificateSigningRequestPem: "x" }],
      ["names", { keyAlgorithm: "ECDSA_P256", sans: { dns: ["a.example.com"] }, commonName: "a.example.com" }],
      ["ml-dsa", { keyAlgorithm: "ML_DSA_65", sans: {} }],
      ["unknown", { keyAlgorithm: "ECDSA_P256", sans: {}, other: 1 }],
      ["unknown sans", { keyAlgorithm: "ECDSA_P256", sans: { email: [] } }],
      ["bad duration", { keyAlgorithm: "ECDSA_P256", sans: {}, durationSeconds: 0 }],
      ["isCA not boolean", { keyAlgorithm: "ECDSA_P256", sans: {}, isCA: "x" }],
    ],
  ],
];

describe("PKI admin OpenAPI contract", () => {
  for (const [name, parser, cases] of corpora) {
    const validate = schema(name);
    it.each(cases)(`${name}: %s agrees with the parser`, (_label, body) => {
      let parserAccepts = true;
      try {
        parser(JSON.parse(JSON.stringify(body)));
      } catch {
        parserAccepts = false;
      }
      expect(validate(JSON.parse(JSON.stringify(body)))).toBe(parserAccepts);
    });
  }

  const openApiPath = (source: string): string => {
    const names = source.includes("consumers")
      ? ["{consumerId}", "{name}"]
      : ["{name}"];
    // `/consumers/C/issuance-grants` and `/consumers/C/certificates` carry no grant name.
    return source
      .replace(/^\^/, "")
      .replace(/\\\//g, "/")
      .replace(/\$$/, "")
      .replace(
        /\((ca-[^)]*\|ext-[^)]*)\)|\(ca-[^)]*\)|\(ext-[^)]*\)/g,
        (match) =>
          match.startsWith("(ext-")
            ? "{extId}"
            : match.includes("|")
              ? "{id}"
              : "{caId}",
      )
      .replace(/\(\[a-z\]\[a-z0-9-\]\{2,63\}\)/g, () => names.shift() as string)
      .replace(/\(\[0-9a-f\]\{2,40\}\)/g, "{serial}");
  };

  it("documents every routed path and method", () => {
    for (const route of [...pkiAdminRoutes, ...pkiIssuerRoutes]) {
      const path = openApiPath(route.pattern.source);
      const entry = document.paths[path];
      expect({ path, entry: entry !== undefined }).toEqual({ path, entry: true });
      expect(entry?.[route.method.toLowerCase()]).toBeDefined();
    }
  });

  it("PkiCaBundle matches caBundleView", () => {
    const validate = schema("PkiCaBundle");
    const view = caBundleView(
      {
        caId: "ca-0a1b",
        name: "prod-issuing-1",
        status: "ACTIVE",
        crlIssuers: [
          { type: "ca", id: "ca-0a1b" },
          { type: "external", id: `ext-${"a".repeat(40)}` },
        ],
        certificatePem:
          "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
        chainPem:
          "-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----\n",
        fingerprint: "ab".repeat(32),
        notAfter: "2028-01-01T00:00:00.000Z",
      } as unknown as CaRecord,
      undefined,
    );
    expect(validate(JSON.parse(JSON.stringify(view)))).toBe(true);
    expect(validate({ ...view, extra: 1 })).toBe(false);
  });

  it("PkiCaListPage accepts the summary parent fields", () => {
    const validate = schema("PkiCaListPage");
    const base = {
      caId: "ca-mid-one",
      environment: "prod",
      name: "mid",
      kind: "INTERMEDIATE",
      status: "ACTIVE",
      version: "pkv-1",
      keyAlgorithm: "ECDSA_P256",
      keyState: "ACTIVE",
      createdAt: "2026-11-01T00:00:00.000Z",
    };
    const page = (cas: unknown[]) => ({
      cas,
      generatedAt: "2026-11-02T00:00:00.000Z",
    });
    const summary = caSummary({
      ...base,
      parentCaId: "ca-root-one",
      parent: { type: "ca", id: "ca-root-one" },
      key: { algorithm: "ECDSA_P256", state: "ACTIVE" },
      requested: { pathLen: 0 },
    } as unknown as CaRecord);
    expect(validate(JSON.parse(JSON.stringify(page([summary]))))).toBe(true);
    expect(
      validate(page([{ ...base, parent: { type: "external", id: "ext-1" } }])),
    ).toBe(true);
    expect(validate(page([{ ...base, parentCaId: "Not A CA" }]))).toBe(false);
    expect(
      validate(page([{ ...base, parent: { type: "other", id: "x" } }])),
    ).toBe(false);
  });

  it("PkiCaDetail accepts an optional pathLen and ancestorCaIds, and rejects a bad ancestor ID", () => {
    const validate = schema("PkiCaDetail");
    const record = {
      caId: "ca-svc-one",
      environment: "prod",
      name: "svc",
      kind: "INTERMEDIATE",
      status: "ACTIVE",
      version: "pkv-1",
      parent: { type: "ca", id: "ca-mid-one" },
      parentCaId: "ca-mid-one",
      ancestorCaIds: ["ca-mid-one", "ca-root-one"],
      crlIssuers: [
        { type: "ca", id: "ca-svc-one" },
        { type: "ca", id: "ca-mid-one" },
        { type: "ca", id: "ca-root-one" },
      ],
      key: {
        custody: "WRAPPED",
        algorithm: "ECDSA_P256",
        spkiSha256: "a".repeat(64),
        state: "ACTIVE",
      },
      subject: { CN: "Svc", O: "Example" },
      subjectKey: "k",
      requested: { pathLen: 0 },
      policy: parseCaPolicy({}),
      maxIssueLifetimeEverSeconds: 1,
      createdAt: "2026-11-01T00:00:00.000Z",
      createdBy: { type: "human", id: "a" },
    } as unknown as CaRecord;
    const view = JSON.parse(
      JSON.stringify(
        caDetail(record, { now: new Date("2026-11-22T00:00:00.000Z") }),
      ),
    );
    expect(view).toMatchObject({
      pathLen: 0,
      ancestorCaIds: ["ca-mid-one", "ca-root-one"],
    });
    expect(validate(view)).toBe(true);
    expect(validate({ ...view, ancestorCaIds: ["Not A CA"] })).toBe(false);
    // Absent when the certificate has no pathLenConstraint.
    const { pathLen: _pathLen, ...withoutPathLen } = view;
    expect(validate(withoutPathLen)).toBe(true);
    expect(validate({ ...view, pathLen: -1 })).toBe(false);
  });

  it("PkiCaSummary and PkiCaDetail describe a KMS CA, and still describe a WRAPPED one without KMS fields", () => {
    const record = (key: Record<string, unknown>) =>
      ({
        caId: "ca-kms-one",
        environment: "prod",
        name: "kms-ca",
        kind: "ROOT",
        status: "ACTIVE",
        version: "pkv-1",
        crlIssuers: [{ type: "ca", id: "ca-kms-one" }],
        key,
        subject: { CN: "Kms", O: "Example" },
        subjectKey: "k",
        requested: { pathLen: 1 },
        policy: parseCaPolicy({}),
        maxIssueLifetimeEverSeconds: 0,
        createdAt: "2026-11-01T00:00:00.000Z",
        createdBy: { type: "human", id: "a" },
      }) as unknown as CaRecord;
    const now = new Date("2026-11-22T00:00:00.000Z");
    const kms = record({
      custody: "KMS",
      algorithm: "ML_DSA_65",
      spkiSha256: "a".repeat(64),
      state: "ACTIVE",
      kms: {
        keyName: "root-key",
        keyArn: "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-4333-8444-555555555555",
        keySpec: "ML_DSA_65",
        use: "cas",
        publicKey: "AAAA",
      },
    });
    const wrapped = record({ custody: "WRAPPED", algorithm: "ECDSA_P256", spkiSha256: "a".repeat(64), state: "ACTIVE" });
    const detail = schema("PkiCaDetail");
    const summary = schema("PkiCaSummary");
    const kmsDetail = JSON.parse(JSON.stringify(caDetail(kms, { now })));
    expect(kmsDetail.key.kms).toEqual({
      keyName: "root-key",
      keyArn: "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-4333-8444-555555555555",
      keySpec: "ML_DSA_65",
      use: "cas",
    });
    expect(detail(kmsDetail)).toBe(true);
    expect(summary(JSON.parse(JSON.stringify(caSummary(kms))))).toBe(true);
    expect(summary({ ...JSON.parse(JSON.stringify(caSummary(kms))), custody: "WRAPPED" })).toBe(false);
    expect(detail({ ...kmsDetail, key: { ...kmsDetail.key, kms: { keyName: "x" } } })).toBe(false);
    expect(detail({ ...kmsDetail, key: { ...kmsDetail.key, kms: { ...kmsDetail.key.kms, use: "other" } } })).toBe(false);
    const wrappedDetail = JSON.parse(JSON.stringify(caDetail(wrapped, { now })));
    expect(detail(wrappedDetail)).toBe(true);
    expect(wrappedDetail.key).not.toHaveProperty("kms");
    expect(wrappedDetail).not.toHaveProperty("custody");
  });

  it("lists every PKI error code", () => {
    const codes =
      document.components.schemas.ErrorEnvelope!.properties.error.properties
        .code.enum;
    for (const code of [
      "chain_invalid",
      "crl_invalid",
      "crl_not_newer",
      "ca_subject_in_use",
      "ca_not_active",
      "ca_key_unavailable",
      "ca_issuance_budget_exceeded",
      "issuance_denied",
      "issuance_grant_not_found",
      "issuance_grant_inactive",
      "ca_capacity_exceeded",
      "issuance_revoked",
      "issuance_expired",
      "issuance_rate_limited",
      "algorithm_unavailable",
    ]) {
      expect(codes).toContain(code);
    }
  });

  it("types pendingRevocations as an integer", () => {
    const view = (
      document.components.schemas as unknown as Record<
        string,
        { properties: Record<string, { type: string }> }
      >
    ).PkiCrlView!;
    expect(view.properties.pendingRevocations!.type).toBe("integer");
  });
});
