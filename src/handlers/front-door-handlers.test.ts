import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { X509Certificate, createHash } from "node:crypto";
import { edgeViewerAddress } from "../http/viewer-address";
import {
  basicConstraintsValue,
  EKU,
  EXT,
  extendedKeyUsageValue,
  extension,
  keyUsageValue,
} from "../pki/asn1/extensions";
import {
  makeCert,
  makeRoot,
  newKey,
  subjectDer,
  type TestCert,
} from "../pki/__fixtures__/testkit";
import { generateEdgeMaterial } from "./edge-certificate";

// The four admin-plane exports sit behind the front door. Application
// construction is replaced, so a request the normalizer lets through simply
// reaches the mocked responder and can be inspected there.
jest.mock("./shared", () => ({
  withErrorResponse: jest.fn(),
  getApplication: jest.fn(),
}));
jest.mock("./pki-shared", () => ({
  withPkiErrorResponse: jest.fn(),
  getPkiApplication: jest.fn(),
}));

/* eslint-disable @typescript-eslint/no-var-requires */
const { withErrorResponse, getApplication } = jest.requireMock("./shared") as {
  withErrorResponse: jest.Mock;
  getApplication: jest.Mock;
};
const { withPkiErrorResponse, getPkiApplication } = jest.requireMock("./pki-shared") as {
  withPkiErrorResponse: jest.Mock;
  getPkiApplication: jest.Mock;
};

const ORIGIN = "admin-origin.example.test";
const LEGACY = "admin.example.test";
const API_ORIGIN = "api-origin.example.test";
const API_LEGACY = "api.example.test";

let edgePem: string;
let foreignPem: string;

beforeAll(async () => {
  const edge = await generateEdgeMaterial("test", "admin-origin.example.com", new Date());
  edgePem = edge.leafPem;
  foreignPem = (await generateEdgeMaterial("test", "admin-origin.example.com", new Date())).leafPem;
  Object.assign(process.env, {
    ADMIN_EDGE_MODE: "parallel",
    ADMIN_LEGACY_FQDN: LEGACY,
    ADMIN_ORIGIN_FQDN: ORIGIN,
    API_EDGE_MODE: "parallel",
    API_LEGACY_FQDN: API_LEGACY,
    API_ORIGIN_FQDN: API_ORIGIN,
    EDGE_CLIENT_CERT_SHA256: edge.leafSha256,
  });
});

const event = (
  domainName: string,
  clientCertPem: string | undefined,
  headers: Record<string, string>,
  rawPath = "/v1/admin/audit",
): APIGatewayProxyEventV2 =>
  ({
    rawPath,
    headers: { authorization: "Bearer x", ...headers },
    requestContext: {
      domainName,
      requestId: "req-1",
      http: { method: "GET", sourceIp: "10.9.9.9" },
      ...(clientCertPem === undefined
        ? {}
        : { authentication: { clientCert: { clientCertPem } } }),
    },
  }) as unknown as APIGatewayProxyEventV2;

const ok: APIGatewayProxyStructuredResultV2 = { statusCode: 200 };

const entries = [
  ["admin", "./admin", withErrorResponse, "/v1/admin/secrets"],
  ["audit-query", "./audit-query", withErrorResponse, "/v1/admin/audit"],
  ["bootstrap", "./bootstrap", withErrorResponse, "/v1/bootstrap/redeem"],
  ["pki-admin", "./pki-admin", withPkiErrorResponse, "/v1/admin/pki/cas"],
] as const;

describe.each(entries)("%s handler behind the front door", (_name, file, responder, path) => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const load = () =>
    require(file) as {
      handler: (e: APIGatewayProxyEventV2) => Promise<APIGatewayProxyStructuredResultV2>;
    };

  beforeEach(() => {
    responder.mockReset();
    responder.mockResolvedValue(ok);
  });

  it("refuses the origin domain without the edge certificate, before any application work", async () => {
    const { handler } = load();
    for (const pem of [undefined, foreignPem]) {
      const response = await handler(
        event(ORIGIN, pem, { "cloudfront-viewer-address": "198.51.100.9:1" }, path),
      );
      expect(response.statusCode).toBe(403);
    }
    expect(responder).not.toHaveBeenCalled();
  });

  it("refuses an unknown domain and a malformed viewer address", async () => {
    const { handler } = load();
    expect(
      (await handler(event("other.example.test", edgePem, {}, path))).statusCode,
    ).toBe(403);
    expect(
      (
        await handler(
          event(ORIGIN, edgePem, { "cloudfront-viewer-address": "198.51.100.9" }, path),
        )
      ).statusCode,
    ).toBe(403);
    expect(responder).not.toHaveBeenCalled();
  });

  it("hands the handler the viewer address and no edge material", async () => {
    const { handler } = load();
    const response = await handler(
      event(
        ORIGIN,
        edgePem,
        {
          "cloudfront-viewer-address": "2001:db8::5:40000",
          "client-cert": ":forged:",
        },
        path,
      ),
    );
    expect(response).toBe(ok);
    const seen = responder.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
    expect(seen.requestContext.http.sourceIp).toBe("2001:db8::5");
    expect(seen.requestContext.authentication).toBeUndefined();
    expect(seen.headers).toEqual({ authorization: "Bearer x" });
  });

  it("serves the legacy domain as before and ignores forged edge headers", async () => {
    const { handler } = load();
    await handler(
      event(
        LEGACY,
        undefined,
        { "cloudfront-viewer-address": "198.51.100.9:1", "client-cert": ":x:" },
        path,
      ),
    );
    const seen = responder.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
    expect(seen.requestContext.http.sourceIp).toBe("10.9.9.9");
    expect(seen.headers).toEqual({ authorization: "Bearer x" });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The three consumer-plane entries
// ---------------------------------------------------------------------------------------------------------------------

jest.setTimeout(60_000);

describe("consumer-plane entries behind the front door", () => {
  let root: TestCert;
  let leafPem: string;
  let leafDer: Buffer;
  let foreignDer: Buffer;
  const claimIdentityRejectionAudit = jest.fn(async () => true);
  const claimAuditSuppression = jest.fn(async () => true);
  const getIssuerRoot = jest.fn();

  beforeAll(async () => {
    const leafFor = (issuer: TestCert, key: Awaited<ReturnType<typeof newKey>>) =>
      makeCert({
        issuer,
        key,
        subject: subjectDer("hemlig-prod-east"),
        extensions: [
          extension(EXT.basicConstraints, true, basicConstraintsValue(false)),
          extension(EXT.keyUsage, true, keyUsageValue(["digitalSignature"])),
          extension(EXT.extendedKeyUsage, false, extendedKeyUsageValue([EKU.clientAuth])),
        ],
      });
    root = await makeRoot({ algorithm: "RSA_3072", subject: "Hemlig test Issuing Root" });
    const other = await makeRoot({ algorithm: "RSA_3072", subject: "Hemlig test Issuing Root" });
    const key = await newKey("RSA_3072");
    const leaf = leafFor(root, key);
    leafPem = leaf.pem;
    leafDer = leaf.cert.der;
    // The same subject name as the real root, signed by a different key.
    foreignDer = leafFor(other, key).cert.der;
  });

  const app = () => ({
    repository: {
      getIssuerRoot,
      claimIdentityRejectionAudit,
      claimAuditSuppression,
      getIdentity: jest.fn(async () => undefined),
      getConsumer: jest.fn(async () => undefined),
    },
  });

  const viewerHeaders = (der: Buffer | undefined, extra: Record<string, string> = {}) => ({
    "cloudfront-viewer-address": "198.51.100.9:44321",
    ...(der === undefined ? {} : { "client-cert": `:${der.toString("base64")}:` }),
    ...extra,
  });

  const consumerEntries = [
    ["consumer", "./consumer", withErrorResponse, "/v1/agent/config", getApplication],
    ["identity-rotation", "./identity-rotation", withErrorResponse, "/v1/agent/identities/rotate", getApplication],
    ["pki-issuer", "./pki-issuer", withPkiErrorResponse, "/v1/pki/cas", getPkiApplication],
  ] as const;

  describe.each(consumerEntries)("%s", (_name, file, responder, path, applicationLoader) => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const load = () =>
      require(file) as {
        handler: (e: APIGatewayProxyEventV2) => Promise<APIGatewayProxyStructuredResultV2>;
      };
    const call = (
      domain: string,
      authenticationPem: string | undefined,
      headers: Record<string, string>,
    ) => load().handler(event(domain, authenticationPem, headers, path));
    const codeOf = (response: APIGatewayProxyStructuredResultV2): string | undefined =>
      (JSON.parse(response.body as string) as { error?: { code?: string } }).error?.code;

    beforeEach(() => {
      responder.mockReset();
      responder.mockResolvedValue(ok);
      applicationLoader.mockReset();
      applicationLoader.mockImplementation(app);
      getIssuerRoot.mockReset();
      getIssuerRoot.mockResolvedValue({ rootCertificatePem: root.pem });
      claimIdentityRejectionAudit.mockClear();
      claimAuditSuppression.mockClear();
    });

    it.each([
      ["no edge certificate", undefined],
      ["a foreign edge certificate", "foreign"],
    ])("refuses the origin domain with %s before any application work", async (_label, kind) => {
      const response = await call(
        API_ORIGIN,
        kind === undefined ? undefined : foreignPem,
        viewerHeaders(leafDer),
      );
      expect(response.statusCode).toBe(403);
      expect(codeOf(response)).toBe("forbidden");
      expect(responder).not.toHaveBeenCalled();
      expect(getIssuerRoot).not.toHaveBeenCalled();
    });

    it("answers a non-chaining viewer certificate with identity_not_active and never calls the responder or the audit", async () => {
      for (const der of [foreignDer, Buffer.from([0x30, 0x00])]) {
        const response = await call(API_ORIGIN, edgePem, viewerHeaders(der));
        expect(response.statusCode).toBe(403);
        expect(codeOf(response)).toBe("identity_not_active");
      }
      expect(responder).not.toHaveBeenCalled();
      expect(claimIdentityRejectionAudit).not.toHaveBeenCalled();
      expect(claimAuditSuppression).not.toHaveBeenCalled();
    });

    it("hands a chaining viewer certificate to the handler and never the edge certificate", async () => {
      const response = await call(API_ORIGIN, edgePem, viewerHeaders(leafDer));
      expect(response).toBe(ok);
      const seen = responder.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
      const pem = seen.requestContext.authentication?.clientCert?.clientCertPem as string;
      expect(new X509Certificate(pem).raw.equals(leafDer)).toBe(true);
      expect(pem).not.toBe(edgePem);
      expect(seen.requestContext.http.sourceIp).toBe("198.51.100.9");
      expect(edgeViewerAddress(seen)).toBe("198.51.100.9");
      expect(seen.headers["client-cert"]).toBeUndefined();
    });

    it("hands no authentication to the handler when the viewer sent no certificate", async () => {
      await call(API_ORIGIN, edgePem, viewerHeaders(undefined));
      const seen = responder.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
      expect(seen.requestContext.authentication).toBeUndefined();
    });

    it("serves the legacy domain as before: API Gateway's certificate, internal address, forged headers ignored", async () => {
      await call(API_LEGACY, leafPem, viewerHeaders(foreignDer, { "client-cert-chain": ":x:" }));
      const seen = responder.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
      expect(seen.requestContext.authentication?.clientCert?.clientCertPem).toBe(leafPem);
      expect(seen.requestContext.http.sourceIp).toBe("10.9.9.9");
      expect(seen.headers["client-cert"]).toBeUndefined();
      expect(edgeViewerAddress(seen)).toBeUndefined();
      expect(getIssuerRoot).not.toHaveBeenCalled();
    });
  });

  it("identity rotation receives the viewer certificate as the caller certificate", async () => {
    const rotate = jest.fn(async () => ({
      consumerId: "prod-east",
      environment: "prod",
      rootFingerprint: "r",
      apiFingerprint: "a",
      apiCertificatePem: "pem",
      notBefore: "n",
      notAfter: "n",
      status: "ACTIVE",
      shouldWriteTerminalAudit: false,
    }));
    const fingerprint = createHash("sha256").update(leafDer).digest("hex");
    getIssuerRoot.mockResolvedValue({ rootCertificatePem: root.pem });
    withErrorResponse.mockReset();
    withErrorResponse.mockImplementation(
      async (
        _event: APIGatewayProxyEventV2,
        action: (a: unknown, c: string, s: () => void) => Promise<APIGatewayProxyStructuredResultV2>,
      ) =>
        action(
          {
            repository: {
              claimIdentityRejectionAudit,
              claimAuditSuppression,
              getIdentity: async () => ({
                kind: "api",
                status: "ACTIVE",
                consumerId: "prod-east",
                environment: "prod",
                fingerprint,
                notBefore: new Date(Date.now() - 1e6).toISOString(),
                notAfter: new Date(Date.now() + 1e9).toISOString(),
              }),
              getConsumer: async () => ({
                status: "ACTIVE",
                consumerId: "prod-east",
                environment: "prod",
              }),
            },
            audit: { write: jest.fn(async () => undefined) },
            agentIdentities: { rotate },
          },
          "corr-1",
          () => undefined,
        ),
    );
    getApplication.mockImplementation(app);
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { handler } = require("./identity-rotation") as {
      handler: (e: APIGatewayProxyEventV2) => Promise<APIGatewayProxyStructuredResultV2>;
    };
    const rotation = {
      ...event(
        API_ORIGIN,
        edgePem,
        viewerHeaders(leafDer, { "idempotency-key": "rotate-key-0001" }),
        "/v1/agent/identities/rotate",
      ),
      body: JSON.stringify({ apiCertificateSigningRequestPem: "csr" }),
    } as APIGatewayProxyEventV2;
    (rotation.requestContext.http as { method: string }).method = "POST";
    const response = await handler(rotation);
    expect(response.statusCode).toBe(201);
    const callerPem = (rotate.mock.calls[0] as unknown as [{ callerCertificatePem: string; actor: { id: string } }])[0];
    expect(new X509Certificate(callerPem.callerCertificatePem).raw.equals(leafDer)).toBe(true);
    expect(callerPem.callerCertificatePem).not.toBe(edgePem);
    expect(callerPem.actor.id).toBe(fingerprint);
  });
});
