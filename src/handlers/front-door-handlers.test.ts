import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { generateEdgeMaterial } from "./edge-certificate";

// The four admin-plane exports sit behind the front door. Application
// construction is replaced, so a request the normalizer lets through simply
// reaches the mocked responder and can be inspected there.
jest.mock("./shared", () => ({ withErrorResponse: jest.fn() }));
jest.mock("./pki-shared", () => ({ withPkiErrorResponse: jest.fn() }));

/* eslint-disable @typescript-eslint/no-var-requires */
const { withErrorResponse } = jest.requireMock("./shared") as {
  withErrorResponse: jest.Mock;
};
const { withPkiErrorResponse } = jest.requireMock("./pki-shared") as {
  withPkiErrorResponse: jest.Mock;
};

const ORIGIN = "admin-origin.example.test";
const LEGACY = "admin.example.test";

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
