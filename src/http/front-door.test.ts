import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { loadFrontDoorConfig } from "../aws/config";
import { generateEdgeMaterial } from "../handlers/edge-certificate";
import {
  normalizeFrontDoor,
  parseViewerAddress,
  withFrontDoor,
  type FrontDoorConfig,
} from "./front-door";

const LEGACY = "admin.example.test";
const ORIGIN = "admin-origin.example.test";

interface Edge {
  readonly pem: string;
  readonly sha256: string;
}

let edge: Edge;
let previousEdge: Edge;
let foreign: Edge;

beforeAll(async () => {
  const issue = async (): Promise<Edge> => {
    const material = await generateEdgeMaterial("test", "admin-origin.example.com", new Date());
    return { pem: material.leafPem, sha256: material.leafSha256 };
  };
  [edge, previousEdge, foreign] = [
    await issue(),
    await issue(),
    await issue(),
  ] as [Edge, Edge, Edge];
});

const config = (mode: "parallel" | "primary" = "parallel"): FrontDoorConfig => ({
  mode,
  legacyDomains: [LEGACY],
  originDomain: ORIGIN,
  edgeCertSha256: [edge.sha256, previousEdge.sha256],
});

const event = (
  overrides: {
    domainName?: string | undefined;
    headers?: Record<string, string>;
    clientCertPem?: string;
    sourceIp?: string;
  } = {},
): APIGatewayProxyEventV2 =>
  ({
    rawPath: "/v1/admin/secrets",
    headers: {
      authorization: "Bearer token",
      ...overrides.headers,
    },
    requestContext: {
      domainName: "domainName" in overrides ? overrides.domainName : ORIGIN,
      requestId: "req-1",
      http: { method: "GET", sourceIp: overrides.sourceIp ?? "10.1.2.3" },
      ...(overrides.clientCertPem === undefined
        ? {}
        : {
            authentication: {
              clientCert: {
                clientCertPem: overrides.clientCertPem,
                subjectDN: "CN=edge",
                issuerDN: "CN=edge-ca",
                serialNumber: "01",
                validity: { notBefore: "x", notAfter: "y" },
              },
            },
          }),
    },
  }) as unknown as APIGatewayProxyEventV2;

const forged = {
  "client-cert": ":AAAA:",
  "Client-Cert-Chain": ":BBBB:",
  "cloudfront-viewer-address": "198.51.100.9:1234",
  "CloudFront-Viewer-Cert-Sha256": "00",
};

const viaEdge = (headers: Record<string, string> = {}) =>
  event({
    clientCertPem: edge.pem,
    headers: { "cloudfront-viewer-address": "198.51.100.9:44321", ...headers },
  });

const reason = (result: ReturnType<typeof normalizeFrontDoor>) =>
  result.ok ? "accepted" : result.reason;

describe("parseViewerAddress", () => {
  it.each([
    ["203.0.113.7:4821", "203.0.113.7"],
    ["2001:db8::7:51234", "2001:db8::7"],
    ["::1:443", "::1"],
    ["2001:db8:85a3::8a2e:370:7334:65535", "2001:db8:85a3::8a2e:370:7334"],
    ["::ffff:203.0.113.7:80", "::ffff:203.0.113.7"],
  ])("splits %s on the last colon", (value, ip) => {
    expect(parseViewerAddress(value)).toBe(ip);
  });

  it.each([
    undefined,
    "",
    "203.0.113.7",
    "2001:db8::7",
    "203.0.113.7:0",
    "203.0.113.7:65536",
    "203.0.113.7:port",
    "[2001:db8::7]:443",
    "203.0.113.7:80, 198.51.100.1:81",
    "fe80::1%eth0:80",
    "not-an-ip:80",
    " 203.0.113.7:80",
    ":80",
  ])("rejects %p", (value) => {
    expect(parseViewerAddress(value)).toBeUndefined();
  });
});

describe("normalizeFrontDoor", () => {
  it("off: strips forged edge headers and keeps everything else, whatever the domain", () => {
    for (const domainName of [LEGACY, ORIGIN, "elsewhere.example.test", undefined]) {
      const input = event({ domainName, headers: forged });
      const result = normalizeFrontDoor(
        input,
        { mode: "off", legacyDomains: [], edgeCertSha256: [] },
        "admin",
      );
      expect(result.ok).toBe(true);
      if (!result.ok) {
        continue;
      }
      expect(result.event.headers).toEqual({ authorization: "Bearer token" });
      expect(result.event.requestContext).toEqual(input.requestContext);
    }
  });

  it("off: an event with no edge headers is returned untouched", () => {
    const input = event();
    const result = normalizeFrontDoor(
      input,
      { mode: "off", legacyDomains: [], edgeCertSha256: [] },
      "admin",
    );
    expect(result).toEqual({ ok: true, event: input });
    expect(result.ok && result.event).toBe(input);
  });

  it.each(["parallel", "primary"] as const)(
    "%s: the legacy domain ignores and strips forged headers (checklist 1)",
    (mode) => {
      const input = event({
        domainName: LEGACY.toUpperCase(),
        headers: forged,
        clientCertPem: foreign.pem,
        sourceIp: "203.0.113.50",
      });
      const result = normalizeFrontDoor(input, config(mode), "admin");
      expect(result.ok).toBe(true);
      if (!result.ok) {
        return;
      }
      expect(result.event.headers).toEqual({ authorization: "Bearer token" });
      // Today's door: nothing about the viewer is taken from a header.
      expect(result.event.requestContext.http.sourceIp).toBe("203.0.113.50");
      expect(result.event.requestContext.authentication).toBeDefined();
    },
  );

  it("origin: refuses a request with no client certificate (checklist 2)", () => {
    const result = normalizeFrontDoor(
      event({
        headers: { "cloudfront-viewer-address": "198.51.100.9:44321" },
      }),
      config(),
      "admin",
    );
    expect(reason(result)).toBe("edge_certificate_missing");
  });

  it("origin: refuses a foreign or unparseable certificate (checklist 2)", () => {
    for (const pem of [foreign.pem, "not a certificate"]) {
      const result = normalizeFrontDoor(
        event({
          clientCertPem: pem,
          headers: { "cloudfront-viewer-address": "198.51.100.9:44321" },
        }),
        config(),
        "admin",
      );
      expect(reason(result)).toBe("edge_certificate_mismatch");
    }
  });

  it("origin: trusts the viewer address only with the edge certificate", () => {
    const result = normalizeFrontDoor(viaEdge(forged), config(), "admin");
    expect(result.ok).toBe(true);
    if (!result.ok) {
      return;
    }
    expect(result.event.requestContext.http.sourceIp).toBe("198.51.100.9");
    // The admin plane never sees the edge certificate or any edge header.
    expect(result.event.requestContext.authentication).toBeUndefined();
    expect(result.event.headers).toEqual({ authorization: "Bearer token" });
  });

  it("origin: reads an IPv6 viewer address", () => {
    const result = normalizeFrontDoor(
      viaEdge({ "cloudfront-viewer-address": "2001:db8::7:51234" }),
      config("primary"),
      "admin",
    );
    expect(result.ok && result.event.requestContext.http.sourceIp).toBe(
      "2001:db8::7",
    );
  });

  it("origin: accepts the previous leaf during a rotation overlap", () => {
    const input = event({
      clientCertPem: previousEdge.pem,
      headers: { "cloudfront-viewer-address": "198.51.100.9:1" },
    });
    expect(normalizeFrontDoor(input, config(), "admin").ok).toBe(true);
    expect(
      normalizeFrontDoor(
        input,
        { ...config(), edgeCertSha256: [edge.sha256] },
        "admin",
      ).ok,
    ).toBe(false);
  });

  it.each([
    ["missing", undefined],
    ["duplicated", "198.51.100.9:44321, 203.0.113.1:80"],
    ["without a port", "198.51.100.9"],
    ["bracketed", "[2001:db8::7]:443"],
    ["not an address", "example.test:443"],
  ])("origin: refuses a %s CloudFront-Viewer-Address (checklist 3)", (_name, value) => {
    const result = normalizeFrontDoor(
      event({
        clientCertPem: edge.pem,
        headers: value === undefined ? {} : { "cloudfront-viewer-address": value },
      }),
      config(),
      "admin",
    );
    expect(reason(result)).toBe("viewer_address_invalid");
  });

  it("origin: does not mutate the incoming event", () => {
    const input = viaEdge(forged);
    const before = JSON.stringify(input);
    normalizeFrontDoor(input, config(), "admin");
    expect(JSON.stringify(input)).toBe(before);
  });

  it.each([
    ["an unknown domain", "elsewhere.example.test"],
    ["no domain", undefined],
  ])("refuses %s when the edge is on (checklist 6)", (_name, domainName) => {
    for (const mode of ["parallel", "primary"] as const) {
      expect(
        reason(
          normalizeFrontDoor(
            event({
              domainName,
              clientCertPem: edge.pem,
              headers: { "cloudfront-viewer-address": "198.51.100.9:1" },
            }),
            config(mode),
            "admin",
          ),
        ),
      ).toBe("unknown_domain");
    }
  });
});

describe("withFrontDoor", () => {
  it("refuses with a bare 403 and never calls the handler", async () => {
    const inner = jest.fn();
    const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
    const handler = withFrontDoor("admin", inner, () => config());
    const response = await handler(
      event({ headers: { "cloudfront-viewer-address": "198.51.100.9:1" } }),
    );
    expect(response.statusCode).toBe(403);
    expect(inner).not.toHaveBeenCalled();
    expect(JSON.parse(response.body as string).error.code).toBe("forbidden");
    // Only fixed codes are logged: no header, address or certificate value.
    expect(JSON.stringify(warn.mock.calls)).not.toContain("198.51.100.9");
    warn.mockRestore();
  });

  it("passes the normalized event on and loads the configuration once", async () => {
    const inner = jest.fn(async () => ({ statusCode: 204 }));
    const load = jest.fn(() => config());
    const handler = withFrontDoor("admin", inner, load);
    await handler(viaEdge());
    await handler(viaEdge());
    expect(load).toHaveBeenCalledTimes(1);
    const passed = (inner.mock.calls[0] as unknown as [APIGatewayProxyEventV2])[0];
    expect(passed.requestContext.http.sourceIp).toBe("198.51.100.9");
  });
});

describe("loadFrontDoorConfig", () => {
  const fingerprint = "a".repeat(64);
  const base = {
    ADMIN_EDGE_MODE: "primary",
    ADMIN_LEGACY_FQDN: "Admin.Example.Test",
    ADMIN_ORIGIN_FQDN: "admin-origin.example.test",
    EDGE_CLIENT_CERT_SHA256: `${fingerprint},${"B".repeat(64)}`,
  };

  it("is off when no mode is configured", () => {
    expect(loadFrontDoorConfig("admin", {})).toEqual({
      mode: "off",
      legacyDomains: [],
      edgeCertSha256: [],
    });
  });

  it("reads the admin plane's variables", () => {
    expect(loadFrontDoorConfig("admin", base)).toEqual({
      mode: "primary",
      legacyDomains: ["admin.example.test"],
      originDomain: "admin-origin.example.test",
      edgeCertSha256: [fingerprint, "b".repeat(64)],
    });
  });

  it.each([
    ["an unknown mode", { ADMIN_EDGE_MODE: "on" }],
    ["no fingerprints", { EDGE_CLIENT_CERT_SHA256: "" }],
    ["a malformed fingerprint", { EDGE_CLIENT_CERT_SHA256: "abc" }],
    ["an empty list entry", { EDGE_CLIENT_CERT_SHA256: `${fingerprint},` }],
    ["no origin domain", { ADMIN_ORIGIN_FQDN: "" }],
    ["no legacy domain", { ADMIN_LEGACY_FQDN: "" }],
  ])("fails closed with %s", (_name, override) => {
    expect(() => loadFrontDoorConfig("admin", { ...base, ...override })).toThrow();
  });
});
