import { X509Certificate, createHash } from "node:crypto";
import { loadApiEdgeMode, loadFrontDoorConfig } from "../aws/config";
import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { consumerActorFromEvent } from "../auth/actors";
import type { FrontDoorConfig } from "./front-door";
import { generateEdgeMaterial } from "../handlers/edge-certificate";
import { resolveConsumerActor } from "../handlers/consumer-actor";
import type { ConsumerRecord, IdentityRecord } from "../domain/types";
import {
  basicConstraintsValue,
  extendedKeyUsageValue,
  EKU,
  EXT,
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
import {
  decodeClientCertHeader,
  identityRootTrust,
  normalizeFrontDoor,
  withFrontDoor,
} from "./front-door";
import { edgeViewerAddress } from "./viewer-address";

jest.setTimeout(60_000);

const LEGACY = "api.example.test";
const ORIGIN = "api-origin.example.test";

describe("decodeClientCertHeader", () => {
  // 0xfb 0xef 0xbe encodes as "++++", 0xff 0xff 0xff as "////", and 301 bytes need padding.
  const der = Buffer.from([
    0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff,
    ...Array.from({ length: 295 }, (_, index) => (index * 7 + 251) % 256),
    0x01,
  ]);
  const plain = `:${der.toString("base64")}:`;
  const encoded = `:${der
    .toString("base64")
    .replaceAll("+", "%2B")
    .replaceAll("/", "%2f")
    .replaceAll("=", "%3D")}:`;

  it("fixture exercises every escaped character", () => {
    expect(der.toString("base64")).toMatch(/[+]/);
    expect(der.toString("base64")).toMatch(/[/]/);
    expect(der.toString("base64")).toMatch(/=/);
  });

  it.each([
    ["plain", plain],
    ["percent-encoded", encoded],
  ])("decodes a %s value", (_name, raw) => {
    expect(decodeClientCertHeader(raw)?.equals(der)).toBe(true);
  });

  it("accepts exactly 8192 bytes and refuses 8193", () => {
    const at = Buffer.alloc(8192, 0x55);
    expect(decodeClientCertHeader(`:${at.toString("base64")}:`)?.length).toBe(8192);
    const over = Buffer.alloc(8193, 0x55);
    expect(decodeClientCertHeader(`:${over.toString("base64")}:`)).toBeUndefined();
  });

  it.each([
    ["absent", undefined],
    ["empty", ""],
    ["empty body", "::"],
    ["no colons", der.toString("base64")],
    ["one colon", `:${der.toString("base64")}`],
    ["comma-joined duplicates", `${plain},${plain}`],
    ["comma inside", `:${der.toString("base64").slice(0, 8)},${der.toString("base64").slice(8)}:`],
    ["leading space", ` ${plain}`],
    ["trailing space", `${plain} `],
    ["trailing newline", `${plain}\n`],
    ["inner whitespace", `:${der.toString("base64").slice(0, 8)} ${der.toString("base64").slice(8)}:`],
    ["unescaped percent", `:QUJD%:`],
    ["short escape", `:QUJD%2:`],
    ["escape to a letter", `:QUJ%44:`],
    ["escaped percent", `:QUJ%25:`],
    ["non-hex escape", `:QUJ%zz:`],
    ["escaped colon", `:QUJ%3A:`],
    ["base64url alphabet", `:${der.toString("base64url")}:`],
    ["unpadded", `:QQ:`],
    ["non-canonical trailing bits", `:QR==:`],
    ["padding in the middle", `:QQ==QQ==:`],
    ["extra padding", `:QUJD====:`],
  ])("refuses %s", (_name, raw) => {
    expect(decodeClientCertHeader(raw)).toBeUndefined();
  });

  it("refuses an empty decoded value", () => {
    expect(decodeClientCertHeader(":=:")).toBeUndefined();
  });
});

interface Fixture {
  edge: { leafPem: string; leafSha256: string };
  foreign: { leafPem: string };
  root: TestCert;
  leafPem: string;
  leafDer: Buffer;
  foreignLeafPem: string;
  foreignLeafDer: Buffer;
}

let fixture: Fixture;

const leafFrom = (issuer: TestCert, key: Awaited<ReturnType<typeof newKey>>) =>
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

beforeAll(async () => {
  const root = await makeRoot({ algorithm: "RSA_3072", subject: "Hemlig test Issuing Root" });
  const unrelated = await makeRoot({ algorithm: "RSA_3072", subject: "Unrelated Root" });
  const key = await newKey("RSA_3072");
  const leaf = leafFrom(root, key);
  const foreignLeaf = leafFrom(unrelated, key);
  fixture = {
    edge: await generateEdgeMaterial("test", "api-origin.example.com", new Date()),
    foreign: await generateEdgeMaterial("test", "api-origin.example.com", new Date()),
    root,
    leafPem: leaf.pem,
    leafDer: leaf.cert.der,
    foreignLeafPem: foreignLeaf.pem,
    foreignLeafDer: foreignLeaf.cert.der,
  };
});

const header = (der: Buffer): string => `:${der.toString("base64")}:`;

const config = (): FrontDoorConfig => ({
  mode: "parallel",
  legacyDomains: [LEGACY],
  originDomain: ORIGIN,
  edgeCertSha256: [fixture.edge.leafSha256],
});

const event = (
  domainName: string,
  authenticationPem: string | undefined,
  headers: Record<string, string> = {},
  path = "/v1/agent/config",
): APIGatewayProxyEventV2 =>
  ({
    rawPath: path,
    headers: { accept: "application/json", ...headers },
    requestContext: {
      domainName,
      requestId: "req-1",
      http: { method: "GET", sourceIp: "10.9.9.9" },
      ...(authenticationPem === undefined
        ? {}
        : { authentication: { clientCert: { clientCertPem: authenticationPem } } }),
    },
  }) as unknown as APIGatewayProxyEventV2;

const edgeHeaders = (der: Buffer | undefined, address = "198.51.100.9:44321") => ({
  "cloudfront-viewer-address": address,
  ...(der === undefined ? {} : { "client-cert": header(der) }),
});

describe("normalizeFrontDoor on the consumer plane", () => {
  it("returns the decoded viewer certificate only on the edge door, after the edge checks", () => {
    const result = normalizeFrontDoor(
      event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer)),
      config(),
      "consumer",
    );
    expect(result.ok).toBe(true);
    if (!result.ok || result.door === undefined) {
      throw new Error("expected the edge door");
    }
    expect(result.viewerCertificateDer?.equals(fixture.leafDer)).toBe(true);
    // The edge certificate is gone and the viewer certificate is not yet trusted.
    expect(result.event.requestContext.authentication).toBeUndefined();
    expect(result.event.requestContext.http.sourceIp).toBe("198.51.100.9");
    expect(result.event.headers).toEqual({ accept: "application/json" });
  });

  it("reports no certificate when the header is absent", () => {
    const result = normalizeFrontDoor(
      event(ORIGIN, fixture.edge.leafPem, edgeHeaders(undefined)),
      config(),
      "consumer",
    );
    expect(result).toMatchObject({ ok: true, door: "edge" });
    expect(result.ok && result.door === "edge" ? result.viewerCertificateDer : 1).toBeUndefined();
  });

  it.each([
    ["a comma-joined duplicate", `${header(Buffer.from("abc"))},${header(Buffer.from("abc"))}`],
    ["a bad escape", ":QUJ%44:"],
    ["garbage", "not-a-header"],
  ])("refuses %s as viewer_certificate_header_invalid", (_name, value) => {
    expect(
      normalizeFrontDoor(
        event(ORIGIN, fixture.edge.leafPem, {
          ...edgeHeaders(undefined),
          "client-cert": value,
        }),
        config(),
        "consumer",
      ),
    ).toEqual({ ok: false, reason: "viewer_certificate_header_invalid" });
  });

  it("refuses the same header sent under two casings", () => {
    expect(
      normalizeFrontDoor(
        event(ORIGIN, fixture.edge.leafPem, {
          ...edgeHeaders(undefined),
          "Client-Cert": header(fixture.leafDer),
          "client-cert": header(fixture.leafDer),
        }),
        config(),
        "consumer",
      ),
    ).toEqual({ ok: false, reason: "viewer_certificate_header_invalid" });
  });

  it("refuses a duplicated or case-variant viewer address", () => {
    const base = { "client-cert": header(fixture.leafDer) };
    for (const headers of [
      { ...base, "cloudfront-viewer-address": "198.51.100.9:1", "CloudFront-Viewer-Address": "203.0.113.5:1" },
      { ...base, "cloudfront-viewer-address": "198.51.100.9:1, 203.0.113.5:1" },
    ]) {
      expect(
        normalizeFrontDoor(event(ORIGIN, fixture.edge.leafPem, headers), config(), "consumer"),
      ).toEqual({ ok: false, reason: "viewer_address_invalid" });
    }
  });

  it("never reads the header before the edge checks pass", () => {
    const bad = { ...edgeHeaders(undefined), "client-cert": "garbage" };
    expect(
      normalizeFrontDoor(event("other.example.test", fixture.edge.leafPem, bad), config(), "consumer"),
    ).toEqual({ ok: false, reason: "unknown_domain" });
    expect(
      normalizeFrontDoor(event(ORIGIN, undefined, bad), config(), "consumer"),
    ).toEqual({ ok: false, reason: "edge_certificate_missing" });
    expect(
      normalizeFrontDoor(event(ORIGIN, fixture.foreign.leafPem, bad), config(), "consumer"),
    ).toEqual({ ok: false, reason: "edge_certificate_mismatch" });
    expect(
      normalizeFrontDoor(
        event(ORIGIN, fixture.edge.leafPem, { ...bad, "cloudfront-viewer-address": "198.51.100.9" }),
        config(),
        "consumer",
      ),
    ).toEqual({ ok: false, reason: "viewer_address_invalid" });
  });

  it("strips edge headers and keeps API Gateway's authentication on the legacy door and with the edge off", () => {
    const input = event(
      LEGACY,
      fixture.leafPem,
      { ...edgeHeaders(fixture.leafDer), "client-cert-chain": ":x:" },
    );
    for (const cfg of [config(), { mode: "off", legacyDomains: [], edgeCertSha256: [] } as FrontDoorConfig]) {
      const result = normalizeFrontDoor(input, cfg, "consumer");
      expect(result.ok && result.door).toBeFalsy();
      if (!result.ok) {
        throw new Error("expected pass-through");
      }
      expect(result.event.headers).toEqual({ accept: "application/json" });
      expect(result.event.requestContext.authentication?.clientCert?.clientCertPem).toBe(fixture.leafPem);
      expect(result.event.requestContext.http.sourceIp).toBe("10.9.9.9");
    }
  });

  it("does not read Client-Cert on the admin plane", () => {
    const result = normalizeFrontDoor(
      event(ORIGIN, fixture.edge.leafPem, { ...edgeHeaders(undefined), "client-cert": "garbage" }),
      config(),
      "admin",
    );
    expect(result).toMatchObject({ ok: true, door: "edge" });
  });
});

describe("withFrontDoor on the consumer plane", () => {
  const ok: APIGatewayProxyStructuredResultV2 = { statusCode: 200 };
  let warn: jest.SpyInstance;

  beforeEach(() => {
    warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
  });
  afterEach(() => warn.mockRestore());

  const build = (
    anchor: () => Promise<{ rootCertificatePem: string } | undefined>,
    handler: jest.Mock = jest.fn(async () => ok),
  ) => {
    const load = jest.fn(anchor);
    const wrapped = withFrontDoor("consumer", handler, () => config(), identityRootTrust(load));
    return { wrapped, handler, load };
  };
  const rootRecord = () => async () => ({ rootCertificatePem: fixture.root.pem });
  const codeOf = (response: APIGatewayProxyStructuredResultV2): string | undefined =>
    (JSON.parse(response.body as string) as { error?: { code?: string } }).error?.code;

  it("requires a trust for the consumer plane", () => {
    expect(() => withFrontDoor("consumer", async () => ok, () => config())).toThrow();
  });

  it("hands the handler the viewer certificate, never the edge certificate, and marks the viewer address", async () => {
    const { wrapped, handler, load } = build(rootRecord());
    const response = await wrapped(
      event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer, "2001:db8::5:44321")),
    );
    expect(response).toBe(ok);
    const seen = handler.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
    const pem = seen.requestContext.authentication?.clientCert?.clientCertPem as string;
    expect(new X509Certificate(pem).raw.equals(fixture.leafDer)).toBe(true);
    expect(pem).not.toBe(fixture.edge.leafPem);
    expect(pem).not.toContain(fixture.edge.leafPem.split("\n")[1] as string);
    expect(seen.requestContext.http.sourceIp).toBe("2001:db8::5");
    expect(edgeViewerAddress(seen)).toBe("2001:db8::5");
    expect(seen.headers).toEqual({ accept: "application/json" });
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("passes a request without a viewer certificate through with no authentication, without loading the anchor", async () => {
    const { wrapped, handler, load } = build(rootRecord());
    await wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(undefined)));
    const seen = handler.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
    expect(seen.requestContext.authentication).toBeUndefined();
    expect(edgeViewerAddress(seen)).toBe("198.51.100.9");
    expect(load).not.toHaveBeenCalled();
  });

  it.each([
    ["a certificate from an unrelated issuer", () => fixture.foreignLeafDer, "viewer_certificate_untrusted"],
    ["garbage DER", () => Buffer.from([0x30, 0x03, 0x01, 0x01, 0x00]), "viewer_certificate_malformed"],
    [
      "a leaf with trailing bytes",
      () => Buffer.concat([fixture.leafDer, Buffer.from([0])]),
      "viewer_certificate_malformed",
    ],
  ])("answers 403 identity_not_active without calling the handler for %s", async (_name, der, reason) => {
    const { wrapped, handler } = build(rootRecord());
    const response = await wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(der())));
    expect(response.statusCode).toBe(403);
    expect(codeOf(response)).toBe("identity_not_active");
    expect(handler).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(
      "Hemlig front door refused a viewer certificate",
      expect.objectContaining({ reason }),
    );
    // Nothing from the request is logged.
    expect(JSON.stringify(warn.mock.calls)).not.toContain(fixture.leafDer.toString("base64").slice(0, 20));
  });

  it("refuses every certificate when no issuer exists yet", async () => {
    const { wrapped, handler } = build(async () => undefined);
    const response = await wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer)));
    expect(codeOf(response)).toBe("identity_not_active");
    expect(handler).not.toHaveBeenCalled();
  });

  it("answers 503 when the anchor cannot be loaded and nothing is cached", async () => {
    const { wrapped, handler } = build(async () => {
      throw new Error("dynamo down");
    });
    const response = await wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer)));
    expect(response.statusCode).toBe(503);
    expect(handler).not.toHaveBeenCalled();
  });

  it.each([
    ["no edge certificate", undefined],
    ["a foreign edge certificate", () => fixture.foreign.leafPem],
  ])("answers 403 forbidden for %s, before reading the viewer certificate", async (_name, pem) => {
    const { wrapped, handler, load } = build(rootRecord());
    const response = await wrapped(
      event(ORIGIN, typeof pem === "function" ? pem() : pem, edgeHeaders(fixture.leafDer)),
    );
    expect(response.statusCode).toBe(403);
    expect(codeOf(response)).toBe("forbidden");
    expect(handler).not.toHaveBeenCalled();
    expect(load).not.toHaveBeenCalled();
  });

  it("answers 403 forbidden for a malformed header", async () => {
    const { wrapped, handler } = build(rootRecord());
    const response = await wrapped(
      event(ORIGIN, fixture.edge.leafPem, { ...edgeHeaders(undefined), "client-cert": ":QUJ%44:" }),
    );
    expect(codeOf(response)).toBe("forbidden");
    expect(handler).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(
      "Hemlig front door refused a request",
      expect.objectContaining({ reason: "viewer_certificate_header_invalid" }),
    );
  });

  it("leaves the legacy door unchanged: forged headers ignored, API Gateway's certificate kept, address unmarked", async () => {
    const { wrapped, handler, load } = build(rootRecord());
    await wrapped(
      event(LEGACY, fixture.leafPem, { ...edgeHeaders(fixture.foreignLeafDer), "client-cert-chain": ":x:" }),
    );
    const seen = handler.mock.calls[0]?.[0] as APIGatewayProxyEventV2;
    expect(seen.requestContext.authentication?.clientCert?.clientCertPem).toBe(fixture.leafPem);
    expect(seen.requestContext.http.sourceIp).toBe("10.9.9.9");
    expect(seen.headers).toEqual({ accept: "application/json" });
    expect(edgeViewerAddress(seen)).toBeUndefined();
    expect(load).not.toHaveBeenCalled();
  });

  it("caches the anchor across requests", async () => {
    const { wrapped, load } = build(rootRecord());
    for (let index = 0; index < 3; index += 1) {
      await wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer)));
    }
    expect(load).toHaveBeenCalledTimes(1);
  });

  describe("identity", () => {
    const fingerprint = (pem: string): string =>
      createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");
    const identity = (): IdentityRecord =>
      ({
        pk: "IDENTITY#x",
        sk: "PROFILE",
        fingerprint: fingerprint(fixture.leafPem),
        consumerId: "prod-east",
        environment: "prod",
        kind: "api",
        status: "ACTIVE",
        notBefore: new Date(Date.now() - 86_400_000).toISOString(),
        notAfter: new Date(Date.now() + 86_400_000 * 300).toISOString(),
      }) as IdentityRecord;
    const consumer = (): ConsumerRecord =>
      ({
        consumerId: "prod-east",
        environment: "prod",
        status: "ACTIVE",
      }) as ConsumerRecord;

    it("yields the same actor through the legacy door and the edge", async () => {
      const lookup = {
        getIdentity: jest.fn(async () => identity()),
        getConsumer: jest.fn(async () => consumer()),
      };
      const handler = jest.fn(async (e: APIGatewayProxyEventV2) => {
        const actor = await consumerActorFromEvent(e, lookup);
        return { statusCode: 200, body: JSON.stringify(actor) };
      });
      const { wrapped } = build(rootRecord(), handler);
      const legacy = await wrapped(event(LEGACY, fixture.leafPem));
      const edge = await wrapped(
        event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer)),
      );
      expect(legacy.statusCode).toBe(200);
      expect(JSON.parse(edge.body as string)).toEqual(JSON.parse(legacy.body as string));
      expect(JSON.parse(edge.body as string).id).toBe(fingerprint(fixture.leafPem));
    });

    const app = (registered: boolean) => ({
      repository: {
        getIdentity: jest.fn(async () => (registered ? identity() : undefined)),
        getConsumer: jest.fn(async () => consumer()),
        claimIdentityRejectionAudit: jest.fn(async () => true),
        claimAuditSuppression: jest.fn(async () => true),
      },
    });

    it("audits a chaining but unregistered certificate exactly once", async () => {
      const fake = app(false);
      const setAuditContext = jest.fn();
      const { wrapped } = build(
        rootRecord(),
        jest.fn(async (e: APIGatewayProxyEventV2) => {
          await resolveConsumerActor(e, fake, "consumerget:/v1/agent/config", setAuditContext);
          return ok;
        }),
      );
      await expect(
        wrapped(event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.leafDer))),
      ).rejects.toMatchObject({ code: "identity_not_active" });
      expect(fake.repository.claimIdentityRejectionAudit).toHaveBeenCalledTimes(1);
      expect(setAuditContext).toHaveBeenCalledWith(
        expect.objectContaining({ sourceIp: "198.51.100.9", reasonCode: "identity_not_active" }),
      );
    });

    it("never reaches the application or the audit limiter for a non-chaining certificate", async () => {
      const fake = app(false);
      const { wrapped, handler } = build(
        rootRecord(),
        jest.fn(async (e: APIGatewayProxyEventV2) => {
          await resolveConsumerActor(e, fake, "consumerget:/v1/agent/config", jest.fn());
          return ok;
        }),
      );
      const response = await wrapped(
        event(ORIGIN, fixture.edge.leafPem, edgeHeaders(fixture.foreignLeafDer)),
      );
      expect(response.statusCode).toBe(403);
      expect(handler).not.toHaveBeenCalled();
      expect(fake.repository.getIdentity).not.toHaveBeenCalled();
      expect(fake.repository.claimIdentityRejectionAudit).not.toHaveBeenCalled();
      expect(fake.repository.claimAuditSuppression).not.toHaveBeenCalled();
    });
  });
});

describe("consumer front-door environment", () => {
  const base = {
    API_EDGE_MODE: "parallel",
    API_LEGACY_FQDN: "API.example.test",
    API_ORIGIN_FQDN: "API-Origin.example.test",
    EDGE_CLIENT_CERT_SHA256: "a".repeat(64),
  };

  it("is off when API_EDGE_MODE is unset or off", () => {
    for (const env of [{}, { API_EDGE_MODE: "off" }]) {
      expect(loadFrontDoorConfig("consumer", env)).toEqual({
        mode: "off",
        legacyDomains: [],
        edgeCertSha256: [],
      });
      expect(loadApiEdgeMode(env)).toBe("off");
    }
  });

  it("reads the API_* variables", () => {
    expect(loadFrontDoorConfig("consumer", base)).toEqual({
      mode: "parallel",
      legacyDomains: ["api.example.test"],
      originDomain: "api-origin.example.test",
      edgeCertSha256: ["a".repeat(64)],
    });
    expect(loadApiEdgeMode({ API_EDGE_MODE: "primary" })).toBe("primary");
  });

  it("fails closed on a half-configured or invalid edge", () => {
    expect(() => loadFrontDoorConfig("consumer", { ...base, API_ORIGIN_FQDN: "" })).toThrow();
    expect(() => loadFrontDoorConfig("consumer", { ...base, API_EDGE_MODE: "on" })).toThrow();
    expect(() => loadApiEdgeMode({ API_EDGE_MODE: "on" })).toThrow();
  });

  it("does not read the admin variables", () => {
    expect(
      loadFrontDoorConfig("consumer", { ADMIN_EDGE_MODE: "parallel" }),
    ).toMatchObject({ mode: "off" });
  });
});
