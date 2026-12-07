import { X509Certificate, createHash } from "node:crypto";
import { isIP } from "node:net";
import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import { loadFrontDoorConfig } from "../aws/config";
import { forbidden } from "../domain/errors";
import { errorResponse } from "./responses";

/**
 * The front-door normalizer is the trust boundary between CloudFront and the
 * handlers. Handlers keep reading `requestContext.http.sourceIp` and
 * `requestContext.authentication` exactly as they did before the edge existed;
 * only this module ever reads the edge-supplied headers.
 *
 * A request is trusted as "came through our edge" only on the origin domain,
 * whose API Gateway truststore holds nothing but the edge CA, and only when the
 * client certificate API Gateway verified hashes to one of the edge leaf
 * fingerprints. A viewer can send any `CloudFront-*` or `Client-Cert` header it
 * likes; CloudFront overwrites them, and this module still refuses to read them
 * from anywhere else.
 */

/** Planes whose handlers sit behind a front door. The consumer plane joins in a later phase. */
export type FrontDoorPlane = "admin";

export type FrontDoorMode = "off" | "parallel" | "primary";

export interface FrontDoorConfig {
  readonly mode: FrontDoorMode;
  /** Domains served directly by API Gateway (today's door): headers are stripped, nothing else changes. */
  readonly legacyDomains: readonly string[];
  /** The edge-only API Gateway domain. */
  readonly originDomain?: string;
  /** Lowercase hex SHA-256 of each acceptable edge client certificate (current and previous). */
  readonly edgeCertSha256: readonly string[];
}

export type FrontDoorRejection =
  | "unknown_domain"
  | "edge_certificate_missing"
  | "edge_certificate_mismatch"
  | "viewer_address_invalid";

export type FrontDoorResult =
  | { readonly ok: true; readonly event: APIGatewayProxyEventV2 }
  | { readonly ok: false; readonly reason: FrontDoorRejection };

const isEdgeHeader = (name: string): boolean => {
  const lower = name.toLowerCase();
  return (
    lower === "client-cert" ||
    lower === "client-cert-chain" ||
    lower.startsWith("cloudfront-")
  );
};

const withoutEdgeHeaders = (
  headers: APIGatewayProxyEventV2["headers"] | undefined,
): APIGatewayProxyEventV2["headers"] => {
  const source = headers ?? {};
  if (!Object.keys(source).some(isEdgeHeader)) {
    return source;
  }
  return Object.fromEntries(
    Object.entries(source).filter(([name]) => !isEdgeHeader(name)),
  );
};

const headerValue = (
  headers: APIGatewayProxyEventV2["headers"] | undefined,
  name: string,
): string | undefined => {
  for (const [key, value] of Object.entries(headers ?? {})) {
    if (key.toLowerCase() === name) {
      return value;
    }
  }
  return undefined;
};

/**
 * The viewer IP from `CloudFront-Viewer-Address` (`ip:port`). IPv6 carries no
 * brackets, so the port is whatever follows the last colon. Anything but one
 * well-formed address is rejected, which includes the comma-joined value API
 * Gateway produces when a forged duplicate header is sent.
 */
export const parseViewerAddress = (
  value: string | undefined,
): string | undefined => {
  if (value === undefined) {
    return undefined;
  }
  const split = value.lastIndexOf(":");
  if (split <= 0) {
    return undefined;
  }
  const address = value.slice(0, split);
  const port = value.slice(split + 1);
  if (!/^[0-9]{1,5}$/.test(port)) {
    return undefined;
  }
  const portNumber = Number(port);
  if (portNumber < 1 || portNumber > 65535) {
    return undefined;
  }
  // Node accepts a zone suffix ("fe80::1%eth0"); a viewer address never has one.
  if (address.includes("%") || isIP(address) === 0) {
    return undefined;
  }
  return address;
};

const certificateSha256 = (pem: string | undefined): string | undefined => {
  if (pem === undefined) {
    return undefined;
  }
  try {
    return createHash("sha256")
      .update(new X509Certificate(pem).raw)
      .digest("hex");
  } catch {
    return undefined;
  }
};

/**
 * Maps the request onto the shape the handlers already understand, or refuses
 * it. Edge headers never survive: every return path strips them.
 */
export const normalizeFrontDoor = (
  event: APIGatewayProxyEventV2,
  config: FrontDoorConfig,
  plane: FrontDoorPlane,
): FrontDoorResult => {
  const domainName = event.requestContext.domainName?.toLowerCase();
  if (
    config.mode === "off" ||
    (domainName !== undefined && config.legacyDomains.includes(domainName))
  ) {
    // Today's behavior: forged edge headers are ignored and stripped.
    const headers = withoutEdgeHeaders(event.headers);
    return {
      ok: true,
      event: headers === event.headers ? event : { ...event, headers },
    };
  }
  if (domainName === undefined || domainName !== config.originDomain) {
    return { ok: false, reason: "unknown_domain" };
  }
  const presented = event.requestContext.authentication?.clientCert;
  if (presented === undefined) {
    return { ok: false, reason: "edge_certificate_missing" };
  }
  const fingerprint = certificateSha256(presented.clientCertPem);
  if (fingerprint === undefined || !config.edgeCertSha256.includes(fingerprint)) {
    return { ok: false, reason: "edge_certificate_mismatch" };
  }
  const viewerIp = parseViewerAddress(
    headerValue(event.headers, "cloudfront-viewer-address"),
  );
  if (viewerIp === undefined) {
    return { ok: false, reason: "viewer_address_invalid" };
  }
  // The admin plane authenticates with a bearer token. The edge certificate
  // identifies CloudFront, not the caller, so it must not reach any handler.
  const { authentication: _edgeCertificate, ...requestContext } =
    event.requestContext;
  void plane;
  return {
    ok: true,
    event: {
      ...event,
      headers: withoutEdgeHeaders(event.headers),
      requestContext: {
        ...requestContext,
        http: { ...requestContext.http, sourceIp: viewerIp },
      },
    },
  };
};

type Handler = (
  event: APIGatewayProxyEventV2,
) => Promise<APIGatewayProxyStructuredResultV2>;

/**
 * Wraps a handler export. The configuration is read once per container from
 * the environment; a half-configured edge throws and fails closed.
 */
export const withFrontDoor = (
  plane: FrontDoorPlane,
  handler: Handler,
  load: (plane: FrontDoorPlane) => FrontDoorConfig = loadFrontDoorConfig,
): Handler => {
  let config: FrontDoorConfig | undefined;
  return async (event) => {
    config ??= load(plane);
    const result = normalizeFrontDoor(event, config, plane);
    if (!result.ok) {
      // The reason is a fixed code: no header, certificate or address value is logged.
      console.warn("Hemlig front door refused a request", {
        plane,
        reason: result.reason,
        correlationId: event.requestContext.requestId,
      });
      return errorResponse(
        forbidden("The request is not permitted."),
        event.requestContext.requestId,
      );
    }
    return handler(result.event);
  };
};
