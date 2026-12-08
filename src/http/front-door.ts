import { X509Certificate, createHash } from "node:crypto";
import { isIP } from "node:net";
import type {
  APIGatewayProxyEventV2,
  APIGatewayProxyStructuredResultV2,
} from "aws-lambda";
import {
  createAnchorCache,
  verifyIdentityCertificate,
  type IssuerRootRecord,
} from "../auth/identity-chain";
import { loadFrontDoorConfig } from "../aws/config";
import { forbidden, identityNotActive, serviceUnavailable } from "../domain/errors";
import type { ParsedCertificate } from "../pki/asn1/certificate";
import { errorResponse } from "./responses";
import { markEdgeViewerAddress } from "./viewer-address";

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

/** Planes whose handlers sit behind a front door. */
export type FrontDoorPlane = "admin" | "consumer";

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
  | "viewer_address_invalid"
  | "viewer_certificate_header_invalid";

/**
 * `door` is absent for the direct (legacy or off) door, where headers are only
 * stripped. On the edge door the consumer plane also reports the viewer
 * certificate, when the request carried one, still unverified.
 */
export type FrontDoorResult =
  | {
      readonly ok: true;
      readonly event: APIGatewayProxyEventV2;
      readonly door?: undefined;
    }
  | {
      readonly ok: true;
      readonly event: APIGatewayProxyEventV2;
      readonly door: "edge";
      readonly viewerCertificateDer?: Buffer;
    }
  | { readonly ok: false; readonly reason: FrontDoorRejection };

const maximumViewerCertificateBytes = 8192;
const clientCertHeaderPattern = /^:[A-Za-z0-9+/=%]+:$/;
const allowedPercentEscapes: Readonly<Record<string, string>> = {
  "2B": "+",
  "2F": "/",
  "3D": "=",
};

/**
 * Decodes the RFC 9440 `Client-Cert` header CloudFront builds from the viewer
 * certificate: `:` + base64 + `:`, with `+`, `/` and `=` possibly
 * percent-encoded. It is deliberately strict, because the value is attacker
 * influenced up to the chain check: one value only (API Gateway joins
 * duplicates with commas, which fail the pattern), no other escape, canonical
 * base64, and a DER length of 1 to 8192 bytes.
 */
export const decodeClientCertHeader = (
  raw: string | undefined,
): Buffer | undefined => {
  if (raw === undefined || !clientCertHeaderPattern.test(raw)) {
    return undefined;
  }
  let invalidEscape = false;
  const base64 = raw.slice(1, -1).replace(/%([0-9A-Fa-f]{2})?/g, (_, hex) => {
    const decoded = hex === undefined ? undefined : allowedPercentEscapes[hex.toUpperCase()];
    if (decoded === undefined) {
      invalidEscape = true;
      return "";
    }
    return decoded;
  });
  if (invalidEscape || base64.length === 0) {
    return undefined;
  }
  const der = Buffer.from(base64, "base64");
  if (
    der.length < 1 ||
    der.length > maximumViewerCertificateBytes ||
    der.toString("base64") !== base64
  ) {
    return undefined;
  }
  return der;
};

/** The header's value, `null` when it is present more than once under different cases, undefined when absent. */
const singleHeaderValue = (
  headers: APIGatewayProxyEventV2["headers"] | undefined,
  name: string,
): string | null | undefined => {
  let found: string | undefined;
  let count = 0;
  for (const [key, value] of Object.entries(headers ?? {})) {
    if (key.toLowerCase() === name && value !== undefined) {
      found = value;
      count += 1;
    }
  }
  return count > 1 ? null : found;
};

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
  // The edge certificate identifies CloudFront, not the caller, so it must not
  // reach any handler. The consumer plane gets `authentication` back only from
  // a viewer certificate that passed the chain check (see `withFrontDoor`).
  const { authentication: _edgeCertificate, ...requestContext } =
    event.requestContext;
  // The viewer certificate is read here and only here: every check above has
  // passed, so CloudFront (which overwrites the header) produced it.
  let viewerCertificateDer: Buffer | undefined;
  if (plane === "consumer") {
    const header = singleHeaderValue(event.headers, "client-cert");
    if (header !== undefined) {
      viewerCertificateDer =
        header === null ? undefined : decodeClientCertHeader(header);
      if (viewerCertificateDer === undefined) {
        return { ok: false, reason: "viewer_certificate_header_invalid" };
      }
    }
  }
  return {
    ok: true,
    door: "edge",
    ...(viewerCertificateDer === undefined ? {} : { viewerCertificateDer }),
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

/** What the consumer plane needs beyond configuration: the identity root, cached by the caller. */
export interface ViewerCertificateTrust {
  readonly anchor: () => Promise<ParsedCertificate | undefined>;
  readonly now?: () => Date;
}

/** Trust for the consumer plane: the `SYSTEM#ISSUER` root, loaded lazily and cached per container. */
export const identityRootTrust = (
  load: () => Promise<IssuerRootRecord | undefined>,
): ViewerCertificateTrust => ({ anchor: createAnchorCache({ load }).get });

const refuse = (
  event: APIGatewayProxyEventV2,
  plane: FrontDoorPlane,
  reason: string,
): APIGatewayProxyStructuredResultV2 => {
  // The reason is a fixed code: no header, certificate or address value is logged.
  console.warn("Hemlig front door refused a request", {
    plane,
    reason,
    correlationId: event.requestContext.requestId,
  });
  return errorResponse(
    forbidden("The request is not permitted."),
    event.requestContext.requestId,
  );
};

/**
 * Wraps a handler export. The configuration is read once per container from
 * the environment; a half-configured edge throws and fails closed.
 *
 * The consumer plane must pass `trust`. On the edge door a viewer certificate
 * is verified against the identity root before the handler runs, and a
 * certificate that fails answers `403 identity_not_active` without calling the
 * handler, so nothing is audited for it. Only a verified viewer certificate
 * becomes `requestContext.authentication`.
 */
export const withFrontDoor = (
  plane: FrontDoorPlane,
  handler: Handler,
  load: (plane: FrontDoorPlane) => FrontDoorConfig = loadFrontDoorConfig,
  trust?: ViewerCertificateTrust,
): Handler => {
  if (plane === "consumer" && trust === undefined) {
    throw new Error("The consumer front door requires a viewer certificate trust.");
  }
  let config: FrontDoorConfig | undefined;
  return async (event) => {
    config ??= load(plane);
    const result = normalizeFrontDoor(event, config, plane);
    if (!result.ok) {
      return refuse(event, plane, result.reason);
    }
    if (result.door === undefined) {
      return handler(result.event);
    }
    let final = result.event;
    if (trust !== undefined && result.viewerCertificateDer !== undefined) {
      let anchor: ParsedCertificate | undefined;
      try {
        anchor = await trust.anchor();
      } catch {
        console.warn("Hemlig front door could not load the identity root", {
          plane,
          correlationId: event.requestContext.requestId,
        });
        return errorResponse(
          serviceUnavailable("The identity root is temporarily unavailable."),
          event.requestContext.requestId,
        );
      }
      const verified =
        anchor === undefined
          ? ({ ok: false, reason: "untrusted" } as const)
          : verifyIdentityCertificate(
              result.viewerCertificateDer,
              anchor,
              (trust.now ?? (() => new Date()))(),
            );
      if (!verified.ok) {
        console.warn("Hemlig front door refused a viewer certificate", {
          plane,
          reason: `viewer_certificate_${verified.reason}`,
          correlationId: event.requestContext.requestId,
        });
        return errorResponse(
          identityNotActive("The client certificate is not accepted."),
          event.requestContext.requestId,
        );
      }
      final = {
        ...final,
        requestContext: {
          ...final.requestContext,
          authentication: { clientCert: { clientCertPem: verified.pem } },
        },
      } as APIGatewayProxyEventV2;
    }
    markEdgeViewerAddress(final);
    return handler(final);
  };
};
