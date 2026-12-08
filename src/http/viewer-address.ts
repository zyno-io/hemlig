import type { APIGatewayProxyEventV2 } from "aws-lambda";

/**
 * Marks the events whose `requestContext.http.sourceIp` is a viewer address
 * the front door took from CloudFront, after the origin domain, edge
 * certificate and address checks all passed. The set is module-private and
 * keyed by object identity, so nothing in a request can forge membership, and
 * a copied or rebuilt event loses the mark and fails closed.
 */
const edgeViewerEvents = new WeakSet<APIGatewayProxyEventV2>();

/** Called only by the front door, on the final event object it hands to a handler. */
export const markEdgeViewerAddress = (event: APIGatewayProxyEventV2): void => {
  edgeViewerEvents.add(event);
};

/** The viewer address when the front door vouched for it; undefined for the legacy door and for edge mode off. */
export const edgeViewerAddress = (
  event: APIGatewayProxyEventV2,
): string | undefined =>
  edgeViewerEvents.has(event) ? event.requestContext.http?.sourceIp : undefined;
