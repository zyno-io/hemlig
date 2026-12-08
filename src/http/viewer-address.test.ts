import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { edgeViewerAddress, markEdgeViewerAddress } from "./viewer-address";

const event = (): APIGatewayProxyEventV2 =>
  ({
    requestContext: { http: { sourceIp: "198.51.100.7" } },
    headers: { "cloudfront-viewer-address": "203.0.113.1:1" },
  }) as unknown as APIGatewayProxyEventV2;

describe("edge viewer address marker", () => {
  it("reports no address for an unmarked event", () => {
    expect(edgeViewerAddress(event())).toBeUndefined();
  });

  it("reports the source IP only for the marked object", () => {
    const marked = event();
    markEdgeViewerAddress(marked);
    expect(edgeViewerAddress(marked)).toBe("198.51.100.7");
    expect(edgeViewerAddress({ ...marked })).toBeUndefined();
    expect(edgeViewerAddress(JSON.parse(JSON.stringify(marked)))).toBeUndefined();
  });

  it("cannot be forged from request content", () => {
    const forged = {
      ...event(),
      edgeViewer: true,
      requestContext: { http: { sourceIp: "10.0.0.1" }, edge: true },
    } as unknown as APIGatewayProxyEventV2;
    expect(edgeViewerAddress(forged)).toBeUndefined();
  });
});
