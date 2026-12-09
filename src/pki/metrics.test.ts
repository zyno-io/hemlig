import { ApiError } from "../domain/errors";
import {
  emitPkiMetrics,
  PKI_METRIC_NAMESPACE,
  PKI_METRICS,
  reportSigningError,
} from "./metrics";

describe("emitPkiMetrics", () => {
  it("writes one EMF document per call", () => {
    const lines: string[] = [];
    emitPkiMetrics(
      "prod",
      { [PKI_METRICS.caExpiring]: 0, [PKI_METRICS.kmsAccessDenied]: 1 },
      (line) => lines.push(line),
    );
    expect(lines).toHaveLength(1);
    expect(lines[0]?.endsWith("\n")).toBe(true);
    expect(lines[0]?.trim().split("\n")).toHaveLength(1);
    const document = JSON.parse(lines[0] ?? "") as Record<string, any>;
    expect(document._aws.CloudWatchMetrics).toEqual([
      {
        Namespace: PKI_METRIC_NAMESPACE,
        Dimensions: [["Deployment"]],
        Metrics: [
          { Name: "CaExpiring", Unit: "Count" },
          { Name: "KmsAccessDenied", Unit: "Count" },
        ],
      },
    ]);
    expect(typeof document._aws.Timestamp).toBe("number");
    expect(document).toMatchObject({
      Deployment: "prod",
      CaExpiring: 0,
      KmsAccessDenied: 1,
    });
    expect(PKI_METRIC_NAMESPACE).toBe("Hemlig/PKI");
  });

  it("writes nothing when there are no values", () => {
    const write = jest.fn();
    emitPkiMetrics("prod", {}, write);
    expect(write).not.toHaveBeenCalled();
  });
});

describe("reportSigningError", () => {
  const report = (error: unknown): jest.Mock => {
    const emit = jest.fn();
    reportSigningError(emit as unknown as typeof emitPkiMetrics, "prod", error);
    return emit;
  };

  it("counts CaKeyUnavailable for ca_key_unavailable and a failed KMS signature", () => {
    expect(
      report(new ApiError(409, "ca_key_unavailable", "x", "kms_key_disabled")),
    ).toHaveBeenCalledWith("prod", { CaKeyUnavailable: 1 });
    expect(
      report(
        new ApiError(503, "service_unavailable", "x", "kms_signature_invalid"),
      ),
    ).toHaveBeenCalledWith("prod", { CaKeyUnavailable: 1 });
  });

  it("counts KmsAccessDenied for the kms_access_denied reason", () => {
    expect(
      report(new ApiError(503, "service_unavailable", "x", "kms_access_denied")),
    ).toHaveBeenCalledWith("prod", { KmsAccessDenied: 1 });
  });

  it("counts nothing for throttling, other errors and non-ApiErrors", () => {
    expect(
      report(new ApiError(503, "service_unavailable", "x", "kms_throttled")),
    ).not.toHaveBeenCalled();
    expect(report(new ApiError(400, "bad_request", "x"))).not.toHaveBeenCalled();
    expect(report(new Error("boom"))).not.toHaveBeenCalled();
    expect(report(undefined)).not.toHaveBeenCalled();
  });
});
