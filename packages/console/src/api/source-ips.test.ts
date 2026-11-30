import { describe, expect, it } from "vitest";
import { ApiError } from "./errors";
import { parseSourceIpDraft, sourceIpLineError } from "./source-ips";

describe("parseSourceIpDraft", () => {
  it("trims entries, skips blank lines, and records each entry's line", () => {
    const draft = parseSourceIpDraft(" 192.0.2.10 \n\n2001:db8::/48\n");
    expect(draft.entries).toEqual(["192.0.2.10", "2001:db8::/48"]);
    expect(draft.lines).toEqual([0, 2]);
    expect(draft.lineErrors).toEqual({});
    expect(draft.problem).toBeUndefined();
  });

  it("treats an empty draft as a request to clear", () => {
    expect(parseSourceIpDraft("  \n").entries).toEqual([]);
  });

  it("flags entries that cannot be an address or CIDR range", () => {
    const draft = parseSourceIpDraft(
      ["example.com", "10", "192.0.2.0/24/8", "a".repeat(65)].join("\n"),
    );
    expect(Object.keys(draft.lineErrors)).toEqual(["0", "1", "2", "3"]);
    expect(draft.lineErrors[3]).toBe("Longer than 64 characters.");
  });

  it("enforces the 32-entry limit", () => {
    const text = Array.from({ length: 33 }, (_, i) => `192.0.2.${i}`).join("\n");
    expect(parseSourceIpDraft(text).problem).toBe(
      "Enter at most 32 entries; this has 33.",
    );
  });
});

describe("sourceIpLineError", () => {
  const draft = parseSourceIpDraft("192.0.2.10\n\n192.0.2.1/24");

  it("maps the service's entry index to the textarea line", () => {
    const error = new ApiError(
      400,
      "bad_request",
      "Invalid IP address or CIDR range in allowedSourceIps at index 1.",
    );
    expect(Object.keys(sourceIpLineError(error, draft) ?? {})).toEqual(["2"]);
  });

  it("leaves other errors to the generic notice", () => {
    expect(
      sourceIpLineError(new ApiError(404, "not_found", "Consumer not found."), draft),
    ).toBeUndefined();
    expect(
      sourceIpLineError(
        new ApiError(400, "bad_request", "allowedSourceIps at index 9."),
        draft,
      ),
    ).toBeUndefined();
  });
});
