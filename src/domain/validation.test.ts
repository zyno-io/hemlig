import {
  assertNewSecretIdentifier,
  assertSecretIdentifier,
  secretRouteSuffixes,
  parseCatalogPathPrefix,
  parseCatalogTagFilters,
  parseGrants,
  parseMetadata,
  parsePayload,
} from "./validation";

describe("secret validation", () => {
  it("accepts string and explicitly base64 entries", () => {
    const payload = parsePayload(
      {
        PASSWORD: { encoding: "utf8", value: "not logged" },
        CERT: { encoding: "base64", value: "Y2VydA==" },
      },
      1024,
    );
    expect(payload.CERT).toEqual({ encoding: "base64", value: "Y2VydA==" });
  });

  it("accepts a 256,000-byte payload and refuses 256,001 bytes", () => {
    const build = (bytes: number) => {
      const overhead = Buffer.byteLength(
        JSON.stringify({ K: { encoding: "utf8", value: "" } }),
        "utf8",
      );
      return {
        K: { encoding: "utf8", value: "x".repeat(bytes - overhead) },
      };
    };
    expect(() => parsePayload(build(256_000), 256_000)).not.toThrow();
    expect(() => parsePayload(build(256_001), 256_000)).toThrow(
      /payload exceeds the 256000 byte limit/,
    );
  });

  it("accepts forty ACL consumers and rejects a forty-first", () => {
    const acl = Array.from({ length: 40 }, (_, index) => ({
      consumerId: `consumer-${index}`,
      permissions: ["read"],
    }));
    expect(parseGrants(acl)).toHaveLength(40);
    expect(() =>
      parseGrants([
        ...acl,
        { consumerId: "consumer-40", permissions: ["read"] },
      ]),
    ).toThrow("zero and 40");
  });

  it("uses secret IDs, not metadata paths, for hierarchy and agent scope", () => {
    expect(
      parseMetadata({
        tags: { owner: "payments", system: "billing" },
      }),
    ).toEqual({
      tags: { owner: "payments", system: "billing" },
    });
    expect(() => parseMetadata({ path: "payments/stripe/production" })).toThrow(
      "metadata.path",
    );
    expect(parseCatalogTagFilters("owner:payments,system:billing")).toEqual({
      owner: "payments",
      system: "billing",
    });
  });

  it("accepts slash-separated secret IDs but rejects empty path segments", () => {
    expect(() =>
      assertSecretIdentifier("payments/stripe/api-key", "secretId"),
    ).not.toThrow();
    expect(() =>
      assertSecretIdentifier("/payments/api-key", "secretId"),
    ).toThrow("leading");
    expect(() =>
      assertSecretIdentifier("payments/api-key/", "secretId"),
    ).toThrow("trailing");
    expect(() =>
      assertSecretIdentifier("payments//api-key", "secretId"),
    ).toThrow("repeated");
  });

  it("lists the router sub-route suffixes as reserved", () => {
    expect([...secretRouteSuffixes].sort()).toEqual([
      "archive",
      "control",
      "payload",
      "revisions",
    ]);
  });

  it.each(["payload", "revisions", "archive", "control"])(
    "refuses to create a secret whose final segment is %s",
    (word) => {
      for (const id of [`team/${word}`, `a-b/c-d/${word}`]) {
        expect(() => assertNewSecretIdentifier(id, "secretId")).toThrow(
          expect.objectContaining({ statusCode: 400, code: "bad_request" }),
        );
      }
      // Existing IDs stay valid for reads, updates and archive.
      expect(() =>
        assertSecretIdentifier(`team/${word}`, "secretId"),
      ).not.toThrow();
    },
  );

  it("accepts the reserved words anywhere but the final segment", () => {
    for (const id of [
      "payload/x-y",
      "team/payloads",
      "team/payload/x-y",
      "archive/revisions/control-x",
    ]) {
      expect(() => assertNewSecretIdentifier(id, "secretId")).not.toThrow();
    }
  });

  it("uses the same secret-ID grammar for catalog prefixes", () => {
    expect(parseCatalogPathPrefix("payments/stripe")).toBe("payments/stripe");
    expect(() => parseCatalogPathPrefix("payments//stripe")).toThrow(
      "pathPrefix",
    );
  });

  it("rejects ambiguous organizational tags", () => {
    expect(() => parseMetadata({ tags: { Owner: "payments" } })).toThrow(
      "metadata.tags",
    );
    expect(() =>
      parseCatalogTagFilters("owner:payments,owner:platform"),
    ).toThrow("unique");
  });
});
