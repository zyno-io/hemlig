import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  daysUntil,
  ED25519_WARNING,
  EXTERNAL_ROOT_RECOMMENDATION,
  EXTERNAL_ROOT_RECOMMENDATION_KMS,
  KMS_CUSTODY_COST_NOTE,
  kmsNoUnboundKeys,
  KMS_RELEASE_NOTE,
  fileToPemOrBase64,
  formatDuration,
  DEFAULT_LEAF_KEY_ALGORITHMS,
  inspectPem,
  isMlDsa,
  isoToLocalInput,
  keyAlgorithmLabel,
  LEAF_KEY_ALGORITHMS,
  ML_DSA_CA_WARNING,
  localInputToIso,
  parseDuration,
  pemBodiesEqual,
} from "./pki-format";

const block = (label: string, body = "AAAA"): string =>
  `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;

describe("durations", () => {
  it("parses each suffix", () => {
    expect(parseDuration("90d")).toBe(7_776_000);
    expect(parseDuration("2h")).toBe(7200);
    expect(parseDuration("5m")).toBe(300);
    expect(parseDuration("45s")).toBe(45);
  });

  it("rejects malformed durations", () => {
    for (const bad of ["", "90", "d", "1w", "-1d", "1.5h", "1d2h"]) {
      expect(parseDuration(bad)).toBeUndefined();
    }
  });

  it("round-trips", () => {
    for (const seconds of [45, 300, 3600, 7200, 86_400, 7_776_000, 90]) {
      expect(parseDuration(formatDuration(seconds))).toBe(seconds);
    }
    expect(formatDuration(7_776_000)).toBe("90d");
    expect(formatDuration(90)).toBe("90s");
  });
});

describe("dates", () => {
  it("round-trips a datetime-local value through ISO", () => {
    const iso = localInputToIso("2026-11-23T10:30");
    expect(iso).toBeDefined();
    expect(isoToLocalInput(iso)).toBe("2026-11-23T10:30");
  });

  it("treats empty and invalid input as absent", () => {
    expect(localInputToIso("")).toBeUndefined();
    expect(localInputToIso("nope")).toBeUndefined();
    expect(isoToLocalInput(undefined)).toBe("");
  });

  it("counts whole days", () => {
    const now = new Date("2026-11-01T00:00:00Z");
    expect(daysUntil("2026-11-30T00:00:00Z", now)).toBe(29);
    expect(daysUntil("2026-10-31T00:00:00Z", now)).toBe(-1);
  });
});

describe("ML-DSA helpers", () => {
  it("labels algorithms", () => {
    expect(keyAlgorithmLabel("ML_DSA_65")).toBe("ML-DSA-65");
    expect(keyAlgorithmLabel("ED25519")).toBe("Ed25519");
    expect(keyAlgorithmLabel("ECDSA_P384")).toBe("ECDSA P-384");
    expect(keyAlgorithmLabel("RSA_3072")).toBe("RSA 3072");
  });

  it("detects ML-DSA and keeps it out of the default leaf set", () => {
    expect(["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"].every(isMlDsa)).toBe(true);
    expect(isMlDsa("ECDSA_P256")).toBe(false);
    expect(LEAF_KEY_ALGORITHMS).toEqual(expect.arrayContaining(["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"]));
    expect(DEFAULT_LEAF_KEY_ALGORITHMS.some(isMlDsa)).toBe(false);
    expect(ML_DSA_CA_WARNING).toContain("ML-DSA-87 suits CNSA 2.0");
  });
});

describe("constants", () => {
  it("carry the documented texts", () => {
    expect(ED25519_WARNING).toContain("Prefer P-256 or P-384");
    expect(EXTERNAL_ROOT_RECOMMENDATION).toMatch(/^An external offline root is strongly recommended/);
  });
});

describe("inspectPem", () => {
  const privateKeys = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
  ];

  it.each(privateKeys)("rejects a %s anywhere in the text", (label) => {
    for (const kind of ["certificate", "chain", "csr", "crl"] as const) {
      const text = `${block("CERTIFICATE")}\n${block(label)}`;
      const result = inspectPem(text, kind);
      expect(result.privateKey).toBe(true);
      expect(result.problems.join(" ")).toContain("private key");
    }
  });

  it("requires exactly one block for a certificate", () => {
    expect(inspectPem(block("CERTIFICATE"), "certificate").problems).toEqual([]);
    expect(
      inspectPem(block("CERTIFICATE") + block("CERTIFICATE"), "certificate").problems,
    ).not.toEqual([]);
    expect(inspectPem("", "certificate").problems).not.toEqual([]);
  });

  it("accepts one or more blocks for a chain", () => {
    expect(inspectPem(block("CERTIFICATE"), "chain").problems).toEqual([]);
    expect(
      inspectPem(block("CERTIFICATE") + block("CERTIFICATE"), "chain").problems,
    ).toEqual([]);
    expect(inspectPem(block("X509 CRL"), "chain").problems).not.toEqual([]);
  });

  it("accepts a CSR of any key type under either label", () => {
    // An EC CSR must pass: the RSA-only inspectCsr is deliberately not reused.
    expect(inspectPem(block("CERTIFICATE REQUEST", "ECEC"), "csr").problems).toEqual([]);
    expect(inspectPem(block("NEW CERTIFICATE REQUEST"), "csr").problems).toEqual([]);
    expect(inspectPem(block("CERTIFICATE"), "csr").problems).not.toEqual([]);
  });

  it("accepts a CRL as PEM or base64 DER", () => {
    expect(inspectPem(block("X509 CRL"), "crl").problems).toEqual([]);
    expect(inspectPem(toBase64(derCrl()), "crl").problems).toEqual([]);
    expect(inspectPem(toBase64(pkcs8()), "crl").problems).not.toEqual([]);
    expect(inspectPem("not base64!!", "crl").problems).not.toEqual([]);
    expect(inspectPem(block("CERTIFICATE"), "crl").problems).not.toEqual([]);
  });

  it("rejects oversized input", () => {
    const big = block("CERTIFICATE", "A".repeat(33_000));
    expect(inspectPem(big, "certificate").problems.join(" ")).toContain("32 KiB");
    expect(inspectPem("A".repeat(720_001), "crl").problems.join(" ")).toContain("too large");
  });
});

describe("pemBodiesEqual", () => {
  it("ignores wrapping and whitespace", () => {
    expect(
      pemBodiesEqual(
        "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n",
        "\n-----BEGIN CERTIFICATE-----\r\nAAAABBBB\r\n-----END CERTIFICATE-----",
      ),
    ).toBe(true);
  });

  it("detects a different body", () => {
    expect(pemBodiesEqual(block("CERTIFICATE", "AAAA"), block("CERTIFICATE", "AAAB"))).toBe(false);
  });
});

const tlv = (tag: number, content: Uint8Array): Uint8Array<ArrayBuffer> => {
  const length =
    content.length < 0x80
      ? [content.length]
      : [0x82, content.length >> 8, content.length & 0xff];
  return Uint8Array.from([tag, ...length, ...content]);
};
const cat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => Uint8Array.from(parts.flatMap((part) => [...part]));
/** The outer shape of a certificate or CRL: SEQUENCE { SEQUENCE { ... }, ... }. */
const derCrl = (): Uint8Array<ArrayBuffer> =>
  tlv(0x30, cat(tlv(0x30, tlv(0x02, Uint8Array.from([1]))), tlv(0x03, Uint8Array.from([0, 1]))));
const pkcs8 = (): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "der", type: "pkcs8" }));
const toBase64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));

describe("fileToPemOrBase64", () => {
  const file = (bytes: BlobPart, name = "f"): File => new File([bytes], name);

  it("passes PEM text through", async () => {
    const result = await fileToPemOrBase64(file(block("CERTIFICATE")), "certificate");
    expect(result.text).toBe(block("CERTIFICATE"));
  });

  it("wraps a DER certificate as PEM", async () => {
    const result = await fileToPemOrBase64(
      file(derCrl()),
      "certificate",
    );
    expect(result.text).toBe(
      `-----BEGIN CERTIFICATE-----\n${toBase64(derCrl())}\n-----END CERTIFICATE-----\n`,
    );
  });

  it("turns a DER CRL into base64", async () => {
    const result = await fileToPemOrBase64(
      file(derCrl()),
      "crl",
    );
    expect(result.text).toBe(toBase64(derCrl()));
  });

  it("refuses a DER private key for every kind, and a pasted one", async () => {
    for (const kind of ["certificate", "csr", "crl"] as const) {
      const result = await fileToPemOrBase64(file(pkcs8()), kind);
      expect(result.problem).toBeDefined();
      expect(result.text).toBeUndefined();
    }
    expect(inspectPem(toBase64(pkcs8()), "crl").problems).not.toEqual([]);
  });

  it("refuses a private key in PEM or in raw bytes", async () => {
    const pem = await fileToPemOrBase64(file(block("EC PRIVATE KEY")), "certificate");
    expect(pem.problem).toContain("private key");
    expect(pem.text).toBeUndefined();

    const raw = new Uint8Array([
      0x30,
      0x82,
      ...new TextEncoder().encode("xx PRIVATE KEY-----"),
    ]);
    const der = await fileToPemOrBase64(file(raw), "crl");
    expect(der.problem).toContain("private key");
  });

  it("refuses an oversized file", async () => {
    const result = await fileToPemOrBase64(file("A".repeat(40_000)), "certificate");
    expect(result.problem).toContain("too large");
  });
});

describe("KMS custody notes", () => {
  it("states the cost and the release steps, and the KMS root note differs from the wrapped one", () => {
    expect(KMS_CUSTODY_COST_NOTE).toContain("$1 per month");
    expect(KMS_CUSTODY_COST_NOTE).toContain("Wrapped custody has no monthly cost.");
    expect(KMS_RELEASE_NOTE).toContain("schedule its deletion in AWS KMS");
    expect(KMS_RELEASE_NOTE).toContain("pkiKmsCaKeys");
    expect(EXTERNAL_ROOT_RECOMMENDATION_KMS).toContain("can't be copied");
    expect(EXTERNAL_ROOT_RECOMMENDATION_KMS).not.toBe(EXTERNAL_ROOT_RECOMMENDATION);
  });

  it("names the use the empty picker needs", () => {
    expect(kmsNoUnboundKeys("cas")).toBe(
      "No unbound KMS key with use `cas` (needed for a root or a CA that issues subordinates). Declare one in pkiKmsCaKeys and redeploy.",
    );
    expect(kmsNoUnboundKeys("leaves")).toContain("use `leaves` (needed for a CA that issues leaf certificates)");
  });
});
