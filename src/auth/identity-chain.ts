import {
  parseCertificate,
  verifyCertificateSignature,
  type ParsedCertificate,
} from "../pki/asn1/certificate";
import { describePublicKey, OID } from "../pki/asn1/algorithms";
import { EKU } from "../pki/asn1/extensions";
import { fromPem, toPem } from "../pki/asn1/pem";

/**
 * Chain verification for viewer certificates that reach the consumer plane
 * through the edge. CloudFront runs in passthrough mode, so it forwards
 * whatever certificate the viewer presented without checking its chain; this
 * module is the check. It is built only on `src/pki/asn1/*` so the PKI
 * Lambdas can load it without reaching the issuer service (see
 * `src/pki/import-boundary.test.ts`).
 *
 * Identity leaves are signed directly by the Hemlig issuing root, so there are
 * no intermediates. Revocation is not checked here: the strongly consistent
 * `IDENTITY#` lookup in `actors.ts` runs next.
 */

export type IdentityChainRefusal =
  | "malformed"
  | "untrusted"
  | "not_valid"
  | "unsupported";

export type IdentityChainResult =
  | { readonly ok: true; readonly pem: string; readonly fingerprint: string }
  | { readonly ok: false; readonly reason: IdentityChainRefusal };

/** The largest RSA modulus the front door accepts; identity CSRs are capped to match. */
export const maximumIdentityRsaBits = 8192;

const allowedSignatureOids: ReadonlySet<string> = new Set([
  OID.sha256WithRsa,
  OID.sha384WithRsa,
  OID.sha512WithRsa,
  OID.ecdsaSha256,
  OID.ecdsaSha384,
  OID.ecdsaSha512,
]);

/**
 * The algorithm predicate shared by the verifier and the truststore guard:
 * RSA 2048 to 8192 bits or ECDSA P-256/P-384 keys, signed with SHA-256 or
 * stronger. Everything else (ML-DSA, Ed25519, RSA-PSS, small keys) is
 * unsupported, because API Gateway's truststore cannot verify it either.
 */
export const isSupportedIdentityCertificate = (
  certificate: ParsedCertificate,
): boolean => {
  if (!allowedSignatureOids.has(certificate.signatureAlgorithm.oid)) {
    return false;
  }
  try {
    const key = describePublicKey(certificate.spkiDer);
    if (key.kind === "rsa") {
      return key.bits >= 2048 && key.bits <= maximumIdentityRsaBits;
    }
    return key.kind === "ec" && (key.curve === "P-256" || key.curve === "P-384");
  } catch {
    return false;
  }
};

/** Parses one PEM certificate for the predicate above; undefined when it is not a single well-formed certificate. */
export const parseIdentityRootPem = (
  pem: string,
): ParsedCertificate | undefined => {
  try {
    return parseCertificate(fromPem(pem, "CERTIFICATE"));
  } catch {
    return undefined;
  }
};

const within = (certificate: ParsedCertificate, now: Date): boolean =>
  certificate.notBefore.getTime() <= now.getTime() &&
  now.getTime() <= certificate.notAfter.getTime();

/**
 * Verifies a viewer certificate against the identity root. Never throws. The
 * result names only a fixed refusal class; nothing about the certificate is
 * echoed.
 */
export const verifyIdentityCertificate = (
  der: Buffer,
  root: ParsedCertificate,
  now: Date,
): IdentityChainResult => {
  let leaf: ParsedCertificate;
  try {
    leaf = parseCertificate(der);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (leaf.version !== 2) {
    return { ok: false, reason: "malformed" };
  }
  if (
    !isSupportedIdentityCertificate(leaf) ||
    !isSupportedIdentityCertificate(root) ||
    leaf.unrecognizedCritical.length > 0
  ) {
    return { ok: false, reason: "unsupported" };
  }
  if (!leaf.issuerDer.equals(root.subjectDer)) {
    return { ok: false, reason: "untrusted" };
  }
  // The AKI is a hint; the signature check below decides. When the root has no
  // SKI there is nothing to compare, and guessing a derivation (forge's differs
  // from RFC 7093) could refuse a legitimate leaf.
  if (
    leaf.authorityKeyIdentifier !== undefined &&
    root.subjectKeyIdentifier !== undefined &&
    !leaf.authorityKeyIdentifier.equals(root.subjectKeyIdentifier)
  ) {
    return { ok: false, reason: "untrusted" };
  }
  if (!verifyCertificateSignature(leaf, root.spkiDer)) {
    return { ok: false, reason: "untrusted" };
  }
  if (!within(root, now) || !within(leaf, now)) {
    return { ok: false, reason: "not_valid" };
  }
  if (
    leaf.extendedKeyUsage !== undefined &&
    !leaf.extendedKeyUsage.includes(EKU.clientAuth) &&
    !leaf.extendedKeyUsage.includes(EKU.any)
  ) {
    return { ok: false, reason: "unsupported" };
  }
  return {
    ok: true,
    pem: toPem(der, "CERTIFICATE"),
    fingerprint: leaf.fingerprint,
  };
};

/** The slice of the issuer record the anchor needs; a repository projection returns exactly this. */
export interface IssuerRootRecord {
  readonly rootCertificatePem: string;
}

export interface AnchorCacheOptions {
  readonly load: () => Promise<IssuerRootRecord | undefined>;
  readonly now?: () => number;
  readonly positiveTtlMs?: number;
  readonly negativeTtlMs?: number;
}

export interface AnchorCache {
  /** The parsed root, or undefined when no issuer exists yet. Throws when nothing is cached and the load fails. */
  get(): Promise<ParsedCertificate | undefined>;
}

/**
 * A per-container cache of the identity root. A positive result lasts five
 * minutes and a missing issuer 30 seconds. A failed refresh serves the stale
 * root (and retries after the negative TTL, so an outage is not a Dynamo
 * hot loop); a failed first load throws so the caller answers 503.
 */
export const createAnchorCache = (options: AnchorCacheOptions): AnchorCache => {
  const now = options.now ?? Date.now;
  const positiveTtl = options.positiveTtlMs ?? 5 * 60_000;
  const negativeTtl = options.negativeTtlMs ?? 30_000;
  let cached: { root: ParsedCertificate | undefined; expiresAt: number } | undefined;
  let inflight: Promise<ParsedCertificate | undefined> | undefined;

  const refresh = async (): Promise<ParsedCertificate | undefined> => {
    try {
      const record = await options.load();
      let root: ParsedCertificate | undefined;
      if (record !== undefined) {
        root = parseIdentityRootPem(record.rootCertificatePem);
        if (root === undefined) {
          throw new Error("The issuer root certificate is unreadable.");
        }
      }
      cached = {
        root,
        expiresAt: now() + (root === undefined ? negativeTtl : positiveTtl),
      };
      return root;
    } catch (error) {
      if (cached?.root !== undefined) {
        cached = { root: cached.root, expiresAt: now() + negativeTtl };
        return cached.root;
      }
      throw error;
    }
  };

  return {
    get: async () => {
      if (cached !== undefined && now() < cached.expiresAt) {
        return cached.root;
      }
      inflight ??= refresh().finally(() => {
        inflight = undefined;
      });
      return inflight;
    },
  };
};
