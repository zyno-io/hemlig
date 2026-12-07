import { serviceUnavailable } from "../domain/errors";
import { caDrained } from "./ca-model";
import { chainParts } from "./issuance-model";
import type { CaCrlState, CaRecord } from "./types";

type AnchorRecord = Pick<CaRecord, "kind" | "status" | "parentCaId">;

/**
 * Whether relying parties should keep trusting the anchor. A ROOT is distrusted locally when it is REVOKED. A Hemlig
 * INTERMEDIATE follows its top Hemlig ancestor (`anchor`, the ROOT), never its own or a middle CA's status: a
 * CA-revoked intermediate keeps a trusted anchor, and the root CRL carries the revocation. An externally signed CA
 * sits on an external chain, which Hemlig doesn't distrust locally.
 */
export const anchorTrusted = (ca: CaRecord, anchor?: AnchorRecord): boolean => {
  if (ca.kind === "ROOT") return ca.status !== "REVOKED";
  if (ca.kind === "INTERMEDIATE") {
    if (anchor === undefined) {
      throw serviceUnavailable("The anchor CA record is missing.");
    }
    if (anchor.parentCaId !== undefined) {
      throw serviceUnavailable("The CA record's ancestry is incomplete.");
    }
    // Only a Hemlig ROOT is distrusted locally; an anchor on an external chain is always trusted.
    return anchor.kind !== "ROOT" || anchor.status !== "REVOKED";
  }
  return true;
};

/**
 * The consumer trust-bundle view of a CA. The field order is part of the wire contract; do not spread the record.
 * A `ROOT` CA has `chainPem: ""` and `anchorPem` equal to its own certificate.
 */
export const caBundleView = (
  ca: CaRecord,
  crl: CaCrlState | undefined,
  anchor?: AnchorRecord,
): Record<string, unknown> => {
  let chainPem: string;
  let caPem: string;
  if (ca.kind === "ROOT") {
    if (ca.certificatePem === undefined) {
      throw serviceUnavailable("The CA record is incomplete.");
    }
    chainPem = "";
    caPem = ca.certificatePem.trim() + "\n";
  } else {
    ({ chainPem, caPem } = chainParts(ca));
  }
  if (ca.fingerprint === undefined || ca.notAfter === undefined) {
    throw serviceUnavailable("The CA record is incomplete.");
  }
  return {
    caId: ca.caId,
    name: ca.name,
    status: ca.status,
    drained: caDrained(ca, crl),
    fingerprint: ca.fingerprint,
    notAfter: ca.notAfter,
    anchorPem: caPem,
    anchorTrusted: anchorTrusted(ca, anchor),
    chainPem,
    crlIssuers: ca.crlIssuers.map((issuer) => ({
      id: issuer.id,
      source: issuer.type === "ca" ? "GENERATED" : "UPLOADED",
    })),
  };
};
