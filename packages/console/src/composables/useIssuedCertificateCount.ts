import type { PkiCertificateListPage } from "../api/pki-schemas";

/** Pages read to count issued certificates; beyond this the count is a lower bound. */
export const MAX_COUNT_PAGES = 3;

export interface IssuedCertificateCount {
  readonly count: number;
  /** More pages exist than were read, so `count` is a lower bound. */
  readonly atLeast: boolean;
}

/**
 * Counts a consumer's unrevoked, unexpired issued certificates. The listing
 * omits expired certificates by default, and only status ISSUED counts as
 * still valid (REVOKED, EXPIRED and CA_REVOKED do not).
 */
export const countIssuedCertificates = async (
  list: (cursor: string | undefined) => Promise<PkiCertificateListPage>,
): Promise<IssuedCertificateCount> => {
  let count = 0;
  let cursor: string | undefined;
  let more = false;
  for (let page = 0; page < MAX_COUNT_PAGES; page += 1) {
    const result = await list(cursor);
    count += result.certificates.filter((cert) => cert.status === "ISSUED").length;
    cursor = result.nextCursor;
    more = cursor !== undefined;
    if (!more) {
      break;
    }
  }
  return { count, atLeast: more };
};
