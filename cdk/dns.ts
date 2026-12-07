/** The record name relative to its zone, or undefined for the zone apex. */
export const relativeRecordName = (
  fqdn: string,
  zoneDomain: string,
): string | undefined =>
  fqdn === zoneDomain ? undefined : fqdn.slice(0, -(zoneDomain.length + 1));
