import { cidrContainsIp, cidrToString, normalizeIp, parseCidr } from "../pki/names";
import { badRequest } from "./errors";

export function parseAllowedSourceIps(input: unknown): readonly string[] {
  if (!Array.isArray(input) || input.length > 32) {
    throw badRequest("allowedSourceIps must be an array of up to 32 IP addresses or CIDR ranges.");
  }
  const normalized = input.map((entry: unknown, index) => {
    if (typeof entry !== "string" || entry.length > 64) {
      throw badRequest("allowedSourceIps entries must be IPv4 or IPv6 addresses or CIDR ranges.");
    }
    const network = parseCidr(entry);
    if (!network.ok) {
      throw badRequest("Invalid IP address or CIDR range in allowedSourceIps at index " + index + ".");
    }
    return cidrToString(network.value);
  });
  return [...new Set(normalized)];
}

export function sourceIpAllowed(
  allowedSourceIps: readonly string[] | undefined,
  sourceIp: string | undefined,
): boolean {
  if (allowedSourceIps === undefined || allowedSourceIps.length === 0) {
    return true;
  }
  if (sourceIp === undefined) {
    return false;
  }
  const address = normalizeIp(sourceIp);
  return address.ok && allowedSourceIps.some((entry) => {
    const network = parseCidr(entry);
    return network.ok && cidrContainsIp(network.value, address.value);
  });
}
