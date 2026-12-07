import {
  consumerStatuses,
  type ConsumerStatus,
  type HemligClient,
} from "@zyno-io/hemlig-client";

export const MAX_RETIRE_REASON = 500;

export const consumerCommands = [
  "list",
  "get",
  "set-source-ips",
  "identities",
  "revoke-identity",
  "retire",
] as const;
export type ConsumerCommand = (typeof consumerCommands)[number];

const MIN_PREFIX = 12;
const MAX_PAGES = 100;

/** Raised for invalid local input; index.ts maps it to a usage error (exit 2). */
export class ConsumerInputError extends Error {}

/** Raised when the API response cannot be trusted; index.ts maps it to exit 7. */
export class ConsumerProtocolError extends Error {}

export function validConsumerId(value: string | undefined): string {
  if (value === undefined || !/^[a-z][a-z0-9-]{2,63}$/.test(value))
    throw new ConsumerInputError("Supply a valid --consumer-id.");
  return value;
}

/** The retirement reason: required, 1-500 characters, not only whitespace. */
export function validRetireReason(value: string | undefined): string {
  if (value === undefined || value.trim() === "")
    throw new ConsumerInputError("Supply --reason with why the consumer is being retired.");
  if (value.length > MAX_RETIRE_REASON)
    throw new ConsumerInputError(`--reason must be at most ${MAX_RETIRE_REASON} characters.`);
  return value;
}

/** Parses a comma-separated --status filter (case-insensitive) into distinct, upper-cased statuses. */
export function validStatusFilter(value: string): ConsumerStatus[] {
  const parts = value.split(",").map((part) => part.trim().toUpperCase());
  const invalid = parts.find((part) => !(consumerStatuses as readonly string[]).includes(part));
  if (invalid !== undefined)
    throw new ConsumerInputError(
      `--status takes a comma-separated list of ${consumerStatuses.join(", ")}.`,
    );
  return [...new Set(parts)] as ConsumerStatus[];
}

/** Normalizes a full SHA-256 or a prefix of at least 12 hex characters. */
export function validFingerprint(value: string | undefined): string {
  const text = value?.toLowerCase();
  if (text === undefined || !/^[0-9a-f]{12,64}$/.test(text))
    throw new ConsumerInputError(
      `Supply --fingerprint as a full 64-hex SHA-256 or a prefix of at least ${MIN_PREFIX} hex characters.`,
    );
  return text;
}

/**
 * A full fingerprint is used as given. A prefix is resolved against the
 * consumer's identities and must match exactly one, with every page read.
 */
export async function resolveFingerprint(
  client: HemligClient,
  token: string,
  consumerId: string,
  fingerprint: string,
  maxPages: number = MAX_PAGES,
): Promise<string> {
  if (fingerprint.length === 64) return fingerprint;
  const matches: { apiFingerprint: string; status: string }[] = [];
  let cursor: string | undefined;
  const seen = new Set<string>();
  for (let page = 0; page < maxPages; page += 1) {
    const result = await client.listApiIdentities(token, consumerId, cursor);
    if (!Array.isArray(result?.apiIdentities)) throw malformed();
    for (const identity of result.apiIdentities) {
      if (typeof identity?.apiFingerprint !== "string") throw malformed();
      if (identity.apiFingerprint.toLowerCase().startsWith(fingerprint))
        matches.push(identity);
    }
    cursor = result.nextCursor;
    if (cursor === undefined) break;
    if (typeof cursor !== "string" || seen.has(cursor)) break;
    seen.add(cursor);
  }
  if (cursor !== undefined)
    throw new ConsumerProtocolError(
      "Could not read every identity page to prove the prefix is unique. Pass the full 64-hex --fingerprint.",
    );
  const short = (m: { apiFingerprint: string; status: string }): string =>
    `${m.apiFingerprint.slice(0, 16)}... (${m.status})`;
  if (matches.length === 0)
    throw new ConsumerInputError(
      "No API identity of this consumer matches --fingerprint. Run hemlig consumer identities.",
    );
  if (matches.length > 1)
    throw new ConsumerInputError(
      `--fingerprint matches ${matches.length} identities; use a longer prefix. Candidates: ${matches.map(short).join(", ")}.`,
    );
  const resolved = matches[0]!.apiFingerprint;
  if (!/^[0-9a-f]{64}$/.test(resolved)) throw malformed();
  return resolved;
}

function malformed(): ConsumerProtocolError {
  return new ConsumerProtocolError(
    "Administrator API returned an invalid identity list.",
  );
}
