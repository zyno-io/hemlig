import { ApiError } from "./errors";

/** Matches the service limits in `parseAllowedSourceIps`. */
export const MAX_SOURCE_IPS = 32;
const MAX_ENTRY_LENGTH = 64;

/** Shape only; the service is authoritative for address and prefix rules. */
const SHAPE = /^[0-9A-Fa-f:.]+(\/\d{1,3})?$/;

export interface SourceIpDraft {
  /** Non-blank entries in submission order. */
  readonly entries: readonly string[];
  /** Zero-based textarea line of each entry, for mapping server errors back. */
  readonly lines: readonly number[];
  /** Validation messages keyed by zero-based line index. */
  readonly lineErrors: Record<number, string>;
  readonly problem?: string;
}

export const joinSourceIps = (values: readonly string[] | undefined): string =>
  (values ?? []).join("\n");

/**
 * Parses one entry per line. Blank lines are ignored, so an empty draft is a
 * request to clear the allowlist.
 */
export const parseSourceIpDraft = (text: string): SourceIpDraft => {
  const entries: string[] = [];
  const lines: number[] = [];
  const lineErrors: Record<number, string> = {};
  text.split("\n").forEach((raw, line) => {
    const value = raw.trim();
    if (value === "") {
      return;
    }
    entries.push(value);
    lines.push(line);
    if (value.length > MAX_ENTRY_LENGTH) {
      lineErrors[line] = `Longer than ${MAX_ENTRY_LENGTH} characters.`;
    } else if (!SHAPE.test(value) || !/[.:]/.test(value)) {
      lineErrors[line] = "Not an IPv4 or IPv6 address or CIDR range.";
    }
  });
  return {
    entries,
    lines,
    lineErrors,
    ...(entries.length > MAX_SOURCE_IPS
      ? { problem: `Enter at most ${MAX_SOURCE_IPS} entries; this has ${entries.length}.` }
      : {}),
  };
};

/**
 * Maps the service's "…at index N." refusal to the textarea line it came
 * from. Returns undefined for any other error, which is shown as-is.
 */
export const sourceIpLineError = (
  error: unknown,
  draft: SourceIpDraft,
): Record<number, string> | undefined => {
  if (!(error instanceof ApiError) || error.code !== "bad_request") {
    return undefined;
  }
  const match = /allowedSourceIps at index (\d+)\b/.exec(error.message);
  const line = match === null ? undefined : draft.lines[Number(match[1])];
  if (line === undefined) {
    return undefined;
  }
  return {
    [line]:
      "Rejected by Hemlig. Use a valid address, or a CIDR range written with its network address and a nonzero prefix length.",
  };
};
