import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  TransactionConflictException,
} from "@aws-sdk/client-dynamodb";
import {
  DynamoDBDocumentClient,
  ScanCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

/**
 * Releases before this one copied each encrypted payload revision into its
 * PAYLOAD# workflow row (`serialized.payload`). The immutable S3 object is the
 * only reader of that ciphertext, so the copy is dead weight and outlives S3
 * retention. This removes it from rows that are no longer mid-workflow.
 *
 * Only these states are touched. PREPARED is excluded: the row belongs to an
 * in-flight mutation. The others never transition back to PREPARED, and no
 * reader consults their `serialized.payload`.
 */
export const scrubbableStates = [
  "READY",
  "DELETED",
  "RETRYABLE",
  "FAILED",
] as const;

export interface ScrubResult {
  /** PAYLOAD# rows that still carry `serialized.payload`. */
  readonly found: number;
  /** Rows skipped because their workflow is still PREPARED (or unknown). */
  readonly skippedInFlight: number;
  /** Rows scrubbed (apply) or that would be scrubbed (dry run). */
  readonly scrubbed: number;
  /** Rows that changed state or were scrubbed by someone else mid-run. */
  readonly raced: number;
  /** Serialized JSON bytes of the removed (or removable) payload objects. */
  readonly bytesSaved: number;
}

export const scrubPayloadCiphertext = async (
  dynamo: DynamoDBDocumentClient,
  tableName: string,
  apply: boolean,
  progress: (line: string) => void = () => undefined,
): Promise<ScrubResult> => {
  let found = 0;
  let skippedInFlight = 0;
  let scrubbed = 0;
  let raced = 0;
  let bytesSaved = 0;
  let scanned = 0;
  let pages = 0;
  let startKey: Record<string, unknown> | undefined;
  do {
    const page = await dynamo.send(
      new ScanCommand({
        TableName: tableName,
        FilterExpression:
          "begins_with(sk, :payloadPrefix) AND attribute_exists(serialized.payload)",
        ExpressionAttributeValues: { ":payloadPrefix": "PAYLOAD#" },
        ProjectionExpression: "pk, sk, workflowState, serialized.payload",
        ExclusiveStartKey: startKey,
        ConsistentRead: true,
      }),
    );
    pages += 1;
    scanned += page.ScannedCount ?? 0;
    for (const item of page.Items ?? []) {
      const pk = item.pk as string;
      const sk = item.sk as string;
      found += 1;
      if (
        !(scrubbableStates as readonly unknown[]).includes(item.workflowState)
      ) {
        skippedInFlight += 1;
        continue;
      }
      const bytes = Buffer.byteLength(
        JSON.stringify(
          (item.serialized as { payload?: unknown } | undefined)?.payload ?? "",
        ),
        "utf8",
      );
      if (!apply) {
        scrubbed += 1;
        bytesSaved += bytes;
        continue;
      }
      try {
        await dynamo.send(
          new UpdateCommand({
            TableName: tableName,
            Key: { pk, sk },
            UpdateExpression: "REMOVE serialized.payload",
            ConditionExpression:
              "attribute_exists(serialized.payload) AND workflowState IN (:s0, :s1, :s2, :s3)",
            ExpressionAttributeValues: Object.fromEntries(
              scrubbableStates.map((state, index) => [`:s${index}`, state]),
            ),
          }),
        );
        scrubbed += 1;
        bytesSaved += bytes;
      } catch (error) {
        if (!isConditionalFailure(error)) throw error;
        raced += 1;
      }
    }
    progress(
      `page ${pages}: scanned ${scanned} item(s); ${found} with inline ciphertext, ${scrubbed} ${apply ? "scrubbed" : "scrubbable"}, ${skippedInFlight} in flight, ${raced} raced`,
    );
    startKey = page.LastEvaluatedKey;
  } while (startKey !== undefined);
  return { found, skippedInFlight, scrubbed, raced, bytesSaved };
};

/** A lost race: the row changed, or a transaction held it. A rerun retries it. */
const isConditionalFailure = (error: unknown): boolean =>
  error instanceof ConditionalCheckFailedException ||
  error instanceof TransactionConflictException ||
  (typeof error === "object" &&
    error !== null &&
    ["ConditionalCheckFailedException", "TransactionConflictException"].includes(
      (error as { name?: string }).name ?? "",
    ));

export const formatScrubSummary = (
  apply: boolean,
  result: ScrubResult,
): string => {
  const mb = (result.bytesSaved / (1024 * 1024)).toFixed(2);
  const head = apply
    ? `Scrubbed ${result.scrubbed} payload workflow item(s), freeing ${result.bytesSaved} bytes (${mb} MiB).`
    : `Dry run: ${result.scrubbed} payload workflow item(s) carry removable ciphertext, ${result.bytesSaved} bytes (${mb} MiB). Re-run with --apply to remove it.`;
  return `${head} Found ${result.found} with inline ciphertext; skipped ${result.skippedInFlight} in flight; ${result.raced} changed or were locked during the run${result.raced > 0 ? " (rerun to pick them up)" : ""}.\n`;
};

if (require.main === module) {
  const tableName = process.env.CONTROL_TABLE_NAME;
  if (tableName === undefined || tableName.trim() === "") {
    throw new Error("CONTROL_TABLE_NAME is required.");
  }
  const apply = process.argv.includes("--apply");
  if (apply && process.argv.includes("--dry-run")) {
    throw new Error("Pass either --dry-run or --apply, not both.");
  }
  const dynamo = DynamoDBDocumentClient.from(new DynamoDBClient({}));
  void scrubPayloadCiphertext(dynamo, tableName, apply, (line) =>
    process.stderr.write(`${line}\n`),
  )
    .then((result) => {
      process.stdout.write(formatScrubSummary(apply, result));
    })
    .catch((error: unknown) => {
      process.stderr.write(
        `Payload ciphertext scrub did not complete: ${error instanceof Error ? error.name : "error"}. It is safe to rerun.\n`,
      );
      process.exitCode = 1;
    });
}
